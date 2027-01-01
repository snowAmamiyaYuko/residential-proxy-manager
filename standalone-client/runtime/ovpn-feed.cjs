'use strict'

const fs = require('node:fs')
const path = require('node:path')
const net = require('node:net')
const http = require('node:http')
const tls = require('node:tls')
const { createHash, randomBytes, randomUUID } = require('node:crypto')

const DEFAULT_CIPHERS = 'AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC'
const PASS_THROUGH = new Set([
  'auth',
  'cipher',
  'data-ciphers',
  'data-ciphers-fallback',
  'remote-cert-tls',
  'key-direction',
  'tls-version-min',
])
const INLINE_TAGS = new Set([
  'ca',
  'cert',
  'key',
  'tls-auth',
  'tls-crypt',
  'tls-crypt-v2',
])

function atomicWrite(file, body) {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const temp = `${file}.${randomUUID()}.tmp`
  try {
    fs.writeFileSync(temp, body, { encoding: 'utf8', flag: 'wx' })
    fs.renameSync(temp, file)
  } finally {
    fs.rmSync(temp, { force: true })
  }
}

function openProxyTunnel(host, port, register, authHeader) {
  return new Promise((resolve, reject) => {
    const headers = { Host: `${host}:443` }
    if (authHeader) headers['Proxy-Authorization'] = authHeader
    const req = http.request({
      host: '127.0.0.1',
      port,
      method: 'CONNECT',
      path: `${host}:443`,
      headers,
      agent: false,
    })
    register(req)
    req.once('connect', (res, socket, head) => {
      register(socket)
      if (res.statusCode !== 200) {
        reject(new Error(`Proxy CONNECT HTTP ${res.statusCode}`))
        return
      }
      if (head.length) socket.unshift(head)
      resolve(socket)
    })
    req.on('error', reject)
    req.end()
  })
}

async function httpsDownloadViaProxy({
  host,
  reqPath,
  proxyPort,
  authHeader,
  timeout = 15000,
  maxBytes = 16 * 1024 * 1024,
  measure = false,
  signal,
}) {
  const resources = new Set()
  const register = (r) => resources.add(r)
  let timer

  async function transfer() {
    const started = process.hrtime.bigint()
    const tunnel = await openProxyTunnel(host, proxyPort, register, authHeader)
    const socket = tls.connect({
      socket: tunnel,
      servername: host,
      rejectUnauthorized: true,
    })
    register(socket)
    return new Promise((resolve, reject) => {
      const req = http.get(
        {
          host,
          path: reqPath,
          createConnection: () => socket,
          headers: {
            'User-Agent': 'ProxyManager/2.6',
            Connection: 'close',
          },
        },
        (res) => {
          if (res.statusCode !== 200) {
            reject(new Error(`${host} HTTP ${res.statusCode}`))
            return
          }
          const chunks = []
          let bytes = 0
          res.on('data', (chunk) => {
            bytes += chunk.length
            if (bytes > maxBytes) {
              reject(new Error(`${host} exceeded expected size`))
              return
            }
            if (!measure) chunks.push(chunk)
          })
          res.on('error', reject)
          res.on('end', () => {
            if (!measure) {
              resolve(Buffer.concat(chunks).toString('utf8'))
              return
            }
            if (bytes !== maxBytes) {
              reject(new Error('Speed test download was incomplete'))
              return
            }
            const seconds = Number(process.hrtime.bigint() - started) / 1e9
            resolve(
              JSON.stringify({
                bytes,
                mbps: (bytes * 8) / seconds / 1e6,
              }),
            )
          })
        },
      )
      register(req)
      req.on('error', reject)
    })
  }

  let abortHandler
  try {
    if (signal?.aborted) throw signal.reason
    return await Promise.race([
      transfer(),
      new Promise((_, reject) => {
        timer = setTimeout(
          () => reject(new Error(`${host} timed out`)),
          timeout,
        )
        if (signal) {
          abortHandler = () => reject(signal.reason)
          signal.addEventListener('abort', abortHandler, { once: true })
        }
      }),
    ])
  } finally {
    clearTimeout(timer)
    if (abortHandler) signal.removeEventListener('abort', abortHandler)
    for (const r of resources) {
      try {
        r.destroy()
      } catch {}
    }
  }
}

function parseRateLimitHeaders(headers = {}) {
  const rlRaw = headers['x-rl'] ?? headers['x-ratelimit-remaining']
  const ttlRaw = headers['x-ttl'] ?? headers['retry-after']
  const remaining =
    rlRaw !== undefined && Number.isFinite(Number(rlRaw))
      ? Math.max(0, Math.floor(Number(rlRaw)))
      : null
  const retryAfterSec =
    ttlRaw !== undefined && Number.isFinite(Number(ttlRaw))
      ? Math.max(0, Math.ceil(Number(ttlRaw)))
      : null
  return { rateLimitRemaining: remaining, retryAfterSec }
}

async function httpGetViaProxyWithMeta({
  host,
  reqPath,
  proxyPort,
  authHeader,
  timeout = 6000,
  maxBytes = 65536,
  signal,
}) {
  return new Promise((resolve, reject) => {
    let settled = false
    let req = null
    let timer = null
    const cleanup = () => {
      if (timer) clearTimeout(timer)
      if (signal && onAbort) signal.removeEventListener('abort', onAbort)
    }
    const finish = (err, val) => {
      if (settled) return
      settled = true
      cleanup()
      if (err) {
        try {
          req?.destroy()
        } catch {}
        reject(err)
      } else {
        resolve(val)
      }
    }
    const onAbort = () => finish(signal.reason || new Error('Aborted'))
    if (signal?.aborted) return finish(signal.reason)
    if (signal) signal.addEventListener('abort', onAbort, { once: true })

    timer = setTimeout(() => finish(new Error(`${host} timed out`)), timeout)
    const headers = {
      Host: host,
      'User-Agent': 'ProxyManager/2.6',
      Accept: 'application/json',
      Connection: 'close',
    }
    if (authHeader) headers['Proxy-Authorization'] = authHeader
    req = http.get(
      {
        host: '127.0.0.1',
        port: proxyPort,
        path: `http://${host}${reqPath}`,
        headers,
        agent: false,
      },
      (res) => {
        const rateLimit = parseRateLimitHeaders(res.headers)
        if (res.statusCode !== 200) {
          res.resume()
          const err = new Error(`${host} HTTP ${res.statusCode}`)
          err.statusCode = res.statusCode
          if (rateLimit.rateLimitRemaining !== null) {
            err.rateLimitRemaining = rateLimit.rateLimitRemaining
          }
          if (rateLimit.retryAfterSec !== null) {
            err.retryAfterSec = rateLimit.retryAfterSec
          }
          return finish(err)
        }
        const chunks = []
        let bytes = 0
        res.on('data', (chunk) => {
          bytes += chunk.length
          if (bytes > maxBytes) {
            return finish(new Error(`${host} response too large`))
          }
          chunks.push(chunk)
        })
        res.on('error', (err) => finish(err))
        res.on('end', () =>
          finish(null, {
            body: Buffer.concat(chunks).toString('utf8'),
            statusCode: res.statusCode,
            headers: res.headers,
            ...rateLimit,
          }),
        )
      },
    )
    req.on('error', (err) => finish(err))
  })
}

async function httpGetViaProxy(options) {
  const res = await httpGetViaProxyWithMeta(options)
  return res.body
}

/**
 * Builds a 16-byte OpenVPN TCP P_CONTROL_HARD_RESET_CLIENT_V2 packet:
 * 2-byte big-endian length (14) + opcode (7 << 3 = 0x38) + 8-byte session ID
 * + 1-byte ack count (0) + 4-byte packet ID (0).
 */
function buildOvpnTcpHardResetClientV2() {
  const buf = Buffer.alloc(16)
  buf.writeUInt16BE(14, 0)
  buf[2] = 0x38
  randomBytes(8).copy(buf, 3)
  buf[11] = 0
  buf.writeUInt32BE(0, 12)
  return buf
}

/**
 * Stage 0 protocol-verified TCP reachability pre-probe through a real Mihomo
 * mixed-port HTTP CONNECT tunnel.
 *
 * Because Mihomo's local mixed-port answers `HTTP/1.1 200 Connection Established`
 * optimistically BEFORE dialing upstream, a bare HTTP 200 does NOT prove the
 * upstream front connected to the target. Instead we verify an authentic remote
 * protocol response:
 * - `openvpn-tcp`: writes a 16-byte P_CONTROL_HARD_RESET_CLIENT_V2 and requires
 *   a valid OpenVPN server control packet reply (opcode 8 / 2 / 4, len 14..1500).
 * - `https`: performs a real TLS handshake (`tls.connect`) over the tunnel and
 *   requires `secureConnect` from the remote HTTPS proxy.
 *
 * Three-way classification:
 * - `reachable`: authentic remote protocol reply received.
 * - `rejected`: non-200 CONNECT, non-matching protocol payload, or explicit
 *   socket EOF/close/error BEFORE timeout (e.g. Mihomo closes on upstream 502).
 * - `unknown`: timeout elapsed while tunnel remained open with 0 bytes (e.g.
 *   upstream front/target hanging); callers MUST NOT false-drop `unknown`.
 */
async function probeEndpointViaProxy({
  host,
  port,
  protocol = 'openvpn-tcp',
  proxyPort,
  authHeader,
  timeout = 4500,
  signal,
}) {
  const targetHost = String(host || '').trim()
  const targetPort = Number(port)
  if (
    !targetHost ||
    !Number.isInteger(targetPort) ||
    targetPort < 1 ||
    targetPort > 65535
  ) {
    return { status: 'rejected', reachable: false, reason: 'invalid_endpoint' }
  }
  const hostSpec =
    targetHost.includes(':') && !targetHost.startsWith('[')
      ? `[${targetHost}]`
      : targetHost
  const authority = `${hostSpec}:${targetPort}`
  const startedAt = Date.now()

  return new Promise((resolve) => {
    let settled = false
    let req = null
    let rawSocket = null
    let tlsSocket = null
    let timer = null
    let receivedOvpnBytes = 0
    const cleanup = () => {
      if (timer) clearTimeout(timer)
      if (signal && onAbort) signal.removeEventListener('abort', onAbort)
      try {
        tlsSocket?.destroy()
      } catch {}
      try {
        rawSocket?.destroy()
      } catch {}
      try {
        req?.destroy()
      } catch {}
    }
    const finish = (outcome) => {
      if (settled) return
      settled = true
      cleanup()
      resolve(outcome)
    }
    const onAbort = () =>
      finish({
        status: 'aborted',
        reachable: false,
        aborted: true,
        reason: 'aborted',
      })
    if (signal?.aborted) return onAbort()
    if (signal) signal.addEventListener('abort', onAbort, { once: true })

    timer = setTimeout(
      () =>
        finish({
          status: 'unknown',
          reachable: false,
          reason:
            receivedOvpnBytes > 0 ? 'ovpn_incomplete_timeout' : 'timeout',
          ms: Math.max(1, Date.now() - startedAt),
        }),
      Math.max(400, Number(timeout) || 4500),
    )
    const headers = { Host: authority }
    if (authHeader) headers['Proxy-Authorization'] = authHeader
    req = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: authority,
      headers,
      agent: false,
    })
    req.on('connect', (res, sock, head) => {
      rawSocket = sock
      if (res.statusCode !== 200) {
        return finish({
          status: 'rejected',
          reachable: false,
          reason: `http_${res.statusCode}`,
        })
      }
      if (head && head.length) sock.unshift(head)

      if (protocol === 'https') {
        const sni = net.isIP(targetHost) ? undefined : targetHost
        tlsSocket = tls.connect({
          socket: sock,
          ...(sni ? { servername: sni } : {}),
          rejectUnauthorized: false,
        })
        tlsSocket.once('secureConnect', () => {
          finish({
            status: 'reachable',
            reachable: true,
            ms: Math.max(1, Date.now() - startedAt),
          })
        })
        tlsSocket.on('error', (err) => {
          finish({
            status: 'rejected',
            reachable: false,
            reason: err?.code || err?.message || 'tls_error',
          })
        })
        tlsSocket.on('close', () => {
          finish({ status: 'rejected', reachable: false, reason: 'tls_closed' })
        })
        return
      }

      // Default: OpenVPN TCP P_CONTROL_HARD_RESET_CLIENT_V2 handshake probe.
      // Wait for the full declared TCP frame (2-byte length prefix + pktLen payload)
      // before classifying the endpoint as reachable; truncated prefix + close is
      // rejected, and partial prefix + timeout remains unknown (never false reachable).
      let received = Buffer.alloc(0)
      let expectedFrameLen = 0
      sock.on('data', (chunk) => {
        received = Buffer.concat([received, chunk])
        receivedOvpnBytes = received.length
        if (received.length >= 3 && expectedFrameLen === 0) {
          const pktLen = received.readUInt16BE(0)
          const opcode = received[2] >> 3
          if (
            pktLen >= 14 &&
            pktLen <= 1500 &&
            (opcode === 8 || opcode === 2 || opcode === 4)
          ) {
            expectedFrameLen = 2 + pktLen
          } else {
            finish({
              status: 'rejected',
              reachable: false,
              reason: 'non_ovpn_reply',
            })
            return
          }
        }
        if (expectedFrameLen > 0 && received.length >= expectedFrameLen) {
          const opcode = received[2] >> 3
          finish({
            status: 'reachable',
            reachable: true,
            opcode,
            frameLen: expectedFrameLen,
            ms: Math.max(1, Date.now() - startedAt),
          })
        }
      })
      sock.on('end', () => {
        finish({
          status: 'rejected',
          reachable: false,
          reason: received.length > 0 ? 'ovpn_truncated_frame' : 'eof',
        })
      })
      sock.on('close', () => {
        finish({
          status: 'rejected',
          reachable: false,
          reason: received.length > 0 ? 'ovpn_truncated_frame' : 'closed',
        })
      })
      sock.on('error', (err) => {
        finish({
          status: 'rejected',
          reachable: false,
          reason: err?.code || err?.message || 'socket_error',
        })
      })
      try {
        sock.write(buildOvpnTcpHardResetClientV2())
      } catch (err) {
        finish({
          status: 'rejected',
          reachable: false,
          reason: err?.code || err?.message || 'write_error',
        })
      }
    })
    req.on('error', (err) => {
      finish({
        status: 'rejected',
        reachable: false,
        reason: err?.code || err?.message || 'connect_error',
      })
    })
    req.end()
  })
}

async function tcpConnectViaProxy(options) {
  return probeEndpointViaProxy({ protocol: 'openvpn-tcp', ...options })
}

function normalizeOvpnText(text, advertisedIp = '', advertisedName = '') {
  if (typeof text !== 'string' || text.length > 262144 || text.includes('\0')) {
    throw new Error('Invalid OpenVPN profile size or encoding.')
  }
  const options = new Map()
  const inline = new Map()
  let activeTag = ''

  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim()
    if (activeTag) {
      if (line === `</${activeTag}>`) {
        activeTag = ''
        continue
      }
      if (!/^[A-Za-z0-9+/= -]*$/.test(line)) {
        throw new Error('Invalid inline certificate or key block.')
      }
      inline.get(activeTag).push(line)
      continue
    }
    if (!line || /^[#;]/.test(line)) continue
    const tagMatch = /^<(ca|cert|key|tls-auth|tls-crypt|tls-crypt-v2)>$/.exec(
      line,
    )
    if (tagMatch) {
      activeTag = tagMatch[1]
      if (inline.has(activeTag))
        throw new Error(`Duplicate <${activeTag}> block.`)
      inline.set(activeTag, [])
      continue
    }
    const kv = /^([a-z][a-z0-9-]*)(?:[ \t]+([a-zA-Z0-9.:?+ -]+))?$/.exec(line)
    if (!kv) throw new Error(`Unsupported option syntax: ${line}`)
    const key = kv[1]
    const value = (kv[2] || '').trim()
    if (options.has(key)) throw new Error(`Duplicate option ${key}.`)

    if (
      [
        'client',
        'nobind',
        'persist-key',
        'persist-tun',
        'auth-nocache',
      ].includes(key)
    ) {
      if (value) throw new Error(`Unexpected arguments to ${key}.`)
    } else if (key === 'dev') {
      if (value !== 'tun') throw new Error('Only dev tun is supported.')
    } else if (key === 'proto') {
      if (!/^(tcp|tcp-client|tcp4-client|udp|udp4)$/.test(value)) {
        throw new Error('Unsupported proto.')
      }
    } else if (key === 'remote') {
      if (
        !/^[a-zA-Z0-9.-]+ +\d{1,5}(?: +(tcp|tcp-client|tcp4-client|udp|udp4))?$/.test(
          value,
        )
      ) {
        throw new Error('Invalid remote directive.')
      }
    } else if (key === 'resolv-retry' || key === 'verb') {
      if (!/^(infinite|\d+)$/.test(value)) throw new Error(`Invalid ${key}.`)
    } else if (key === 'http-proxy' || key === 'socks-proxy') {
      if (!/^127\.0\.0\.1 +\d{1,5}$/.test(value)) {
        throw new Error('Unexpected proxy directive.')
      }
    } else if (PASS_THROUGH.has(key)) {
      if (!/^[A-Za-z0-9.:?+-]+$/.test(value)) throw new Error(`Invalid ${key}.`)
    } else {
      throw new Error(`Unsupported option ${key}.`)
    }
    options.set(key, value)
  }

  if (
    activeTag ||
    !inline.get('ca')?.length ||
    !inline.get('cert')?.length ||
    !inline.get('key')?.length ||
    !options.has('client') ||
    !options.has('remote') ||
    options.get('dev') !== 'tun'
  ) {
    throw new Error('Incomplete OpenVPN client profile.')
  }

  const [remoteHost, portRaw, remoteProto] = options.get('remote').split(/ +/)
  const port = Number(portRaw)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Invalid remote port.')
  }

  let address = ''
  if (advertisedIp) {
    if (
      remoteHost !== advertisedIp &&
      remoteHost !== advertisedName &&
      !/^[a-zA-Z0-9-]+\.opengw\.net$/.test(remoteHost)
    ) {
      throw new Error('Remote does not match VPN Gate record.')
    }
    if (!net.isIPv4(advertisedIp)) throw new Error('Expected IPv4 address.')
    address = advertisedIp
  } else {
    if (!net.isIPv4(remoteHost)) throw new Error('Expected IPv4 remote.')
    address = remoteHost
  }

  const protoRaw = remoteProto || options.get('proto') || 'udp4'
  const protocol = protoRaw.startsWith('tcp') ? 'tcp-client' : 'udp4'

  const lines = [
    'client',
    'dev tun',
    `proto ${protocol}`,
    `remote ${address} ${port}`,
    'nobind',
    'persist-key',
    'verb 3',
  ]
  for (const key of PASS_THROUGH) {
    if (options.get(key)) lines.push(`${key} ${options.get(key)}`)
  }
  if (options.has('auth-nocache')) lines.push('auth-nocache')
  if (!options.has('data-ciphers'))
    lines.push(`data-ciphers ${DEFAULT_CIPHERS}`)
  if (!options.has('data-ciphers-fallback') && options.get('cipher')) {
    lines.push(`data-ciphers-fallback ${options.get('cipher')}`)
  }
  for (const tag of [...inline.keys()].sort()) {
    if (!INLINE_TAGS.has(tag)) continue
    lines.push(`<${tag}>`, ...inline.get(tag), `</${tag}>`)
  }
  const normalized = lines.join('\r\n') + '\r\n'
  const hash = createHash('sha256')
    .update(normalized, 'utf8')
    .digest('hex')
    .toUpperCase()
  const filename = `${address}-${port}-${protocol}-${hash.slice(0, 16)}.ovpn`
  return { text: normalized, address, port, protocol, hash, filename }
}

function parseOvpnToMihomoNode(filename, text) {
  const identity = /-([a-f0-9]{16})\.ovpn$/i.exec(filename)
  const remote = /^remote (\d{1,3}(?:\.\d{1,3}){3}) (\d+)\r?$/m.exec(text)
  const proto = /^proto (tcp-client|udp4)\r?$/m.exec(text)
  if (!identity || !remote || !net.isIPv4(remote[1]) || !proto) return null
  const transport = proto[1] === 'udp4' ? 'udp' : 'tcp'
  const port = Number(remote[2])
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null
  const name = `OVPN ${transport.toUpperCase()} ${remote[1]}:${port} ${identity[1].slice(0, 8).toUpperCase()}`
  const node = {
    name,
    type: 'openvpn',
    server: remote[1],
    port,
    proto: transport,
    udp: true,
    'handshake-timeout': 12,
    ping: 10,
    'ping-restart': 45,
    'remote-dns-resolve': true,
    dns: ['1.1.1.1', '8.8.8.8'],
  }
  for (const key of [
    'auth',
    'cipher',
    'data-ciphers',
    'data-ciphers-fallback',
    'key-direction',
    'tls-version-min',
  ]) {
    const val = new RegExp(`^${key} ([A-Za-z0-9.:?+-]+)\\r?$`, 'm').exec(
      text,
    )?.[1]
    if (val) node[key] = key === 'data-ciphers' ? val.split(':') : val
  }
  if (/^remote-cert-tls server\r?$/m.test(text)) {
    node['remote-cert-tls'] = 'server'
  }
  for (const tag of INLINE_TAGS) {
    const pem = new RegExp(
      `^<${tag}>\\r?\\n([A-Za-z0-9+/= \\r\\n-]+)\\r?\\n</${tag}>\\r?$`,
      'm',
    ).exec(text)?.[1]
    if (pem) node[tag] = pem.trim()
  }
  return node.ca && node.cert && node.key ? node : null
}

function parseVpnGateCsv(csvBody, options = {}) {
  const countries = new Set(
    (options.countries || ['JP']).map((c) => String(c).toUpperCase()),
  )
  const maxTotalUsers = Number(options.maxTotalUsers ?? 100000)
  const minAdvertisedMbps = Number(options.minAdvertisedMbps ?? 700)

  const lines = csvBody.split(/\r?\n/)
  if (
    lines.length < 3 ||
    lines[0].trim() !== '*vpn_servers' ||
    !lines[1].startsWith('#HostName,IP,')
  ) {
    throw new Error('Unexpected VPN Gate CSV format.')
  }
  const headers = lines[1].slice(1).split(',')
  const idx = Object.fromEntries(headers.map((h, i) => [h.trim(), i]))

  const parsed = []
  let eligible = 0
  let rejected = 0

  for (const rawLine of lines.slice(2)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('*')) continue
    const cols = line.split(',')
    const country = String(cols[idx.CountryShort] || '').toUpperCase()
    const users = Number(cols[idx.TotalUsers])
    const speed = Number(cols[idx.Speed])
    if (
      !countries.has(country) ||
      !Number.isFinite(users) ||
      users < 0 ||
      users >= maxTotalUsers ||
      !Number.isFinite(speed) ||
      speed <= minAdvertisedMbps * 1000000
    ) {
      continue
    }
    eligible++
    const b64 = cols[idx.OpenVPN_ConfigData_Base64] || ''
    try {
      const ovpnText = Buffer.from(b64, 'base64').toString('utf8')
      const profile = normalizeOvpnText(
        ovpnText,
        cols[idx.IP] || '',
        cols[idx.HostName] || '',
      )
      parsed.push(profile)
    } catch {
      rejected++
    }
  }

  return { totalRows: lines.length - 2, eligible, rejected, profiles: parsed }
}

async function fetchVpnGateCandidates({
  profilesDir,
  proxyPort,
  countries = ['JP'],
  maxTotalUsers = 100000,
  minAdvertisedMbps = 700,
  signal,
}) {
  fs.mkdirSync(profilesDir, { recursive: true })
  const body = await httpsDownloadViaProxy({
    host: 'www.vpngate.net',
    reqPath: '/api/iphone/',
    proxyPort,
    timeout: 22000,
    maxBytes: 16 * 1024 * 1024,
    signal,
  })
  const parsed = parseVpnGateCsv(body, {
    countries,
    maxTotalUsers,
    minAdvertisedMbps,
  })
  let added = 0
  for (const profile of parsed.profiles) {
    const dst = path.join(profilesDir, profile.filename)
    if (fs.existsSync(dst)) {
      const existingHash = createHash('sha256')
        .update(fs.readFileSync(dst, 'utf8'), 'utf8')
        .digest('hex')
        .toUpperCase()
      if (existingHash === profile.hash) continue
    }
    atomicWrite(dst, profile.text)
    added++
  }
  return { ...parsed, added }
}

function loadCachedOvpnCandidates(profilesDir) {
  if (!fs.existsSync(profilesDir)) return []
  const items = []
  for (const entry of fs.readdirSync(profilesDir, { withFileTypes: true })) {
    if (!entry.isFile() || !/\.ovpn$/i.test(entry.name)) continue
    const full = path.join(profilesDir, entry.name)
    try {
      const node = parseOvpnToMihomoNode(
        entry.name,
        fs.readFileSync(full, 'utf8'),
      )
      if (node) {
        items.push({
          node,
          filename: entry.name,
          fullPath: full,
          mtimeMs: fs.statSync(full).mtimeMs,
        })
      }
    } catch {}
  }
  items.sort((a, b) => b.mtimeMs - a.mtimeMs)
  return items
}

module.exports = {
  atomicWrite,
  httpGetViaProxy,
  httpGetViaProxyWithMeta,
  httpsDownloadViaProxy,
  buildOvpnTcpHardResetClientV2,
  probeEndpointViaProxy,
  tcpConnectViaProxy,
  normalizeOvpnText,
  parseOvpnToMihomoNode,
  parseVpnGateCsv,
  fetchVpnGateCandidates,
  loadCachedOvpnCandidates,
}
