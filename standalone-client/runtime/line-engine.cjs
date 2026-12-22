'use strict'

const fs = require('node:fs')
const path = require('node:path')
const net = require('node:net')
const http = require('node:http')
const { once } = require('node:events')
const { spawn } = require('node:child_process')
const { createHash, randomBytes, randomUUID } = require('node:crypto')
const { performance } = require('node:perf_hooks')

const {
  atomicWrite,
  fetchVpnGateCandidates,
  httpGetViaProxy,
  httpsDownloadViaProxy,
  loadCachedOvpnCandidates,
} = require('./ovpn-feed.cjs')

const DELAY_URL = 'https://www.google.co.jp'
const REPORT_FIELDS = [
  'Profile',
  'Status',
  'ExitIP',
  'FraudScore',
  'Residential',
  'Mbps',
  'DelayMs',
  'Country',
  'Region',
  'City',
  'ASN',
  'ASOrganization',
  'Front',
  'CheckedAt',
  'Detail',
]
const REPORT_DIR_RE = /^\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d_[a-f0-9]{6}$/
const HASH_JSON_RE = /^[a-f0-9]{64}\.json$/
const COOLDOWN_MS = 30 * 24 * 60 * 60 * 1000

const sleep = (ms, signal) =>
  new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason)
    const t = setTimeout(() => {
      if (signal) signal.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    const onAbort = () => {
      clearTimeout(t)
      reject(signal.reason)
    }
    if (signal) signal.addEventListener('abort', onAbort, { once: true })
  })

const sha256 = (value) =>
  createHash('sha256').update(String(value), 'utf8').digest('hex')

const hostOf = (node) =>
  String(node?.server || '')
    .toLowerCase()
    .trim()
    .replace(/\.$/, '')

function readJsonSafe(file, fallback) {
  try {
    if (!fs.existsSync(file)) return fallback
    return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''))
  } catch {
    return fallback
  }
}

async function reservePorts(count) {
  const sockets = []
  try {
    for (let i = 0; i < count; i++) {
      const s = net.createServer()
      sockets.push(s)
      s.listen(0, '127.0.0.1')
      await once(s, 'listening')
    }
    return sockets.map((s) => s.address().port)
  } finally {
    for (const s of sockets) {
      try {
        s.close()
      } catch {}
    }
  }
}

function mihomoApi(
  endpoint,
  route,
  { method = 'GET', body, timeout = 4500, signal } = {},
) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : JSON.stringify(body)
    const headers = {}
    if (endpoint.secret) headers.Authorization = `Bearer ${endpoint.secret}`
    if (data !== undefined) {
      headers['Content-Type'] = 'application/json'
      headers['Content-Length'] = Buffer.byteLength(data)
    }
    const req = http.request(
      {
        host: '127.0.0.1',
        port: endpoint.port,
        path: route,
        agent: false,
        headers,
        method,
        signal,
      },
      (res) => {
        let json = ''
        res.setEncoding('utf8')
        res.on('data', (chunk) => {
          json += chunk
          if (json.length > 16 * 1024 * 1024) {
            req.destroy(new Error('Mihomo response too large'))
          }
        })
        res.on('error', reject)
        res.on('end', () => {
          if (res.statusCode < 200 || res.statusCode >= 300) {
            const err = new Error(`Mihomo HTTP ${res.statusCode}`)
            err.status = res.statusCode
            reject(err)
            return
          }
          try {
            resolve(json ? JSON.parse(json) : null)
          } catch (err) {
            reject(err)
          }
        })
      },
    )
    const timer = setTimeout(
      () => req.destroy(new Error('Mihomo API timeout')),
      timeout,
    )
    req.on('error', reject)
    req.on('close', () => clearTimeout(timer))
    req.end(data)
  })
}

/**
 * One-time read-only seed from predecessor state directory into our own isolated
 * engine directory. Never writes a single byte to the predecessor directory.
 */
function seedEngineDirFromPredecessor(sourceDir, targetDir) {
  if (!sourceDir || !fs.existsSync(sourceDir)) return false
  if (fs.existsSync(path.join(targetDir, 'stable-labels.json'))) return false
  if (!fs.existsSync(path.join(sourceDir, 'stable-labels.json'))) return false

  fs.mkdirSync(targetDir, { recursive: true })
  const copyFile = (rel) => {
    const src = path.join(sourceDir, rel)
    const dst = path.join(targetDir, rel)
    if (!fs.existsSync(src)) return
    fs.mkdirSync(path.dirname(dst), { recursive: true })
    fs.copyFileSync(src, dst)
  }

  for (const name of [
    'stable-labels.json',
    'patrol-history.json',
    'patrol-status.json',
  ]) {
    copyFile(name)
  }

  // Copy favorites, cached .ovpn candidates, and cooldowns (read-only copy)
  for (const sub of ['favorites', 'profiles', 'retest-cooldown']) {
    const srcSub = path.join(sourceDir, sub)
    if (!fs.existsSync(srcSub)) continue
    const dstSub = path.join(targetDir, sub)
    fs.mkdirSync(dstSub, { recursive: true })
    for (const entry of fs.readdirSync(srcSub, { withFileTypes: true })) {
      if (!entry.isFile()) continue
      if (sub === 'profiles' && !/\.ovpn$/i.test(entry.name)) continue
      if (sub !== 'profiles' && !HASH_JSON_RE.test(entry.name)) continue
      fs.copyFileSync(
        path.join(srcSub, entry.name),
        path.join(dstSub, entry.name),
      )
    }
  }

  // Copy up to latest 100 report rounds
  const srcReports = path.join(sourceDir, 'reports')
  if (fs.existsSync(srcReports)) {
    const rounds = fs
      .readdirSync(srcReports, { withFileTypes: true })
      .filter((e) => e.isDirectory() && REPORT_DIR_RE.test(e.name))
      .map((e) => e.name)
      .sort()
      .reverse()
      .slice(0, 100)
    for (const round of rounds) {
      copyFile(path.join('reports', round, 'results.csv'))
    }
  }
  return true
}

function defaultEngineConditions(qualityLib) {
  const base = qualityLib.createDefaultScreeningConditions()
  return {
    ...base,
    favoriteMode: 'manual',
    parallel: 3,
    speedTestMiB: 8,
    maxProfiles: 0,
    patrolIntervalMinutes: 60,
    screenIntervalHours: 0,
    countries: ['JP'],
    maxTotalUsers: 100000,
    minAdvertisedMbps: 700,
  }
}

function readFavoriteNodes(engineDir) {
  const dir = path.join(engineDir, 'favorites')
  if (!fs.existsSync(dir)) return []
  const nodes = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isFile() || !HASH_JSON_RE.test(entry.name)) continue
    try {
      const node = JSON.parse(
        fs.readFileSync(path.join(dir, entry.name), 'utf8'),
      )
      if (
        node &&
        typeof node.name === 'string' &&
        !node['dialer-proxy'] &&
        (node.type === 'openvpn' ||
          (node.type === 'http' && node.tls === true)) &&
        `${sha256(node.name)}.json` === entry.name
      ) {
        nodes.push(node)
      }
    } catch {}
  }
  return nodes
}

function readActiveCooldowns(engineDir, now = Date.now()) {
  const dir = path.join(engineDir, 'retest-cooldown')
  const blocked = new Set()
  if (!fs.existsSync(dir)) return blocked
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isFile() || !HASH_JSON_RE.test(entry.name)) continue
    const full = path.join(dir, entry.name)
    const rec = readJsonSafe(full, null)
    if (!rec || typeof rec.profile !== 'string' || !Number.isFinite(rec.until))
      continue
    if (rec.until > now) blocked.add(rec.profile.toUpperCase())
    else fs.rmSync(full, { force: true })
  }
  return blocked
}

function rememberPassCooldown(engineDir, profileId, label, now = Date.now()) {
  const normalized = profileId.toUpperCase()
  const file = path.join(
    engineDir,
    'retest-cooldown',
    `${sha256(normalized)}.json`,
  )
  atomicWrite(
    file,
    JSON.stringify({ profile: normalized, until: now + COOLDOWN_MS, label }),
  )
}

function formatDisplayLabel(row) {
  const parts = String(row.Profile || '').split(' ')
  const proto = parts[1] || 'TCP'
  const id = parts[parts.length - 1] || ''
  const region = [row.Country, row.Region || row.City].filter(Boolean).join(' ')
  const asn = row.ASN ? `AS${String(row.ASN).replace(/^AS/i, '')}` : ''
  const residence = row.Residential === false ? '非住宅' : '住宅'
  const measured = `${Number(row.Mbps || 0).toFixed(1)} Mbps${row.DelayMs ? ` / ${row.DelayMs} ms` : ''}`
  return [
    `OVPN ${proto}`,
    measured,
    `${residence}·风险${row.FraudScore}`,
    region,
    asn,
    row.ExitIP,
    id,
  ]
    .filter(Boolean)
    .join(' | ')
}

function sortScreenRows(rows) {
  return [...rows].sort(
    (a, b) =>
      Number(b.Status === 'Passed') - Number(a.Status === 'Passed') ||
      (b.Mbps || 0) - (a.Mbps || 0) ||
      (a.FraudScore ?? 100) - (b.FraudScore ?? 100) ||
      (a.DelayMs || Infinity) - (b.DelayMs || Infinity),
  )
}

function saveReportRound(engineDir, rows) {
  const now = new Date()
  const pad = (n) => String(n).padStart(2, '0')
  const stamp = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}_${pad(now.getHours())}-${pad(now.getMinutes())}-${pad(now.getSeconds())}_${randomBytes(3).toString('hex')}`
  const reportFile = path.join(engineDir, 'reports', stamp, 'results.csv')
  const cell = (value) => `"${String(value ?? '').replaceAll('"', '""')}"`
  const csv = [
    REPORT_FIELDS.map(cell).join(','),
    ...sortScreenRows(rows).map((row) =>
      REPORT_FIELDS.map((key) => cell(row[key])).join(','),
    ),
  ]
  atomicWrite(reportFile, `\uFEFF${csv.join('\r\n')}\r\n`)
  return { round: stamp, reportFile }
}

function combinePatrolObservation(node, first, second) {
  const key = sha256(node.name)
  const ok = first?.ip ? first : second?.ip ? second : null
  if (ok) {
    return {
      key,
      state: first?.ip ? 'ok' : 'recovered',
      ip: ok.ip,
      ms: ok.ms,
    }
  }
  if (first?.reachable || second?.reachable) return { key, state: 'noIp' }
  if (first?.missed && second?.missed) return { key, state: 'failed' }
  return {
    key,
    state: first?.missed || second?.missed ? 'pending' : 'unknown',
  }
}

function createLineEngine({
  mihomoBin,
  coreHome,
  engineDir,
  predecessorStateDir,
  composerLib,
  qualityLib,
  getActiveConfig,
  getCurrentUid,
  capturePublishBaseline,
  verifyPublishBaseline,
  getReferencedCandidateFiles,
  onPublishExits,
  onAddFavoriteAtomic,
  onEnsureExitInProfile,
  onRetireFavorite,
  writeLog = () => {},
}) {
  fs.mkdirSync(engineDir, { recursive: true })
  const seeded = seedEngineDirFromPredecessor(predecessorStateDir, engineDir)
  if (seeded) {
    writeLog(
      'INFO',
      'Seeded isolated line-engine state from predecessor archive.',
    )
  }

  const conditionsFile = path.join(engineDir, 'conditions.json')
  const statusFile = path.join(engineDir, 'patrol-status.json')
  const historyFile = path.join(engineDir, 'patrol-history.json')
  const labelsFile = path.join(engineDir, 'stable-labels.json')
  const lastScreenFile = path.join(engineDir, 'last-screen.json')

  function loadConditions() {
    const defaults = defaultEngineConditions(qualityLib)
    const saved = readJsonSafe(conditionsFile, {})
    return { ...defaults, ...(saved && typeof saved === 'object' ? saved : {}) }
  }

  let conditions = loadConditions()
  let patrolAbort = null
  let screenAbort = null
  let patrolState = {
    running: false,
    stage: 'idle',
    done: 0,
    total: 0,
    lastAt: null,
    lastIssue: '',
  }
  const savedLastScreen = readJsonSafe(lastScreenFile, null)
  let screenState = {
    running: false,
    stage: 'idle',
    done: 0,
    total: 0,
    passed: Number(savedLastScreen?.passed || 0),
    pruned: Number(savedLastScreen?.pruned || 0),
    published: Number(savedLastScreen?.published || 0),
    publishSkipped: savedLastScreen?.publishSkipped || null,
    passedKeys: Array.isArray(savedLastScreen?.passedKeys)
      ? savedLastScreen.passedKeys
      : [],
    lastAt: savedLastScreen?.lastAt || null,
    lastError: '',
  }

  function writePatrolStatus(stage, completed = 0, total = 0, active = []) {
    patrolState.stage = stage
    patrolState.done = completed
    patrolState.total = total
    const payload = JSON.stringify({
      pid: process.pid,
      stage,
      completed,
      total,
      active,
    })
    try {
      atomicWrite(statusFile, payload)
    } catch {}
  }

  // Initialize status file cleanly on startup so UI does not show stale running state
  writePatrolStatus('idle', 0, 0, [])

  function getFrontCandidates() {
    const cfg = getActiveConfig() || {}
    const proxies = Array.isArray(cfg.proxies) ? cfg.proxies : []
    const fronts = proxies.filter(
      (n) => composerLib.canUseAsFront(n) && hostOf(n),
    )
    const regional = fronts.filter((n) => composerLib.isRegionalFront(n))
    return regional.length ? regional : fronts
  }

  function getExitNodesForPatrol() {
    const map = new Map()
    for (const fav of readFavoriteNodes(engineDir)) {
      map.set(fav.name, fav)
    }
    const cfg = getActiveConfig() || {}
    const proxies = Array.isArray(cfg.proxies) ? cfg.proxies : []
    for (const node of proxies) {
      if (composerLib.canUseAsExit(node) && !map.has(node.name)) {
        map.set(node.name, node)
      }
    }
    return [...map.values()]
  }

  async function startEntryCore(frontNode, signal) {
    const [port] = await reservePorts(1)
    const dir = fs.mkdtempSync(path.join(engineDir, 'entry-'))
    let child
    const dispose = async () => {
      if (child && child.exitCode === null) {
        const exited = once(child, 'exit').catch(() => {})
        child.kill()
        await Promise.race([exited, sleep(1500).catch(() => {})])
      }
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 })
    }
    try {
      for (const f of [
        'ASN.mmdb',
        'Country.mmdb',
        'geoip.dat',
        'geosite.dat',
      ]) {
        const s = path.join(coreHome, f)
        if (fs.existsSync(s)) fs.copyFileSync(s, path.join(dir, f))
      }
      const entryDns = composerLib.extractEntryDns(getActiveConfig() || {})
      const cfg = {
        'allow-lan': false,
        mode: 'rule',
        'log-level': 'error',
        ...(entryDns ? { dns: entryDns } : {}),
        listeners: [
          {
            name: 'Entry-In',
            type: 'mixed',
            listen: '127.0.0.1',
            port,
            proxy: 'Entry-Front',
          },
        ],
        proxies: [{ ...structuredClone(frontNode), name: 'Entry-Front' }],
        rules: ['MATCH,REJECT'],
      }
      const file = path.join(dir, 'entry.json')
      atomicWrite(file, JSON.stringify(cfg))
      child = spawn(mihomoBin, ['-d', dir, '-f', file], {
        windowsHide: true,
        stdio: 'ignore',
      })
      for (let i = 0; i < 40; i++) {
        signal.throwIfAborted()
        if (child.exitCode !== null) {
          throw new Error(`Entry Mihomo exited with code ${child.exitCode}`)
        }
        const sock = net.connect(port, '127.0.0.1')
        try {
          await once(sock, 'connect')
          sock.destroy()
          return { port, front: frontNode, host: hostOf(frontNode), dispose }
        } catch {
          sock.destroy()
          await sleep(100, signal)
        }
      }
      throw new Error('Entry Mihomo startup timed out.')
    } catch (err) {
      await dispose()
      throw err
    }
  }

  async function startBenchCore(frontPort, nodes, parallel, signal) {
    const dir = fs.mkdtempSync(path.join(engineDir, 'bench-'))
    let child
    const dispose = async () => {
      if (child && child.exitCode === null) {
        const exited = once(child, 'exit').catch(() => {})
        child.kill()
        await Promise.race([exited, sleep(1500).catch(() => {})])
      }
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 })
    }
    try {
      const slotCount = Math.max(1, Math.min(parallel, nodes.length))
      const [apiPort, ...slotPorts] = await reservePorts(1 + slotCount)
      const endpoint = { port: apiPort, secret: randomUUID() }
      const slots = slotPorts.map((port, i) => ({ port, name: `Probe-${i}` }))
      const cfg = {
        'allow-lan': false,
        mode: 'rule',
        'log-level': 'error',
        'external-controller': `127.0.0.1:${apiPort}`,
        secret: endpoint.secret,
        proxies: [
          {
            name: 'Production-Front',
            type: 'socks5',
            server: '127.0.0.1',
            port: frontPort,
            udp: true,
          },
          ...nodes.map((n) => ({
            ...structuredClone(n),
            'dialer-proxy': 'Production-Front',
          })),
        ],
        'proxy-groups': slots.map((s) => ({
          name: s.name,
          type: 'select',
          proxies: nodes.map((n) => n.name),
        })),
        listeners: slots.map((s) => ({
          name: `Input-${s.name}`,
          type: 'mixed',
          listen: '127.0.0.1',
          port: s.port,
          proxy: s.name,
        })),
        rules: ['MATCH,REJECT'],
      }
      const file = path.join(dir, 'bench.json')
      atomicWrite(file, JSON.stringify(cfg))
      child = spawn(mihomoBin, ['-d', dir, '-f', file], {
        windowsHide: true,
        stdio: 'ignore',
      })
      for (let i = 0; i < 40; i++) {
        signal.throwIfAborted()
        if (child.exitCode !== null) {
          throw new Error(`Bench Mihomo exited with code ${child.exitCode}`)
        }
        try {
          await mihomoApi(endpoint, '/version', { timeout: 400, signal })
          return { endpoint, slots, dispose }
        } catch {
          await sleep(120, signal)
        }
      }
      throw new Error('Bench Mihomo startup timed out.')
    } catch (err) {
      await dispose()
      throw err
    }
  }

  async function readPublicIp(port, signal) {
    // Unified IP confirmation via ip-api.com (free JSON endpoint uses HTTP;
    // HTTPS returns 403 on free tier).
    const text = await httpGetViaProxy({
      host: 'ip-api.com',
      reqPath: '/json/?fields=status,query',
      proxyPort: port,
      timeout: 12000,
      maxBytes: 32768,
      signal,
    })
    let ip = ''
    try {
      const parsed = JSON.parse(text)
      if (parsed?.status === 'success' && typeof parsed?.query === 'string') {
        ip = parsed.query.trim()
      }
    } catch {}
    if (!net.isIP(ip)) {
      const err = new Error('Missing exit IP')
      err.code = 'INVALID_IP_REPLY'
      throw err
    }
    return ip
  }

  async function selectLiveEntry(fronts, signal) {
    for (const front of fronts.slice(0, 8)) {
      signal.throwIfAborted()
      let entry
      try {
        entry = await startEntryCore(front, signal)
        await readPublicIp(entry.port, signal)
        return entry
      } catch (err) {
        if (entry) await entry.dispose()
        if (signal.aborted) throw err
      }
    }
    throw new Error('没有可用的前置 A 节点来执行巡检/筛选。')
  }

  async function inspectOnePatrolNode(bench, slot, node, signal) {
    const route = (name) => `/proxies/${encodeURIComponent(name)}`
    await mihomoApi(bench.endpoint, route(slot.name), {
      method: 'PUT',
      body: { name: node.name },
      signal,
    })
    let lookupError = false
    try {
      const ip = await readPublicIp(slot.port, signal)
      // Tunnel is now established; measure real latency to DELAY_URL (google.co.jp).
      let ms
      try {
        const q = `/delay?url=${encodeURIComponent(DELAY_URL)}&timeout=12000`
        const res = await mihomoApi(bench.endpoint, route(node.name) + q, {
          timeout: 14000,
          signal,
        })
        if (Number.isFinite(res?.delay) && res.delay > 0) {
          ms = Math.round(res.delay)
        }
      } catch (delayErr) {
        signal.throwIfAborted()
      }
      return ms !== undefined ? { ip, ms } : { ip }
    } catch (err) {
      signal.throwIfAborted()
      lookupError =
        err.code === 'INVALID_IP_REPLY' ||
        String(err.message || '').startsWith('ip-api.com HTTP ')
    }
    try {
      const q = `/delay?url=${encodeURIComponent(DELAY_URL)}&timeout=6000`
      const res = await mihomoApi(bench.endpoint, route(node.name) + q, {
        timeout: 8500,
        signal,
      })
      return Number.isFinite(res?.delay) && res.delay >= 0
        ? { reachable: true }
        : { unknown: true }
    } catch (err) {
      signal.throwIfAborted()
      return err.status === 503 && !lookupError
        ? { missed: true }
        : { unknown: true }
    }
  }

  async function runPatrolPath(fronts, nodes, signal, stage) {
    writePatrolStatus(stage, 0, nodes.length, [])
    const entry = await selectLiveEntry(fronts, signal)
    let bench
    try {
      bench = await startBenchCore(entry.port, nodes, 2, signal)
      const results = new Map()
      const activeKeys = new Set()
      let cursor = 0
      const workers = bench.slots.map(async (slot) => {
        while (cursor < nodes.length) {
          signal.throwIfAborted()
          const node = nodes[cursor++]
          const key = sha256(node.name)
          activeKeys.add(key)
          writePatrolStatus(stage, results.size, nodes.length, [...activeKeys])
          let value
          try {
            value = await inspectOnePatrolNode(bench, slot, node, signal)
          } catch (err) {
            if (signal.aborted) throw err
            value = { unknown: true }
          }
          results.set(node.name, value)
          activeKeys.delete(key)
          writePatrolStatus(stage, results.size, nodes.length, [...activeKeys])
        }
      })
      await Promise.all(workers)
      signal.throwIfAborted()

      // Verify front A is still healthy; never blame B when A failed
      if ([...results.values()].some((v) => v.missed)) {
        try {
          await readPublicIp(entry.port, signal)
        } catch (err) {
          if (signal.aborted) throw err
          for (const [name, val] of results) {
            if (val.missed) results.set(name, { unknown: true })
          }
        }
      }
      return {
        host: entry.host,
        frontKey: sha256(entry.front.name),
        results,
      }
    } finally {
      try {
        await bench?.dispose()
      } finally {
        await entry.dispose()
      }
    }
  }

  async function startPatrol() {
    if (patrolState.running) return getStatus()
    const nodes = getExitNodesForPatrol()
    const fronts = getFrontCandidates()
    if (!nodes.length) {
      throw new Error('当前没有可供巡检的收藏或已发布出口节点。')
    }
    if (!fronts.length) {
      throw new Error('当前配置中没有可用的前置 A 节点。')
    }

    patrolAbort = new AbortController()
    const signal = patrolAbort.signal
    patrolState.running = true
    patrolState.lastIssue = ''
    writePatrolStatus('starting', 0, nodes.length, [])
    writeLog(
      'INFO',
      `Built-in patrol started: ${nodes.length} exit(s), ${fronts.length} front(s).`,
    )

    ;(async () => {
      try {
        const first = await runPatrolPath(fronts, nodes, signal, 'primary')
        const retryNodes = nodes.filter((n) => !first.results.get(n.name)?.ip)
        const otherFronts = fronts.filter((f) => hostOf(f) !== first.host)
        let second
        if (retryNodes.length && otherFronts.length) {
          try {
            second = await runPatrolPath(
              otherFronts,
              retryNodes,
              signal,
              'secondary',
            )
          } catch (err) {
            if (signal.aborted) throw err
          }
        }
        const rows = nodes.map((node) =>
          combinePatrolObservation(
            node,
            first.results.get(node.name),
            second?.results.get(node.name),
          ),
        )
        const issue = rows.every((r) => r.state === 'unknown')
          ? 'measurement'
          : retryNodes.length && !second
            ? 'single'
            : ''
        const saved = readJsonSafe(historyFile, { history: [] })
        const prior = Array.isArray(saved?.history) ? saved.history : []
        const entry = {
          at: Date.now(),
          issue,
          rows,
          primary: first.frontKey,
          secondary: second?.frontKey,
        }
        atomicWrite(
          historyFile,
          JSON.stringify({
            sourceKey: saved?.sourceKey || 'standalone-engine',
            handled: saved?.handled || '',
            history: [entry, ...prior.slice(0, 47)],
          }),
        )
        patrolState.lastAt = entry.at
        patrolState.lastIssue = issue
        writeLog(
          'INFO',
          `Built-in patrol finished: ${rows.filter((r) => r.state === 'ok' || r.state === 'recovered').length}/${rows.length} online.`,
        )
      } catch (err) {
        if (!signal.aborted) {
          patrolState.lastIssue = err?.message || String(err)
          writeLog('ERROR', `Built-in patrol failed: ${patrolState.lastIssue}`)
        }
      } finally {
        patrolState.running = false
        patrolAbort = null
        writePatrolStatus('idle', 0, 0, [])
      }
    })()

    return getStatus()
  }

  function stopPatrol() {
    if (patrolAbort) {
      patrolAbort.abort(new Error('Patrol cancelled by user'))
    }
    return getStatus()
  }

  const ipGeoCache = new Map()

  /**
   * Resolves Chinese regionName + city via ip-api.com (HTTP free endpoint with lang=zh-CN).
   * Falls back cleanly to null on timeout or rate-limit so screening never fails.
   */
  async function lookupIpApiGeo(exitIp, proxyPort, signal) {
    if (!net.isIP(exitIp)) return null
    if (ipGeoCache.has(exitIp)) return ipGeoCache.get(exitIp)
    try {
      const text = await httpGetViaProxy({
        host: 'ip-api.com',
        reqPath: `/json/${encodeURIComponent(exitIp)}?lang=zh-CN&fields=status,countryCode,regionName,city`,
        proxyPort,
        timeout: 6500,
        maxBytes: 32768,
        signal,
      })
      const parsed = JSON.parse(text)
      if (parsed?.status === 'success') {
        const geo = {
          countryCode:
            typeof parsed.countryCode === 'string'
              ? parsed.countryCode.trim()
              : '',
          regionName:
            typeof parsed.regionName === 'string'
              ? parsed.regionName.trim()
              : '',
          city: typeof parsed.city === 'string' ? parsed.city.trim() : '',
        }
        ipGeoCache.set(exitIp, geo)
        return geo
      }
    } catch (err) {
      if (signal?.aborted) throw err
    }
    return null
  }

  async function testOneScreeningCandidate(
    bench,
    slot,
    node,
    frontName,
    entryPort,
    cond,
    signal,
  ) {
    const row = {
      Profile: node.name,
      Status: 'Failed',
      Front: frontName,
      CheckedAt: new Date().toISOString(),
    }
    try {
      const q = `?url=${encodeURIComponent(DELAY_URL)}&timeout=16000`
      const delayRes = await mihomoApi(
        bench.endpoint,
        `/proxies/${encodeURIComponent(node.name)}/delay${q}`,
        { timeout: 18000, signal },
      )
      row.DelayMs = delayRes.delay
      await mihomoApi(
        bench.endpoint,
        `/proxies/${encodeURIComponent(slot.name)}`,
        { method: 'PUT', body: { name: node.name }, signal },
      )
      const quality = JSON.parse(
        await httpsDownloadViaProxy({
          host: 'my.ippure.com',
          reqPath: '/v1/info',
          proxyPort: slot.port,
          timeout: 12000,
          maxBytes: 65536,
          signal,
        }),
      )
      if (
        !net.isIP(quality.ip) ||
        typeof quality.isResidential !== 'boolean' ||
        !Number.isFinite(quality.fraudScore) ||
        quality.fraudScore < 0 ||
        quality.fraudScore > 100
      ) {
        throw new Error('IPPure 返回的数据不完整')
      }
      // Refresh DelayMs against google.co.jp once the tunnel is warmed up
      try {
        const warmQ = `?url=${encodeURIComponent(DELAY_URL)}&timeout=10000`
        const warmRes = await mihomoApi(
          bench.endpoint,
          `/proxies/${encodeURIComponent(node.name)}/delay${warmQ}`,
          { timeout: 12000, signal },
        )
        if (Number.isFinite(warmRes?.delay) && warmRes.delay > 0) {
          row.DelayMs = warmRes.delay
        }
      } catch {
        signal.throwIfAborted()
      }
      Object.assign(row, {
        ExitIP: quality.ip,
        FraudScore: quality.fraudScore,
        Residential: quality.isResidential,
        Country: quality.countryCode,
        Region: quality.region,
        City: quality.city,
        ASN: quality.asn,
        ASOrganization: quality.asOrganization,
      })

      const coreCheck = qualityLib.evaluateCoreQuality(
        {
          exitIp: row.ExitIP,
          fraudScore: row.FraudScore,
          residential: row.Residential,
          delayMs: row.DelayMs,
        },
        { ...cond, minMbps: 0 },
      )
      if (coreCheck.verdict !== 'passed') {
        row.Status = 'Filtered'
        row.Detail = coreCheck.reasons.join(', ')
        row._pruneEligible = coreCheck.pruneEligible
        return row
      }

      // Enrich passed node location with ip-api.com lang=zh-CN (regionName + city)
      const ipApiGeo = await lookupIpApiGeo(row.ExitIP, entryPort, signal)
      if (ipApiGeo) {
        if (ipApiGeo.countryCode) row.Country = ipApiGeo.countryCode
        if (ipApiGeo.regionName) row.Region = ipApiGeo.regionName
        if (ipApiGeo.city) row.City = ipApiGeo.city
      }

      const speedBytes =
        Math.max(1, Math.min(64, Number(cond.speedTestMiB || 8))) * 1024 * 1024
      const speedRes = JSON.parse(
        await httpsDownloadViaProxy({
          host: 'speed.cloudflare.com',
          reqPath: `/__down?bytes=${speedBytes}`,
          proxyPort: slot.port,
          timeout: 27000,
          maxBytes: speedBytes,
          measure: true,
          signal,
        }),
      )
      row.Mbps = Math.round(speedRes.mbps * 100) / 100

      const fullCheck = qualityLib.evaluateCoreQuality(
        {
          exitIp: row.ExitIP,
          fraudScore: row.FraudScore,
          residential: row.Residential,
          speedMbps: row.Mbps,
          delayMs: row.DelayMs,
        },
        cond,
      )
      row.Status = fullCheck.verdict === 'passed' ? 'Passed' : 'Filtered'
      if (fullCheck.verdict !== 'passed') {
        row.Detail = fullCheck.reasons.join(', ')
        row._pruneEligible = fullCheck.pruneEligible
      }
    } catch (err) {
      if (signal.aborted) throw err
      row.Detail = err?.message || String(err)
    }
    return row
  }

  async function startScreen({ skipDownload = false } = {}) {
    if (screenState.running) return getStatus()
    const fronts = getFrontCandidates()
    if (!fronts.length) {
      throw new Error('当前配置中没有可用的前置 A 节点，无法拉取和筛选。')
    }

    const publishBaseline =
      typeof capturePublishBaseline === 'function'
        ? capturePublishBaseline()
        : null
    screenAbort = new AbortController()
    const signal = screenAbort.signal
    const cond = loadConditions()
    conditions = cond
    screenState = {
      running: true,
      stage: 'entry',
      done: 0,
      total: 0,
      passed: 0,
      pruned: 0,
      published: 0,
      publishSkipped: null,
      passedKeys: screenState.passedKeys || [],
      lastAt: screenState.lastAt,
      lastError: '',
    }
    writeLog('INFO', 'Built-in VPN Gate fetch & screen started.')

    ;(async () => {
      let entry
      let bench
      try {
        entry = await selectLiveEntry(fronts, signal)
        const profilesDir = path.join(engineDir, 'profiles')

        if (!skipDownload) {
          screenState.stage = 'fetching'
          try {
            const feed = await fetchVpnGateCandidates({
              profilesDir,
              proxyPort: entry.port,
              countries: cond.countries || ['JP'],
              maxTotalUsers: cond.maxTotalUsers ?? 100000,
              minAdvertisedMbps: cond.minAdvertisedMbps ?? 700,
              signal,
            })
            writeLog(
              'INFO',
              `VPN Gate feed fetched: eligible=${feed.eligible}, added=${feed.added}`,
            )
          } catch (err) {
            if (signal.aborted) throw err
            writeLog(
              'WARN',
              `VPN Gate fetch failed (retaining cached candidates): ${err.message}`,
            )
          }
        }

        const favorites = readFavoriteNodes(engineDir)
        const favIds = new Set(
          favorites
            .map((n) => qualityLib.extractNodeIdentity(n)?.identity)
            .filter(Boolean),
        )
        const cooldowns = readActiveCooldowns(engineDir)
        const cached = loadCachedOvpnCandidates(profilesDir)

        const toTest = []
        const byProfileId = new Map()
        for (const item of cached) {
          const id = item.node.name.toUpperCase()
          byProfileId.set(id, item)
          if (!favIds.has(id) && cooldowns.has(id)) continue
          toTest.push(item.node)
        }
        const limited =
          cond.maxProfiles > 0 ? toTest.slice(0, cond.maxProfiles) : toTest

        screenState.stage = 'screening'
        screenState.total = limited.length
        screenState.done = 0

        const rows = []
        if (limited.length > 0) {
          bench = await startBenchCore(
            entry.port,
            limited,
            Math.max(1, Math.min(8, Number(cond.parallel || 3))),
            signal,
          )
          let cursor = 0
          const workers = bench.slots.map(async (slot) => {
            while (cursor < limited.length) {
              signal.throwIfAborted()
              const node = limited[cursor++]
              const row = await testOneScreeningCandidate(
                bench,
                slot,
                node,
                entry.front.name,
                entry.port,
                cond,
                signal,
              )
              rows.push(row)
              screenState.done = rows.length
              if (row.Status === 'Passed') screenState.passed++
            }
          })
          await Promise.all(workers)
        }

        signal.throwIfAborted()
        screenState.stage = 'publishing'

        // Save CSV report round (compatible with line-archive.ts)
        if (rows.length > 0) {
          saveReportRound(engineDir, rows)
        }

        // Update stable-labels.json and pass cooldowns (measurement facts).
        // Re-read fresh favorites right before building publish list so user
        // favorite changes made during screening are respected.
        const labels = readJsonSafe(labelsFile, {})
        const passedRows = sortScreenRows(rows).filter(
          (r) => r.Status === 'Passed',
        )
        const latestFavorites = readFavoriteNodes(engineDir)
        const latestFavIds = new Set(
          latestFavorites
            .map((n) => qualityLib.extractNodeIdentity(n)?.identity?.toUpperCase())
            .filter(Boolean),
        )
        const autoFavorite = cond.favoriteMode === 'auto'
        for (const row of passedRows) {
          const id = row.Profile.toUpperCase()
          if (!labels[id]) {
            labels[id] = formatDisplayLabel(row)
          }
          const finalLabel = labels[id]
          if (autoFavorite) {
            // Auto mode: immediately append passed line to favorites and clear any freeze cooldown
            const item = byProfileId.get(id)
            if (item && !latestFavIds.has(id)) {
              const savedNode = structuredClone(item.node)
              delete savedNode['dialer-proxy']
              savedNode.name = finalLabel
              atomicWrite(
                path.join(engineDir, 'favorites', `${sha256(finalLabel)}.json`),
                JSON.stringify(savedNode, null, 2),
              )
              latestFavorites.push(savedNode)
              latestFavIds.add(id)
            }
            fs.rmSync(
              path.join(engineDir, 'retest-cooldown', `${sha256(id)}.json`),
              { force: true },
            )
          } else if (!latestFavIds.has(id)) {
            // Manual mode (default): freeze passed non-favorites for 30 days until manually favorited
            rememberPassCooldown(engineDir, id, finalLabel)
          }
        }
        atomicWrite(labelsFile, JSON.stringify(labels, null, 2))

        // Build publishable exit nodes & lightweight non-secret refs:
        // - Always keep ALL favorites intact (never drop a favorite due to publishLimit)
        // - Add up to publishLimit newly passed non-favorite nodes in tested/combined modes
        const limit = Math.max(
          1,
          Math.min(100, Number(cond.publishLimit || 12)),
        )
        const publishExits = []
        const publishRefs = []
        const seenNames = new Set()
        const pushExit = (node, ref) => {
          if (!node || !node.name || seenNames.has(node.name)) return false
          seenNames.add(node.name)
          publishExits.push(node)
          if (ref) publishRefs.push(ref)
          return true
        }

        if (
          cond.publishMode === 'favorites' ||
          cond.publishMode === 'combined'
        ) {
          for (const fav of latestFavorites) {
            pushExit(fav, {
              name: fav.name,
              sourceKind: 'favorite',
              refKey: sha256(fav.name),
            })
          }
        }
        let addedTested = 0
        if (cond.publishMode === 'tested' || cond.publishMode === 'combined') {
          for (const row of passedRows) {
            if (addedTested >= limit) break
            const id = row.Profile.toUpperCase()
            const item = byProfileId.get(id)
            if (!item) continue
            const name = labels[id] || formatDisplayLabel(row)
            if (
              pushExit(
                { ...item.node, name },
                {
                  name,
                  sourceKind: 'candidate',
                  refFile: path.basename(item.fullPath),
                },
              )
            ) {
              addedTested++
            }
          }
        }

        const passedKeys = passedRows.map((row) => {
          const id = row.Profile.toUpperCase()
          return sha256(labels[id] || formatDisplayLabel(row))
        })
        screenState.passedKeys = passedKeys

        // Stage & commit publish FIRST; only prune confirmed-bad cache files AFTER publish settles.
        if (publishExits.length > 0 && typeof onPublishExits === 'function') {
          const pubOutcome = await onPublishExits({
            baseline: publishBaseline,
            refs: publishRefs,
            exits: publishExits,
            publishMode: cond.publishMode,
          })
          if (pubOutcome && typeof pubOutcome === 'object') {
            screenState.published = Number(pubOutcome.published || 0)
            screenState.publishSkipped = pubOutcome.skipped || null
          } else {
            screenState.published = publishExits.length
            screenState.publishSkipped = null
          }
        } else if (typeof verifyPublishBaseline === 'function') {
          // R-P2-03: Even on 0-pass rounds with no publish callback, check baseline
          // independently before pruning confirmed-bad candidates.
          const baseCheck = verifyPublishBaseline(publishBaseline)
          if (baseCheck && !baseCheck.valid) {
            screenState.publishSkipped = baseCheck.reason || 'baseline_changed'
          }
        }

        // Confirmed bad quality pruning AFTER publish settles cleanly (R-P2-03):
        // Skip cache deletion if publish was skipped due to stale profile/base edit.
        let pruned = 0
        if (!screenState.publishSkipped) {
          const protectedFiles =
            typeof getReferencedCandidateFiles === 'function'
              ? getReferencedCandidateFiles()
              : new Set()
          for (const row of rows) {
            if (!row._pruneEligible) continue
            const id = row.Profile.toUpperCase()
            if (latestFavIds.has(id)) continue
            const item = byProfileId.get(id)
            if (
              item &&
              !protectedFiles.has(path.basename(item.fullPath)) &&
              fs.existsSync(item.fullPath)
            ) {
              fs.rmSync(item.fullPath, { force: true })
              pruned++
            }
          }
        }
        screenState.pruned = pruned

        screenState.lastAt = Date.now()
        atomicWrite(
          lastScreenFile,
          JSON.stringify({
            lastAt: screenState.lastAt,
            passed: passedRows.length,
            pruned,
            published: screenState.published,
            publishSkipped: screenState.publishSkipped,
            passedKeys,
          }),
        )
        writeLog(
          'INFO',
          `Built-in screen finished: tested=${rows.length}, passed=${passedRows.length}, pruned=${pruned}, published=${screenState.published}`,
        )
      } catch (err) {
        if (!signal.aborted) {
          screenState.lastError = err?.message || String(err)
          writeLog('ERROR', `Built-in screen failed: ${screenState.lastError}`)
        }
      } finally {
        try {
          await bench?.dispose()
        } finally {
          await entry?.dispose()
        }
        screenState.running = false
        screenState.stage = 'idle'
        screenAbort = null
      }
    })()

    return getStatus()
  }

  function stopScreen() {
    if (screenAbort) {
      screenAbort.abort(new Error('Screening cancelled by user'))
    }
    return getStatus()
  }

  function updateConditions(patch = {}) {
    const next = { ...conditions }
    if (Number.isFinite(Number(patch.maxFraudScore))) {
      next.maxFraudScore = Math.max(
        0,
        Math.min(100, Number(patch.maxFraudScore)),
      )
    }
    if (typeof patch.requireResidential === 'boolean') {
      next.requireResidential = patch.requireResidential
    }
    if (Number.isFinite(Number(patch.minMbps))) {
      next.minMbps = Math.max(0, Number(patch.minMbps))
    }
    if (Number.isFinite(Number(patch.maxDelayMs))) {
      next.maxDelayMs = Math.max(0, Number(patch.maxDelayMs))
    }
    if (['combined', 'tested', 'favorites'].includes(patch.publishMode)) {
      next.publishMode = patch.publishMode
    }
    if (['manual', 'auto'].includes(patch.favoriteMode)) {
      next.favoriteMode = patch.favoriteMode
    }
    if (Number.isFinite(Number(patch.publishLimit))) {
      next.publishLimit = Math.max(
        1,
        Math.min(100, Math.floor(Number(patch.publishLimit))),
      )
    }
    if (Number.isFinite(Number(patch.parallel))) {
      next.parallel = Math.max(
        1,
        Math.min(8, Math.floor(Number(patch.parallel))),
      )
    }
    if (Number.isFinite(Number(patch.speedTestMiB))) {
      next.speedTestMiB = Math.max(
        1,
        Math.min(64, Math.floor(Number(patch.speedTestMiB))),
      )
    }
    if ([0, 30, 60, 120, 360].includes(Number(patch.patrolIntervalMinutes))) {
      next.patrolIntervalMinutes = Number(patch.patrolIntervalMinutes)
    }
    if ([0, 2, 5, 7, 10, 14, 17].includes(Number(patch.screenIntervalHours))) {
      next.screenIntervalHours = Number(patch.screenIntervalHours)
    }
    conditions = next
    atomicWrite(conditionsFile, JSON.stringify(conditions, null, 2))
    return getStatus()
  }

  async function toggleFavorite({ key, label, favorite }) {
    const cleanLabel = typeof label === 'string' ? label.trim() : ''
    const hash =
      typeof key === 'string' && /^[a-f0-9]{64}$/.test(key)
        ? key
        : cleanLabel
          ? sha256(cleanLabel)
          : ''
    if (!hash) throw new Error('无效的线路标识。')
    // R-P0-04: Capture intent profile UID at entry so queued favorite operations
    // never mutate a newly switched profile's overlay.
    const targetUid =
      typeof getCurrentUid === 'function' ? getCurrentUid() || '' : ''

    const favFile = path.join(engineDir, 'favorites', `${hash}.json`)
    if (!favorite) {
      let synced = true
      let syncError = ''
      let keptForActiveChain = false
      let skipped = ''
      if (typeof onRetireFavorite === 'function') {
        try {
          const outcome = await onRetireFavorite({ refKey: hash, targetUid })
          keptForActiveChain = Boolean(outcome?.keptForActiveChain)
          skipped = outcome?.skipped || ''
          if (skipped) synced = false
        } catch (err) {
          synced = false
          syncError = err?.message || String(err)
          writeLog(
            'WARN',
            `Removed favorite mark (${hash.slice(0, 8)}) but overlay sync failed: ${syncError}`,
          )
        }
      } else {
        fs.rmSync(favFile, { force: true })
      }
      writeLog(
        'INFO',
        `Removed favorite line (${hash.slice(0, 8)}, synced=${synced}, keptForActiveChain=${keptForActiveChain}${skipped ? `, skipped=${skipped}` : ''}).`,
      )
      return {
        ok: true,
        favorite: false,
        key: hash,
        synced,
        keptForActiveChain,
        ...(skipped ? { skipped } : {}),
        ...(syncError ? { syncError } : {}),
      }
    }

    if (!cleanLabel) throw new Error('缺少线路名称，无法加入收藏。')

    // 1. Try active Clash config concrete proxy nodes first (supports OpenVPN & HTTPS)
    const cfg = getActiveConfig() || {}
    const proxies = Array.isArray(cfg.proxies) ? cfg.proxies : []
    let concrete = proxies.find(
      (p) => p?.name === cleanLabel && composerLib.canUseAsExit(p),
    )

    // 2. Fallback: look up cached .ovpn candidate via stable-labels.json or direct profile ID
    const labels = readJsonSafe(labelsFile, {})
    let matchedProfileId = ''
    if (!concrete) {
      for (const [id, mapped] of Object.entries(labels)) {
        if (
          mapped === cleanLabel ||
          id.toUpperCase() === cleanLabel.toUpperCase()
        ) {
          matchedProfileId = id.toUpperCase()
          break
        }
      }
      if (!matchedProfileId && /^OVPN (?:TCP|UDP) /i.test(cleanLabel)) {
        matchedProfileId = cleanLabel.toUpperCase()
      }
      if (matchedProfileId) {
        const cached = loadCachedOvpnCandidates(
          path.join(engineDir, 'profiles'),
        )
        const found = cached.find(
          (item) => item.node.name.toUpperCase() === matchedProfileId,
        )
        if (found) concrete = found.node
      }
    }

    if (!concrete) {
      throw new Error(
        '找不到该线路的原始节点配置（可能尚未缓存或不在当前配置中），无法加入收藏。',
      )
    }

    const savedNode = structuredClone(concrete)
    delete savedNode['dialer-proxy']
    savedNode.name = cleanLabel
    const finalHash = sha256(cleanLabel)

    // Ensure stable-labels.json records the label and remove any non-favorite cooldown
    const idInfo = qualityLib.extractNodeIdentity(savedNode)
    const profileKey = matchedProfileId || idInfo?.identity?.toUpperCase() || ''
    if (profileKey) {
      if (!labels[profileKey]) {
        labels[profileKey] = cleanLabel
        atomicWrite(labelsFile, JSON.stringify(labels, null, 2))
      }
      fs.rmSync(
        path.join(engineDir, 'retest-cooldown', `${sha256(profileKey)}.json`),
        { force: true },
      )
    }

    let synced = true
    let syncError = ''
    let skipped = ''
    if (typeof onAddFavoriteAtomic === 'function') {
      // R-P0-04: Write favorite JSON + sync overlay inside the SAME serialized lock
      const res = await onAddFavoriteAtomic({
        refKey: finalHash,
        node: savedNode,
        ref: {
          name: cleanLabel,
          sourceKind: 'favorite',
          refKey: finalHash,
        },
        targetUid,
      })
      synced = res?.synced !== false
      syncError = res?.syncError || ''
      skipped = res?.skipped || ''
    } else {
      atomicWrite(
        path.join(engineDir, 'favorites', `${finalHash}.json`),
        JSON.stringify(savedNode, null, 2),
      )
      if (typeof onEnsureExitInProfile === 'function') {
        try {
          const res = await onEnsureExitInProfile({
            ref: {
              name: cleanLabel,
              sourceKind: 'favorite',
              refKey: finalHash,
            },
            node: savedNode,
            targetUid,
          })
          if (res?.skipped) {
            synced = false
            skipped = res.skipped
          }
        } catch (err) {
          synced = false
          syncError = err?.message || String(err)
          writeLog(
            'WARN',
            `Favorite saved locally but failed to sync to runtime overlay: ${syncError}`,
          )
        }
      }
    }

    writeLog(
      'INFO',
      `Added favorite line (${finalHash.slice(0, 8)}, synced=${synced}${skipped ? `, skipped=${skipped}` : ''}).`,
    )
    return {
      ok: true,
      favorite: true,
      key: finalHash,
      synced,
      ...(skipped ? { skipped } : {}),
      ...(syncError ? { syncError } : {}),
    }
  }

  function getStatus() {
    const savedHistory = readJsonSafe(historyFile, { history: [] })
    const latestPatrolAt =
      patrolState.lastAt || savedHistory?.history?.[0]?.at || null
    const favCount = readFavoriteNodes(engineDir).length
    const cachedCount = loadCachedOvpnCandidates(
      path.join(engineDir, 'profiles'),
    ).length
    const frozenCount = readActiveCooldowns(engineDir).size
    return {
      engineDir,
      patrol: { ...patrolState, lastAt: latestPatrolAt },
      screen: { ...screenState },
      conditions: { ...conditions },
      counts: {
        favorites: favCount,
        cachedProfiles: cachedCount,
        frozenCooldowns: frozenCount,
      },
    }
  }

  // Lightweight background scheduler for automatic patrol & screening
  const scheduleTimer = setInterval(() => {
    const now = Date.now()
    const patrolMins = Number(conditions.patrolIntervalMinutes || 0)
    if (patrolMins > 0 && !patrolState.running && !screenState.running) {
      const status = getStatus()
      const last = status.patrol.lastAt || 0
      if (
        now - last >= patrolMins * 60000 &&
        getExitNodesForPatrol().length > 0
      ) {
        startPatrol().catch(() => {})
      }
    }
    const screenHrs = Number(conditions.screenIntervalHours || 0)
    if (screenHrs > 0 && !screenState.running && !patrolState.running) {
      const last = screenState.lastAt || 0
      if (now - last >= screenHrs * 3600000) {
        startScreen().catch(() => {})
      }
    }
  }, 30000)

  function dispose() {
    clearInterval(scheduleTimer)
    stopPatrol()
    stopScreen()
  }

  return {
    getStatus,
    updateConditions,
    toggleFavorite,
    startPatrol,
    stopPatrol,
    startScreen,
    stopScreen,
    dispose,
  }
}

module.exports = {
  createLineEngine,
  combinePatrolObservation,
  seedEngineDirFromPredecessor,
}
