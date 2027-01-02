'use strict'

const http = require('node:http')
const tls = require('node:tls')
const net = require('node:net')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const crypto = require('node:crypto')
const { once } = require('node:events')
const { spawn, execFileSync } = require('node:child_process')

const {
  getSystemProxy,
  setSystemProxy,
  restoreSystemProxy,
} = require('./sysproxy.cjs')
const {
  importClashVergeProfiles,
} = require('./import-clash.cjs')
const {
  cutProtectedConnections,
  buildProtectionCapabilityMatrix,
  createModeAProtectionController,
} = require('./protection-guard.cjs')
const {
  createRuntimeMutexGuard,
} = require('./runtime-mutex.cjs')
const {
  createLineEngine,
  createServiceRateLimiter,
  readExcludedFavoriteKeysForEngine,
  readExcludedIdentitiesForEngine,
  readPublicIpWithDeps,
  resolveNodeIdentity,
} = require('./line-engine.cjs')
const {
  httpGetViaProxy,
  httpGetViaProxyWithMeta,
  httpsDownloadViaProxy,
} = require('./ovpn-feed.cjs')
const {
  DEFAULT_MAX_BODY_BYTES,
  LARGE_BODY_MAX_BYTES,
  createSessionAuth,
  readJsonBody,
  sanitizeRuntimeConfigForClient,
} = require('./session-auth.cjs')
const {
  applyProxyChainsToConfig,
  detectLegacyUnselectedChains,
  formatChainName,
  getActiveSelectedChains,
  isChainNodeName,
  setSelectedInProfile,
  transformProxiesToView,
} = require('./proxy-chain.cjs')
const {
  createProfilePublisher,
  resolveVerifiedRoleSets,
  sanitizeComposedMeta,
} = require('./profile-publisher.cjs')
const { loadTrustedFileProviders } = require('./provider-loader.cjs')

const REPO_ROOT = path.resolve(__dirname, '..', '..')
const STANDALONE_ROOT = path.resolve(__dirname, '..')
const LEGACY_OPENVPN_STATE_DIR = path.join(
  os.homedir(),
  'Documents',
  'Codex',
  '2026-11-23',
  'markdown-1-c-users-amamiyayuko-documents',
  'outputs',
  'OpenVPN-Portable',
  'subscription-service',
  'state',
)
const LEGACY_MIHOMO_BIN = path.join(
  LEGACY_OPENVPN_STATE_DIR,
  'core',
  'openvpn-subscription-mihomo.exe',
)
const DEFAULT_ARCHIVE_STATE_DIR = LEGACY_OPENVPN_STATE_DIR
const DEFAULT_DIST_DIR = path.join(REPO_ROOT, 'dist')
const JS_YAML_PATH = path.join(
  REPO_ROOT,
  'node_modules',
  'js-yaml',
  'dist',
  'js-yaml.mjs',
)
const COMPOSER_PATH = path.join(
  REPO_ROOT,
  'src',
  'services',
  'profile-composer.ts',
)
const QUALITY_LIB_PATH = path.join(
  REPO_ROOT,
  'src',
  'services',
  'quality-library.ts',
)

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.webp': 'image/webp',
  '.jpg': 'image/jpeg',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.ico': 'image/x-icon',
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

async function isPortFree(port) {
  return new Promise((resolve) => {
    const s = net.createServer()
    s.once('error', () => resolve(false))
    s.once('listening', () => {
      s.close(() => resolve(true))
    })
    s.listen(port, '127.0.0.1')
  })
}

async function freePort(preferredList = []) {
  for (const p of preferredList) {
    if (Number.isInteger(p) && p > 0 && p < 65536 && (await isPortFree(p))) {
      return p
    }
  }
  const s = net.createServer()
  s.listen(0, '127.0.0.1')
  await once(s, 'listening')
  const { port } = s.address()
  s.close()
  await once(s, 'close')
  return port
}

function findDesktopAppHost() {
  const candidates = [
    path.join(
      process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)',
      'Microsoft',
      'Edge',
      'Application',
      'msedge.exe',
    ),
    path.join(
      process.env.ProgramFiles || 'C:\\Program Files',
      'Microsoft',
      'Edge',
      'Application',
      'msedge.exe',
    ),
    path.join(
      process.env.ProgramFiles || 'C:\\Program Files',
      'Google',
      'Chrome',
      'Application',
      'chrome.exe',
    ),
    path.join(
      process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)',
      'Google',
      'Chrome',
      'Application',
      'chrome.exe',
    ),
  ]
  return candidates.find((p) => fs.existsSync(p)) || ''
}

/**
 * F2 · P2-09: Deterministic Mihomo binary discovery with zero-copy fallback:
 * 1. Explicit CLI `--mihomo` (or `options.mihomo`) — fail-fast if missing (never silently fall back)
 * 2. Environment `MIHOMO_BIN` — fail-fast if missing (never silently fall back)
 * 3. Client bundled `core/mihomo.exe` / `core/verge-mihomo.exe` / portable build `verge-mihomo.exe`
 * 4. Read-only legacy compatibility path (`OpenVPN-Portable/.../openvpn-subscription-mihomo.exe`)
 */
function resolveMihomoBinary({
  cliPath = '',
  cliProvided = false,
  envPath = '',
  envProvided = false,
  standaloneRoot = STANDALONE_ROOT,
  legacyPaths = [LEGACY_MIHOMO_BIN],
  existsSync = fs.existsSync,
} = {}) {
  const hasCli = Boolean(cliProvided) || (typeof cliPath === 'string' && cliPath.length > 0)
  if (hasCli) {
    const cleanCli = typeof cliPath === 'string' ? cliPath.trim() : ''
    if (!cleanCli) {
      const err = new Error(
        '参数 --mihomo 缺少有效内核路径。为避免悄悄运行其他版本，已中止启动（未修改系统代理或用户订阅）。',
      )
      err.code = 'MIHOMO_EXPLICIT_INVALID'
      throw err
    }
    const resolved = path.resolve(cleanCli)
    if (existsSync(resolved)) {
      return { path: resolved, source: 'cli' }
    }
    const err = new Error(
      `指定的 Mihomo 内核不存在（--mihomo）：${resolved}。为避免悄悄运行其他版本，已中止启动（未修改系统代理或用户订阅）。`,
    )
    err.code = 'MIHOMO_EXPLICIT_NOT_FOUND'
    throw err
  }

  const hasEnv = Boolean(envProvided) || (typeof envPath === 'string' && envPath.length > 0)
  if (hasEnv) {
    const cleanEnv = typeof envPath === 'string' ? envPath.trim() : ''
    if (!cleanEnv) {
      const err = new Error(
        '环境变量 MIHOMO_BIN 为空。为避免悄悄运行其他版本，已中止启动（未修改系统代理或用户订阅）。',
      )
      err.code = 'MIHOMO_ENV_INVALID'
      throw err
    }
    const resolved = path.resolve(cleanEnv)
    if (existsSync(resolved)) {
      return { path: resolved, source: 'env' }
    }
    const err = new Error(
      `环境变量 MIHOMO_BIN 指定的内核不存在：${resolved}。为避免悄悄运行其他版本，已中止启动（未修改系统代理或用户订阅）。`,
    )
    err.code = 'MIHOMO_ENV_NOT_FOUND'
    throw err
  }

  const bundledCandidates = [
    path.join(standaloneRoot, 'core', 'mihomo.exe'),
    path.join(standaloneRoot, 'core', 'verge-mihomo.exe'),
    path.join(
      standaloneRoot,
      'native-test-build',
      'ProxyManager-portable',
      'verge-mihomo.exe',
    ),
  ]
  for (const candidate of bundledCandidates) {
    if (existsSync(candidate)) {
      return { path: candidate, source: 'bundled' }
    }
  }

  const legacyList = Array.isArray(legacyPaths) ? legacyPaths : []
  for (const candidate of legacyList) {
    if (candidate && existsSync(candidate)) {
      return { path: candidate, source: 'legacy' }
    }
  }

  const searched = [...bundledCandidates, ...legacyList.filter(Boolean)]
  const err = new Error(
    `找不到可用的 Mihomo 内核（已按顺序查找：${searched.join(' ; ')}）。请通过 --mihomo <路径>、设置环境变量 MIHOMO_BIN，或将内核放入 ${path.join(standaloneRoot, 'core', 'mihomo.exe')} 后重试（当前未修改系统代理或用户订阅）。`,
  )
  err.code = 'MIHOMO_NOT_FOUND'
  throw err
}

function derLen(len) {
  if (len < 128) return Buffer.from([len])
  const bytes = []
  let n = len
  while (n > 0) {
    bytes.unshift(n & 0xff)
    n >>= 8
  }
  return Buffer.from([0x80 | bytes.length, ...bytes])
}

function derSeq(...parts) {
  const body = Buffer.concat(parts)
  return Buffer.concat([Buffer.from([0x30]), derLen(body.length), body])
}

function derSet(...parts) {
  const body = Buffer.concat(parts)
  return Buffer.concat([Buffer.from([0x31]), derLen(body.length), body])
}

function derInt(val) {
  let b = Buffer.isBuffer(val) ? val : Buffer.from([val])
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b])
  return Buffer.concat([Buffer.from([0x02]), derLen(b.length), b])
}

function derBitStr(buf) {
  const body = Buffer.concat([Buffer.from([0x00]), buf])
  return Buffer.concat([Buffer.from([0x03]), derLen(body.length), body])
}

function derOid(bytes) {
  return Buffer.concat([Buffer.from([0x06]), derLen(bytes.length), Buffer.from(bytes)])
}

function derUtf8(str) {
  const b = Buffer.from(str, 'utf8')
  return Buffer.concat([Buffer.from([0x0c]), derLen(b.length), b])
}

function derUtcTime(str) {
  const b = Buffer.from(str, 'ascii')
  return Buffer.concat([Buffer.from([0x17]), derLen(b.length), b])
}

function generateEphemeralSelfSignedPem() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  })
  const spki = publicKey.export({ type: 'spki', format: 'der' })
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' })
  const ecdsaSha256 = derSeq(derOid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]))
  const cn = derSeq(
    derSet(derSeq(derOid([0x55, 0x04, 0x03]), derUtf8('ovpn-cap-check.invalid'))),
  )
  const validity = derSeq(derUtcTime('240101000000Z'), derUtcTime('350101000000Z'))
  const tbs = derSeq(derInt(1), ecdsaSha256, cn, validity, cn, spki)
  const sig = crypto.sign('sha256', tbs, privateKey)
  const certDer = derSeq(tbs, ecdsaSha256, derBitStr(sig))
  const certPem =
    '-----BEGIN CERTIFICATE-----\n' +
    certDer.toString('base64').match(/.{1,64}/g).join('\n') +
    '\n-----END CERTIFICATE-----\n'
  return { certPem, keyPem }
}

/**
 * F2 · P2-09: Verifies BEFORE taking over system proxy or modifying profiles
 * that the discovered binary is executable AND passes `mihomo -t` with exit
 * code 0 on a valid, self-contained, offline synthetic OpenVPN config (ephemeral
 * self-signed ECDSA cert, zero filename/stderr heuristics).
 */
function verifyMihomoOpenVpnCapability(
  mihomoBin,
  { execFileSyncFn = execFileSync } = {},
) {
  let versionOut = ''
  try {
    versionOut = String(
      execFileSyncFn(mihomoBin, ['-v'], {
        encoding: 'utf8',
        windowsHide: true,
        stdio: 'pipe',
        timeout: 8000,
      }) || '',
    ).trim()
  } catch (err) {
    const detail = String(
      err?.stderr || err?.stdout || err?.message || err,
    ).trim()
    const outErr = new Error(
      `Mihomo 内核无法执行（${mihomoBin}）：${detail}。请检查内核文件完整性或通过 --mihomo / MIHOMO_BIN 指定有效内核（当前未修改系统代理或用户订阅）。`,
    )
    outErr.code = 'MIHOMO_UNEXECUTABLE'
    throw outErr
  }

  const probeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-core-cap-'))
  const probeFile = path.join(probeDir, 'probe.yaml')
  try {
    const { certPem, keyPem } = generateEphemeralSelfSignedPem()
    const indent = (s) =>
      s
        .trim()
        .split(/\r?\n/)
        .map((line) => `      ${line}`)
        .join('\n')
    fs.writeFileSync(
      probeFile,
      [
        'mixed-port: 0',
        'proxies:',
        '  - name: core-cap-check',
        '    type: openvpn',
        '    server: 192.0.2.1',
        '    port: 1194',
        '    proto: tcp',
        '    cipher: AES-128-CBC',
        '    auth: SHA1',
        '    ca: |',
        indent(certPem),
        '    cert: |',
        indent(certPem),
        '    key: |',
        indent(keyPem),
        'proxy-groups:',
        '  - name: Proxy',
        '    type: select',
        '    proxies: [core-cap-check]',
        'rules:',
        '  - MATCH,Proxy',
        '',
      ].join('\n'),
      'utf8',
    )
    try {
      execFileSyncFn(mihomoBin, ['-t', '-d', probeDir, '-f', probeFile], {
        encoding: 'utf8',
        windowsHide: true,
        stdio: 'pipe',
        timeout: 8000,
      })
      return { ok: true, version: versionOut }
    } catch (err) {
      const detail = String(
        err?.stderr || err?.stdout || err?.message || err,
      )
        .trim()
        .slice(0, 300)
      const outErr = new Error(
        `所选内核未通过 OpenVPN 能力校验（${mihomoBin}）：${detail}。请改用支持 OpenVPN 的 Mihomo Meta v1.19+ 内核或通过 --mihomo / MIHOMO_BIN 指定（当前未修改系统代理或用户订阅）。`,
      )
      outErr.code = 'MIHOMO_OPENVPN_UNSUPPORTED'
      throw outErr
    }
  } finally {
    fs.rmSync(probeDir, { recursive: true, force: true })
  }
}

function parseArgs(argv, env = process.env) {
  const rootDir = STANDALONE_ROOT
  const envProvided = Object.prototype.hasOwnProperty.call(env || {}, 'MIHOMO_BIN')
  const opts = {
    stateDir: path.join(rootDir, 'state'),
    // R27-01: Never auto-read original Clash Verge directory by default.
    // Only explicit `--reimport --clash-dir <path>` performs directory import.
    clashDir: '',
    clashDirProvided: false,
    archiveDir: (env && env.ARCHIVE_STATE_DIR) || DEFAULT_ARCHIVE_STATE_DIR,
    mihomoCli: '',
    mihomoCliProvided: false,
    mihomoEnv: envProvided ? String(env.MIHOMO_BIN ?? '') : '',
    mihomoEnvProvided: envProvided,
    distDir: (env && env.UI_DIST_DIR) || DEFAULT_DIST_DIR,
    reimport: false,
    noWindow: false,
    noSysProxy: false,
    autoEnableSysProxy: false,
  }
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--reimport') opts.reimport = true
    else if (argv[i] === '--no-window') opts.noWindow = true
    else if (argv[i] === '--no-sysproxy') opts.noSysProxy = true
    else if (argv[i] === '--auto-sysproxy') opts.autoEnableSysProxy = true
    else if (argv[i] === '--state' && argv[i + 1]) opts.stateDir = argv[++i]
    else if (argv[i] === '--clash-dir' && argv[i + 1]) {
      opts.clashDir = argv[++i]
      opts.clashDirProvided = true
    } else if (argv[i] === '--archive-dir' && argv[i + 1])
      opts.archiveDir = argv[++i]
    else if (argv[i] === '--mihomo') {
      opts.mihomoCliProvided = true
      if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        opts.mihomoCli = argv[++i]
      } else {
        opts.mihomoCli = ''
      }
    } else if (argv[i].startsWith('--mihomo=')) {
      opts.mihomoCliProvided = true
      opts.mihomoCli = argv[i].slice('--mihomo='.length)
    }
  }
  return opts
}

async function mihomoRequest(apiPort, secret, method, urlPath, body) {
  const payload = body !== undefined ? JSON.stringify(body) : undefined
  const res = await fetch(`http://127.0.0.1:${apiPort}${urlPath}`, {
    method,
    headers: {
      Authorization: `Bearer ${secret}`,
      ...(payload !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    body: payload,
    signal: AbortSignal.timeout(15000),
  })
  const text = await res.text()
  if (!res.ok) {
    throw new Error(
      `Mihomo ${method} ${urlPath} failed (${res.status}): ${text}`,
    )
  }
  if (!text) return null
  try {
    return JSON.parse(text)
  } catch {
    return text
  }
}

function applyRuntimeOverrides(
  baseObj,
  {
    apiPort,
    mixedPort,
    secret,
    mode,
    profileItem,
    onBrokenChains,
    protectionState,
    protectedGroups,
    openingAuthorization,
  },
) {
  const cfg = structuredClone(baseObj)
  cfg['mixed-port'] = mixedPort
  cfg['allow-lan'] = false
  cfg.mode = mode || cfg.mode || 'rule'
  cfg['log-level'] = cfg['log-level'] || 'info'
  cfg['external-controller'] = `127.0.0.1:${apiPort}`
  cfg.secret = secret
  // Strip Clash Verge named pipes, TLS controller, TUN, and legacy ports to guarantee zero collision
  delete cfg['external-controller-pipe']
  delete cfg['external-controller-unix']
  delete cfg['external-controller-tls']
  delete cfg.tun
  delete cfg.port
  delete cfg['socks-port']
  delete cfg['redir-port']
  delete cfg['tproxy-port']
  delete cfg['external-ui']

  cfg.proxies = Array.isArray(cfg.proxies) ? cfg.proxies : []
  cfg['proxy-groups'] = Array.isArray(cfg['proxy-groups'])
    ? cfg['proxy-groups']
    : []

  const { brokenChains } = applyProxyChainsToConfig(cfg, profileItem, {
    protectionState,
    protectedGroups,
    openingAuthorization,
  })
  if (brokenChains.length > 0 && typeof onBrokenChains === 'function') {
    onBrokenChains(brokenChains)
  }
  return cfg
}

const PROBE_STDERR_LIMIT_BYTES = 512
const PROBE_CAPTURE_LIMIT_BYTES = 4096
const PROBE_TOTAL_TIMEOUT_MS = 24_000
const PROBE_PORT_WAIT_MS = 4_000
const PROBE_REAP_TIMEOUT_MS = 2_000
const OWNED_CANDIDATE_FILE_RE = /^runtime-config\.candidate\.(\d+)\.(\d+)\.yaml$/

const PROBE_SECRET_FIELDS = new Set([
  'password',
  'uuid',
  'token',
  'auth',
  'auth-str',
  'username',
  'private-key',
  'key',
  'cert',
  'ca',
  'tls-crypt',
  'tls-auth',
  'psk',
  'short-id',
  'public-key',
  'obfs-password',
  'encryption',
])

function collectProbeSecrets(proxies, extraSecrets = []) {
  const seen = new Set()
  const add = (val) => {
    if (typeof val !== 'string') return
    const trimmed = val.trim()
    if (trimmed.length >= 3) seen.add(trimmed)
  }
  for (const s of extraSecrets) add(s)
  const walk = (obj) => {
    if (!obj || typeof obj !== 'object') return
    if (Array.isArray(obj)) {
      for (const item of obj) walk(item)
      return
    }
    for (const [k, v] of Object.entries(obj)) {
      if (PROBE_SECRET_FIELDS.has(k.toLowerCase())) {
        add(v)
      } else if (v && typeof v === 'object') {
        walk(v)
      }
    }
  }
  walk(proxies)
  return [...seen].sort((a, b) => b.length - a.length)
}

function sanitizeProbeDiagnostic(
  raw,
  secrets = [],
  { truncated = false } = {},
) {
  let text = String(raw || '')
  let maxSecretLen = 64
  for (const secret of secrets) {
    if (!secret) continue
    if (secret.length > maxSecretLen) maxSecretLen = secret.length
    text = text.split(secret).join('[redacted]')
  }
  text = text.replace(/:\/\/[^/\s?#'"]+@/g, '://[redacted]@')
  text = text.replace(
    /([?&\s;,'"(](?:token|password|pass|pwd|key|secret|auth|apikey|api_key)=)([^&#\s,'")]+)/gi,
    '$1[redacted]',
  )
  // C3 · P2-01/02: When raw stderr hit the capture limit, a secret or credential
  // token could have been split right across the truncation boundary. Drop the
  // unsafe trailing window (at least maxSecretLen chars, backed up to the last
  // whitespace/newline) BEFORE capping output so no secret prefix fragment leaks.
  if (truncated) {
    if (text.length <= maxSecretLen) {
      text = ''
    } else {
      let safeCut = text.length - maxSecretLen
      while (safeCut > 0 && !/\s/.test(text[safeCut - 1])) {
        safeCut -= 1
      }
      text = text.slice(0, safeCut)
    }
  }
  text = text.replace(/[\x00-\x09\x0b-\x1f\x7f]/g, ' ').trim()
  return text.length > PROBE_STDERR_LIMIT_BYTES
    ? text.slice(0, PROBE_STDERR_LIMIT_BYTES)
    : text
}

function cleanupCandidateFileWithRetry(
  filePath,
  removeFn = (p) => fs.rmSync(p, { force: true }),
  { maxAttempts = 3 } = {},
) {
  let lastErr = null
  const attempts = Math.max(1, Number(maxAttempts) || 1)
  for (let i = 0; i < attempts; i++) {
    try {
      removeFn(filePath)
      return { ok: true, attempts: i + 1 }
    } catch (err) {
      lastErr = err
    }
  }
  return { ok: false, attempts, error: lastErr }
}

function sweepOwnedStaleCandidateFiles(coreHomeDir, writeLog) {
  const removed = []
  if (!coreHomeDir || !fs.existsSync(coreHomeDir)) return removed
  try {
    for (const entry of fs.readdirSync(coreHomeDir, { withFileTypes: true })) {
      if (!entry.isFile() || !OWNED_CANDIDATE_FILE_RE.test(entry.name)) {
        continue
      }
      const target = path.join(coreHomeDir, entry.name)
      const res = cleanupCandidateFileWithRetry(target)
      if (res.ok) {
        removed.push(entry.name)
      } else {
        writeLog?.(
          'WARN',
          `Failed to sweep stale candidate file ${entry.name}: ${res.error?.message || res.error}`,
        )
      }
    }
  } catch {}
  return removed
}

/**
 * Derive stable, non-sensitive rate-limit scope keys for each hop in a dual-hop
 * probe so repeated probes of the same real path share a backoff window even
 * when each invocation allocates fresh ephemeral local listener ports, while
 * front hop vs full dual-hop exit (and distinct paths) stay isolated.
 */
function buildNonSensitiveProxyDescriptor(proxyObj, fallbackName = '') {
  if (!proxyObj || typeof proxyObj !== 'object') {
    return { name: String(fallbackName || '').trim() }
  }
  const type = String(proxyObj.type || '').trim().toLowerCase()
  const server = String(proxyObj.server || '').trim().toLowerCase()
  const port = Number(proxyObj.port || 0) || 0
  const sni = String(
    proxyObj.servername || proxyObj.sni || proxyObj.host || '',
  )
    .trim()
    .toLowerCase()
  const network = String(proxyObj.network || proxyObj.proto || '')
    .trim()
    .toLowerCase()
  return {
    name: String(proxyObj.name || fallbackName || '').trim(),
    type,
    server,
    port,
    ...(sni ? { sni } : {}),
    ...(network ? { network } : {}),
  }
}

function buildProbeScopeKeys(probeCfg, ports = [], selectedNodes = []) {
  const cfg =
    probeCfg && typeof probeCfg === 'object'
      ? probeCfg
      : typeof probeCfg === 'string'
        ? (() => {
            try {
              return JSON.parse(probeCfg)
            } catch {
              return {}
            }
          })()
        : {}
  const proxies = Array.isArray(cfg.proxies) ? cfg.proxies : []
  const byName = new Map(
    proxies
      .filter((p) => p && typeof p.name === 'string')
      .map((p) => [p.name, p]),
  )
  const listeners = Array.isArray(cfg.listeners) ? cfg.listeners : []
  const count = Math.max(
    Array.isArray(ports) ? ports.length : 0,
    listeners.length,
  )
  const keys = []
  for (let idx = 0; idx < count; idx++) {
    const listener = listeners[idx]
    const targetName =
      (listener && typeof listener.proxy === 'string' && listener.proxy) ||
      (Array.isArray(selectedNodes) && selectedNodes[idx]) ||
      `hop-${idx}`
    const chain = []
    const visited = new Set()
    let cursor = targetName
    while (cursor && !visited.has(cursor) && chain.length < 4) {
      visited.add(cursor)
      const pObj = byName.get(cursor)
      if (pObj) {
        // Use stable endpoint fields; drop synthetic hop-0/hop-1 alias if we have server:port
        const desc = buildNonSensitiveProxyDescriptor(pObj, cursor)
        if (/^hop-\d+$/.test(desc.name) && desc.server) {
          const origName =
            Array.isArray(selectedNodes) &&
            selectedNodes[Number(desc.name.slice(4))]
          desc.name = origName ? String(origName).trim() : ''
        }
        chain.unshift(desc)
        cursor =
          typeof pObj['dialer-proxy'] === 'string'
            ? pObj['dialer-proxy'].trim()
            : ''
      } else {
        chain.unshift({ name: String(cursor).trim() })
        break
      }
    }
    const role = chain.length > 1 || idx > 0 ? 'exit' : 'front'
    const digest = crypto
      .createHash('sha256')
      .update(JSON.stringify(chain))
      .digest('hex')
      .slice(0, 16)
    keys.push(`probe:${role}:${digest}`)
  }
  return keys
}

async function runDualHopProbeProcess({
  binary,
  args = null,
  probeDir,
  probeCfg,
  ports = [],
  scopeKeys = null,
  authHeader = '',
  secrets = [],
  isCancelled = () => false,
  onChild = () => {},
  queryIpFn = queryPublicIpThroughProbe,
  timeoutMs = PROBE_TOTAL_TIMEOUT_MS,
  portWaitMs = PROBE_PORT_WAIT_MS,
  writeLog = () => {},
}) {
  const startedAt = Date.now()
  let stage = 'spawn'
  let child = null
  let stderrKept = ''
  let stderrBytes = 0
  let stderrTruncated = false
  let totalTimer = null
  let timedOut = false

  let stderrDone = Promise.resolve()
  let childClosed = Promise.resolve()

  try {
    const spawnArgs = Array.isArray(args) ? args : ['-d', probeDir, '-f', '-']
    child = spawn(binary, spawnArgs, {
      windowsHide: true,
      stdio: ['pipe', 'ignore', 'pipe'],
    })
    childClosed = once(child, 'close').catch(() => {})
    onChild(child)

    // Drain stderr concurrently up to PROBE_CAPTURE_LIMIT_BYTES (4 KiB) so
    // chatty child output never deadlocks the OS pipe AND boundary-spanning
    // secrets can be cleanly dropped before final 512B truncation (C3 · P2-01/02).
    if (child.stderr) {
      stderrDone = new Promise((resolve) => {
        child.stderr.on('data', (chunk) => {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
          if (stderrBytes >= PROBE_CAPTURE_LIMIT_BYTES) {
            if (buf.length > 0) stderrTruncated = true
            return
          }
          const remaining = PROBE_CAPTURE_LIMIT_BYTES - stderrBytes
          const take = Math.min(buf.length, remaining)
          if (buf.length > remaining) stderrTruncated = true
          stderrKept += buf.subarray(0, take).toString('utf8')
          stderrBytes += take
        })
        child.stderr.once('end', resolve)
        child.stderr.once('close', resolve)
        child.stderr.on('error', resolve)
      })
    }

    const runWork = async () => {
      stage = 'stdin'
      if (child.stdin) {
        child.stdin.on('error', () => {})
        child.stdin.end(
          typeof probeCfg === 'string' ? probeCfg : JSON.stringify(probeCfg),
        )
      }

      stage = 'wait_ports'
      const deadline = Date.now() + portWaitMs
      for (const port of ports) {
        let ready = false
        while (Date.now() < deadline) {
          if (isCancelled() || timedOut) {
            stage = timedOut ? 'timeout' : 'cancelled'
            return []
          }
          if (child.exitCode !== null) {
            throw new Error(`Probe core stopped (code=${child.exitCode})`)
          }
          const sock = net.connect(port, '127.0.0.1')
          try {
            await once(sock, 'connect')
            sock.destroy()
            ready = true
            break
          } catch {
            sock.destroy()
            await sleep(80)
          }
        }
        if (!ready) {
          throw new Error('Probe listener not ready')
        }
      }

      if (isCancelled() || timedOut) {
        stage = timedOut ? 'timeout' : 'cancelled'
        return []
      }
      stage = 'query_ip'
      const resolvedScopeKeys =
        Array.isArray(scopeKeys) && scopeKeys.length >= ports.length
          ? scopeKeys
          : buildProbeScopeKeys(probeCfg, ports)
      const results = await Promise.all(
        ports.map((p, idx) =>
          queryIpFn(p, authHeader, resolvedScopeKeys[idx] || `probe:hop-${idx}`),
        ),
      )
      stage = 'ok'
      return isCancelled() || timedOut ? [] : results
    }

    const timeoutPromise = new Promise((_, reject) => {
      totalTimer = setTimeout(() => {
        timedOut = true
        stage = 'timeout'
        reject(new Error('Probe timeout'))
      }, timeoutMs)
    })

    const workPromise = runWork()
    workPromise.catch(() => {})
    const results = await Promise.race([workPromise, timeoutPromise])
    return {
      ok: true,
      stage,
      results,
      elapsedMs: Date.now() - startedAt,
      redactedStderr: sanitizeProbeDiagnostic(stderrKept, secrets, {
        truncated: stderrTruncated,
      }),
    }
  } catch (err) {
    if (child && child.exitCode === null) {
      try {
        child.kill()
      } catch {}
    }
    await Promise.race([
      Promise.all([childClosed, stderrDone]),
      sleep(Math.min(250, PROBE_REAP_TIMEOUT_MS)),
    ])
    const redactedStderr = sanitizeProbeDiagnostic(stderrKept, secrets, {
      truncated: stderrTruncated,
    })
    const elapsedMs = Date.now() - startedAt
    const safeErr = sanitizeProbeDiagnostic(err?.message || String(err), secrets)
    if (!isCancelled()) {
      writeLog(
        'WARN',
        `Dual-hop probe failed: stage=${stage}, exitCode=${child?.exitCode ?? 'null'}, elapsedMs=${elapsedMs}, error=${safeErr}${redactedStderr ? `, stderr=${redactedStderr}` : ''}`,
      )
    }
    return {
      ok: false,
      stage,
      results: [],
      error: safeErr,
      exitCode: child?.exitCode ?? null,
      elapsedMs,
      redactedStderr,
    }
  } finally {
    if (totalTimer) clearTimeout(totalTimer)
    if (child && child.exitCode === null) {
      try {
        child.kill()
      } catch {}
    }
    await Promise.race([childClosed, sleep(PROBE_REAP_TIMEOUT_MS)])
    onChild(null, child)
    if (probeDir) {
      try {
        fs.rmSync(probeDir, {
          recursive: true,
          force: true,
          maxRetries: 5,
          retryDelay: 50,
        })
      } catch {}
    }
  }
}

const probeIpApiRateLimiter = createServiceRateLimiter()

async function queryPublicIpThroughProbeDetailed(
  proxyPort,
  authHeader,
  scopeKey = 'probe',
  deps = {},
) {
  const httpGetWithMetaFn =
    deps.httpGetWithMetaFn ||
    ((opts) => httpGetViaProxyWithMeta({ ...opts, authHeader, timeout: 8000 }))
  const httpsDownloadFn =
    deps.httpsDownloadFn ||
    ((opts) => httpsDownloadViaProxy({ ...opts, authHeader, timeout: 8000 }))
  const rateLimiter = deps.rateLimiter || probeIpApiRateLimiter
  try {
    const ip = await readPublicIpWithDeps(proxyPort, undefined, {
      httpGetWithMetaFn,
      httpsDownloadFn,
      rateLimiter,
      scopeKey,
    })
    return {
      ip: typeof ip === 'string' && net.isIP(ip) ? ip : '',
      error: null,
    }
  } catch (err) {
    return {
      ip: '',
      error: err,
    }
  }
}

async function queryPublicIpThroughProbe(
  proxyPort,
  authHeader,
  scopeKey = 'probe',
  deps = {},
) {
  const res = await queryPublicIpThroughProbeDetailed(
    proxyPort,
    authHeader,
    scopeKey,
    deps,
  )
  return res.ip
}

const ARCHIVE_REPORT_RE = /^\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d_[a-f0-9]{6}$/
const ARCHIVE_FAVORITE_RE = /^[a-f0-9]{64}\.json$/
const ARCHIVE_MAX_BYTES = 12 * 1024 * 1024

function readArchiveStamp(archiveDir) {
  const root = path.resolve(archiveDir)
  const statInfo = (name) => {
    try {
      const st = fs.statSync(path.join(root, name))
      return st.isFile() ? [Math.floor(st.mtimeMs), st.size] : null
    } catch {
      return null
    }
  }
  const stamps = [
    statInfo('patrol-status.json'),
    statInfo('patrol-history.json'),
    statInfo('stable-labels.json'),
    statInfo('last-screen.json'),
    statInfo('primary-lines.json'),
    statInfo('source-meta.json'),
  ]
  let latestReport = null
  const reportsDir = path.join(root, 'reports')
  try {
    const names = fs
      .readdirSync(reportsDir, { withFileTypes: true })
      .filter((e) => e.isDirectory() && ARCHIVE_REPORT_RE.test(e.name))
      .map((e) => e.name)
      .sort()
    const newest = names[names.length - 1]
    if (newest) {
      try {
        const csvStat = fs.statSync(
          path.join(reportsDir, newest, 'results.csv'),
        )
        latestReport = [newest, Math.floor(csvStat.mtimeMs), csvStat.size]
      } catch {
        latestReport = [newest, null]
      }
    }
  } catch {}
  let favDigest = ''
  try {
    const favNames = fs
      .readdirSync(path.join(root, 'favorites'), { withFileTypes: true })
      .filter((e) => e.isFile() && ARCHIVE_FAVORITE_RE.test(e.name))
      .map((e) => e.name)
      .sort()
    favDigest = crypto
      .createHash('sha256')
      .update(favNames.join(','))
      .digest('hex')
      .slice(0, 12)
  } catch {}
  return JSON.stringify([...stamps, latestReport, favDigest])
}

/**
 * Strictly read-only allowlisted archive snapshot.
 * Never opens favorites/*.json contents or any credential/config/ovpn file.
 */
function readArchiveSnapshot(archiveDir) {
  const root = path.resolve(archiveDir)
  const files = {}
  const readAllowedFile = (relPath) => {
    const full = path.join(root, relPath)
    try {
      const st = fs.statSync(full)
      if (!st.isFile() || st.size > ARCHIVE_MAX_BYTES) return
      files[relPath.replace(/\\/g, '/')] = fs
        .readFileSync(full, 'utf8')
        .replace(/^\uFEFF/, '')
    } catch {}
  }

  readAllowedFile('stable-labels.json')
  readAllowedFile('patrol-status.json')
  readAllowedFile('patrol-history.json')
  readAllowedFile('last-screen.json')
  readAllowedFile('primary-lines.json')
  readAllowedFile('source-meta.json')

  try {
    const favDir = path.join(root, 'favorites')
    for (const entry of fs.readdirSync(favDir, { withFileTypes: true })) {
      if (entry.isFile() && ARCHIVE_FAVORITE_RE.test(entry.name)) {
        // Filename only (SHA-256 of stable label); never read favorite file body.
        files[`favorites/${entry.name}`] = ''
      }
    }
  } catch {}

  const reportMeta = []
  try {
    const reportsDir = path.join(root, 'reports')
    const rounds = fs
      .readdirSync(reportsDir, { withFileTypes: true })
      .filter((e) => e.isDirectory() && ARCHIVE_REPORT_RE.test(e.name))
      .map((e) => e.name)
      .sort()
      .reverse()
      .slice(0, 100)
    for (const round of rounds) {
      const relPath = `reports/${round}/results.csv`
      const fullPath = path.join(root, 'reports', round, 'results.csv')
      let mtimeMs
      try {
        const st = fs.statSync(fullPath)
        if (!st.isFile()) {
          reportMeta.push({ round, readable: false, reason: 'missing' })
          continue
        }
        mtimeMs = Math.floor(st.mtimeMs)
        if (st.size > ARCHIVE_MAX_BYTES) {
          reportMeta.push({
            round,
            readable: false,
            reason: 'too_large',
            mtimeMs,
          })
          continue
        }
        files[relPath] = fs
          .readFileSync(fullPath, 'utf8')
          .replace(/^\uFEFF/, '')
        reportMeta.push({ round, readable: true, mtimeMs })
      } catch (err) {
        reportMeta.push({
          round,
          readable: false,
          reason: err?.code === 'ENOENT' ? 'missing' : 'read_error',
          ...(mtimeMs !== undefined ? { mtimeMs } : {}),
        })
      }
    }
  } catch {}

  if (reportMeta.length > 0) {
    const orderedMeta = [...reportMeta].sort(
      (a, b) =>
        (b.mtimeMs ?? 0) - (a.mtimeMs ?? 0) || b.round.localeCompare(a.round),
    )
    files['archive-meta.json'] = JSON.stringify({
      version: 1,
      newestReportRound: orderedMeta[0]?.round || null,
      reports: orderedMeta,
    })
  }

  return files
}

function createProbeManager({
  binary,
  coreHome,
  runProcessFn = runDualHopProbeProcess,
  mkdtempFn = () => fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-probe-')),
  copyHelperFilesFn = (srcHome, dstDir) => {
    for (const f of ['ASN.mmdb', 'Country.mmdb', 'geoip.dat', 'geosite.dat']) {
      const s = path.join(srcHome, f)
      if (fs.existsSync(s)) fs.copyFileSync(s, path.join(dstDir, f))
    }
  },
  rmDirFn = (dir) => {
    fs.rmSync(dir, {
      recursive: true,
      force: true,
      maxRetries: 5,
      retryDelay: 50,
    })
  },
  reapTimeoutMs = PROBE_REAP_TIMEOUT_MS,
  writeLog = () => {},
} = {}) {
  let generation = 0
  let shuttingDown = false
  const activeChildren = new Set()
  const activePromises = new Set()

  function beginGeneration() {
    if (shuttingDown) return null
    const gen = ++generation
    for (const c of activeChildren) {
      if (c && c.exitCode === null) {
        try {
          c.kill()
        } catch {}
      }
    }
    return gen
  }

  function isCurrent(gen) {
    return !shuttingDown && gen === generation
  }

  async function execute({
    gen,
    probeCfg,
    ports,
    scopeKeys,
    authHeader,
    secrets,
    args,
  }) {
    if (!isCurrent(gen)) return []
    const runPromise = (async () => {
      const probeDir = mkdtempFn()
      let handedToRunner = false
      try {
        copyHelperFilesFn(coreHome, probeDir)
        if (!isCurrent(gen)) return []

        handedToRunner = true
        const runRes = await runProcessFn({
          binary,
          ...(Array.isArray(args) ? { args } : {}),
          probeDir,
          probeCfg,
          ports,
          ...(Array.isArray(scopeKeys) ? { scopeKeys } : {}),
          authHeader,
          secrets,
          isCancelled: () => !isCurrent(gen),
          onChild: (spawned, finished) => {
            if (spawned) activeChildren.add(spawned)
            else if (finished) activeChildren.delete(finished)
          },
          writeLog,
        })
        return runRes.ok && isCurrent(gen) ? runRes.results : []
      } finally {
        if (!handedToRunner) {
          try {
            rmDirFn(probeDir)
          } catch {}
        }
      }
    })()

    activePromises.add(runPromise)
    try {
      return await runPromise
    } finally {
      activePromises.delete(runPromise)
    }
  }

  async function shutdown() {
    shuttingDown = true
    generation++
    for (const c of activeChildren) {
      if (c && c.exitCode === null) {
        try {
          c.kill()
        } catch {}
      }
    }
    if (activePromises.size > 0) {
      await Promise.race([
        Promise.allSettled([...activePromises]),
        sleep(reapTimeoutMs + 500),
      ])
    }
  }

  return {
    beginGeneration,
    isCurrent,
    execute,
    shutdown,
    getActiveCount: () => activePromises.size,
  }
}

function buildDesktopClientScript(csrfToken, sessionHeaderName) {
  const archiveMountSnippet = `
  window.__VFC_ARCHIVE_MOUNT__ = {
    async stamp() {
      const res = await fetch('/__archive_stamp', { headers: authHeaders() });
      if (!res.ok) throw new Error('Archive stamp unavailable');
      const data = await res.json();
      return String(data.stamp || '');
    },
    async read() {
      const res = await fetch('/__archive_snapshot', { headers: authHeaders() });
      if (!res.ok) throw new Error('Archive snapshot unavailable');
      const data = await res.json();
      const map = new Map();
      for (const [k, v] of Object.entries(data.files || {})) {
        map.set(k, async () => String(v));
      }
      return map;
    },
  };`
  return `(() => {
  window.__VFC_STANDALONE__ = true;
  const view = { label: 'main' };
  const SESSION_HEADER = ${JSON.stringify(sessionHeaderName)};
  const SESSION_CSRF = ${JSON.stringify(csrfToken)};
  let cbIndex = 0;
  let wsSeq = 0;
  const wsSubs = new Map();
  function closeWsSub(id) {
    const sub = wsSubs.get(id);
    if (!sub) return;
    sub.closed = true;
    if (sub.timer !== null) {
      clearTimeout(sub.timer);
      sub.timer = null;
    }
    wsSubs.delete(id);
  }
  function authHeaders(extra) {
    return Object.assign({ [SESSION_HEADER]: SESSION_CSRF }, extra || {});
  }
  document.title = '代理管理';${archiveMountSnippet}
  try {
    const es = new EventSource('/__window_alive');
    window.addEventListener('beforeunload', () => {
      es.close();
      for (const id of Array.from(wsSubs.keys())) closeWsSub(id);
    });
  } catch {}
  async function callBridge(cmd, args) {
    const res = await fetch('/__ipc', {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ cmd, args: args ?? {} }),
    });
    const data = await res.json();
    if (!res.ok || data.error) {
      throw new Error(data.error || ('IPC failed: ' + cmd));
    }
    return data.result;
  }
  window.__VFC_LINE_ENGINE__ = {
    async status() {
      const res = await fetch('/__engine/status', { headers: authHeaders() });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Engine status failed');
      return data;
    },
    async startPatrol() {
      const res = await fetch('/__engine/patrol/start', {
        method: 'POST',
        headers: authHeaders(),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Start patrol failed');
      return data;
    },
    async stopPatrol() {
      const res = await fetch('/__engine/patrol/stop', {
        method: 'POST',
        headers: authHeaders(),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Stop patrol failed');
      return data;
    },
    async startScreen(opts = {}) {
      const res = await fetch('/__engine/screen/start', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(opts),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Start screen failed');
      return data;
    },
    async stopScreen() {
      const res = await fetch('/__engine/screen/stop', {
        method: 'POST',
        headers: authHeaders(),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Stop screen failed');
      return data;
    },
    async updateConditions(patch) {
      const res = await fetch('/__engine/conditions', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(patch || {}),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Update conditions failed');
      return data;
    },
    async toggleFavorite(payload) {
      const res = await fetch('/__engine/favorite', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(payload || {}),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Toggle favorite failed');
      return data;
    },
    async togglePrimary(payload) {
      const res = await fetch('/__engine/primary', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(payload || {}),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Toggle primary failed');
      return data;
    },
    async readProfileProviders(uid) {
      const res = await fetch(
        '/__engine/profile-providers?uid=' + encodeURIComponent(String(uid || '')),
        { headers: authHeaders() },
      );
      const data = await res.json();
      if (!res.ok) {
        return {
          providerNodes: {},
          error: data.error || 'Failed to load profile providers',
        };
      }
      return {
        providerNodes: data.providerNodes || {},
        composedMeta: data.composedMeta || null,
        ...(data.error ? { error: data.error } : {}),
      };
    },
    async saveComposedProfile(payload) {
      const res = await fetch('/__engine/save-composed-profile', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(payload || {}),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to save composed profile');
      }
      return data;
    },
  };
  window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} };
  window.__TAURI_INTERNALS__ = {
    metadata: { currentWindow: view, currentWebview: view },
    transformCallback: () => ++cbIndex,
    unregisterCallback() {},
    convertFileSrc: () => '',
    invoke: async (cmd, args) => {
      if (cmd === 'plugin:event|listen') return ++cbIndex;
      if (cmd === 'plugin:event|unlisten') return null;
      if (cmd === 'plugin:mihomo|ws_disconnect') {
        const id = args?.id;
        if (id != null) closeWsSub(id);
        return null;
      }
      if (
        cmd === 'plugin:mihomo|ws_traffic' ||
        cmd === 'plugin:mihomo|ws_connections_count' ||
        cmd === 'plugin:mihomo|ws_connections' ||
        cmd === 'plugin:mihomo|ws_logs'
      ) {
        const kind = cmd.endsWith('traffic')
          ? 'traffic'
          : cmd.endsWith('ws_connections_count')
            ? 'connections_count'
            : cmd.endsWith('ws_connections')
              ? 'connections'
              : 'logs';
        const id = ++wsSeq;
        const sub = { closed: false, timer: null };
        wsSubs.set(id, sub);
        let logCursor = null;
        const scheduleNext = () => {
          if (sub.closed) return;
          sub.timer = setTimeout(() => {
            sub.timer = null;
            void poll();
          }, 1200);
        };
        const poll = async () => {
          if (sub.closed) return;
          try {
            const payload = await callBridge(
              '__live_metrics',
              kind === 'logs' ? { kind, cursor: logCursor } : { kind },
            );
            if (sub.closed) return;
            if (kind === 'logs') {
              if (payload && typeof payload === 'object') {
                if (typeof payload.cursor === 'number') {
                  logCursor = payload.cursor;
                }
                if (Array.isArray(payload.entries)) {
                  for (const entry of payload.entries) {
                    if (sub.closed) return;
                    args?.onMessage?.onmessage?.(entry);
                  }
                }
              }
            } else if (payload !== null) {
              args?.onMessage?.onmessage?.(payload);
            }
          } catch {} finally {
            scheduleNext();
          }
        };
        void poll();
        return id;
      }
      return callBridge(cmd, args);
    },
  };
})();`
}

async function startDesktopClient(options = {}) {
  const opts = { ...parseArgs([]), ...options }
  const explicitFromOptions =
    Object.prototype.hasOwnProperty.call(options || {}, 'mihomo') &&
    options.mihomo !== undefined
  const cliProvided = explicitFromOptions || Boolean(opts.mihomoCliProvided)
  const cliPath = explicitFromOptions ? options.mihomo : opts.mihomoCli
  const resolvedCore = resolveMihomoBinary({
    cliPath,
    cliProvided,
    envPath: cliProvided ? '' : opts.mihomoEnv,
    envProvided: cliProvided ? false : Boolean(opts.mihomoEnvProvided),
    standaloneRoot: opts.standaloneRoot || STANDALONE_ROOT,
    legacyPaths: Array.isArray(opts.legacyPaths)
      ? opts.legacyPaths
      : [LEGACY_MIHOMO_BIN],
  })
  opts.mihomo = resolvedCore.path
  opts.mihomoSource = resolvedCore.source
  verifyMihomoOpenVpnCapability(opts.mihomo)
  if (!fs.existsSync(opts.distDir)) {
    throw new Error(`找不到前端构建目录: ${opts.distDir}`)
  }

  const yamlLib = await import('file:///' + JS_YAML_PATH.replace(/\\/g, '/'))
  const composerLib = await import(
    'file:///' + COMPOSER_PATH.replace(/\\/g, '/')
  )
  const qualityLib = await import(
    'file:///' + QUALITY_LIB_PATH.replace(/\\/g, '/')
  )

  const stateDir = path.resolve(opts.stateDir)
  const coreHome = path.join(stateDir, 'core-home')
  const profilesDir = path.join(stateDir, 'profiles')
  fs.mkdirSync(coreHome, { recursive: true })
  fs.mkdirSync(profilesDir, { recursive: true })
  sweepOwnedStaleCandidateFiles(coreHome)

  const logFile = path.join(stateDir, 'launcher.log')
  function writeLauncherLog(level, message) {
    try {
      const line = `[${new Date().toISOString()}] [${level}] ${message}\n`
      fs.appendFileSync(logFile, line, 'utf8')
    } catch {}
  }
  writeLauncherLog('INFO', 'Starting standalone desktop client...')

  function validateYamlWithRealMihomo(yamlText) {
    const parsed = composerLib.parseProfileYaml(yamlText)
    const safeObj = applyRuntimeOverrides(parsed, {
      apiPort: 0,
      mixedPort: 0,
      secret: 'check',
      mode: parsed.mode || 'rule',
      proxyChains: {},
    })
    delete safeObj['external-controller']
    delete safeObj.secret
    const checkFile = path.join(coreHome, `check-${crypto.randomUUID()}.yaml`)
    try {
      fs.writeFileSync(
        checkFile,
        yamlLib.dump(safeObj, { lineWidth: -1, noRefs: true }),
        'utf8',
      )
      execFileSync(opts.mihomo, ['-t', '-d', coreHome, '-f', checkFile], {
        windowsHide: true,
        stdio: 'pipe',
      })
    } catch (err) {
      const detail =
        err?.stdout?.toString('utf8') ||
        err?.stderr?.toString('utf8') ||
        err.message
      throw new Error(`Mihomo -t 校验失败: ${detail.trim()}`)
    } finally {
      fs.rmSync(checkFile, { force: true })
    }
    return parsed
  }

  // R27-01: Data independence — NEVER auto-read original Clash Verge directory
  // on first run or when original Clash Verge exits. Only perform explicit
  // read-only directory import when BOTH `--reimport` AND an explicit
  // `--clash-dir <path>` are provided; preserve all existing local copies.
  const registryFile = path.join(stateDir, 'profiles.json')
  let preferredMixedPort = 7897
  let importedInfo = null
  const explicitClashDir =
    typeof opts.clashDir === 'string' && opts.clashDir.trim()
      ? opts.clashDir.trim()
      : ''
  if (opts.reimport && explicitClashDir && fs.existsSync(explicitClashDir)) {
    writeLauncherLog(
      'INFO',
      'Importing explicit Clash profile directory (read-only)...',
    )
    importedInfo = importClashVergeProfiles({
      sourceDir: explicitClashDir,
      stateDir,
      yamlLib,
      validateYaml: validateYamlWithRealMihomo,
    })
    preferredMixedPort = importedInfo.mixedPort || 7897
    writeLauncherLog(
      'INFO',
      `Imported ${importedInfo.importedCount} profile(s), active=${importedInfo.currentUid}`,
    )
  }

  let profilesRegistry = { current: '', items: [] }
  if (fs.existsSync(registryFile)) {
    profilesRegistry = JSON.parse(fs.readFileSync(registryFile, 'utf8'))
  }
  if (!profilesRegistry.items.length) {
    // Fallback minimal valid profile — explicitly NOT eligible for Mode A protected takeover
    const fallbackUid = 'default-direct'
    const fallbackYaml = yamlLib.dump(
      {
        mode: 'rule',
        'log-level': 'info',
        proxies: [],
        'proxy-groups': [
          { name: 'Proxies', type: 'select', proxies: ['DIRECT'] },
        ],
        rules: ['MATCH,Proxies'],
      },
      { lineWidth: -1, noRefs: true },
    )
    fs.writeFileSync(
      path.join(profilesDir, `${fallbackUid}.yaml`),
      fallbackYaml,
      'utf8',
    )
    profilesRegistry = {
      current: fallbackUid,
      items: [
        {
          uid: fallbackUid,
          type: 'local',
          name: '空白默认配置',
          desc: '独立客户端空白初始配置（未自动读取原版 Clash Verge），请在订阅页导入本地配置',
          file: `${fallbackUid}.yaml`,
          updated: Math.floor(Date.now() / 1000),
          proxy_chains: {},
          protectedEligible: false,
        },
      ],
    }
    fs.writeFileSync(
      registryFile,
      JSON.stringify(profilesRegistry, null, 2),
      'utf8',
    )
  }

  const vergeFile = path.join(stateDir, 'verge.json')
  let savedVerge = {}
  if (fs.existsSync(vergeFile)) {
    try {
      savedVerge = JSON.parse(fs.readFileSync(vergeFile, 'utf8'))
    } catch {}
  }

  const sysproxyApi = {
    getSystemProxy:
      typeof opts._sysproxy?.getSystemProxy === 'function'
        ? opts._sysproxy.getSystemProxy
        : getSystemProxy,
    setSystemProxy:
      typeof opts._sysproxy?.setSystemProxy === 'function'
        ? opts._sysproxy.setSystemProxy
        : setSystemProxy,
    restoreSystemProxy:
      typeof opts._sysproxy?.restoreSystemProxy === 'function'
        ? opts._sysproxy.restoreSystemProxy
        : restoreSystemProxy,
  }

  let initialSysProxySnapshot = opts.noSysProxy
    ? null
    : sysproxyApi.getSystemProxy()
  let weTouchedSysProxy = false

  const mixedPort = await freePort([
    savedVerge.mixed_port || preferredMixedPort,
    7897,
    7898,
    17897,
  ])
  const ownedSysProxyServer = `127.0.0.1:${mixedPort}`
  const apiPort = await freePort()
  // Keep UI origin port stable so browser localStorage (skin, opacity sliders, etc.) persists across restarts
  const uiPort = await freePort([17899, 17900, 17901])
  const secret = crypto.randomUUID()
  const configPath = path.join(coreHome, 'runtime-config.yaml')

  const state = {
    vergeConfig: {
      language: savedVerge.language || 'zh',
      theme_mode: savedVerge.theme_mode || 'light',
      enable_system_proxy: false,
      enable_tun_mode: false,
      traffic_graph: false,
      enable_memory_usage: false,
      home_cards: { mode: true, network: true, profile: true, traffic: true },
      mixed_port: mixedPort,
    },
    profiles: profilesRegistry,
    startedAt: Date.now(),
    mode: savedVerge.mode || 'rule',
    coreLogs: [],
    coreLogSeq: 0,
    coreLogEntries: [],
    latestTraffic: { up: 0, down: 0, upTotal: 0, downTotal: 0 },
    activeConfigObj: null,
  }

  function atomicWriteText(filePath, content) {
    const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`
    try {
      fs.writeFileSync(tmp, content, 'utf8')
      fs.renameSync(tmp, filePath)
    } catch (err) {
      try {
        fs.rmSync(tmp, { force: true })
      } catch {}
      throw err
    }
  }

  const writeRuntimeConfig =
    typeof opts._writeRuntimeConfig === 'function'
      ? (filePath, content) =>
          opts._writeRuntimeConfig(filePath, content, atomicWriteText)
      : atomicWriteText

  const callMihomo =
    typeof opts._mihomoRequest === 'function'
      ? (method, reqPath, body) =>
          opts._mihomoRequest(
            apiPort,
            secret,
            method,
            reqPath,
            body,
            mihomoRequest,
          )
      : (method, reqPath, body) =>
          mihomoRequest(apiPort, secret, method, reqPath, body)

  function persistRegistry() {
    atomicWriteText(registryFile, JSON.stringify(state.profiles, null, 2))
  }

  function persistVerge() {
    atomicWriteText(
      vergeFile,
      JSON.stringify(
        {
          language: state.vergeConfig.language,
          theme_mode: state.vergeConfig.theme_mode,
          mixed_port: mixedPort,
          mode: state.mode,
        },
        null,
        2,
      ),
    )
  }

  function readProfileYamlByUid(uid) {
    const item = state.profiles.items.find((i) => i.uid === uid)
    if (!item || !item.file) {
      throw new Error(`找不到订阅: ${uid}`)
    }
    const p = path.join(profilesDir, item.file)
    if (!fs.existsSync(p)) {
      throw new Error(`找不到订阅文件: ${item.file}`)
    }
    return fs.readFileSync(p, 'utf8')
  }

  const engineDir = path.join(stateDir, 'line-engine')
  const modeAProtection = createModeAProtectionController()
  let coreProcessRef = null
  let appWindowProc = null
  let profilePublisher = null
  let candidateSeq = 0
  let configMutationTail = Promise.resolve()

  const runtimeMutex = createRuntimeMutexGuard({
    ...(typeof opts._inspectOs === 'function'
      ? { inspectOs: opts._inspectOs }
      : {}),
    getManagedPids: () =>
      [coreProcessRef?.pid, appWindowProc?.pid].filter(
        (p) => Number.isInteger(p) && p > 0,
      ),
    // R27-01c: NEVER include `path.dirname(opts.mihomo)` in `ownAppDirs`!
    // If `--mihomo` reuses a binary from a shared/original Clash Verge dir,
    // our own core is excluded strictly by PID (`managedPids`), never by
    // whitelisting the shared parent directory.
    getOwnAppDirs: () =>
      [
        opts.standaloneRoot || STANDALONE_ROOT,
        stateDir,
        coreHome,
        ...(Array.isArray(opts.ownAppDirs) ? opts.ownAppDirs : []),
      ].filter(Boolean),
    pollIntervalMs:
      typeof opts.mutexPollIntervalMs === 'number'
        ? opts.mutexPollIntervalMs
        : opts.noWindow
          ? 0
          : 5000,
    onReverseConflict: (conflictResult) => {
      // R27-01c: Original Clash Verge launched while we were running.
      // Distinguish:
      // 1) restored (we still owned ProxyServer & restored pre-takeover snapshot)
      // 2) yielded_external_takeover (original already changed ProxyServer -> 0 writes)
      // 3) restore_failed_pending (restore failed -> keep weTouchedSysProxy=true & retryable!)
      state.vergeConfig.enable_tun_mode = false
      if (!weTouchedSysProxy || opts.noSysProxy) {
        state.vergeConfig.enable_system_proxy = false
        writeLauncherLog(
          'WARN',
          `Stopped contending on reverse Clash Verge conflict (no active OS proxy owned): ${conflictResult.message}`,
        )
        return { yieldStatus: 'yielded_external_takeover' }
      }
      const res = sysproxyApi.restoreSystemProxy(initialSysProxySnapshot, {
        expectedServer: ownedSysProxyServer,
        logger: writeLauncherLog,
      })
      if (res.ok && res.restored) {
        weTouchedSysProxy = false
        state.vergeConfig.enable_system_proxy = false
        writeLauncherLog(
          'WARN',
          `Restored owned OS system proxy on reverse Clash Verge conflict: ${conflictResult.message}`,
        )
        return { yieldStatus: 'restored' }
      }
      if (res.ok && res.skippedReason === 'external_takeover') {
        weTouchedSysProxy = false
        state.vergeConfig.enable_system_proxy = false
        writeLauncherLog(
          'WARN',
          `Yielded OS system proxy without overwrite (external takeover already active): ${conflictResult.message}`,
        )
        return { yieldStatus: 'yielded_external_takeover' }
      }
      // Restore failed: DO NOT clear ownership or falsely claim yielded!
      const errMsg = res?.error || 'Failed to restore OS system proxy'
      writeLauncherLog(
        'ERROR',
        `Reverse Clash Verge conflict OS proxy restore FAILED (retry pending): ${errMsg}`,
      )
      return { yieldStatus: 'restore_failed_pending', error: errMsg }
    },
    logger: writeLauncherLog,
  })

  // Single serialized queue for ALL kernel/profile/overlay/chain mutations (R-P0-04).
  // Long-running screening and patrol probing stay outside this queue.
  function runConfigMutation(task) {
    const run = configMutationTail.then(task, task)
    configMutationTail = run.then(
      () => {},
      () => {},
    )
    return run
  }

  function readDiskFavoriteNodesSafe() {
    const nodes = []
    try {
      const favDir = path.join(engineDir, 'favorites')
      if (fs.existsSync(favDir)) {
        for (const file of fs.readdirSync(favDir)) {
          if (!file.endsWith('.json')) continue
          try {
            const parsed = JSON.parse(
              fs.readFileSync(path.join(favDir, file), 'utf8'),
            )
            if (parsed && typeof parsed === 'object' && typeof parsed.name === 'string') {
              nodes.push(parsed)
            }
          } catch {}
        }
      }
    } catch {}
    return nodes
  }

  function resolveRoleSetsForProfile(uid, cfgOverride) {
    const targetUid =
      uid || state.profiles.current || state.profiles.items[0]?.uid
    const profileItem = state.profiles.items.find((i) => i.uid === targetUid)
    const cfg = cfgOverride || state.activeConfigObj
    const overlayExits =
      profilePublisher && targetUid
        ? profilePublisher.getOverlayExitsForProfile(targetUid)
        : []
    const favoriteNodes = readDiskFavoriteNodesSafe()
    return resolveVerifiedRoleSets({
      cfg,
      profileItem,
      overlayExits,
      favoriteNodes,
      composerLib,
    })
  }

  function buildUnsealedParsedProfile({
    uidOverride,
    profileItemOverride,
    rawYamlOverride,
  } = {}) {
    const uid =
      uidOverride || state.profiles.current || state.profiles.items[0]?.uid
    const profileItem =
      profileItemOverride || state.profiles.items.find((i) => i.uid === uid)
    const rawYaml =
      typeof rawYamlOverride === 'string'
        ? rawYamlOverride
        : readProfileYamlByUid(uid)
    let parsed = composerLib.parseProfileYaml(rawYaml)

    // B3 · P1-05: Expand trusted File/cached-HTTP/inline proxy-providers on EVERY
    // render (even before any overlay exit exists) so provider-only subscriptions
    // immediately provide concrete Front A candidates for home selection & screening.
    let providerNodes
    if (parsed['proxy-providers']) {
      const loaded = loadTrustedFileProviders({
        parsedProfile: parsed,
        trustedRootDir: coreHome,
        composerLib,
      })
      providerNodes = loaded.providerNodes
      parsed = composerLib.expandProviderFrontNodes(parsed, providerNodes)
      // Ensure `select` groups referencing `use: [<provider>]` also expose the
      // concrete `A | <provider> | ...` aliases on first use (even before any
      // overlay exits exist) while preserving original `proxies` order and `use`.
      if (Array.isArray(parsed['proxy-groups']) && Array.isArray(parsed.proxies)) {
        const aliasesByProvider = new Map()
        for (const proxy of parsed.proxies) {
          const m = /^A \| ([^|]+) \| /.exec(String(proxy?.name || ''))
          if (!m) continue
          const provName = m[1]
          const list = aliasesByProvider.get(provName) || []
          list.push(proxy.name)
          aliasesByProvider.set(provName, list)
        }
        for (const grp of parsed['proxy-groups']) {
          if (grp?.type !== 'select' || !Array.isArray(grp.use)) continue
          const additions = []
          for (const provName of grp.use) {
            for (const alias of aliasesByProvider.get(provName) || []) {
              additions.push(alias)
            }
          }
          if (additions.length > 0) {
            const existing = Array.isArray(grp.proxies) ? grp.proxies : []
            grp.proxies = [...new Set([...existing, ...additions])]
          }
        }
      }
    }

    if (profilePublisher) {
      parsed = profilePublisher.applyOverlayToParsedBase(parsed, uid, {
        providerNodes,
      })
    }
    return { parsed, uid, profileItem }
  }

  /**
   * R27-01a: Separates selectable candidate catalog from sealed live Mihomo
   * business groups so users can still select front/exit candidates for a
   * protected group even while the live business group is sealed to `['REJECT']`.
   */
  function getSelectableCandidateCatalog(profileItem) {
    const { parsed } = buildUnsealedParsedProfile({
      uidOverride: profileItem?.uid,
      profileItemOverride: profileItem,
    })
    const proxyNames = new Set(
      (Array.isArray(parsed?.proxies) ? parsed.proxies : [])
        .map((p) => p?.name)
        .filter((n) => typeof n === 'string' && n && !isChainNodeName(n)),
    )
    const groupMembersByName = new Map()
    for (const grp of Array.isArray(parsed?.['proxy-groups'])
      ? parsed['proxy-groups']
      : []) {
      if (!grp?.name) continue
      const members = new Set(
        (Array.isArray(grp.proxies) ? grp.proxies : []).filter(
          (m) => typeof m === 'string' && m,
        ),
      )
      if (grp['include-all'] || grp['include-all-proxies']) {
        for (const pn of proxyNames) members.add(pn)
      }
      groupMembersByName.set(grp.name, members)
    }
    return { proxyNames, groupMembersByName, parsed }
  }

  function buildRenderedRuntimeConfig({
    uidOverride,
    profileItemOverride,
    rawYamlOverride,
    openingAuthorization = null,
  } = {}) {
    const { parsed, uid, profileItem } = buildUnsealedParsedProfile({
      uidOverride,
      profileItemOverride,
      rawYamlOverride,
    })
    const rendered = applyRuntimeOverrides(parsed, {
      apiPort,
      mixedPort,
      secret,
      mode: state.mode,
      profileItem,
      protectionState: modeAProtection.getSnapshot(uid),
      openingAuthorization,
      onBrokenChains: (broken) => {
        writeLauncherLog(
          'WARN',
          `Active proxy chain incomplete (protected via reject adapter): ${broken.map((b) => `${b.groupName}:${b.chainName}`).join(', ')}`,
        )
      },
    })
    const renderedYaml = yamlLib.dump(rendered, { lineWidth: -1, noRefs: true })
    return { rendered, renderedYaml, uid, profileItem }
  }

  let lastConfirmedRuntimeYaml = null

  // R27-01a: Hydrate persisted `protected_groups` from the active profile BEFORE
  // writing runtime-config.yaml and BEFORE spawning Mihomo so protected business
  // groups are already registered and sealed to `['REJECT']` from packet zero!
  const initialActiveProfileItem =
    state.profiles.items.find((i) => i.uid === state.profiles.current) ||
    state.profiles.items[0] ||
    null
  modeAProtection.syncProtectedGroupsForProfile(initialActiveProfileItem, {
    reason: 'startup_fail_closed',
  })

  function writeActiveConfig() {
    const { rendered, renderedYaml } = buildRenderedRuntimeConfig()
    writeRuntimeConfig(configPath, renderedYaml)
    state.activeConfigObj = rendered
    lastConfirmedRuntimeYaml = renderedYaml
    return rendered
  }

  writeActiveConfig()
  execFileSync(opts.mihomo, ['-t', '-d', coreHome, '-f', configPath], {
    windowsHide: true,
    stdio: 'pipe',
  })

  const core = spawn(opts.mihomo, ['-d', coreHome, '-f', configPath], {
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  coreProcessRef = core

  const normalizeMihomoLogType = (raw) => {
    const v = String(raw || '').trim().toLowerCase()
    if (v === 'debug') return 'debug'
    if (v === 'warn' || v === 'warning') return 'warning'
    if (v === 'err' || v === 'error') return 'error'
    return 'info'
  }
  const parseMihomoLogLine = (line) => {
    const m1 = line.match(/time="(.+?)"\s+level=([a-zA-Z]+)\s+msg="(.+?)"/)
    if (m1) {
      return { type: normalizeMihomoLogType(m1[2]), payload: m1[3] }
    }
    const m2 = line.match(/^\S+\s+(debug|info|warn|warning|error)\s+(.+)$/i)
    if (m2) {
      return { type: normalizeMihomoLogType(m2[1]), payload: m2[2] }
    }
    return { type: 'info', payload: line }
  }
  const pushLog = (line) => {
    const trimmed = String(line || '').trim()
    if (!trimmed) return
    state.coreLogs.push(trimmed)
    if (state.coreLogs.length > 300) state.coreLogs.shift()
    const parsed = parseMihomoLogLine(trimmed)
    state.coreLogSeq += 1
    state.coreLogEntries.push({
      seq: state.coreLogSeq,
      type: parsed.type,
      payload: parsed.payload,
    })
    if (state.coreLogEntries.length > 500) state.coreLogEntries.shift()
  }
  core.stdout.on('data', (chunk) => {
    chunk.toString('utf8').split(/\r?\n/).forEach(pushLog)
  })
  core.stderr.on('data', (chunk) => {
    chunk.toString('utf8').split(/\r?\n/).forEach(pushLog)
  })

  let ready = false
  for (let i = 0; i < 80; i++) {
    try {
      await mihomoRequest(apiPort, secret, 'GET', '/version')
      ready = true
      break
    } catch {
      await sleep(100)
    }
  }
  if (!ready) {
    core.kill()
    throw new Error('独立 Mihomo 内核启动超时。')
  }

  const versionInfo = await mihomoRequest(apiPort, secret, 'GET', '/version')
  writeLauncherLog(
    'INFO',
    `Mihomo ready: ${versionInfo?.version || 'unknown'} | mixed-port=${mixedPort} | api-port=${apiPort}`,
  )

  const isAutoSelectGroupType = (type) =>
    type === 'URLTest' || type === 'Fallback' || type === 'LoadBalance'

  function snapshotLiveGroupState(liveResponse, groupName) {
    const group = liveResponse?.proxies?.[groupName]
    if (!group || typeof group !== 'object') return null
    const fixed =
      typeof group.fixed === 'string' && group.fixed.length > 0
        ? group.fixed
        : null
    return {
      type: String(group.type || ''),
      now: typeof group.now === 'string' && group.now ? group.now : null,
      fixed,
      hasFixed: fixed !== null,
    }
  }

  function doesGroupStateMatchBaseline(cur, baseline) {
    if (!cur || !baseline || !cur.type || !baseline.type) return false
    if (cur.type !== baseline.type) return false
    if (isAutoSelectGroupType(baseline.type)) {
      return baseline.hasFixed
        ? cur.hasFixed && cur.fixed === baseline.fixed
        : !cur.hasFixed
    }
    return baseline.now !== null && cur.now === baseline.now
  }

  async function requirePreSwitchBaseline(groupName) {
    const liveBefore = await callMihomo('GET', '/proxies')
    const baseline = snapshotLiveGroupState(liveBefore, groupName)
    if (!baseline || !baseline.type) {
      throw new Error(
        `Proxy group "${groupName}" is unavailable or has unknown type before switch`,
      )
    }
    return baseline
  }

  async function compensateGroupSelection(groupName, baseline) {
    if (!baseline) {
      throw new Error(
        `Missing reliable pre-switch baseline for "${groupName}"; refusing blind compensation`,
      )
    }
    const liveAfterErr = await callMihomo('GET', '/proxies')
    const cur = snapshotLiveGroupState(liveAfterErr, groupName)
    if (!cur) {
      throw new Error(
        `Proxy group "${groupName}" not found in live Mihomo during compensation`,
      )
    }
    if (!cur.type || cur.type !== baseline.type) {
      throw new Error(
        `Proxy group "${groupName}" type changed during compensation (expected "${baseline.type}", actual "${cur.type || '<none>'}"); refusing compensation write`,
      )
    }
    if (doesGroupStateMatchBaseline(cur, baseline)) {
      return
    }
    if (isAutoSelectGroupType(baseline.type)) {
      if (baseline.hasFixed) {
        await callMihomo('PUT', `/proxies/${encodeURIComponent(groupName)}`, {
          name: baseline.fixed,
        })
      } else {
        await callMihomo('DELETE', `/proxies/${encodeURIComponent(groupName)}`)
      }
    } else {
      if (!baseline.now) {
        throw new Error(
          `No previous node available to restore Selector group "${groupName}"`,
        )
      }
      await callMihomo('PUT', `/proxies/${encodeURIComponent(groupName)}`, {
        name: baseline.now,
      })
    }
    const liveAfterComp = await callMihomo('GET', '/proxies')
    const comp = snapshotLiveGroupState(liveAfterComp, groupName)
    if (!doesGroupStateMatchBaseline(comp, baseline)) {
      const expectedDesc = isAutoSelectGroupType(baseline.type)
        ? baseline.hasFixed
          ? `fixed=${baseline.fixed}`
          : 'auto(unfixed)'
        : baseline.now || '<none>'
      const actualDesc = isAutoSelectGroupType(comp?.type)
        ? comp?.hasFixed
          ? `fixed=${comp.fixed}`
          : 'auto(unfixed)'
        : comp?.now || '<none>'
      throw new Error(
        `Compensation verification failed for "${groupName}": expected ${expectedDesc}, actual ${actualDesc}`,
      )
    }
  }

  // Restore only explicitly saved user selections (`profileItem.selected`).
  // Never blindly activate idle chains in `profileItem.proxy_chains`.
  // - `strict`: require every group in `verifyGroups` (or all) to succeed.
  // - `strictExisting`: combine rendered YAML groups with live Mihomo `/proxies`
  //   (including implicit `GLOBAL` and `proxy-providers` dynamic members) so only
  //   truly removed groups/members are skipped, while every still-existing group
  //   and member is strictly restored & verified (R-P0-05).
  async function restoreActiveSelections(
    profileItemOverride = null,
    {
      strict = false,
      strictExisting = false,
      verifyGroups = null,
      renderedConfig = null,
    } = {},
  ) {
    const currentItem =
      profileItemOverride ||
      state.profiles.items.find((i) => i.uid === state.profiles.current)
    if (!currentItem) return
    const selections = Array.isArray(currentItem.selected)
      ? currentItem.selected
      : []
    const cfg = renderedConfig || state.activeConfigObj
    const renderedGroupMembers = new Map()
    const renderedProxyNames = new Set(
      (Array.isArray(cfg?.proxies) ? cfg.proxies : [])
        .map((p) => p?.name)
        .filter(Boolean),
    )
    if (Array.isArray(cfg?.['proxy-groups'])) {
      for (const g of cfg['proxy-groups']) {
        if (!g?.name) continue
        const set = new Set(Array.isArray(g.proxies) ? g.proxies : [])
        if (g['include-all'] || g['include-all-proxies']) {
          for (const pName of renderedProxyNames) set.add(pName)
        }
        renderedGroupMembers.set(g.name, set)
      }
    }

    // R-P0-05: Query live `/proxies` so dynamic groups (implicit `GLOBAL` and
    // `proxy-providers` groups) are recognized as existing rather than skipped.
    const liveBeforeRestore =
      selections.length > 0
        ? await callMihomo('GET', '/proxies').catch((err) => {
            if (strict || strictExisting) throw err
            return null
          })
        : null
    const liveProxiesBefore = liveBeforeRestore?.proxies || {}

    const mustVerify = new Set()
    const applied = []
    const protectionSnap = modeAProtection.getSnapshot()
    for (const sel of selections) {
      if (!sel?.name || !sel?.now) continue
      // R27-01: Never restore a non-REJECT selection on a sealed Mode A group
      // whose state is blocked/verifying!
      const pEntry = protectionSnap.byGroup[sel.name]
      if (pEntry && pEntry.state !== 'verified' && sel.now !== 'REJECT') {
        try {
          await callMihomo('PUT', `/proxies/${encodeURIComponent(sel.name)}`, {
            name: 'REJECT',
          })
        } catch {}
        continue
      }
      const existsInRendered =
        renderedGroupMembers.has(sel.name) &&
        renderedGroupMembers.get(sel.name).has(sel.now)
      const liveGroupBefore = liveProxiesBefore[sel.name]
      const existsInLive =
        Array.isArray(liveGroupBefore?.all) &&
        liveGroupBefore.all.includes(sel.now)
      const isStrictForSel =
        (strict && (!verifyGroups || verifyGroups.has(sel.name))) ||
        (strictExisting && (existsInRendered || existsInLive))
      if (isStrictForSel) mustVerify.add(sel.name)
      try {
        await callMihomo('PUT', `/proxies/${encodeURIComponent(sel.name)}`, {
          name: sel.now,
        })
        applied.push(sel)
      } catch (err) {
        if (isStrictForSel) {
          throw err
        }
        writeLauncherLog(
          'WARN',
          `Selection restore skipped for group "${sel.name}" -> "${sel.now}": ${err?.message || err}`,
        )
      }
    }
    if (mustVerify.size > 0 && applied.length > 0) {
      const live = await callMihomo('GET', '/proxies')
      const liveProxies = live?.proxies || {}
      for (const sel of applied) {
        if (!mustVerify.has(sel.name)) continue
        const group = liveProxies[sel.name]
        const effective = isAutoSelectGroupType(group?.type)
          ? group?.fixed || null
          : group?.now
        if (effective !== sel.now) {
          throw new Error(
            `Mihomo rejected selection for group "${sel.name}": expected "${sel.now}", actual "${effective || '<none>'}"`,
          )
        }
      }
    }
  }
  await restoreActiveSelections()

  // R-P1-03: Log explicit warning if startup profile has legacy saved chains
  // without any explicit `selected` record so ambiguity is never silent.
  const startupProfileItem = state.profiles.items.find(
    (i) => i.uid === state.profiles.current,
  )
  const legacySavedChains = detectLegacyUnselectedChains(startupProfileItem)
  if (legacySavedChains.length > 0) {
    writeLauncherLog(
      'WARN',
      `Detected ${legacySavedChains.length} legacy saved chain(s) without explicit active selection (kept inactive for safety; re-activate manually if desired): ${legacySavedChains.map((c) => c.groupName).join(', ')}`,
    )
  }

  // Live streaming /traffic reader from real Mihomo
  let trafficStreamReq = null
  function startTrafficStream() {
    trafficStreamReq = http.request(
      {
        host: '127.0.0.1',
        port: apiPort,
        path: '/traffic',
        headers: { Authorization: `Bearer ${secret}` },
      },
      (res) => {
        let buf = ''
        res.setEncoding('utf8')
        res.on('data', (chunk) => {
          buf += chunk
          let idx
          while ((idx = buf.indexOf('\n')) !== -1) {
            const line = buf.slice(0, idx).trim()
            buf = buf.slice(idx + 1)
            if (!line) continue
            try {
              const parsed = JSON.parse(line)
              state.latestTraffic.up = Number(parsed.up || 0)
              state.latestTraffic.down = Number(parsed.down || 0)
            } catch {}
          }
        })
      },
    )
    trafficStreamReq.on('error', () => {})
    trafficStreamReq.end()
  }
  startTrafficStream()

  const removeCandidateFile =
    typeof opts._removeCandidateFile === 'function'
      ? opts._removeCandidateFile
      : (p) => fs.rmSync(p, { force: true })

  function markRollbackFailure(err, rollbackErr, context) {
    const msg = rollbackErr?.message || String(rollbackErr)
    if (err && typeof err === 'object') {
      err.rollbackFailed = true
      err.rollbackError = msg
    }
    writeLauncherLog('ERROR', `CRITICAL: ${context} rollback failed: ${msg}`)
    profilePublisher?.markStateUncertain(`${context}: ${msg}`)
  }

  async function reloadCoreConfig({
    uidOverride,
    profileItemOverride,
    rawYamlOverride,
    strictSelections = false,
    strictExistingSelections = false,
    verifyGroups = null,
    rollbackProfileItem = null,
    preserveVerifiedProtection = false,
    openingAuthorization = null,
    rollbackToSealedOnError = false,
  } = {}) {
    const targetUidForBlock =
      uidOverride || state.profiles.current || state.profiles.items[0]?.uid || ''
    if (!preserveVerifiedProtection) {
      const blockedEntries = modeAProtection.blockAllForReload({
        uid: targetUidForBlock,
        reason: 'reload_fail_closed',
      })
      if (blockedEntries.length > 0) {
        const cutRes = await cutProtectedConnections({
          mihomoRequest: (m, p, b) => callMihomo(m, p, b),
          protectedGroups: blockedEntries.map((e) => e.groupName),
          switchToReject: true,
          rescanPasses: 1,
          rescanDelayMs: 25,
        })
        if (!cutRes.ok) {
          for (const entry of blockedEntries) {
            modeAProtection.markBlockUnconfirmed(entry.groupName, {
              uid: targetUidForBlock,
              reason: 'reload_cut_unconfirmed',
              cutResult: cutRes,
            })
          }
          const err = new Error(
            `重载前受保护连接阻断未确认：${cutRes.errors.join('; ') || '仍有受保护连接残留'}`,
          )
          err.code = 'PROTECTION_BLOCK_UNCONFIRMED'
          err.cutResult = cutRes
          throw err
        }
      }
    }
    const diskPrevYaml = fs.existsSync(configPath)
      ? fs.readFileSync(configPath, 'utf8')
      : null
    const prevYaml =
      diskPrevYaml && diskPrevYaml.trim()
        ? diskPrevYaml
        : lastConfirmedRuntimeYaml
    const prevObj = state.activeConfigObj
    const prevConfirmedItem =
      rollbackProfileItem ||
      structuredClone(
        state.profiles.items.find((i) => i.uid === state.profiles.current) ||
          null,
      )
    const { rendered, renderedYaml, profileItem } = buildRenderedRuntimeConfig({
      uidOverride,
      profileItemOverride,
      rawYamlOverride,
      openingAuthorization,
    })
    // Unique per-transaction candidate path written inside try/finally (R-P0-04, R-P1-02)
    const candidatePath = path.join(
      coreHome,
      `runtime-config.candidate.${process.pid}.${++candidateSeq}.yaml`,
    )
    let coreTouched = false
    try {
      fs.writeFileSync(candidatePath, renderedYaml, 'utf8')
      execFileSync(opts.mihomo, ['-t', '-d', coreHome, '-f', candidatePath], {
        windowsHide: true,
        stdio: 'pipe',
      })
      // R-P0-03: Atomically replace formal runtime-config.yaml so an interrupted
      // write never truncates or corrupts the rollback baseline on disk.
      writeRuntimeConfig(configPath, renderedYaml)
      coreTouched = true
      await callMihomo('PUT', '/configs?force=true', {
        path: configPath,
      })
      await restoreActiveSelections(profileItem, {
        strict: strictSelections,
        strictExisting: strictExistingSelections,
        verifyGroups,
        renderedConfig: rendered,
      })
      // R-P0-04: Expose candidate config ONLY after reload & selection verification succeed
      state.activeConfigObj = rendered
      lastConfirmedRuntimeYaml = renderedYaml
    } catch (err) {
      if (coreTouched) {
        try {
          if (rollbackToSealedOnError) {
            // R27-01b: When opening a protected chain fails, roll back to a
            // newly rendered SAFE SEALED config (`['REJECT']`), NEVER resurrect
            // an old open YAML!
            const safe = buildRenderedRuntimeConfig({
              uidOverride,
              profileItemOverride,
              rawYamlOverride,
              openingAuthorization: null,
            })
            writeRuntimeConfig(configPath, safe.renderedYaml)
            await callMihomo('PUT', '/configs?force=true', {
              path: configPath,
            })
            state.activeConfigObj = safe.rendered
            lastConfirmedRuntimeYaml = safe.renderedYaml
          } else if (prevYaml !== null) {
            writeRuntimeConfig(configPath, prevYaml)
            await callMihomo('PUT', '/configs?force=true', {
              path: configPath,
            })
            // Always restore selections from pre-change snapshot and verify (R-P0-03, R-P0-05)
            await restoreActiveSelections(prevConfirmedItem, {
              strictExisting: true,
              renderedConfig: prevObj,
            })
            state.activeConfigObj = prevObj
            lastConfirmedRuntimeYaml = prevYaml
          }
        } catch (rollbackErr) {
          // Do NOT swallow inner rollback failure; propagate marker & pause auto-publish (R-P0-03)
          markRollbackFailure(err, rollbackErr, 'reloadCoreConfig')
        }
      }
      throw err
    } finally {
      // R-P0-03 + R-P1-02 + C3: Retry transient locks when removing temporary
      // candidate file without failing a succeeded reload or masking rollback markers.
      const cleanRes = cleanupCandidateFileWithRetry(
        candidatePath,
        removeCandidateFile,
        { maxAttempts: 3 },
      )
      if (!cleanRes.ok) {
        writeLauncherLog(
          'WARN',
          `Failed to remove temporary candidate config ${path.basename(candidatePath)} after ${cleanRes.attempts} attempt(s): ${cleanRes.error?.message || cleanRes.error}`,
        )
      }
    }
  }

  // Real dual-hop exit IP probing with generation cancellation & shutdown tracking (C3)
  const probeManager = createProbeManager({
    binary: opts.mihomo,
    coreHome,
    writeLog: writeLauncherLog,
  })

  async function runRealDualHopProbe(nodes) {
    if (!Array.isArray(nodes) || nodes.length === 0) return []
    const gen = probeManager.beginGeneration()
    if (gen === null) return []

    const activeCfg = state.activeConfigObj || {}
    const byName = new Map((activeCfg.proxies || []).map((p) => [p.name, p]))
    const selected = nodes.slice(0, 2)
    const ports = []
    for (let i = 0; i < selected.length; i++) ports.push(await freePort())
    if (!probeManager.isCurrent(gen)) return []

    const password = crypto.randomUUID()
    const authHeader =
      'Basic ' + Buffer.from(`probe:${password}`).toString('base64')
    const probeProxies = []
    const listeners = []

    const firstNode = byName.get(selected[0])
    let useProviders = false

    if (firstNode) {
      probeProxies.push({
        ...structuredClone(firstNode),
        name: 'hop-0',
      })
      listeners.push({
        name: 'input-0',
        type: 'mixed',
        listen: '127.0.0.1',
        port: ports[0],
        proxy: 'hop-0',
      })
    } else {
      // Node comes from proxy-providers in active config
      useProviders = true
      listeners.push({
        name: 'input-0',
        type: 'mixed',
        listen: '127.0.0.1',
        port: ports[0],
        proxy: selected[0],
      })
    }

    if (selected.length > 1) {
      const secondNode = byName.get(selected[1])
      if (secondNode) {
        probeProxies.push({
          ...structuredClone(secondNode),
          name: 'hop-1',
          'dialer-proxy': firstNode ? 'hop-0' : selected[0],
        })
        listeners.push({
          name: 'input-1',
          type: 'mixed',
          listen: '127.0.0.1',
          port: ports[1],
          proxy: 'hop-1',
        })
      } else {
        useProviders = true
        listeners.push({
          name: 'input-1',
          type: 'mixed',
          listen: '127.0.0.1',
          port: ports[1],
          proxy: selected[1],
        })
      }
    }

    const entryHosts = composerLib.extractEntryHosts?.(activeCfg)
    const hostsDnsPort = entryHosts ? await freePort() : undefined
    if (!probeManager.isCurrent(gen)) return []
    const entryDns = composerLib.extractEntryDns(
      activeCfg,
      hostsDnsPort ? { hostsDnsPort } : undefined,
    )
    const probeCfg = {
      'allow-lan': false,
      mode: 'rule',
      'log-level': 'error',
      authentication: [`probe:${password}`],
      ...(entryDns ? { dns: entryDns } : {}),
      ...(entryHosts ? { hosts: entryHosts } : {}),
      ...(useProviders && activeCfg['proxy-providers']
        ? { 'proxy-providers': structuredClone(activeCfg['proxy-providers']) }
        : {}),
      listeners,
      proxies: probeProxies,
      rules: ['MATCH,REJECT'],
    }
    const secrets = collectProbeSecrets(probeProxies, [password, authHeader])
    const scopeKeys = buildProbeScopeKeys(probeCfg, ports, selected)
    return probeManager.execute({
      gen,
      probeCfg,
      ports,
      scopeKeys,
      authHeader,
      secrets,
    })
  }

  function applySysProxyToggle(enable) {
    const want = Boolean(enable)
    if (want) {
      // R27-01: Check bidirectional mutual exclusion BEFORE any OS proxy write!
      runtimeMutex.checkBeforeTakeover('enable_system_proxy')
    }
    if (opts.noSysProxy) {
      state.vergeConfig.enable_system_proxy = want
      return
    }
    if (want && !weTouchedSysProxy) {
      // Refresh pre-takeover snapshot right before our first takeover
      initialSysProxySnapshot = sysproxyApi.getSystemProxy()
      sysproxyApi.setSystemProxy(true, ownedSysProxyServer)
      weTouchedSysProxy = true
    } else if (want) {
      sysproxyApi.setSystemProxy(true, ownedSysProxyServer)
    } else if (weTouchedSysProxy) {
      // Restore only if we still own ProxyServer; never overwrite another app's proxy
      const res = sysproxyApi.restoreSystemProxy(initialSysProxySnapshot, {
        expectedServer: ownedSysProxyServer,
        logger: writeLauncherLog,
      })
      if (res.ok && res.restored) {
        weTouchedSysProxy = false
        if (initialSysProxySnapshot?.enable) {
          // User explicitly asked to turn system proxy off while we were active;
          // keep restored upstream server/bypass intact and only disable if still ours.
        }
      } else if (!res.ok) {
        throw new Error(res.error || 'Failed to restore system proxy')
      } else {
        weTouchedSysProxy = false
      }
    } else {
      // R-P1-08: Never write to Windows system proxy if this client never took ownership.
      state.vergeConfig.enable_system_proxy = false
      return
    }
    state.vergeConfig.enable_system_proxy = want
  }

  async function tripProtectedFailClosed({
    groups,
    chainNames = [],
    reason = 'manual_or_fault_trip',
    reloadSealed = true,
  } = {}) {
    return runConfigMutation(async () => {
      const targetGroups =
        Array.isArray(groups) && groups.length > 0
          ? groups
          : modeAProtection.getProtectedGroupNames()
      const uid = state.profiles.current || state.profiles.items[0]?.uid || ''
      const activeChains = getActiveSelectedChains(
        state.profiles.items.find((i) => i.uid === uid),
      )
      const targetChains = new Set(chainNames)
      for (const g of targetGroups) {
        if (!modeAProtection.getGroupState(g)) {
          modeAProtection.registerProtectedGroup(g, { uid, reason })
        } else {
          modeAProtection.markBlocked(g, { uid, reason })
        }
        const ch = activeChains.get(g)
        if (ch?.name) targetChains.add(ch.name)
      }
      const cutResult = await cutProtectedConnections({
        mihomoRequest: (m, p, b) => callMihomo(m, p, b),
        protectedGroups: targetGroups,
        protectedChainNames: targetChains,
        switchToReject: true,
        rescanPasses: 2,
        rescanDelayMs: 30,
      })
      if (!cutResult.ok) {
        for (const g of targetGroups) {
          modeAProtection.markBlockUnconfirmed(g, {
            uid,
            reason: 'cut_unconfirmed',
            cutResult,
          })
        }
        return {
          ok: false,
          blockConfirmed: false,
          cutResult,
          protection: modeAProtection.getSnapshot(uid),
        }
      }
      if (reloadSealed && targetGroups.length > 0) {
        await reloadCoreConfig({ preserveVerifiedProtection: true })
      }
      return {
        ok: true,
        blockConfirmed: true,
        cutResult,
        protection: modeAProtection.getSnapshot(uid),
      }
    })
  }

  async function runProductionProtectedChainVerify({
    uid,
    groupName,
    chainName,
    nodes,
    epoch,
  }) {
    if (typeof opts._verifyProtectedChain === 'function') {
      return opts._verifyProtectedChain({
        uid,
        groupName,
        chainName,
        nodes,
        epoch,
      })
    }
    const ips = await runRealDualHopProbe(nodes)
    const exitIp = Array.isArray(ips) ? String(ips[ips.length - 1] || '').trim() : ''
    if (!exitIp) {
      return { ok: false, exitIp: '', reason: 'probe_returned_no_exit_ip' }
    }
    return { ok: true, exitIp, reason: 'real_dual_hop_probe_verified' }
  }

  async function verifyAndOpenProtectedGroup({
    groupName,
    chainName,
    nodes,
    verifyFn,
    profileItemOverride = null,
  }) {
    const uid =
      profileItemOverride?.uid ||
      state.profiles.current ||
      state.profiles.items[0]?.uid ||
      ''
    const currentItem =
      profileItemOverride || state.profiles.items.find((i) => i.uid === uid)

    const elig = modeAProtection.ensureEligibleProfile(currentItem)
    if (!elig.ok) {
      const err = new Error(
        '空白默认配置 (default-direct) 不可进入受保护模式，请先导入有效订阅并配置双跳链。',
      )
      err.code = 'PROTECTED_PROFILE_INELIGIBLE'
      throw err
    }

    // Step 1 (R27-01b): Seal to REJECT and cut existing protected connections FIRST.
    // If cut fails or leaves residual protected connections, mark `block_unconfirmed`
    // and FORBID proceeding to verification or opening!
    const preBlock = await runConfigMutation(async () => {
      if (!modeAProtection.getGroupState(groupName)) {
        modeAProtection.registerProtectedGroup(groupName, {
          uid,
          reason: 'pre_verify_seal',
        })
      } else {
        modeAProtection.markBlocked(groupName, {
          uid,
          reason: 'pre_verify_seal',
        })
      }
      const cutResult = await cutProtectedConnections({
        mihomoRequest: (m, p, b) => callMihomo(m, p, b),
        protectedGroups: [groupName],
        protectedChainNames: [chainName],
        switchToReject: true,
        rescanPasses: 2,
        rescanDelayMs: 25,
      })
      if (!cutResult.ok) {
        modeAProtection.markBlockUnconfirmed(groupName, {
          uid,
          reason: 'pre_verify_cut_unconfirmed',
          cutResult,
        })
        return { ok: false, cutResult }
      }
      try {
        await reloadCoreConfig({
          uidOverride: uid,
          profileItemOverride: currentItem,
          preserveVerifiedProtection: true,
          rollbackToSealedOnError: true,
        })
        const liveSealed = await callMihomo(
          'GET',
          `/proxies/${encodeURIComponent(groupName)}`,
        )
        if (
          liveSealed?.now !== 'REJECT' ||
          !Array.isArray(liveSealed?.all) ||
          liveSealed.all.length !== 1 ||
          liveSealed.all[0] !== 'REJECT'
        ) {
          modeAProtection.markBlockUnconfirmed(groupName, {
            uid,
            reason: 'sealed_readback_mismatch',
            cutResult: {
              ...cutResult,
              ok: false,
              errors: [
                ...cutResult.errors,
                `Expected sealed [REJECT], actual now=${String(liveSealed?.now)} all=${JSON.stringify(liveSealed?.all)}`,
              ],
            },
          })
          return { ok: false, cutResult }
        }
      } catch (sealErr) {
        modeAProtection.markBlockUnconfirmed(groupName, {
          uid,
          reason: 'sealed_reload_failed',
          cutResult: {
            ...cutResult,
            ok: false,
            errors: [...cutResult.errors, sealErr?.message || String(sealErr)],
          },
        })
        return { ok: false, cutResult, error: sealErr }
      }
      const began = modeAProtection.beginVerification({
        profileItem: currentItem,
        groupName,
        chainName,
        nodes,
        blockConfirmed: true,
      })
      return { ok: true, cutResult, began }
    })

    if (!preBlock.ok) {
      return {
        opened: false,
        blockConfirmed: false,
        stale: false,
        reason: 'block_unconfirmed',
        cutResult: preBlock.cutResult,
        protection: modeAProtection.getSnapshot(uid),
      }
    }

    const began = preBlock.began

    // Step 2: Run isolated verification while business group remains sealed at ['REJECT'].
    const verifier =
      typeof verifyFn === 'function'
        ? verifyFn
        : runProductionProtectedChainVerify
    let verifyRes = { ok: false, exitIp: '', reason: 'no_verifier' }
    try {
      const out = await verifier({
        uid,
        groupName,
        chainName,
        nodes,
        epoch: began.epoch,
      })
      verifyRes = {
        ok: Boolean(out?.ok),
        exitIp: typeof out?.exitIp === 'string' ? out.exitIp.trim() : '',
        reason: typeof out?.reason === 'string' ? out.reason : '',
      }
    } catch (err) {
      verifyRes = {
        ok: false,
        exitIp: '',
        reason: err?.message || String(err),
      }
    }

    // Step 3 (R27-01b): Validate verification match + non-empty exitIp, THEN reload
    // with `openingAuthorization` & verify live Mihomo readback BEFORE committing `verified`!
    return runConfigMutation(async () => {
      const match = modeAProtection.validateVerificationMatch({
        groupName,
        epoch: began.epoch,
        uid,
        chainName,
        nodes,
      })
      if (!match.ok) {
        return {
          opened: false,
          blockConfirmed: true,
          stale: match.stale,
          reason: match.reason,
          protection: modeAProtection.getSnapshot(uid),
        }
      }
      if (!verifyRes.ok) {
        const failed = modeAProtection.commitVerification({
          groupName,
          epoch: began.epoch,
          uid,
          chainName,
          nodes,
          exitIp: '',
          ok: false,
          reason: verifyRes.reason || 'verification_failed',
        })
        return {
          opened: false,
          blockConfirmed: true,
          stale: failed.stale,
          reason: verifyRes.reason || 'verification_failed',
          protection: modeAProtection.getSnapshot(uid),
        }
      }
      // Validate non-empty exitIp BEFORE touching Mihomo!
      const { isValidObservedExitIp } = require('./protection-guard.cjs')
      if (!isValidObservedExitIp(verifyRes.exitIp)) {
        modeAProtection.commitVerification({
          groupName,
          epoch: began.epoch,
          uid,
          chainName,
          nodes,
          exitIp: verifyRes.exitIp,
          ok: true,
          reason: verifyRes.reason,
        })
        return {
          opened: false,
          blockConfirmed: true,
          stale: false,
          reason: 'missing_verified_exit_ip',
          protection: modeAProtection.getSnapshot(uid),
        }
      }

      // Reload & live-select with temporary openingAuthorization while controller
      // stays `verifying` — NEVER mark `verified` until Mihomo confirms!
      try {
        await reloadCoreConfig({
          uidOverride: uid,
          profileItemOverride: currentItem,
          preserveVerifiedProtection: true,
          strictExistingSelections: false,
          openingAuthorization: {
            uid,
            groupName,
            chainName,
            epoch: began.epoch,
          },
          rollbackToSealedOnError: true,
        })
        await callMihomo('PUT', `/proxies/${encodeURIComponent(groupName)}`, {
          name: chainName,
        })
        const liveOpen = await callMihomo(
          'GET',
          `/proxies/${encodeURIComponent(groupName)}`,
        )
        const liveAll = Array.isArray(liveOpen?.all) ? liveOpen.all : []
        const exactMembersOk =
          liveAll.length === 2 &&
          liveAll[0] === chainName &&
          liveAll[1] === 'REJECT'
        if (liveOpen?.now !== chainName || !exactMembersOk) {
          throw new Error(
            `Protected group "${groupName}" readback mismatch after open (now=${String(liveOpen?.now)}, all=${JSON.stringify(liveAll)})`,
          )
        }
      } catch (openErr) {
        // Revert to confirmed sealed state; controller MUST NOT become verified!
        modeAProtection.commitVerification({
          groupName,
          epoch: began.epoch,
          uid,
          chainName,
          nodes,
          exitIp: '',
          ok: false,
          reason: 'open_reload_or_readback_failed',
        })
        await reloadCoreConfig({
          uidOverride: uid,
          profileItemOverride: currentItem,
          preserveVerifiedProtection: true,
          openingAuthorization: null,
          rollbackToSealedOnError: true,
        }).catch(() => {})
        return {
          opened: false,
          blockConfirmed: true,
          stale: false,
          reason: 'open_reload_or_readback_failed',
          error: openErr?.message || String(openErr),
          protection: modeAProtection.getSnapshot(uid),
        }
      }

      const committed = modeAProtection.commitVerification({
        groupName,
        epoch: began.epoch,
        uid,
        chainName,
        nodes,
        exitIp: verifyRes.exitIp,
        ok: true,
        reason: verifyRes.reason || 'verified',
      })
      if (!committed.applied) {
        await reloadCoreConfig({
          uidOverride: uid,
          profileItemOverride: currentItem,
          preserveVerifiedProtection: true,
          openingAuthorization: null,
          rollbackToSealedOnError: true,
        }).catch(() => {})
        return {
          opened: false,
          blockConfirmed: true,
          stale: committed.stale,
          reason: committed.reason,
          protection: modeAProtection.getSnapshot(uid),
        }
      }

      return {
        opened: true,
        blockConfirmed: true,
        stale: false,
        exitIp: verifyRes.exitIp,
        protection: modeAProtection.getSnapshot(uid),
      }
    })
  }

  function getProtectionStatusSnapshot() {
    const uid = state.profiles.current || state.profiles.items[0]?.uid || ''
    const snap = modeAProtection.getSnapshot(uid)
    const mutexStatus = runtimeMutex.getLastResult()
    return {
      ...snap,
      capabilities: buildProtectionCapabilityMatrix({
        protectedGroups: snap.protectedGroups,
        verifiedGroups: snap.verifiedGroups,
        blockedGroups: snap.blockedGroups,
        unconfirmedGroups: snap.unconfirmedGroups,
        systemProxyEnabled: Boolean(state.vergeConfig.enable_system_proxy),
        tunEnabled: Boolean(state.vergeConfig.enable_tun_mode),
        isElevated: false,
        tunVerified: false,
        mutexStatus,
      }),
      runtimeMutex: mutexStatus,
      sysProxyRestorePending: mutexStatus.yieldStatus === 'restore_failed_pending',
    }
  }

  function createLocalProfileAtomic({ item = {}, fileData, composedMeta }) {
    return runConfigMutation(async () => {
      const requestedType = String(item?.type || 'local').trim().toLowerCase()
      const requestedUrl =
        typeof item?.url === 'string' ? item.url.trim() : ''
      if (requestedType === 'remote' || requestedUrl) {
        throw new Error(
          '独立端仅支持本地 YAML 导入与代理链合成，不支持创建远程订阅；请在原生客户端添加远程订阅链接',
        )
      }
      const yamlText =
        typeof fileData === 'string' && fileData.trim()
          ? fileData
          : readProfileYamlByUid(state.profiles.current)
      validateYamlWithRealMihomo(yamlText)
      const uid = `local-${crypto.randomBytes(4).toString('hex')}`
      const fileName = `${uid}.yaml`
      const filePath = path.join(profilesDir, fileName)
      const cleanMeta = sanitizeComposedMeta(composedMeta)
      fs.writeFileSync(filePath, yamlText, 'utf8')
      state.profiles.items.push({
        uid,
        type: 'local',
        source: 'standalone-local',
        name: item.name || '本地订阅',
        desc: item.desc || '',
        file: fileName,
        updated: Math.floor(Date.now() / 1000),
        proxy_chains: {},
        ...(cleanMeta ? { composedMeta: cleanMeta } : {}),
      })
      try {
        persistRegistry()
      } catch (err) {
        state.profiles.items = state.profiles.items.filter((i) => i.uid !== uid)
        try {
          fs.rmSync(filePath, { force: true })
        } catch (cleanErr) {
          markRollbackFailure(err, cleanErr, 'create_profile')
        }
        throw err
      }
      return { uid, fileName }
    })
  }

  async function handleIpc(cmd, args) {
    switch (cmd) {
      case '__live_metrics': {
        if (args.kind === 'logs') {
          const rawCursor = args?.cursor
          const hasCursor =
            typeof rawCursor === 'number' && Number.isFinite(rawCursor)
          if (!hasCursor) {
            return { cursor: state.coreLogSeq, entries: [] }
          }
          const entries = state.coreLogEntries
            .filter((entry) => entry.seq > rawCursor)
            .map(({ type, payload }) => ({ type, payload }))
          return { cursor: state.coreLogSeq, entries }
        }
        const conns = await mihomoRequest(
          apiPort,
          secret,
          'GET',
          '/connections',
        )
        if (args.kind === 'connections_count') {
          return {
            count: Array.isArray(conns?.connections)
              ? conns.connections.length
              : 0,
          }
        }
        if (args.kind === 'connections') {
          return conns || { downloadTotal: 0, uploadTotal: 0, connections: [] }
        }
        return {
          up: state.latestTraffic.up,
          down: state.latestTraffic.down,
          upTotal: Number(conns?.uploadTotal || 0),
          downTotal: Number(conns?.downloadTotal || 0),
        }
      }
      case 'get_verge_config':
        return structuredClone(state.vergeConfig)
      case 'patch_verge_config': {
        const payload = args?.payload || {}
        if ('enable_system_proxy' in payload) {
          applySysProxyToggle(Boolean(payload.enable_system_proxy))
        }
        if ('theme_mode' in payload) {
          state.vergeConfig.theme_mode = payload.theme_mode
        }
        if ('language' in payload) {
          state.vergeConfig.language = payload.language
        }
        if ('enable_tun_mode' in payload) {
          if (Boolean(payload.enable_tun_mode)) {
            runtimeMutex.checkBeforeTakeover('enable_tun_mode')
          }
          // Keep TUN off in non-service standalone mode to avoid broken elevated errors
          state.vergeConfig.enable_tun_mode = false
        }
        Object.assign(state.vergeConfig, {
          ...payload,
          enable_tun_mode: false,
          mixed_port: mixedPort,
        })
        persistVerge()
        return null
      }
      case 'get_runtime_state':
        return {
          mode: 'Sidecar',
          service: 'unavailable',
          serviceUnavailableReason: 'standalone_sidecar_only',
          pendingAction: null,
          isAdmin: false,
          sidecarAllowed: true,
          opInFlight: false,
          serviceUsable: false,
          tunCapable: false,
          serviceNeedsAttention: false,
        }
      case 'get_pending_failures':
      case 'list_local_backup':
      case 'get_unlock_items':
        return []
      case 'get_profiles':
        return structuredClone(state.profiles)
      case 'read_profile_file':
        return readProfileYamlByUid(args.index)
      case 'create_profile': {
        return createLocalProfileAtomic({
          item: args.item || {},
          fileData: args.fileData,
          composedMeta: args.composedMeta || args.item?.composedMeta,
        }).then(() => null)
      }
      case 'save_profile_file': {
        return runConfigMutation(async () => {
          const yamlText = typeof args.fileData === 'string' ? args.fileData : ''
          validateYamlWithRealMihomo(yamlText)
          const target = state.profiles.items.find((i) => i.uid === args.index)
          if (!target) throw new Error(`找不到订阅: ${args.index}`)
          const filePath = path.join(profilesDir, target.file)
          const prevFileText = fs.existsSync(filePath)
            ? fs.readFileSync(filePath, 'utf8')
            : null
          const prevUpdated = target.updated
          if (state.profiles.current === args.index) {
            await reloadCoreConfig({
              uidOverride: args.index,
              profileItemOverride: target,
              rawYamlOverride: yamlText,
              strictExistingSelections: true,
            })
          }
          try {
            fs.writeFileSync(filePath, yamlText, 'utf8')
            target.updated = Math.floor(Date.now() / 1000)
            persistRegistry()
            return { status: 'valid' }
          } catch (err) {
            try {
              if (prevFileText !== null) {
                fs.writeFileSync(filePath, prevFileText, 'utf8')
              }
              target.updated = prevUpdated
              if (state.profiles.current === args.index) {
                await reloadCoreConfig({ strictExistingSelections: true })
              }
            } catch (rollbackErr) {
              markRollbackFailure(err, rollbackErr, 'save_profile_file')
            }
            throw err
          }
        })
      }
      case 'patch_profiles_config': {
        return runConfigMutation(async () => {
          const nextUid = args.profiles?.current
          if (!nextUid || nextUid === state.profiles.current) {
            return { status: 'valid' }
          }
          const nextItem = state.profiles.items.find((i) => i.uid === nextUid)
          if (!nextItem) {
            throw new Error(`找不到订阅: ${nextUid}`)
          }
          const prevUid = state.profiles.current
          const prevItemSnapshot = structuredClone(
            state.profiles.items.find((i) => i.uid === prevUid) || null,
          )
          // R-P0-05 + R27-01a: Sync UID-scoped protection domain BEFORE reload so
          // switching from U (protected `Home`) to V (unprotected `Home`) clears
          // U's protection scope and NEVER seals V's `Home`!
          const prevProtectedGroupsForCut =
            modeAProtection.getProtectedGroupNames()
          if (prevProtectedGroupsForCut.length > 0) {
            const cutRes = await cutProtectedConnections({
              mihomoRequest: (m, p, b) => callMihomo(m, p, b),
              protectedGroups: prevProtectedGroupsForCut,
              switchToReject: true,
              rescanPasses: 1,
              rescanDelayMs: 25,
            })
            if (!cutRes.ok) {
              for (const g of prevProtectedGroupsForCut) {
                modeAProtection.markBlockUnconfirmed(g, {
                  uid: prevUid,
                  reason: 'profile_switch_cut_unconfirmed',
                  cutResult: cutRes,
                })
              }
              const err = new Error(
                `切换订阅前旧受保护连接阻断未确认：${cutRes.errors.join('; ') || '仍有受保护连接残留'}`,
              )
              err.code = 'PROTECTION_BLOCK_UNCONFIRMED'
              throw err
            }
          }
          modeAProtection.syncProtectedGroupsForProfile(nextItem, {
            reason: 'profile_switch_fail_closed',
          })
          try {
            await reloadCoreConfig({
              uidOverride: nextUid,
              profileItemOverride: nextItem,
              strictExistingSelections: true,
              rollbackProfileItem: prevItemSnapshot,
              preserveVerifiedProtection: true,
            })
          } catch (switchReloadErr) {
            modeAProtection.syncProtectedGroupsForProfile(prevItemSnapshot, {
              reason: 'profile_switch_rollback',
            })
            throw switchReloadErr
          }
          state.profiles.current = nextUid
          try {
            persistRegistry()
          } catch (err) {
            state.profiles.current = prevUid
            modeAProtection.syncProtectedGroupsForProfile(prevItemSnapshot, {
              reason: 'profile_switch_rollback',
            })
            try {
              await reloadCoreConfig({
                uidOverride: prevUid,
                profileItemOverride: prevItemSnapshot,
                strictExistingSelections: true,
                preserveVerifiedProtection: true,
              })
            } catch (rollbackErr) {
              markRollbackFailure(err, rollbackErr, 'patch_profiles_config')
            }
            throw err
          }
          return { status: 'valid' }
        })
      }
      case 'delete_profile': {
        return runConfigMutation(async () => {
          const target = state.profiles.items.find((i) => i.uid === args.index)
          if (!target) return null
          if (state.profiles.items.length <= 1) {
            throw new Error('不能删除最后一份订阅配置')
          }
          const prevItems = [...state.profiles.items]
          const prevCurrent = state.profiles.current
          const remaining = state.profiles.items.filter(
            (i) => i.uid !== args.index,
          )
          const wasCurrent = state.profiles.current === args.index
          const nextCurrent = wasCurrent
            ? remaining[0]?.uid || ''
            : state.profiles.current
          const prevItemSnapshot = structuredClone(target)
          if (wasCurrent && nextCurrent) {
            const nextItem = remaining.find((i) => i.uid === nextCurrent)
            modeAProtection.syncProtectedGroupsForProfile(nextItem, {
              reason: 'delete_profile_switch_fail_closed',
            })
            try {
              await reloadCoreConfig({
                uidOverride: nextCurrent,
                profileItemOverride: nextItem,
                strictExistingSelections: true,
                rollbackProfileItem: prevItemSnapshot,
                preserveVerifiedProtection: true,
              })
            } catch (delReloadErr) {
              modeAProtection.syncProtectedGroupsForProfile(prevItemSnapshot, {
                reason: 'delete_profile_rollback',
              })
              throw delReloadErr
            }
          }
          state.profiles.items = remaining
          state.profiles.current = nextCurrent
          try {
            persistRegistry()
          } catch (err) {
            state.profiles.items = prevItems
            state.profiles.current = prevCurrent
            if (wasCurrent && nextCurrent) {
              try {
                await reloadCoreConfig({
                  uidOverride: prevCurrent,
                  profileItemOverride: prevItemSnapshot,
                  strictExistingSelections: true,
                })
              } catch (rollbackErr) {
                markRollbackFailure(err, rollbackErr, 'delete_profile')
              }
            }
            throw err
          }
          if (target.file) {
            fs.rmSync(path.join(profilesDir, target.file), { force: true })
          }
          return null
        })
      }
      case 'enhance_profiles':
        return runConfigMutation(async () => {
          await reloadCoreConfig({ strictExistingSelections: true })
          return { status: 'valid' }
        })
      case 'get_runtime_yaml': {
        // R-P1-02: Redact proxy credentials & Mihomo controller secret in read-only runtime viewer
        const sanitized = sanitizeRuntimeConfigForClient(state.activeConfigObj)
        return sanitized
          ? yamlLib.dump(sanitized, { lineWidth: -1, noRefs: true })
          : ''
      }
      case 'get_sys_proxy':
      case 'get_system_proxy':
        return {
          enable: Boolean(state.vergeConfig.enable_system_proxy),
          server: `127.0.0.1:${mixedPort}`,
        }
      case 'get_auto_proxy':
        return { enable: false, url: '' }
      case 'get_traffic_data':
        return []
      case 'get_proxy_view': {
        const raw = await callMihomo('GET', '/proxies')
        const currentItem = state.profiles.items.find(
          (i) => i.uid === state.profiles.current,
        )
        return transformProxiesToView(raw, state.activeConfigObj, currentItem)
      }
      case 'switch_proxy_node': {
        const groupName = args.groupName
        const proxyName = args.proxyName
        const unfix = Boolean(args.unfix)
        // R-P0-04: Capture intent UID at enqueue time so an in-flight profile
        // switch cannot cause a stale UI selection to overwrite the new profile.
        const expectedUid =
          typeof args.profileUid === 'string' && args.profileUid
            ? args.profileUid
            : state.profiles.current

        const preCheckItem = state.profiles.items.find(
          (i) => i.uid === expectedUid,
        )
        if (!preCheckItem) {
          throw new Error('No active profile')
        }
        const savedChainPre = preCheckItem.proxy_chains?.[groupName]
        if (savedChainPre && proxyName === savedChainPre.name && !unfix) {
          return handleIpc('set_proxy_chain', {
            profileUid: expectedUid,
            groupNames: [groupName],
            action: { connect: savedChainPre.nodes },
          }).then(() => null)
        }

        return runConfigMutation(async () => {
          if (expectedUid && state.profiles.current !== expectedUid) {
            throw new Error('The active profile changed')
          }
          const currentItem = state.profiles.items.find(
            (i) => i.uid === state.profiles.current,
          )
          if (!currentItem) {
            throw new Error('No active profile')
          }
          const activeChains = getActiveSelectedChains(currentItem)
          const wasChainActive = activeChains.has(groupName)

          if (wasChainActive) {
            const candidateItem = structuredClone(currentItem)
            const prevSnapshot = structuredClone(currentItem)
            setSelectedInProfile(candidateItem, groupName, unfix ? null : proxyName)
            await reloadCoreConfig({
              uidOverride: currentItem.uid,
              profileItemOverride: candidateItem,
              strictSelections: !unfix,
              verifyGroups: new Set([groupName]),
              rollbackProfileItem: prevSnapshot,
            })
            if (unfix) {
              try {
                await callMihomo(
                  'DELETE',
                  `/proxies/${encodeURIComponent(groupName)}`,
                )
              } catch (err) {
                try {
                  await reloadCoreConfig({
                    uidOverride: currentItem.uid,
                    profileItemOverride: prevSnapshot,
                    strictExistingSelections: true,
                  })
                } catch (rollbackErr) {
                  markRollbackFailure(
                    err,
                    rollbackErr,
                    `switch_proxy_node(unfix-chain:${groupName})`,
                  )
                }
                throw err
              }
            }
            const prevSelected = currentItem.selected
            currentItem.selected = candidateItem.selected
            try {
              persistRegistry()
            } catch (err) {
              currentItem.selected = prevSelected
              try {
                await reloadCoreConfig({
                  uidOverride: currentItem.uid,
                  profileItemOverride: prevSnapshot,
                  strictExistingSelections: true,
                })
              } catch (rollbackErr) {
                markRollbackFailure(
                  err,
                  rollbackErr,
                  `switch_proxy_node(leave-chain:${groupName})`,
                )
              }
              throw err
            }
            // R-P1-05: Automatically clean up any retired favorite left behind
            await profilePublisher
              ?.cleanupRetiredUnlocked(currentItem.uid)
              .catch(() => {})
            return null
          }

          if (unfix) {
            const prevSelected = structuredClone(currentItem.selected || [])
            // R-P0-05: Require reliable pre-switch group baseline before issuing DELETE (0 writes on failure).
            const baseline = await requirePreSwitchBaseline(groupName)
            try {
              await callMihomo(
                'DELETE',
                `/proxies/${encodeURIComponent(groupName)}`,
              )
              const live = await callMihomo('GET', '/proxies')
              const after = snapshotLiveGroupState(live, groupName)
              if (!after || after.type !== baseline.type || after.hasFixed) {
                throw new Error(
                  `Mihomo did not verify unfixed state for group "${groupName}" (present=${Boolean(after)}, type=${after?.type || '<none>'}, fixed=${after?.fixed || '<none>'})`,
                )
              }
              setSelectedInProfile(currentItem, groupName, null)
              persistRegistry()
            } catch (err) {
              currentItem.selected = prevSelected
              try {
                await compensateGroupSelection(groupName, baseline)
              } catch (compErr) {
                markRollbackFailure(
                  err,
                  compErr,
                  `switch_proxy_node(unfix:${groupName})`,
                )
              }
              throw err
            }
            await profilePublisher
              ?.cleanupRetiredUnlocked(currentItem.uid)
              .catch(() => {})
            return null
          }

          const prevSelected = structuredClone(currentItem.selected || [])
          // R-P0-05: Require reliable pre-switch group baseline before issuing PUT (0 writes on failure).
          const baseline = await requirePreSwitchBaseline(groupName)

          try {
            await callMihomo(
              'PUT',
              `/proxies/${encodeURIComponent(groupName)}`,
              { name: proxyName },
            )
            const live = await callMihomo('GET', '/proxies')
            const after = snapshotLiveGroupState(live, groupName)
            const verified = Boolean(
              after &&
                after.type === baseline.type &&
                (isAutoSelectGroupType(after.type)
                  ? after.hasFixed && after.fixed === proxyName
                  : after.now === proxyName),
            )
            if (!verified) {
              const actualDesc = !after
                ? '<missing>'
                : isAutoSelectGroupType(after.type)
                  ? after.hasFixed
                    ? `${after.type}:fixed=${after.fixed}`
                    : `${after.type}:auto(unfixed)`
                  : `${after.type}:${after.now || '<none>'}`
              throw new Error(
                `Mihomo rejected selection for group "${groupName}": expected "${baseline.type}:${proxyName}", actual "${actualDesc}"`,
              )
            }
            setSelectedInProfile(currentItem, groupName, proxyName)
            persistRegistry()
          } catch (err) {
            // R-P0-05: PUT is inside try; restore exact pre-switch mode+node
            // (URLTest auto -> DELETE /proxies/:group; URLTest fixed -> PUT prevFixed;
            // Selector -> PUT prevNow) and verify readback.
            currentItem.selected = prevSelected
            try {
              await compensateGroupSelection(groupName, baseline)
            } catch (compErr) {
              markRollbackFailure(
                err,
                compErr,
                `switch_proxy_node(${groupName})`,
              )
            }
            throw err
          }
          // R-P1-05: Automatically clean up any retired single-hop favorite left behind
          await profilePublisher
            ?.cleanupRetiredUnlocked(currentItem.uid)
            .catch(() => {})
          return null
        })
      }
      case 'set_proxy_chain': {
        const protectRequested = Boolean(args?.protect)
        const pendingProtectedVerifications = []
        const deletedGroups = await runConfigMutation(async () => {
          const currentItem = state.profiles.items.find(
            (i) => i.uid === state.profiles.current,
          )
          if (!currentItem) {
            throw new Error('No active profile')
          }
          if (
            typeof args.profileUid === 'string' &&
            args.profileUid &&
            args.profileUid !== currentItem.uid
          ) {
            throw new Error('The active profile changed')
          }
          const groupNames =
            Array.isArray(args.groupNames) && args.groupNames.length > 0
              ? args.groupNames.filter((g) => typeof g === 'string' && g)
              : ['Proxies']
          const action = args.action
          const prevSnapshot = structuredClone(currentItem)
          const candidateItem = structuredClone(currentItem)
          const chains = (candidateItem.proxy_chains ||= {})
          const declaredProtectedSet = new Set(
            Array.isArray(candidateItem.protected_groups)
              ? candidateItem.protected_groups.filter(
                  (g) => typeof g === 'string' && g.trim(),
                )
              : [],
          )
          const rawBefore = await callMihomo('GET', '/proxies')
          const liveProxies = rawBefore?.proxies || {}
          const activeBefore = getActiveSelectedChains(candidateItem)

          // R27-01a: Build selectable candidate catalog from UNSEALED base+overlay
          // profile so selecting front/exit nodes works even while the live
          // protected business group is sealed to `['REJECT']`!
          const catalog = getSelectableCandidateCatalog(candidateItem)
          const baseNodeNames = new Set([
            ...catalog.proxyNames,
            ...(state.activeConfigObj?.proxies || [])
              .map((p) => p?.name)
              .filter((n) => typeof n === 'string' && !isChainNodeName(n)),
          ])

          const deleted = []
          const touchedGroups = new Set()
          let needsReload = false

          for (const groupName of groupNames) {
            const liveGroup = liveProxies[groupName]
            const currentNow =
              liveGroup?.type === 'URLTest'
                ? liveGroup.fixed || null
                : liveGroup?.now || null
            const saved = chains[groupName]
            const isActive =
              activeBefore.has(groupName) ||
              (saved && liveGroup?.now === saved.name)
            const previous = isActive ? saved?.previous || null : currentNow
            const isProtectedTarget =
              protectRequested ||
              declaredProtectedSet.has(groupName) ||
              Boolean(modeAProtection.getGroupState(groupName))

            if (
              action &&
              typeof action === 'object' &&
              Array.isArray(action.connect)
            ) {
              const nodes = action.connect
              if (nodes.length < 2) {
                throw new Error('A chain needs at least two nodes')
              }
              if (
                !liveGroup ||
                !['Selector', 'URLTest'].includes(liveGroup.type)
              ) {
                throw new Error(`Proxy group is not selectable: ${groupName}`)
              }
              if (isProtectedTarget) {
                const elig = modeAProtection.ensureEligibleProfile(candidateItem)
                if (!elig.ok) {
                  const err = new Error(
                    '空白默认配置 (default-direct) 不可进入受保护模式，请先导入有效订阅并配置双跳链。',
                  )
                  err.code = 'PROTECTED_PROFILE_INELIGIBLE'
                  throw err
                }
              }
              // For protected groups (currently sealed to ['REJECT']), validate
              // against the unsealed candidate catalog; for ordinary groups,
              // keep live group member validation as before.
              const groupMembers = isProtectedTarget
                ? new Set([
                    ...(liveGroup.all || []),
                    ...(catalog.groupMembersByName.get(groupName) || []),
                  ])
                : new Set(liveGroup.all || [])
              const seen = new Set()
              for (const node of nodes) {
                if (
                  typeof node !== 'string' ||
                  !node ||
                  isChainNodeName(node) ||
                  seen.has(node) ||
                  !groupMembers.has(node) ||
                  !baseNodeNames.has(node)
                ) {
                  throw new Error(`Proxy unavailable: ${node}`)
                }
                seen.add(node)
              }
              const routeName = formatChainName(groupName, nodes)
              chains[groupName] = {
                name: routeName,
                nodes: [...nodes],
                previous,
              }
              setSelectedInProfile(candidateItem, groupName, routeName)
              if (isProtectedTarget) {
                declaredProtectedSet.add(groupName)
                candidateItem.protected_groups = [...declaredProtectedSet]
                pendingProtectedVerifications.push({
                  groupName,
                  chainName: routeName,
                  nodes: [...nodes],
                })
              } else {
                touchedGroups.add(groupName)
                needsReload = true
              }
              continue
            }

            if (
              action === 'disconnect' ||
              action === 'delete' ||
              action === 'clearUnused'
            ) {
              if (!saved && !declaredProtectedSet.has(groupName)) continue
              if (action === 'clearUnused' && isActive) continue
              if (action !== 'disconnect') {
                delete chains[groupName]
                deleted.push(groupName)
              }
              if (action === 'disconnect' || action === 'delete') {
                if (declaredProtectedSet.delete(groupName)) {
                  candidateItem.protected_groups = [...declaredProtectedSet]
                  modeAProtection.removeProtectedGroup(groupName)
                  needsReload = true
                }
              }
              if (!isActive && !needsReload) continue
              const groupMembers = new Set([
                ...(liveGroup?.all || []),
                ...(catalog.groupMembersByName.get(groupName) || []),
              ])
              const validPrev =
                previous &&
                !isChainNodeName(previous) &&
                previous !== 'REJECT' &&
                groupMembers.has(previous)
                  ? previous
                  : null
              setSelectedInProfile(candidateItem, groupName, validPrev)
              touchedGroups.add(groupName)
              needsReload = true
              continue
            }

            throw new Error(
              `Unsupported proxy chain action: ${JSON.stringify(action)}`,
            )
          }

          if (needsReload) {
            await reloadCoreConfig({
              uidOverride: currentItem.uid,
              profileItemOverride: candidateItem,
              strictSelections: true,
              verifyGroups: touchedGroups,
              rollbackProfileItem: prevSnapshot,
            })
          }
          const prevChains = currentItem.proxy_chains
          const prevSelected = currentItem.selected
          const prevProtected = currentItem.protected_groups
          currentItem.proxy_chains = candidateItem.proxy_chains
          currentItem.selected = candidateItem.selected
          if (candidateItem.protected_groups !== undefined) {
            currentItem.protected_groups = candidateItem.protected_groups
          }
          try {
            persistRegistry()
          } catch (err) {
            currentItem.proxy_chains = prevChains
            currentItem.selected = prevSelected
            currentItem.protected_groups = prevProtected
            if (needsReload) {
              try {
                await reloadCoreConfig({
                  uidOverride: currentItem.uid,
                  profileItemOverride: prevSnapshot,
                  strictExistingSelections: true,
                })
              } catch (rollbackErr) {
                markRollbackFailure(err, rollbackErr, 'set_proxy_chain')
              }
            }
            throw err
          }
          // R-P1-05: Automatically clean up any retired favorite no longer referenced
          if (needsReload) {
            await profilePublisher
              ?.cleanupRetiredUnlocked(currentItem.uid)
              .catch(() => {})
          }
          return deleted
        })

        // R27-01a/b: For protected residential groups, run the full fail-closed
        // cut -> seal ['REJECT'] -> production verify -> atomic open & readback flow!
        for (const item of pendingProtectedVerifications) {
          const openOutcome = await verifyAndOpenProtectedGroup({
            groupName: item.groupName,
            chainName: item.chainName,
            nodes: item.nodes,
          })
          if (!openOutcome.opened) {
            const err = new Error(
              openOutcome.blockConfirmed === false
                ? `受保护组 "${item.groupName}" 阻断未确认，已禁止开放（${openOutcome.reason}）`
                : `受保护组 "${item.groupName}" 未通过核验，保持 REJECT 封闭（${openOutcome.reason}）`,
            )
            err.code =
              openOutcome.blockConfirmed === false
                ? 'PROTECTION_BLOCK_UNCONFIRMED'
                : 'PROTECTION_VERIFICATION_FAILED'
            err.openOutcome = openOutcome
            throw err
          }
        }
        return deletedGroups
      }
      case 'set_protected_groups': {
        return runConfigMutation(async () => {
          const currentItem = state.profiles.items.find(
            (i) => i.uid === state.profiles.current,
          )
          if (!currentItem) throw new Error('No active profile')
          const elig = modeAProtection.ensureEligibleProfile(currentItem)
          const groups = Array.isArray(args?.groups)
            ? [
                ...new Set(
                  args.groups
                    .filter((g) => typeof g === 'string' && g.trim())
                    .map((g) => g.trim()),
                ),
              ]
            : []
          if (groups.length > 0 && !elig.ok) {
            const err = new Error(
              '空白默认配置 (default-direct) 不可进入受保护模式，请先导入有效订阅并配置双跳链。',
            )
            err.code = 'PROTECTED_PROFILE_INELIGIBLE'
            throw err
          }
          const prevProtected = currentItem.protected_groups
          currentItem.protected_groups = groups
          modeAProtection.syncProtectedGroupsForProfile(currentItem, {
            reason: 'set_protected_groups_fail_closed',
          })
          if (groups.length > 0) {
            const cutRes = await cutProtectedConnections({
              mihomoRequest: (m, p, b) => callMihomo(m, p, b),
              protectedGroups: groups,
              switchToReject: true,
              rescanPasses: 2,
              rescanDelayMs: 25,
            })
            if (!cutRes.ok) {
              for (const g of groups) {
                modeAProtection.markBlockUnconfirmed(g, {
                  uid: currentItem.uid,
                  reason: 'set_protected_groups_cut_unconfirmed',
                  cutResult: cutRes,
                })
              }
              currentItem.protected_groups = prevProtected
              const err = new Error(
                `设置受保护组时阻断未确认：${cutRes.errors.join('; ')}`,
              )
              err.code = 'PROTECTION_BLOCK_UNCONFIRMED'
              throw err
            }
          }
          await reloadCoreConfig({
            uidOverride: currentItem.uid,
            profileItemOverride: currentItem,
            preserveVerifiedProtection: true,
          })
          persistRegistry()
          return getProtectionStatusSnapshot()
        })
      }
      case 'retry_reverse_conflict_yield':
        return runtimeMutex.retryReverseConflictYield('ipc_retry_yield')
      case 'plugin:mihomo|delay_proxy_by_name': {
        const rawUrl =
          (typeof args.testUrl === 'string' && args.testUrl) ||
          (typeof args.url === 'string' && args.url) ||
          ''
        const testUrl = rawUrl || 'https://www.google.co.jp'
        const timeout = Math.min(Number(args.timeout || 12000), 15000)
        return mihomoRequest(
          apiPort,
          secret,
          'GET',
          `/proxies/${encodeURIComponent(args.proxyName)}/delay?url=${encodeURIComponent(testUrl)}&timeout=${timeout}`,
        )
      }
      case 'measure_line_exits':
        return runRealDualHopProbe(args.nodes)
      case 'plugin:mihomo|get_rules':
        return mihomoRequest(apiPort, secret, 'GET', '/rules')
      case 'plugin:mihomo|get_connections':
        return mihomoRequest(apiPort, secret, 'GET', '/connections')
      case 'plugin:mihomo|close_all_connections':
        return mihomoRequest(apiPort, secret, 'DELETE', '/connections')
      case 'plugin:mihomo|close_connection':
        return mihomoRequest(
          apiPort,
          secret,
          'DELETE',
          `/connections/${encodeURIComponent(args.id)}`,
        )
      case 'get_protection_status':
        return getProtectionStatusSnapshot()
      case 'check_runtime_conflict':
        return runtimeMutex.evaluateNow({
          reason:
            typeof args?.reason === 'string' && args.reason
              ? args.reason
              : 'ipc_check',
        })
      case 'trip_protected_fail_closed':
        return tripProtectedFailClosed({
          groups: Array.isArray(args?.groups) ? args.groups : undefined,
          chainNames: Array.isArray(args?.chainNames) ? args.chainNames : [],
          reason:
            typeof args?.reason === 'string' && args.reason
              ? args.reason
              : 'ipc_trip',
          reloadSealed: args?.reloadSealed !== false,
        })
      case 'plugin:mihomo|get_base_config':
        return mihomoRequest(apiPort, secret, 'GET', '/configs')
      case 'get_runtime_config': {
        const roleSets = resolveRoleSetsForProfile()
        return sanitizeRuntimeConfigForClient(state.activeConfigObj, roleSets)
      }
      case 'get_clash_mode': {
        const cfg = await mihomoRequest(apiPort, secret, 'GET', '/configs')
        return cfg?.mode || state.mode
      }
      case 'patch_clash_mode': {
        return runConfigMutation(async () => {
          const mode = typeof args?.payload === 'string' ? args.payload : 'rule'
          const prevMode = state.mode
          await mihomoRequest(apiPort, secret, 'PATCH', '/configs', { mode })
          state.mode = mode
          try {
            persistVerge()
          } catch (err) {
            state.mode = prevMode
            try {
              await mihomoRequest(apiPort, secret, 'PATCH', '/configs', {
                mode: prevMode,
              })
            } catch (rollbackErr) {
              markRollbackFailure(err, rollbackErr, 'patch_clash_mode')
            }
            throw err
          }
          return null
        })
      }
      case 'get_clash_info':
        return {
          mixed_port: mixedPort,
          socks_port: 0,
          port: 0,
          server: `127.0.0.1:${apiPort}`,
          secret: null,
        }
      case 'get_system_info':
        return {
          os: 'Windows',
          arch: process.arch,
          kernel: versionInfo?.version || 'mihomo',
        }
      case 'get_network_interfaces_info':
        return []
      case 'get_app_uptime':
        return Date.now() - state.startedAt
      case 'get_clash_logs':
        return [...state.coreLogs]
      case 'get_runtime_logs':
        return {}
      case 'plugin:window|is_visible':
      case 'plugin:window|is_decorated':
        return true
      case 'plugin:window|is_maximized':
        return false
      case 'plugin:window|theme':
        return state.vergeConfig.theme_mode
      case 'plugin:window|scale_factor':
        return 1
      case 'plugin:app|version':
        return '2.6.1-standalone'
      case 'plugin:mihomo|get_version':
      case 'get_clash_version':
        return versionInfo || { version: 'mihomo' }
      case 'is_admin':
      case 'get_auto_launch_status':
      case 'get_service_repair_notice':
        return false
      case 'get_service_fallback_notice':
      case 'get_service_owner_notice':
      case 'notify_ui_ready':
      case 'plugin:window|set_title':
      case 'plugin:window|show':
      case 'plugin:window|set_focus':
      case 'plugin:event|emit':
        return null
      case 'plugin:window|is_focused':
        return true
      default: {
        const err = new Error(`Unsupported command in standalone client: ${cmd}`)
        err.statusCode = 501
        throw err
      }
    }
  }

  profilePublisher = createProfilePublisher({
    engineDir,
    composerLib,
    getCurrentUid: () => state.profiles.current || state.profiles.items[0]?.uid,
    readBaseProfileYaml: (uid) => readProfileYamlByUid(uid),
    // R-P0-05 + R-P1-05: Protect active multi-hop chain hops, single-hop selected
    // exits, AND live Mihomo now/fixed exits so unfavoriting/publishing never
    // silently switches the user's active exit.
    getProtectedActiveNodeNames: async (uid) => {
      const names = new Set()
      const item = state.profiles.items.find((i) => i.uid === uid)
      for (const chain of getActiveSelectedChains(item).values()) {
        if (Array.isArray(chain?.nodes)) {
          for (const n of chain.nodes) if (n) names.add(n)
        }
      }
      if (Array.isArray(item?.selected)) {
        for (const sel of item.selected) {
          if (typeof sel?.now === 'string' && sel.now && !isChainNodeName(sel.now)) {
            names.add(sel.now)
          }
        }
      }
      if (uid === state.profiles.current) {
        const live = await mihomoRequest(apiPort, secret, 'GET', '/proxies').catch(
          () => null,
        )
        for (const group of Object.values(live?.proxies || {})) {
          if (typeof group?.now === 'string' && group.now && !isChainNodeName(group.now)) {
            names.add(group.now)
          }
          if (typeof group?.fixed === 'string' && group.fixed && !isChainNodeName(group.fixed)) {
            names.add(group.fixed)
          }
        }
      }
      return [...names]
    },
    getExcludedFavoriteKeys: () =>
      readExcludedFavoriteKeysForEngine(engineDir, qualityLib),
    getExcludedIdentities: () =>
      readExcludedIdentitiesForEngine(engineDir, qualityLib),
    resolveRefIdentity: (ref, node) => {
      let labels = {}
      try {
        const labelsPath = path.join(engineDir, 'stable-labels.json')
        if (fs.existsSync(labelsPath)) {
          labels = JSON.parse(fs.readFileSync(labelsPath, 'utf8'))
        }
      } catch {}
      return resolveNodeIdentity(
        node || { name: ref?.name || '' },
        labels,
        qualityLib,
      ).identity
    },
    reloadCoreConfig: (opts) => reloadCoreConfig(opts),
    runSerialized: runConfigMutation,
    writeLog: writeLauncherLog,
  })
  // Apply any persisted engine overlay exits on startup without modifying base YAML
  if (
    profilePublisher.getRefsForProfile(
      state.profiles.current || state.profiles.items[0]?.uid,
    ).length > 0
  ) {
    await runConfigMutation(() =>
      reloadCoreConfig({ strictExistingSelections: true }),
    ).catch((err) => {
      writeLauncherLog(
        'WARN',
        `Startup overlay restore failed (continuing with base profile): ${err?.message || err}`,
      )
    })
  }

  const lineEngine = createLineEngine({
    mihomoBin: opts.mihomo,
    coreHome,
    engineDir,
    predecessorStateDir: opts.archiveDir,
    composerLib,
    qualityLib,
    getActiveConfig: () => state.activeConfigObj,
    getCurrentUid: () => state.profiles.current || state.profiles.items[0]?.uid,
    getRoleContext: (cfg) => resolveRoleSetsForProfile(undefined, cfg),
    capturePublishBaseline: () => profilePublisher.captureBaseline(),
    verifyPublishBaseline: (baseline) =>
      profilePublisher.verifyBaseline(baseline),
    getReferencedCandidateFiles: () =>
      profilePublisher.getReferencedCandidateFiles(),
    getPublishStatus: () => profilePublisher.getPublishStatus(),
    onPublishExits: async ({
      baseline,
      refs,
      publishMode,
      excludedFavoriteKeys,
      signal,
      onBeforeCommit,
      onEnterCommit,
    }) =>
      profilePublisher.publishOverlay({
        baseline,
        refs,
        publishMode,
        excludedFavoriteKeys,
        signal,
        onBeforeCommit,
        onEnterCommit,
      }),
    onAddFavoriteAtomic: async ({ refKey, node, ref, targetUid }) =>
      profilePublisher.addFavoriteAtomic({ refKey, node, ref, targetUid }),
    onEnsureExitInProfile: async ({ ref, targetUid }) =>
      profilePublisher.ensureFavoriteInOverlay({ ref, targetUid }),
    onRetireFavorite: async ({ refKey, targetUid }) =>
      profilePublisher.retireFavoriteFromOverlay({ refKey, targetUid }),
    writeLog: writeLauncherLog,
  })

  const sessionAuth = createSessionAuth(uiPort)
  const resolveArchiveSourceDir = () =>
    fs.existsSync(path.join(engineDir, 'stable-labels.json'))
      ? engineDir
      : opts.archiveDir
  writeLauncherLog('INFO', 'Mounted authenticated line archive endpoint.')
  const clientScript = buildDesktopClientScript(
    sessionAuth.getCsrfToken(),
    sessionAuth.sessionHeaderName,
  )
  let activeWindows = 0
  let windowEverOpened = false
  let closeTimer = null
  let closed = false

  async function shutdown() {
    if (closed) return
    closed = true
    sessionAuth.revoke()
    runtimeMutex.dispose()
    lineEngine.dispose()
    if (closeTimer) clearTimeout(closeTimer)
    if (weTouchedSysProxy && !opts.noSysProxy) {
      const restoreRes = sysproxyApi.restoreSystemProxy(
        initialSysProxySnapshot,
        {
          expectedServer: ownedSysProxyServer,
          logger: writeLauncherLog,
        },
      )
      if (!restoreRes.ok) {
        const msg = `退出时恢复系统代理失败，请检查 Windows 代理设置：${restoreRes.error || 'unknown error'}`
        console.error(msg)
        writeLauncherLog('ERROR', msg)
      }
      weTouchedSysProxy = false
    }
    try {
      trafficStreamReq?.destroy()
    } catch {}
    // C3 · P2-01/02: Invalidate probe generation, block new probes, signal all
    // active probe children, and wait boundedly for close + temp-dir cleanup
    // before shutdown() returns (so window close / Ctrl+C never truncates cleanup).
    await probeManager.shutdown()
    try {
      server.close()
    } catch {}
    if (core.exitCode === null) {
      core.kill()
      await once(core, 'close').catch(() => {})
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || '/', `http://127.0.0.1:${uiPort}`)

      // Enforce strict Host header on every request to defeat DNS rebinding.
      if (!sessionAuth.isValidHost(req)) {
        res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' })
        res.end('Forbidden Host')
        return
      }

      // Single-use session bootstrap endpoint (redirects immediately to '/' with HttpOnly cookie)
      if (urlObj.pathname.startsWith('/__bootstrap/') && req.method === 'GET') {
        const candidateNonce = urlObj.pathname.slice('/__bootstrap/'.length)
        sessionAuth.redeemBootstrap(req, res, candidateNonce)
        return
      }

      if (urlObj.pathname === '/__window_alive') {
        sessionAuth.assertAuthorized(req, { requireCsrf: false })
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        })
        res.write(': connected\n\n')
        activeWindows++
        windowEverOpened = true
        if (closeTimer) {
          clearTimeout(closeTimer)
          closeTimer = null
        }
        const hb = setInterval(() => {
          try {
            res.write(': ping\n\n')
          } catch {}
        }, 15000)
        req.on('close', () => {
          clearInterval(hb)
          activeWindows = Math.max(0, activeWindows - 1)
          if (activeWindows === 0 && windowEverOpened && !opts.noWindow) {
            closeTimer = setTimeout(async () => {
              if (activeWindows === 0) {
                console.log('窗口已关闭，正在恢复系统代理并停止 Mihomo 内核...')
                await shutdown()
                process.exit(0)
              }
            }, 2500)
          }
        })
        return
      }
      if (urlObj.pathname === '/__health' && req.method === 'GET') {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(
          JSON.stringify({
            ok: true,
            mihomoVersion: versionInfo?.version,
            mixedPort,
            apiPort,
            profileCount: state.profiles.items.length,
            currentProfile: state.profiles.current,
          }),
        )
        return
      }
      if (urlObj.pathname === '/__desktop_bridge.js' && req.method === 'GET') {
        sessionAuth.assertAuthorized(req, { requireCsrf: false })
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
        })
        res.end(clientScript)
        return
      }
      if (urlObj.pathname === '/__engine/status' && req.method === 'GET') {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(lineEngine.getStatus()))
        return
      }
      if (
        urlObj.pathname === '/__engine/patrol/start' &&
        req.method === 'POST'
      ) {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        const status = await lineEngine.startPatrol()
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(status))
        return
      }
      if (
        urlObj.pathname === '/__engine/patrol/stop' &&
        req.method === 'POST'
      ) {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        const status = lineEngine.stopPatrol()
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(status))
        return
      }
      if (
        urlObj.pathname === '/__engine/screen/start' &&
        req.method === 'POST'
      ) {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        const body = await readJsonBody(req, DEFAULT_MAX_BODY_BYTES)
        const status = await lineEngine.startScreen(body)
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(status))
        return
      }
      if (
        urlObj.pathname === '/__engine/screen/stop' &&
        req.method === 'POST'
      ) {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        const status = lineEngine.stopScreen()
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(status))
        return
      }
      if (urlObj.pathname === '/__engine/conditions' && req.method === 'POST') {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        const body = await readJsonBody(req, DEFAULT_MAX_BODY_BYTES)
        const status = lineEngine.updateConditions(body)
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(status))
        return
      }
      if (urlObj.pathname === '/__engine/favorite' && req.method === 'POST') {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        const body = await readJsonBody(req, DEFAULT_MAX_BODY_BYTES)
        const result = await lineEngine.toggleFavorite(body)
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(result))
        return
      }
      if (urlObj.pathname === '/__engine/primary' && req.method === 'POST') {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        const body = await readJsonBody(req, DEFAULT_MAX_BODY_BYTES)
        const result = lineEngine.togglePrimary(body)
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(result))
        return
      }
      if (
        urlObj.pathname === '/__engine/profile-providers' &&
        req.method === 'GET'
      ) {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        const uid = String(urlObj.searchParams.get('uid') || '').trim()
        if (!uid) {
          res.writeHead(400, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ error: 'Missing profile uid' }))
          return
        }
        try {
          const profileItem = state.profiles.items.find((i) => i.uid === uid)
          const rawYaml = readProfileYamlByUid(uid)
          const parsed = composerLib.parseProfileYaml(rawYaml)
          const { providerNodes } = loadTrustedFileProviders({
            parsedProfile: parsed,
            trustedRootDir: coreHome,
            composerLib,
          })
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end(
            JSON.stringify({
              providerNodes,
              composedMeta: profileItem?.composedMeta || null,
            }),
          )
        } catch (err) {
          res.writeHead(422, { 'Content-Type': 'application/json' })
          res.end(
            JSON.stringify({
              providerNodes: {},
              error: err?.message || 'Failed to load profile providers',
              code: err?.code || 'PROVIDER_LOAD_FAILED',
            }),
          )
        }
        return
      }
      if (
        urlObj.pathname === '/__engine/save-composed-profile' &&
        req.method === 'POST'
      ) {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        const body = await readJsonBody(req, LARGE_BODY_MAX_BYTES)
        const created = await createLocalProfileAtomic({
          item: body.item || {},
          fileData: body.fileData,
          composedMeta: body.composedMeta,
        })
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ ok: true, uid: created.uid }))
        return
      }
      if (urlObj.pathname === '/__archive_stamp' && req.method === 'GET') {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        const dir = resolveArchiveSourceDir()
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(
          JSON.stringify({
            stamp: dir ? readArchiveStamp(dir) : '',
          }),
        )
        return
      }
      if (urlObj.pathname === '/__archive_snapshot' && req.method === 'GET') {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        const dir = resolveArchiveSourceDir()
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(
          JSON.stringify({
            files: dir ? readArchiveSnapshot(dir) : {},
          }),
        )
        return
      }
      if (urlObj.pathname === '/__ipc' && req.method === 'POST') {
        sessionAuth.assertAuthorized(req, { requireCsrf: true })
        const body = await readJsonBody(req, LARGE_BODY_MAX_BYTES)
        if (typeof body.cmd !== 'string' || !body.cmd) {
          const bad = new Error('Missing IPC cmd')
          bad.statusCode = 400
          throw bad
        }
        const result = await handleIpc(body.cmd, body.args ?? {})
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ result }))
        return
      }
      if (urlObj.pathname.startsWith('/__')) {
        res.writeHead(404, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unknown control endpoint' }))
        return
      }

      let relPath = decodeURIComponent(urlObj.pathname)
      if (relPath === '/' || !path.extname(relPath)) relPath = '/index.html'
      const distRoot = path.resolve(opts.distDir)
      const filePath = path.resolve(distRoot, '.' + relPath)
      const relativeToDist = path.relative(distRoot, filePath)
      if (
        relativeToDist.startsWith('..') ||
        path.isAbsolute(relativeToDist)
      ) {
        res.writeHead(403)
        res.end('Forbidden')
        return
      }
      if (!fs.existsSync(filePath)) {
        res.writeHead(404)
        res.end('Not found')
        return
      }
      const ext = path.extname(filePath).toLowerCase()
      if (relPath === '/index.html') {
        if (!sessionAuth.hasValidSessionCookie(req)) {
          res.writeHead(401, { 'Content-Type': 'text/plain; charset=utf-8' })
          res.end('Unauthorized: launch Proxy Manager from its desktop launcher.')
          return
        }
        let html = fs.readFileSync(filePath, 'utf8')
        html = html.replace(
          '<head>',
          '<head><script src="/__desktop_bridge.js"></script>',
        )
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        })
        res.end(html)
        return
      }
      res.writeHead(200, {
        'Content-Type': MIME[ext] || 'application/octet-stream',
      })
      fs.createReadStream(filePath).pipe(res)
    } catch (err) {
      const status = Number(err?.statusCode) || 500
      res.writeHead(status, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: err?.message || String(err) }))
    }
  })

  // R-P1-08: Guard post-startup listen & desktop window launch with full shutdown()
  // so `--auto-sysproxy` and Mihomo are always cleaned up if startup fails late.
  const uiUrl = `http://127.0.0.1:${uiPort}`
  const bootstrapUrl = `${uiUrl}${sessionAuth.bootstrapPath}`
  try {
    server.listen(uiPort, '127.0.0.1')
    await once(server, 'listening')

    // R27-01: Run initial runtime mutual exclusion check and start periodic watcher
    runtimeMutex.evaluateNow({ markActive: true, reason: 'startup' })
    runtimeMutex.startWatcher()

    // R-P1-08 + R27-01: Take over Windows system proxy ONLY inside the shutdown()-guarded
    // startup block after server.listen succeeds AND after mutual exclusion passes!
    if (opts.autoEnableSysProxy && !opts.noSysProxy) {
      applySysProxyToggle(true)
    }

    if (!opts.noWindow) {
      const hostExe = findDesktopAppHost()
      if (!hostExe) {
        throw new Error('未找到 Microsoft Edge 或 Chrome，无法呼出独立应用窗口。')
      }
      const windowProfileDir = path.join(stateDir, 'window-profile')
      fs.mkdirSync(windowProfileDir, { recursive: true })
      appWindowProc = spawn(
        hostExe,
        [
          `--app=${bootstrapUrl}`,
          `--user-data-dir=${windowProfileDir}`,
          '--window-size=1280,760',
          '--no-first-run',
          '--no-default-browser-check',
          '--disable-features=msEdgeSidebarV2',
        ],
        { detached: false, stdio: 'ignore', windowsHide: false },
      )
      appWindowProc.on('exit', async (code) => {
        writeLauncherLog(
          'INFO',
          `Desktop host process exited (code=${code}, windowEverOpened=${windowEverOpened}, activeWindows=${activeWindows})`,
        )
        if (!closed && windowEverOpened && activeWindows === 0) {
          await sleep(1000)
          if (!closed && activeWindows === 0) {
            console.log('桌面窗口已退出，正在清理系统代理与 Mihomo 内核...')
            await shutdown()
            process.exit(0)
          }
        } else if (!closed && !windowEverOpened && code !== 0 && code !== null) {
          await sleep(3000)
          if (!closed && !windowEverOpened && activeWindows === 0) {
            writeLauncherLog(
              'ERROR',
              `Desktop host exited abnormally before opening window (code=${code}); cleaning up runtime.`,
            )
            await shutdown()
            process.exit(code || 1)
          }
        }
      })
    }
  } catch (err) {
    await shutdown().catch(() => {})
    throw err
  }

  return {
    url: uiUrl,
    bootstrapUrl: opts.noWindow ? bootstrapUrl : undefined,
    profilePublisher: opts.noWindow ? profilePublisher : undefined,
    modeAProtection: opts.noWindow ? modeAProtection : undefined,
    runtimeMutex: opts.noWindow ? runtimeMutex : undefined,
    tripProtectedFailClosed: opts.noWindow ? tripProtectedFailClosed : undefined,
    verifyAndOpenProtectedGroup: opts.noWindow
      ? verifyAndOpenProtectedGroup
      : undefined,
    getProtectionStatus: opts.noWindow ? getProtectionStatusSnapshot : undefined,
    mixedPort,
    apiPort,
    apiSecret: opts.noWindow ? secret : undefined,
    mihomoPath: opts.mihomo,
    mihomoSource: opts.mihomoSource,
    mihomoVersion: versionInfo?.version || 'unknown',
    profileCount: state.profiles.items.length,
    currentProfile: state.profiles.current,
    logFile,
    importedInfo,
    shutdown,
  }
}

if (require.main === module) {
  const opts = parseArgs(process.argv.slice(2))
  const fallbackLog = path.join(path.resolve(opts.stateDir), 'launcher.log')
  const recordFatal = (tag, err) => {
    const msg = err?.stack || err?.message || String(err)
    console.error(`[${tag}]`, msg)
    try {
      fs.mkdirSync(path.dirname(fallbackLog), { recursive: true })
      fs.appendFileSync(
        fallbackLog,
        `[${new Date().toISOString()}] [${tag}] ${msg}\n`,
        'utf8',
      )
    } catch {}
  }
  let activeApp = null
  let fatalExiting = false
  const handleFatal = async (tag, err) => {
    recordFatal(tag, err)
    if (fatalExiting) return
    fatalExiting = true
    if (activeApp?.shutdown) {
      await Promise.race([
        activeApp.shutdown().catch(() => {}),
        new Promise((r) => setTimeout(r, 3000)),
      ])
    }
    process.exit(1)
  }
  process.on('uncaughtException', (err) => {
    void handleFatal('UNCAUGHT', err)
  })
  process.on('unhandledRejection', (err) => {
    void handleFatal('UNHANDLED', err)
  })

  startDesktopClient(opts)
    .then((app) => {
      activeApp = app
      console.log('==========================================================')
      console.log(' 代理管理 · 独立客户端已启动')
      console.log(` Mihomo 内核 : ${app.mihomoVersion}`)
      console.log(
        ` 本地代理端口 : 127.0.0.1:${app.mixedPort} (Mixed HTTP/SOCKS5)`,
      )
      console.log(
        ` 已载入订阅数 : ${app.profileCount} 份 (当前: ${app.currentProfile})`,
      )
      console.log(` 运行日志文件 : ${app.logFile}`)
      console.log(
        ' 隔离保护     : 使用独立 state 目录，绝不修改原 Clash Verge 文件',
      )
      console.log(
        ' 自动清理     : 关闭独立窗口或按 Ctrl+C 将自动恢复系统代理并退出内核',
      )
      console.log('==========================================================')
      const onStop = async () => {
        console.log('\n正在恢复系统代理并停止 Mihomo 内核...')
        await app.shutdown()
        process.exit(0)
      }
      process.on('SIGINT', onStop)
      process.on('SIGTERM', onStop)
    })
    .catch((err) => {
      recordFatal('STARTUP_ERROR', err)
      process.exit(1)
    })
}

module.exports = {
  startDesktopClient,
  parseArgs,
  resolveMihomoBinary,
  verifyMihomoOpenVpnCapability,
  buildDesktopClientScript,
  readArchiveSnapshot,
  collectProbeSecrets,
  sanitizeProbeDiagnostic,
  cleanupCandidateFileWithRetry,
  sweepOwnedStaleCandidateFiles,
  runDualHopProbeProcess,
  createProbeManager,
  buildProbeScopeKeys,
  queryPublicIpThroughProbe,
  queryPublicIpThroughProbeDetailed,
  probeIpApiRateLimiter,
}
