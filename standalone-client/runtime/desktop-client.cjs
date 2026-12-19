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
  DEFAULT_CLASH_VERGE_DIR,
  importClashVergeProfiles,
} = require('./import-clash.cjs')
const { createLineEngine } = require('./line-engine.cjs')
const {
  DEFAULT_MAX_BODY_BYTES,
  LARGE_BODY_MAX_BYTES,
  createSessionAuth,
  readJsonBody,
  sanitizeRuntimeConfigForClient,
} = require('./session-auth.cjs')
const {
  applyProxyChainsToConfig,
  formatChainName,
  getActiveSelectedChains,
  isChainNodeName,
  setSelectedInProfile,
  transformProxiesToView,
} = require('./proxy-chain.cjs')

const REPO_ROOT = path.resolve(__dirname, '..', '..')
const DEFAULT_MIHOMO =
  'C:\\Users\\AmamiyaYuko\\Documents\\Codex\\2026-11-23\\markdown-1-c-users-amamiyayuko-documents\\outputs\\OpenVPN-Portable\\subscription-service\\state\\core\\openvpn-subscription-mihomo.exe'
const DEFAULT_ARCHIVE_STATE_DIR =
  'C:\\Users\\AmamiyaYuko\\Documents\\Codex\\2026-11-23\\markdown-1-c-users-amamiyayuko-documents\\outputs\\OpenVPN-Portable\\subscription-service\\state'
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

function parseArgs(argv) {
  const rootDir = path.resolve(__dirname, '..')
  const opts = {
    stateDir: path.join(rootDir, 'state'),
    clashDir: DEFAULT_CLASH_VERGE_DIR,
    archiveDir: process.env.ARCHIVE_STATE_DIR || DEFAULT_ARCHIVE_STATE_DIR,
    mihomo: process.env.MIHOMO_BIN || DEFAULT_MIHOMO,
    distDir: process.env.UI_DIST_DIR || DEFAULT_DIST_DIR,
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
    else if (argv[i] === '--clash-dir' && argv[i + 1]) opts.clashDir = argv[++i]
    else if (argv[i] === '--archive-dir' && argv[i + 1])
      opts.archiveDir = argv[++i]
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
  { apiPort, mixedPort, secret, mode, profileItem, onBrokenChains },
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

  const { brokenChains } = applyProxyChainsToConfig(cfg, profileItem)
  if (brokenChains.length > 0 && typeof onBrokenChains === 'function') {
    onBrokenChains(brokenChains)
  }
  return cfg
}

function decodeChunkedBody(raw) {
  let out = ''
  let offset = 0
  while (offset < raw.length) {
    const lineEnd = raw.indexOf('\r\n', offset)
    if (lineEnd === -1) break
    const size = parseInt(raw.slice(offset, lineEnd).split(';')[0].trim(), 16)
    if (!Number.isFinite(size) || size <= 0) break
    const start = lineEnd + 2
    out += raw.slice(start, start + size)
    offset = start + size + 2
  }
  return out
}

function httpsGetJsonViaProxy(proxyPort, authHeader, host, reqPath, timeoutMs) {
  return new Promise((resolve, reject) => {
    let settled = false
    let tlsSock = null
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      try {
        tlsSock?.destroy()
      } catch {}
      reject(new Error(`Probe timeout for ${host}`))
    }, timeoutMs)

    const finish = (err, val) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try {
        tlsSock?.destroy()
      } catch {}
      if (err) reject(err)
      else resolve(val)
    }

    const req = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: `${host}:443`,
      headers: {
        Host: `${host}:443`,
        'Proxy-Authorization': authHeader,
      },
    })
    req.on('error', (err) => finish(err))
    req.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy()
        return finish(new Error(`CONNECT failed: ${res.statusCode}`))
      }
      tlsSock = tls.connect({ socket, servername: host }, () => {
        tlsSock.write(
          `GET ${reqPath} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: ProxyManager/2.6\r\nAccept: application/json\r\nConnection: close\r\n\r\n`,
        )
      })
      let raw = ''
      tlsSock.setEncoding('utf8')
      tlsSock.on('data', (chunk) => {
        if (raw.length < 65536) raw += chunk
      })
      tlsSock.on('error', (err) => finish(err))
      tlsSock.on('end', () => {
        const sep = raw.indexOf('\r\n\r\n')
        if (sep === -1) return finish(new Error('Invalid HTTP response'))
        const head = raw.slice(0, sep)
        let body = raw.slice(sep + 4)
        if (/transfer-encoding:\s*chunked/i.test(head)) {
          body = decodeChunkedBody(body)
        }
        try {
          const parsed = JSON.parse(body.trim())
          if (typeof parsed?.ip === 'string' && net.isIP(parsed.ip.trim())) {
            return finish(null, parsed.ip.trim())
          }
          return finish(new Error('No valid ip field in response'))
        } catch (err) {
          return finish(err)
        }
      })
    })
    req.end()
  })
}

async function queryPublicIpThroughProbe(proxyPort, authHeader) {
  const endpoints = [
    { host: 'my.ippure.com', path: '/v1/info' },
    { host: 'api.ipify.org', path: '/?format=json' },
  ]
  for (const ep of endpoints) {
    try {
      const ip = await httpsGetJsonViaProxy(
        proxyPort,
        authHeader,
        ep.host,
        ep.path,
        9000,
      )
      if (ip) return ip
    } catch {}
  }
  return ''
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

  try {
    const favDir = path.join(root, 'favorites')
    for (const entry of fs.readdirSync(favDir, { withFileTypes: true })) {
      if (entry.isFile() && ARCHIVE_FAVORITE_RE.test(entry.name)) {
        // Filename only (SHA-256 of stable label); never read favorite file body.
        files[`favorites/${entry.name}`] = ''
      }
    }
  } catch {}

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
      readAllowedFile(path.join('reports', round, 'results.csv'))
    }
  } catch {}

  return files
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
  const view = { label: 'main' };
  const SESSION_HEADER = ${JSON.stringify(sessionHeaderName)};
  const SESSION_CSRF = ${JSON.stringify(csrfToken)};
  let cbIndex = 0;
  let wsSeq = 0;
  const wsTimers = new Map();
  function authHeaders(extra) {
    return Object.assign({ [SESSION_HEADER]: SESSION_CSRF }, extra || {});
  }
  document.title = '代理管理';${archiveMountSnippet}
  try {
    const es = new EventSource('/__window_alive');
    window.addEventListener('beforeunload', () => {
      es.close();
      for (const timer of wsTimers.values()) clearInterval(timer);
      wsTimers.clear();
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
        if (id != null && wsTimers.has(id)) {
          clearInterval(wsTimers.get(id));
          wsTimers.delete(id);
        }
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
        const poll = async () => {
          try {
            const payload = await callBridge('__live_metrics', { kind });
            if (payload !== null) args?.onMessage?.onmessage?.(payload);
          } catch {}
        };
        poll();
        const id = ++wsSeq;
        const timer = setInterval(poll, 1200);
        wsTimers.set(id, timer);
        return id;
      }
      return callBridge(cmd, args);
    },
  };
})();`
}

async function startDesktopClient(options = {}) {
  const opts = { ...parseArgs([]), ...options }
  if (!fs.existsSync(opts.mihomo)) {
    throw new Error(`找不到独立 Mihomo 内核: ${opts.mihomo}`)
  }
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

  // First-run or --reimport: read-only import from user's Clash Verge directory
  const registryFile = path.join(stateDir, 'profiles.json')
  let preferredMixedPort = 7897
  let importedInfo = null
  if (opts.reimport || !fs.existsSync(registryFile)) {
    if (fs.existsSync(opts.clashDir)) {
      writeLauncherLog('INFO', 'Importing Clash Verge profiles (read-only)...')
      importedInfo = importClashVergeProfiles({
        sourceDir: opts.clashDir,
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
  }

  let profilesRegistry = { current: '', items: [] }
  if (fs.existsSync(registryFile)) {
    profilesRegistry = JSON.parse(fs.readFileSync(registryFile, 'utf8'))
  }
  if (!profilesRegistry.items.length) {
    // Fallback minimal valid profile if no Clash Verge directory existed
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
          desc: '未检测到 Clash 配置，请在订阅页导入',
          file: `${fallbackUid}.yaml`,
          updated: Math.floor(Date.now() / 1000),
          proxy_chains: {},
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

  let initialSysProxySnapshot = opts.noSysProxy ? null : getSystemProxy()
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
    latestTraffic: { up: 0, down: 0, upTotal: 0, downTotal: 0 },
    activeConfigObj: null,
  }

  function persistRegistry() {
    fs.writeFileSync(
      registryFile,
      JSON.stringify(state.profiles, null, 2),
      'utf8',
    )
  }

  function persistVerge() {
    fs.writeFileSync(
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
      'utf8',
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

  function buildRenderedRuntimeConfig() {
    const uid = state.profiles.current || state.profiles.items[0]?.uid
    const profileItem = state.profiles.items.find((i) => i.uid === uid)
    const rawYaml = readProfileYamlByUid(uid)
    const parsed = composerLib.parseProfileYaml(rawYaml)
    const rendered = applyRuntimeOverrides(parsed, {
      apiPort,
      mixedPort,
      secret,
      mode: state.mode,
      profileItem,
      onBrokenChains: (broken) => {
        writeLauncherLog(
          'WARN',
          `Active proxy chain incomplete (protected via reject adapter): ${broken.map((b) => `${b.groupName}:${b.chainName}`).join(', ')}`,
        )
      },
    })
    const renderedYaml = yamlLib.dump(rendered, { lineWidth: -1, noRefs: true })
    return { rendered, renderedYaml }
  }

  function writeActiveConfig() {
    const { rendered, renderedYaml } = buildRenderedRuntimeConfig()
    fs.writeFileSync(configPath, renderedYaml, 'utf8')
    state.activeConfigObj = rendered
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

  const pushLog = (line) => {
    const trimmed = line.trim()
    if (!trimmed) return
    state.coreLogs.push(trimmed)
    if (state.coreLogs.length > 300) state.coreLogs.shift()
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

  // Restore only explicitly saved user selections (`currentItem.selected`).
  // Never blindly activate idle chains in `currentItem.proxy_chains`.
  async function restoreActiveSelections() {
    const currentItem = state.profiles.items.find(
      (i) => i.uid === state.profiles.current,
    )
    if (!currentItem) return
    if (Array.isArray(currentItem.selected)) {
      for (const sel of currentItem.selected) {
        if (sel?.name && sel?.now) {
          await mihomoRequest(
            apiPort,
            secret,
            'PUT',
            `/proxies/${encodeURIComponent(sel.name)}`,
            { name: sel.now },
          ).catch(() => {})
        }
      }
    }
  }
  await restoreActiveSelections()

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

  async function reloadCoreConfig() {
    const prevYaml = fs.existsSync(configPath)
      ? fs.readFileSync(configPath, 'utf8')
      : null
    const prevObj = state.activeConfigObj
    const { rendered, renderedYaml } = buildRenderedRuntimeConfig()
    const candidatePath = path.join(coreHome, 'runtime-config.candidate.yaml')
    fs.writeFileSync(candidatePath, renderedYaml, 'utf8')
    try {
      execFileSync(opts.mihomo, ['-t', '-d', coreHome, '-f', candidatePath], {
        windowsHide: true,
        stdio: 'pipe',
      })
      fs.writeFileSync(configPath, renderedYaml, 'utf8')
      state.activeConfigObj = rendered
      await mihomoRequest(apiPort, secret, 'PUT', '/configs?force=true', {
        path: configPath,
      })
      await restoreActiveSelections()
    } catch (err) {
      if (prevYaml !== null) {
        fs.writeFileSync(configPath, prevYaml, 'utf8')
        state.activeConfigObj = prevObj
        await mihomoRequest(apiPort, secret, 'PUT', '/configs?force=true', {
          path: configPath,
        }).catch(() => {})
        await restoreActiveSelections().catch(() => {})
      }
      throw err
    } finally {
      fs.rmSync(candidatePath, { force: true })
    }
  }

  // Real dual-hop exit IP probing with generation cancellation
  let probeGeneration = 0
  let activeProbeChild = null

  async function runRealDualHopProbe(nodes) {
    if (!Array.isArray(nodes) || nodes.length === 0) return []
    const gen = ++probeGeneration
    if (activeProbeChild && activeProbeChild.exitCode === null) {
      try {
        activeProbeChild.kill()
      } catch {}
    }

    const activeCfg = state.activeConfigObj || {}
    const byName = new Map((activeCfg.proxies || []).map((p) => [p.name, p]))
    const selected = nodes.slice(0, 2)
    const ports = []
    for (let i = 0; i < selected.length; i++) ports.push(await freePort())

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

    const entryDns = composerLib.extractEntryDns(activeCfg)
    const probeCfg = {
      'allow-lan': false,
      mode: 'rule',
      'log-level': 'error',
      authentication: [`probe:${password}`],
      ...(entryDns ? { dns: entryDns } : {}),
      ...(useProviders && activeCfg['proxy-providers']
        ? { 'proxy-providers': structuredClone(activeCfg['proxy-providers']) }
        : {}),
      listeners,
      proxies: probeProxies,
      rules: ['MATCH,REJECT'],
    }

    const probeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-probe-'))
    // Copy provider/geo files if needed for provider-backed probes
    for (const f of ['ASN.mmdb', 'Country.mmdb', 'geoip.dat', 'geosite.dat']) {
      const s = path.join(coreHome, f)
      if (fs.existsSync(s)) fs.copyFileSync(s, path.join(probeDir, f))
    }

    const child = spawn(opts.mihomo, ['-d', probeDir, '-f', '-'], {
      windowsHide: true,
      stdio: ['pipe', 'ignore', 'pipe'],
    })
    activeProbeChild = child
    child.stdin.end(JSON.stringify(probeCfg))

    try {
      for (let i = 0; i < 45; i++) {
        if (gen !== probeGeneration) return []
        const sock = net.connect(ports[0], '127.0.0.1')
        try {
          await once(sock, 'connect')
          sock.destroy()
          break
        } catch {
          sock.destroy()
          await sleep(80)
        }
      }
      if (gen !== probeGeneration) return []
      const results = await Promise.all(
        ports.map((p) => queryPublicIpThroughProbe(p, authHeader)),
      )
      return gen === probeGeneration ? results : []
    } finally {
      if (child.exitCode === null) {
        child.kill()
        await once(child, 'close').catch(() => {})
      }
      if (activeProbeChild === child) activeProbeChild = null
      fs.rmSync(probeDir, { recursive: true, force: true, maxRetries: 3 })
    }
  }

  function applySysProxyToggle(enable) {
    if (opts.noSysProxy) {
      state.vergeConfig.enable_system_proxy = Boolean(enable)
      return
    }
    const want = Boolean(enable)
    if (want && !weTouchedSysProxy) {
      // Refresh pre-takeover snapshot right before our first takeover
      initialSysProxySnapshot = getSystemProxy()
      setSystemProxy(true, ownedSysProxyServer)
      weTouchedSysProxy = true
    } else if (want) {
      setSystemProxy(true, ownedSysProxyServer)
    } else if (weTouchedSysProxy) {
      // Restore only if we still own ProxyServer; never overwrite another app's proxy
      const res = restoreSystemProxy(initialSysProxySnapshot, {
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
      // We never took over system proxy: only disable if user explicitly toggles off
      setSystemProxy(false, ownedSysProxyServer)
    }
    state.vergeConfig.enable_system_proxy = want
  }

  if (opts.autoEnableSysProxy && !opts.noSysProxy) {
    applySysProxyToggle(true)
  }

  async function handleIpc(cmd, args) {
    switch (cmd) {
      case '__live_metrics': {
        if (args.kind === 'logs') return null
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
          service: 'running',
          isAdmin: false,
          sidecarAllowed: true,
          serviceUsable: true,
          tunCapable: false,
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
        const item = args.item || {}
        const yamlText =
          typeof args.fileData === 'string' && args.fileData.trim()
            ? args.fileData
            : readProfileYamlByUid(state.profiles.current)
        validateYamlWithRealMihomo(yamlText)
        const uid = `local-${crypto.randomBytes(4).toString('hex')}`
        const fileName = `${uid}.yaml`
        fs.writeFileSync(path.join(profilesDir, fileName), yamlText, 'utf8')
        state.profiles.items.push({
          uid,
          type: item.type || 'local',
          name: item.name || '本地订阅',
          desc: item.desc || '',
          file: fileName,
          updated: Math.floor(Date.now() / 1000),
          proxy_chains: {},
        })
        persistRegistry()
        return null
      }
      case 'save_profile_file': {
        const yamlText = typeof args.fileData === 'string' ? args.fileData : ''
        validateYamlWithRealMihomo(yamlText)
        const target = state.profiles.items.find((i) => i.uid === args.index)
        if (!target) throw new Error(`找不到订阅: ${args.index}`)
        fs.writeFileSync(path.join(profilesDir, target.file), yamlText, 'utf8')
        target.updated = Math.floor(Date.now() / 1000)
        persistRegistry()
        if (state.profiles.current === args.index) {
          await reloadCoreConfig()
        }
        return { status: 'valid' }
      }
      case 'patch_profiles_config': {
        const nextUid = args.profiles?.current
        if (nextUid && state.profiles.items.some((i) => i.uid === nextUid)) {
          state.profiles.current = nextUid
          persistRegistry()
          await reloadCoreConfig()
        }
        return { status: 'valid' }
      }
      case 'delete_profile': {
        const target = state.profiles.items.find((i) => i.uid === args.index)
        state.profiles.items = state.profiles.items.filter(
          (i) => i.uid !== args.index,
        )
        if (target?.file) {
          fs.rmSync(path.join(profilesDir, target.file), { force: true })
        }
        if (state.profiles.current === args.index && state.profiles.items[0]) {
          state.profiles.current = state.profiles.items[0].uid
          await reloadCoreConfig()
        }
        persistRegistry()
        return null
      }
      case 'enhance_profiles':
        await reloadCoreConfig()
        return { status: 'valid' }
      case 'get_runtime_yaml':
        return fs.readFileSync(configPath, 'utf8')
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
        const raw = await mihomoRequest(apiPort, secret, 'GET', '/proxies')
        const currentItem = state.profiles.items.find(
          (i) => i.uid === state.profiles.current,
        )
        return transformProxiesToView(raw, state.activeConfigObj, currentItem)
      }
      case 'switch_proxy_node': {
        const groupName = args.groupName
        const proxyName = args.proxyName
        const unfix = Boolean(args.unfix)
        const currentItem = state.profiles.items.find(
          (i) => i.uid === state.profiles.current,
        )
        if (!currentItem) {
          throw new Error('No active profile')
        }
        const savedChain = currentItem.proxy_chains?.[groupName]
        const activeChains = getActiveSelectedChains(currentItem)
        const wasChainActive = activeChains.has(groupName)

        // Case 1: Re-activating a saved chain from the proxy group selector
        if (savedChain && proxyName === savedChain.name && !unfix) {
          return handleIpc('set_proxy_chain', {
            profileUid: currentItem.uid,
            groupNames: [groupName],
            action: { connect: savedChain.nodes },
          }).then(() => null)
        }

        // Case 2: Leaving an active chain back to a regular node (or unfixing URLTest)
        if (wasChainActive) {
          const prevSelected = structuredClone(currentItem.selected || [])
          try {
            setSelectedInProfile(currentItem, groupName, unfix ? null : proxyName)
            await reloadCoreConfig()
            if (unfix) {
              await mihomoRequest(
                apiPort,
                secret,
                'DELETE',
                `/proxies/${encodeURIComponent(groupName)}/fixed`,
              ).catch(() => {})
            }
            persistRegistry()
            return null
          } catch (err) {
            currentItem.selected = prevSelected
            await reloadCoreConfig().catch(() => {})
            throw err
          }
        }

        // Case 3: Normal node switch or URLTest unfix
        if (unfix) {
          await mihomoRequest(
            apiPort,
            secret,
            'DELETE',
            `/proxies/${encodeURIComponent(groupName)}/fixed`,
          ).catch(() => {})
          setSelectedInProfile(currentItem, groupName, null)
          persistRegistry()
          return null
        }
        await mihomoRequest(
          apiPort,
          secret,
          'PUT',
          `/proxies/${encodeURIComponent(groupName)}`,
          { name: proxyName },
        )
        setSelectedInProfile(currentItem, groupName, proxyName)
        persistRegistry()
        return null
      }
      case 'set_proxy_chain': {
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
        const groupNames = Array.isArray(args.groupNames) && args.groupNames.length > 0
          ? args.groupNames.filter((g) => typeof g === 'string' && g)
          : ['Proxies']
        const action = args.action
        const snapshotChains = structuredClone(currentItem.proxy_chains || {})
        const snapshotSelected = structuredClone(currentItem.selected || [])
        const chains = (currentItem.proxy_chains ||= {})
        const rawBefore = await mihomoRequest(apiPort, secret, 'GET', '/proxies')
        const liveProxies = rawBefore?.proxies || {}
        const activeBefore = getActiveSelectedChains(currentItem)
        const baseNodeNames = new Set(
          (state.activeConfigObj?.proxies || [])
            .map((p) => p?.name)
            .filter((n) => typeof n === 'string' && !isChainNodeName(n)),
        )

        const deletedGroups = []
        let needsReload = false

        try {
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

            if (action && typeof action === 'object' && Array.isArray(action.connect)) {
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
              const groupMembers = new Set(liveGroup.all || [])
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
              setSelectedInProfile(currentItem, groupName, routeName)
              needsReload = true
              continue
            }

            if (
              action === 'disconnect' ||
              action === 'delete' ||
              action === 'clearUnused'
            ) {
              if (!saved) continue
              if (action === 'clearUnused' && isActive) continue
              if (action !== 'disconnect') {
                delete chains[groupName]
                deletedGroups.push(groupName)
              }
              if (!isActive) continue
              const groupMembers = new Set(liveGroup?.all || [])
              const validPrev =
                previous &&
                !isChainNodeName(previous) &&
                groupMembers.has(previous)
                  ? previous
                  : null
              setSelectedInProfile(currentItem, groupName, validPrev)
              needsReload = true
              continue
            }

            throw new Error(`Unsupported proxy chain action: ${JSON.stringify(action)}`)
          }

          if (needsReload) {
            await reloadCoreConfig()
          }
          persistRegistry()
          return deletedGroups
        } catch (err) {
          currentItem.proxy_chains = snapshotChains
          currentItem.selected = snapshotSelected
          if (needsReload) {
            await reloadCoreConfig().catch(() => {})
          }
          throw err
        }
      }
      case 'plugin:mihomo|delay_proxy_by_name': {
        const rawUrl =
          (typeof args.testUrl === 'string' && args.testUrl) ||
          (typeof args.url === 'string' && args.url) ||
          ''
        const testUrl = rawUrl || 'https://cp.cloudflare.com/generate_204'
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
      case 'plugin:mihomo|get_base_config':
        return mihomoRequest(apiPort, secret, 'GET', '/configs')
      case 'get_runtime_config':
        return sanitizeRuntimeConfigForClient(state.activeConfigObj)
      case 'get_clash_mode': {
        const cfg = await mihomoRequest(apiPort, secret, 'GET', '/configs')
        return cfg?.mode || state.mode
      }
      case 'patch_clash_mode': {
        const mode = typeof args?.payload === 'string' ? args.payload : 'rule'
        state.mode = mode
        persistVerge()
        await mihomoRequest(apiPort, secret, 'PATCH', '/configs', { mode })
        return null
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
        return true
      case 'plugin:window|is_decorated':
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

  const engineDir = path.join(stateDir, 'line-engine')
  const lineEngine = createLineEngine({
    mihomoBin: opts.mihomo,
    coreHome,
    engineDir,
    predecessorStateDir: opts.archiveDir,
    composerLib,
    qualityLib,
    getActiveConfig: () => state.activeConfigObj,
    onPublishExits: async (exits) => {
      const uid = state.profiles.current || state.profiles.items[0]?.uid
      const target = state.profiles.items.find((i) => i.uid === uid)
      if (!target) return
      const rawYaml = readProfileYamlByUid(uid)
      const parsed = composerLib.parseProfileYaml(rawYaml)
      // Remove previously auto-published standalone exits before re-composing fresh ones
      const removedNames = new Set()
      if (Array.isArray(parsed.proxies)) {
        parsed.proxies = parsed.proxies.filter((p) => {
          if (
            composerLib.canUseAsExit(p) &&
            p.type?.toLowerCase() === 'openvpn'
          ) {
            removedNames.add(p.name)
            return false
          }
          return true
        })
      }
      if (Array.isArray(parsed['proxy-groups'])) {
        for (const g of parsed['proxy-groups']) {
          if (Array.isArray(g.proxies)) {
            g.proxies = g.proxies.filter((n) => !removedNames.has(n))
          }
        }
      }
      const composed = composerLib.composeChainProfile(parsed, exits)
      validateYamlWithRealMihomo(composed.yaml)
      fs.writeFileSync(
        path.join(profilesDir, target.file),
        composed.yaml,
        'utf8',
      )
      target.updated = Math.floor(Date.now() / 1000)
      persistRegistry()
      await reloadCoreConfig()
      writeLauncherLog(
        'INFO',
        `Published ${composed.published.length} exit(s) to profile ${target.name} (${composed.group}).`,
      )
    },
    onEnsureExitInProfile: async (exitNode) => {
      const uid = state.profiles.current || state.profiles.items[0]?.uid
      const target = state.profiles.items.find((i) => i.uid === uid)
      if (!target) return
      const rawYaml = readProfileYamlByUid(uid)
      const parsed = composerLib.parseProfileYaml(rawYaml)
      if (
        Array.isArray(parsed.proxies) &&
        parsed.proxies.some((p) => p?.name === exitNode.name)
      ) {
        return
      }
      const composed = composerLib.composeChainProfile(parsed, [exitNode])
      validateYamlWithRealMihomo(composed.yaml)
      fs.writeFileSync(
        path.join(profilesDir, target.file),
        composed.yaml,
        'utf8',
      )
      target.updated = Math.floor(Date.now() / 1000)
      persistRegistry()
      await reloadCoreConfig()
      writeLauncherLog(
        'INFO',
        `Synced newly favorited exit into profile ${target.name}.`,
      )
    },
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
    lineEngine.dispose()
    if (closeTimer) clearTimeout(closeTimer)
    if (weTouchedSysProxy && !opts.noSysProxy) {
      restoreSystemProxy(initialSysProxySnapshot, {
        expectedServer: ownedSysProxyServer,
        logger: writeLauncherLog,
      })
      weTouchedSysProxy = false
    }
    try {
      trafficStreamReq?.destroy()
    } catch {}
    if (activeProbeChild && activeProbeChild.exitCode === null) {
      try {
        activeProbeChild.kill()
      } catch {}
    }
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

  server.listen(uiPort, '127.0.0.1')
  await once(server, 'listening')

  const uiUrl = `http://127.0.0.1:${uiPort}`
  const bootstrapUrl = `${uiUrl}${sessionAuth.bootstrapPath}`
  let appWindowProc = null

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
      }
    })
  }

  return {
    url: uiUrl,
    bootstrapUrl: opts.noWindow ? bootstrapUrl : undefined,
    mixedPort,
    apiPort,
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

module.exports = { startDesktopClient }
