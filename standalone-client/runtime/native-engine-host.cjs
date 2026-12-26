'use strict'

const http = require('node:http')
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const readline = require('node:readline')

const {
  createLineEngine,
  readExcludedFavoriteKeysForEngine,
  readExcludedIdentitiesForEngine,
  resolveNodeIdentity,
} = require('./line-engine.cjs')
const {
  createProfilePublisher,
  resolveVerifiedRoleSets,
} = require('./profile-publisher.cjs')
const { loadTrustedFileProviders } = require('./provider-loader.cjs')
const { getActiveSelectedChains, isChainNodeName } = require('./proxy-chain.cjs')

const ARCHIVE_REPORT_RE = /^\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d_[a-f0-9]{6}$/
const ARCHIVE_FAVORITE_RE = /^[a-f0-9]{64}\.json$/
const ARCHIVE_MAX_BYTES = 12 * 1024 * 1024
const MAX_BODY_BYTES = 256 * 1024

function sendParentMessage(msg) {
  try {
    process.stdout.write(JSON.stringify(msg) + '\n')
  } catch {}
}

function logToParent(level, message) {
  sendParentMessage({
    type: 'log',
    level: String(level || 'INFO'),
    message: String(message || '').slice(0, 1024),
  })
}

function resolveModuleCandidate(bundledName, repoRelPath) {
  const bundled = path.join(__dirname, bundledName)
  if (fs.existsSync(bundled)) return bundled
  const repoRoot = path.resolve(__dirname, '..', '..')
  return path.join(repoRoot, repoRelPath)
}

function atomicWriteFile(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true })
  const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`
  fs.writeFileSync(tmp, content, 'utf8')
  fs.renameSync(tmp, filePath)
}

function sanitizeUidForFilename(uid) {
  const s = String(uid || '').trim()
  if (!s || /[/\\]/.test(s) || s.includes('..')) return ''
  return s
}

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

  try {
    const favDir = path.join(root, 'favorites')
    for (const entry of fs.readdirSync(favDir, { withFileTypes: true })) {
      if (entry.isFile() && ARCHIVE_FAVORITE_RE.test(entry.name)) {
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

async function readJsonBody(req) {
  const chunks = []
  let total = 0
  for await (const chunk of req) {
    total += chunk.length
    if (total > MAX_BODY_BYTES) {
      const err = new Error('Request body too large')
      err.statusCode = 413
      throw err
    }
    chunks.push(chunk)
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim()
  if (!raw) return {}
  try {
    return JSON.parse(raw)
  } catch {
    const err = new Error('Invalid JSON body')
    err.statusCode = 400
    throw err
  }
}

async function main() {
  const appHome = String(process.env.VFC_APP_HOME || '').trim()
  const engineDir =
    String(process.env.VFC_ENGINE_DIR || '').trim() ||
    (appHome ? path.join(appHome, 'line-engine') : '')
  const mihomoBin = String(process.env.VFC_MIHOMO_BIN || '').trim()
  const predecessorStateDir = String(
    process.env.VFC_PREDECESSOR_STATE_DIR || '',
  ).trim()

  if (!appHome || !engineDir || !mihomoBin) {
    throw new Error(
      'Missing required environment variables (VFC_APP_HOME / VFC_ENGINE_DIR / VFC_MIHOMO_BIN)',
    )
  }

  fs.mkdirSync(engineDir, { recursive: true })
  const profilesDir = path.join(appHome, 'profiles')
  const overlayDir = path.join(engineDir, 'runtime-overlay')
  fs.mkdirSync(overlayDir, { recursive: true })

  const yamlPath = resolveModuleCandidate(
    'js-yaml.mjs',
    path.join('node_modules', 'js-yaml', 'dist', 'js-yaml.mjs'),
  )
  const composerPath = resolveModuleCandidate(
    'profile-composer.ts',
    path.join('src', 'services', 'profile-composer.ts'),
  )
  const qualityPath = resolveModuleCandidate(
    'quality-library.ts',
    path.join('src', 'services', 'quality-library.ts'),
  )

  const yamlLib = await import('file:///' + yamlPath.replace(/\\/g, '/'))
  const composerLib = await import(
    'file:///' + composerPath.replace(/\\/g, '/')
  )
  const qualityLib = await import('file:///' + qualityPath.replace(/\\/g, '/'))

  const pendingParentRequests = new Map()
  let requestSeq = 0
  let shuttingDown = false
  let lineEngine = null
  let server = null

  function requestParent(type, payload = {}, timeoutMs = 25000) {
    const id = `${type}-${++requestSeq}`
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingParentRequests.delete(id)
        reject(new Error(`Parent IPC timeout for ${type}`))
      }, timeoutMs)
      pendingParentRequests.set(id, { resolve, reject, timer })
      sendParentMessage({ type, id, ...payload })
    })
  }

  async function shutdownAndExit(code = 0) {
    if (shuttingDown) return
    shuttingDown = true
    for (const [id, pending] of pendingParentRequests.entries()) {
      clearTimeout(pending.timer)
      pending.reject(new Error('Engine shutting down'))
      pendingParentRequests.delete(id)
    }
    try {
      lineEngine?.dispose()
    } catch {}
    try {
      server?.close()
    } catch {}
    process.exit(code)
  }

  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  })
  rl.on('line', (line) => {
    const trimmed = String(line || '').trim()
    if (!trimmed) return
    let msg
    try {
      msg = JSON.parse(trimmed)
    } catch {
      return
    }
    if (msg?.type === 'shutdown') {
      void shutdownAndExit(0)
      return
    }
    if (msg?.id && pendingParentRequests.has(msg.id)) {
      const pending = pendingParentRequests.get(msg.id)
      pendingParentRequests.delete(msg.id)
      clearTimeout(pending.timer)
      if (msg.ok) pending.resolve(msg)
      else pending.reject(new Error(msg.error || `Parent ${msg.type} failed`))
    }
  })
  rl.on('close', () => {
    void shutdownAndExit(0)
  })
  process.stdin.on('end', () => {
    void shutdownAndExit(0)
  })

  function loadNativeProfiles() {
    const profilesYamlPath = path.join(appHome, 'profiles.yaml')
    if (!fs.existsSync(profilesYamlPath)) {
      return { current: '', items: [] }
    }
    try {
      const parsed =
        yamlLib.load(fs.readFileSync(profilesYamlPath, 'utf8')) || {}
      return {
        current: typeof parsed.current === 'string' ? parsed.current : '',
        items: Array.isArray(parsed.items) ? parsed.items : [],
      }
    } catch (err) {
      logToParent('WARN', `Failed to read profiles.yaml: ${err?.message || err}`)
      return { current: '', items: [] }
    }
  }

  function findProfileItem(uid) {
    const profiles = loadNativeProfiles()
    if (uid) {
      return profiles.items.find((i) => i && i.uid === uid) || null
    }
    if (profiles.current) {
      const cur = profiles.items.find((i) => i && i.uid === profiles.current)
      if (cur) return cur
    }
    return (
      profiles.items.find(
        (i) => i && i.uid && i.type !== 'merge' && i.type !== 'script',
      ) || null
    )
  }

  function getCurrentUid() {
    const item = findProfileItem()
    return item?.uid || ''
  }

  function readBaseProfileYaml(uid) {
    const item = findProfileItem(uid)
    if (!item || !item.file) return ''
    const filePath = path.join(profilesDir, item.file)
    if (!fs.existsSync(filePath)) return ''
    return fs.readFileSync(filePath, 'utf8')
  }

  let mutationQueue = Promise.resolve()
  function runConfigMutation(fn) {
    const next = mutationQueue.then(fn, fn)
    mutationQueue = next.then(
      () => undefined,
      () => undefined,
    )
    return next
  }

  function parseBaseConfig(uid) {
    const raw = readBaseProfileYaml(uid)
    if (!raw) return null
    const parsed = yamlLib.load(raw)
    if (!parsed || typeof parsed !== 'object') return null
    const merged = loadTrustedFileProviders(parsed, {
      allowedRoots: [profilesDir, appHome],
      yamlLib,
      writeLog: logToParent,
    })
    return merged || parsed
  }

  let profilePublisher = null

  function resolveRoleSetsForProfile(uid, baseCfg) {
    const targetUid = uid || getCurrentUid()
    const item = findProfileItem(targetUid)
    const overlayExits =
      profilePublisher && targetUid
        ? profilePublisher.getOverlayExitsForProfile(targetUid)
        : []
    const parsed = baseCfg || parseBaseConfig(targetUid) || {}
    return resolveVerifiedRoleSets({
      profileItem: item,
      baseConfig: parsed,
      overlayExits,
      composerLib,
    })
  }

  function syncRuntimeOverlayFile(uid) {
    const safeUid = sanitizeUidForFilename(uid || getCurrentUid())
    if (!safeUid) return null
    const targetFile = path.join(overlayDir, `${safeUid}.json`)
    const refs = profilePublisher ? profilePublisher.getRefsForProfile(safeUid) : []
    if (!refs.length) {
      try {
        if (fs.existsSync(targetFile)) fs.rmSync(targetFile, { force: true })
      } catch {}
      return { uid: safeUid, count: 0 }
    }
    const baseCfg = parseBaseConfig(safeUid)
    if (!baseCfg) return { uid: safeUid, count: 0 }
    const applied = profilePublisher.applyOverlayToParsedBase(baseCfg, safeUid, {
      composerLib,
    })
    const attachedSet = new Set(
      Array.isArray(applied?.attachedExitNames) ? applied.attachedExitNames : [],
    )
    const allProxies = Array.isArray(applied?.config?.proxies)
      ? applied.config.proxies
      : []
    const overlayProxies = allProxies.filter(
      (p) => p && typeof p.name === 'string' && attachedSet.has(p.name),
    )
    const targetGroup =
      typeof applied?.targetGroup === 'string' && applied.targetGroup
        ? applied.targetGroup
        : 'Proxies'
    atomicWriteFile(
      targetFile,
      JSON.stringify(
        {
          version: 1,
          uid: safeUid,
          targetGroup,
          proxies: overlayProxies,
        },
        null,
        2,
      ),
    )
    return { uid: safeUid, count: overlayProxies.length, targetGroup }
  }

  profilePublisher = createProfilePublisher({
    engineDir,
    composerLib,
    getCurrentUid,
    readBaseProfileYaml,
    getProtectedActiveNodeNames: async (uid) => {
      const names = new Set()
      const item = findProfileItem(uid)
      for (const chain of getActiveSelectedChains(item).values()) {
        if (Array.isArray(chain?.nodes)) {
          for (const n of chain.nodes) if (n) names.add(n)
        }
      }
      if (Array.isArray(item?.selected)) {
        for (const sel of item.selected) {
          if (
            typeof sel?.now === 'string' &&
            sel.now &&
            !isChainNodeName(sel.now)
          ) {
            names.add(sel.now)
          }
        }
      }
      if (uid === getCurrentUid()) {
        const live = await requestParent('live-proxies-request', {}, 5000).catch(
          () => null,
        )
        if (Array.isArray(live?.activeNames)) {
          for (const n of live.activeNames) {
            if (typeof n === 'string' && n && !isChainNodeName(n)) {
              names.add(n)
            }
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
    reloadCoreConfig: async () => {
      const uid = getCurrentUid()
      syncRuntimeOverlayFile(uid)
      await requestParent('reload-request', { uid }, 25000)
    },
    runSerialized: runConfigMutation,
    writeLog: logToParent,
  })

  // Ensure any persisted overlay is materialized for Rust enhance on startup.
  try {
    const initialUid = getCurrentUid()
    if (initialUid && profilePublisher.getRefsForProfile(initialUid).length > 0) {
      syncRuntimeOverlayFile(initialUid)
    }
  } catch (err) {
    logToParent(
      'WARN',
      `Initial runtime overlay sync skipped: ${err?.message || err}`,
    )
  }

  function getActiveConfig() {
    const uid = getCurrentUid()
    if (!uid) return null
    const baseCfg = parseBaseConfig(uid)
    if (!baseCfg) return null
    const applied = profilePublisher.applyOverlayToParsedBase(baseCfg, uid, {
      composerLib,
    })
    return applied?.config || baseCfg
  }

  lineEngine = createLineEngine({
    mihomoBin,
    coreHome: appHome,
    engineDir,
    predecessorStateDir: predecessorStateDir || undefined,
    composerLib,
    qualityLib,
    getActiveConfig,
    getCurrentUid,
    getRoleContext: (cfg) => resolveRoleSetsForProfile(undefined, cfg),
    capturePublishBaseline: () => profilePublisher.captureBaseline(),
    verifyPublishBaseline: (baseline) =>
      profilePublisher.verifyBaseline(baseline),
    getReferencedCandidateFiles: () =>
      profilePublisher.getReferencedCandidateFiles(),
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
    writeLog: logToParent,
  })

  const token = crypto.randomBytes(32).toString('hex')
  const expectedAuth = `Bearer ${token}`

  server = http.createServer(async (req, res) => {
    const sendJson = (status, data) => {
      res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' })
      res.end(JSON.stringify(data))
    }
    try {
      const auth = String(req.headers.authorization || '')
      const authBuf = Buffer.from(auth, 'utf8')
      const expectedBuf = Buffer.from(expectedAuth, 'utf8')
      if (
        authBuf.length !== expectedBuf.length ||
        !crypto.timingSafeEqual(authBuf, expectedBuf)
      ) {
        sendJson(401, { error: 'Unauthorized' })
        return
      }

      const urlObj = new URL(req.url || '/', 'http://127.0.0.1')
      const pathname = urlObj.pathname

      if (pathname === '/api/line-engine/status' && req.method === 'GET') {
        sendJson(200, lineEngine.getStatus())
        return
      }
      if (pathname === '/api/line-engine/patrol/start' && req.method === 'POST') {
        const st = await lineEngine.startPatrol()
        sendJson(200, st)
        return
      }
      if (pathname === '/api/line-engine/patrol/stop' && req.method === 'POST') {
        const st = lineEngine.stopPatrol()
        sendJson(200, st)
        return
      }
      if (pathname === '/api/line-engine/screen/start' && req.method === 'POST') {
        const body = await readJsonBody(req)
        const st = await lineEngine.startScreen({
          skipDownload: Boolean(body?.skipDownload),
        })
        sendJson(200, st)
        return
      }
      if (pathname === '/api/line-engine/screen/stop' && req.method === 'POST') {
        const st = lineEngine.stopScreen()
        sendJson(200, st)
        return
      }
      if (pathname === '/api/line-engine/conditions' && req.method === 'POST') {
        const body = await readJsonBody(req)
        const st = lineEngine.updateConditions(body || {})
        sendJson(200, st)
        return
      }
      if (pathname === '/api/line-engine/favorite' && req.method === 'POST') {
        const body = await readJsonBody(req)
        const out = await lineEngine.toggleFavorite({
          key: typeof body?.key === 'string' ? body.key : '',
          label: typeof body?.label === 'string' ? body.label : '',
          favorite: Boolean(body?.favorite),
        })
        sendJson(200, out)
        return
      }
      if (pathname === '/api/line-archive/stamp' && req.method === 'GET') {
        sendJson(200, { stamp: readArchiveStamp(engineDir) })
        return
      }
      if (pathname === '/api/line-archive/bundle' && req.method === 'GET') {
        sendJson(200, { files: readArchiveSnapshot(engineDir) })
        return
      }

      sendJson(404, { error: 'Not found' })
    } catch (err) {
      const code = Number(err?.statusCode) || 500
      sendJson(code, { error: err?.message || String(err) })
    }
  })

  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const addr = server.address()
  const port = typeof addr === 'object' && addr ? addr.port : 0
  if (!port) throw new Error('Failed to bind native engine host port')

  sendParentMessage({ type: 'ready', port, token })
}

main().catch((err) => {
  process.stderr.write(`[native-engine-host] fatal: ${err?.stack || err}\n`)
  process.exit(1)
})
