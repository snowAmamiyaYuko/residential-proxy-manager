'use strict'

const http = require('node:http')
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const readline = require('node:readline')
const { pathToFileURL } = require('node:url')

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
const {
  buildProtectionCapabilityMatrix,
  cutProtectedConnections,
} = require('./protection-guard.cjs')
const { createRuntimeMutexGuard } = require('./runtime-mutex.cjs')

const ARCHIVE_REPORT_RE = /^\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d_[a-f0-9]{6}$/
const ARCHIVE_FAVORITE_RE = /^[a-f0-9]{64}\.json$/
const ARCHIVE_MAX_BYTES = 12 * 1024 * 1024
const MAX_BODY_BYTES = 256 * 1024
const CANDIDATE_OVERLAY_RE = /\.candidate\.[^/\\]+\.json$/

function stripWinVerbatim(p) {
  const s = String(p || '')
  if (s.startsWith('\\\\?\\UNC\\')) return '\\\\' + s.slice(8)
  if (s.startsWith('\\\\?\\')) return s.slice(4)
  return s
}

function sha256Text(text) {
  return crypto
    .createHash('sha256')
    .update(String(text || ''), 'utf8')
    .digest('hex')
}

function resolveModuleCandidate(bundledName, repoRelPath) {
  const baseDir = stripWinVerbatim(__dirname)
  const bundled = path.join(baseDir, bundledName)
  if (fs.existsSync(bundled)) return bundled
  const repoRoot = path.resolve(baseDir, '..', '..')
  return path.join(repoRoot, repoRelPath)
}

function atomicWriteFile(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true })
  const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`
  fs.writeFileSync(tmp, content, 'utf8')
  fs.renameSync(tmp, filePath)
}

function atomicWriteJson(filePath, data) {
  atomicWriteFile(filePath, JSON.stringify(data, null, 2))
}

function readJsonStrict(filePath) {
  if (!fs.existsSync(filePath)) return { exists: false, data: null, error: null }
  try {
    return {
      exists: true,
      data: JSON.parse(fs.readFileSync(filePath, 'utf8')),
      error: null,
    }
  } catch (err) {
    return { exists: true, data: null, error: err }
  }
}

function sanitizeUidForFilename(uid) {
  const s = String(uid || '').trim()
  if (!s || /[/\\]/.test(s) || s.includes('..')) return ''
  return s
}

function readDiskFavoriteNodesSafe(engineDir) {
  const nodes = []
  const favDir = path.join(engineDir, 'favorites')
  try {
    for (const entry of fs.readdirSync(favDir, { withFileTypes: true })) {
      if (!entry.isFile() || !ARCHIVE_FAVORITE_RE.test(entry.name)) continue
      try {
        const parsed = JSON.parse(
          fs.readFileSync(path.join(favDir, entry.name), 'utf8'),
        )
        if (
          parsed &&
          typeof parsed === 'object' &&
          typeof parsed.name === 'string' &&
          parsed.name
        ) {
          nodes.push(parsed)
        }
      } catch {}
    }
  } catch {}
  return nodes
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

function sweepStaleOverlayCandidates(overlayDir) {
  try {
    for (const entry of fs.readdirSync(overlayDir, { withFileTypes: true })) {
      if (entry.isFile() && CANDIDATE_OVERLAY_RE.test(entry.name)) {
        try {
          fs.rmSync(path.join(overlayDir, entry.name), { force: true })
        } catch {}
      }
    }
  } catch {}
}

function findCatchAllRule(rules) {
  if (!Array.isArray(rules)) return null
  for (const r of rules) {
    if (typeof r === 'string' && r.trimStart().toUpperCase().startsWith('MATCH,')) {
      return r.trim()
    }
  }
  return null
}

/**
 * Reusable native engine host factory (used by CLI entrypoint and unit tests).
 * - N2: `profile-composer.ts` decides target group, created groups, group appends,
 *   and catch-all rule delta; only minimal delta is written into overlay JSON.
 * - N3: Rust's atomic commit of `runtime-overlay/<uid>.json` (including `removed: true`
 *   tombstone) is the single commit point; `pending-commit.json` + `uncertain-state.json`
 *   enable deterministic reconciliation across timeouts, crashes, and restarts.
 * - N4: `gracefulShutdown` shares a single deadline across drain, pending IPC, and HTTP
 *   socket teardown so `shutdown-ack` is reliably emitted before Rust's kill timeout.
 */
async function createNativeEngineHost({
  appHome,
  engineDir,
  mihomoBin,
  predecessorStateDir = '',
  sendParentMessage = (msg) => {
    try {
      process.stdout.write(JSON.stringify(msg) + '\n')
    } catch {}
  },
  autoSchedule = true,
  nowFn = () => Date.now(),
  _patrolRunner,
  _screenRunner,
  _screenProbe,
  _inspectOs,
  ownAppDirs = [],
  reloadTimeoutMs = 25000,
  liveProxiesTimeoutMs = 5000,
  bindHttp = true,
} = {}) {
  const resolvedAppHome = stripWinVerbatim(appHome).trim()
  const resolvedEngineDir =
    stripWinVerbatim(engineDir).trim() ||
    (resolvedAppHome ? path.join(resolvedAppHome, 'line-engine') : '')
  const resolvedMihomoBin = stripWinVerbatim(mihomoBin).trim()

  if (!resolvedAppHome || !resolvedEngineDir || !resolvedMihomoBin) {
    throw new Error(
      'Missing required configuration (VFC_APP_HOME / VFC_ENGINE_DIR / VFC_MIHOMO_BIN)',
    )
  }

  fs.mkdirSync(resolvedEngineDir, { recursive: true })
  const profilesDir = path.join(resolvedAppHome, 'profiles')
  const overlayDir = path.join(resolvedEngineDir, 'runtime-overlay')
  const pendingCommitsDir = path.join(resolvedEngineDir, 'pending-commits')
  const uncertainStatesDir = path.join(resolvedEngineDir, 'uncertain-states')
  const legacyPendingCommitPath = path.join(
    resolvedEngineDir,
    'pending-commit.json',
  )
  const legacyUncertainStatePath = path.join(
    resolvedEngineDir,
    'uncertain-state.json',
  )
  fs.mkdirSync(overlayDir, { recursive: true })
  fs.mkdirSync(pendingCommitsDir, { recursive: true })
  fs.mkdirSync(uncertainStatesDir, { recursive: true })
  sweepStaleOverlayCandidates(overlayDir)

  const logToParent = (level, message) => {
    sendParentMessage({
      type: 'log',
      level: String(level || 'INFO'),
      message: String(message || '').slice(0, 1024),
    })
  }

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

  const yamlLib = await import(pathToFileURL(stripWinVerbatim(yamlPath)).href)
  const composerLib = await import(
    pathToFileURL(stripWinVerbatim(composerPath)).href
  )
  const qualityLib = await import(
    pathToFileURL(stripWinVerbatim(qualityPath)).href
  )

  const pendingParentRequests = new Map()
  let requestSeq = 0
  let shuttingDown = false
  let shutdownPromise = null
  let lineEngine = null
  let server = null
  let port = 0
  const token = crypto.randomBytes(32).toString('hex')
  const expectedAuth = `Bearer ${token}`

  function pendingCommitPathFor(uid) {
    const safeUid = sanitizeUidForFilename(uid)
    if (!safeUid) return ''
    return path.join(pendingCommitsDir, `${safeUid}.json`)
  }

  function uncertainStatePathFor(uid) {
    const safeUid = sanitizeUidForFilename(uid)
    if (!safeUid) return ''
    return path.join(uncertainStatesDir, `${safeUid}.json`)
  }

  function persistUncertainState(uid, reason, extra = {}) {
    const safeUid = sanitizeUidForFilename(uid)
    const targetPath = safeUid
      ? uncertainStatePathFor(safeUid)
      : legacyUncertainStatePath
    try {
      atomicWriteJson(targetPath, {
        version: 1,
        uid: safeUid || undefined,
        paused: true,
        reason: String(reason || '状态未确认'),
        at: nowFn(),
        ...extra,
      })
    } catch {}
  }

  function clearUncertainState(uid) {
    const safeUid = sanitizeUidForFilename(uid)
    if (!safeUid) return
    const targetPath = uncertainStatePathFor(safeUid)
    try {
      if (targetPath && fs.existsSync(targetPath)) {
        fs.rmSync(targetPath, { force: true })
      }
    } catch {}
  }

  function clearPendingCommit(uid, expectedOpId) {
    const safeUid = sanitizeUidForFilename(uid)
    if (!safeUid) return false
    const targetPath = pendingCommitPathFor(safeUid)
    if (!targetPath || !fs.existsSync(targetPath)) return false
    if (expectedOpId) {
      const existing = readJsonStrict(targetPath)
      if (existing.error || existing.data?.opId !== expectedOpId) {
        return false
      }
    }
    try {
      fs.rmSync(targetPath, { force: true })
      return true
    } catch {
      return false
    }
  }

  function requestParent(type, payload = {}, timeoutMs = 25000) {
    const id = `${type}-${++requestSeq}`
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingParentRequests.delete(id)
        const err = new Error(`Parent IPC timeout for ${type}`)
        err.code = 'PARENT_IPC_TIMEOUT'
        reject(err)
      }, timeoutMs)
      pendingParentRequests.set(id, {
        resolve,
        reject,
        timer,
        type,
        uid: payload?.uid || '',
        opId: payload?.opId || '',
        revision: Number(payload?.revision || 0),
      })
      sendParentMessage({ type, id, ...payload })
    })
  }

  function handleParentReply(msg) {
    if (!msg || typeof msg !== 'object') return false
    if (msg.id && pendingParentRequests.has(msg.id)) {
      const pending = pendingParentRequests.get(msg.id)
      pendingParentRequests.delete(msg.id)
      clearTimeout(pending.timer)
      if (msg.ok) {
        pending.resolve(msg)
      } else {
        const err = new Error(
          msg.error || `Parent ${msg.type || pending.type} failed`,
        )
        if (msg.code) err.code = msg.code
        if (msg.rollbackFailed) err.rollbackFailed = true
        if (msg.rollbackError) err.rollbackError = msg.rollbackError
        pending.reject(err)
      }
      return true
    }
    return false
  }

  function loadNativeProfiles() {
    const profilesYamlPath = path.join(resolvedAppHome, 'profiles.yaml')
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

  function loadParsedBaseWithProviders(uid) {
    const raw = readBaseProfileYaml(uid)
    if (!raw) return null
    const rawParsedBase = composerLib.parseProfileYaml(raw)
    const rawInlineNames = new Set(
      (Array.isArray(rawParsedBase.proxies) ? rawParsedBase.proxies : [])
        .map((p) => p?.name)
        .filter((n) => typeof n === 'string' && n),
    )
    const rawProviderNames =
      rawParsedBase['proxy-providers'] &&
      typeof rawParsedBase['proxy-providers'] === 'object'
        ? Object.keys(rawParsedBase['proxy-providers']).filter(Boolean)
        : []
    let parsed = structuredClone(rawParsedBase)
    let providerNodes
    const syntheticAliasNames = new Set()
    if (parsed['proxy-providers']) {
      const loaded = loadTrustedFileProviders({
        parsedProfile: parsed,
        trustedRootDir: resolvedAppHome,
        composerLib,
      })
      providerNodes = loaded.providerNodes
      parsed = composerLib.expandProviderFrontNodes(parsed, providerNodes)
      const aliasesByProvider = new Map()
      if (Array.isArray(parsed.proxies)) {
        for (const proxy of parsed.proxies) {
          const m = /^A \| ([^|]+) \| /.exec(String(proxy?.name || ''))
          if (!m) continue
          if (!rawInlineNames.has(proxy.name)) {
            syntheticAliasNames.add(proxy.name)
          }
          const provName = m[1]
          const list = aliasesByProvider.get(provName) || []
          list.push(proxy.name)
          aliasesByProvider.set(provName, list)
        }
      }
      if (Array.isArray(parsed['proxy-groups'])) {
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
    return {
      parsedBase: parsed,
      rawParsedBase,
      providerNodes,
      syntheticAliasNames,
      rawProviderNames,
    }
  }

  let profilePublisher = null

  function resolveRoleSetsForProfile(uid, cfgOverride) {
    const targetUid = uid || getCurrentUid()
    const profileItem = findProfileItem(targetUid)
    const overlayExits =
      profilePublisher && targetUid
        ? profilePublisher.getOverlayExitsForProfile(targetUid)
        : []
    const cfg = cfgOverride || getActiveConfig(targetUid) || {}
    const favoriteNodes = readDiskFavoriteNodesSafe(resolvedEngineDir)
    return resolveVerifiedRoleSets({
      cfg,
      profileItem,
      overlayExits,
      favoriteNodes,
      composerLib,
    })
  }

  /**
   * N2 minimal overlay delta computed solely by `composerLib.composeChainProfile`:
   * - `proxies`: ONLY newly added verified overlay exits (never base proxies)
   * - `createdGroups`: ONLY newly created proxy-groups (e.g. `Proxies` / `默认分流`)
   * - `groupAppends`: ONLY newly added member names on existing proxy-groups
   * - `catchAllRule`: ONLY when catch-all `MATCH,...` changed/added
   */
  function buildOverlayPayloadForProfile(uid) {
    const safeUid = sanitizeUidForFilename(uid)
    if (!safeUid) {
      throw new Error(`Invalid profile UID for overlay: ${uid}`)
    }
    const overlayExits = profilePublisher
      ? profilePublisher.getOverlayExitsForProfile(safeUid)
      : []
    if (!overlayExits.length) {
      return {
        uid: safeUid,
        removeOverlay: true,
        expectedBaseCatchAll: '',
        targetGroup: '',
        proxies: [],
        createdGroups: [],
        groupAppends: [],
        catchAllRule: null,
      }
    }
    const loaded = loadParsedBaseWithProviders(safeUid)
    if (!loaded) {
      throw new Error(`Base profile YAML not found for UID "${safeUid}"`)
    }
    const {
      parsedBase,
      rawParsedBase,
      providerNodes,
      syntheticAliasNames,
      rawProviderNames,
    } = loaded
    const baseProxyByName = new Map(
      (Array.isArray(parsedBase.proxies) ? parsedBase.proxies : [])
        .filter((p) => p?.name)
        .map((p) => [p.name, p]),
    )
    const freshExits = []
    for (const exitNode of overlayExits) {
      if (!exitNode?.name) continue
      if (baseProxyByName.has(exitNode.name)) continue
      freshExits.push(exitNode)
    }
    if (!freshExits.length) {
      return {
        uid: safeUid,
        removeOverlay: true,
        expectedBaseCatchAll: findCatchAllRule(rawParsedBase.rules) || '',
        targetGroup: '',
        proxies: [],
        createdGroups: [],
        groupAppends: [],
        catchAllRule: null,
      }
    }

    const baseGroupsBefore = new Map()
    for (const grp of Array.isArray(rawParsedBase['proxy-groups'])
      ? rawParsedBase['proxy-groups']
      : []) {
      if (grp && typeof grp.name === 'string' && grp.name) {
        baseGroupsBefore.set(
          grp.name,
          new Set(Array.isArray(grp.proxies) ? grp.proxies : []),
        )
      }
    }
    const baseCatchAll = findCatchAllRule(rawParsedBase.rules)

    const composed = composerLib.composeChainProfile(
      parsedBase,
      freshExits,
      providerNodes ? { providerNodes } : {},
    )

    const baseNames = new Set(baseProxyByName.keys())
    const freshNameSet = new Set(freshExits.map((n) => n.name))
    const composedProxies = Array.isArray(composed?.profile?.proxies)
      ? composed.profile.proxies
      : []
    const overlayProxies = composedProxies.filter(
      (p) =>
        p &&
        typeof p.name === 'string' &&
        !baseNames.has(p.name) &&
        freshNameSet.has(p.name),
    )

    const createdGroups = []
    const groupAppends = []
    for (const grp of Array.isArray(composed?.profile?.['proxy-groups'])
      ? composed.profile['proxy-groups']
      : []) {
      if (!grp || typeof grp.name !== 'string' || !grp.name) continue
      const prevMembers = baseGroupsBefore.get(grp.name)
      if (!prevMembers) {
        const cleanGrp = structuredClone(grp)
        if (Array.isArray(cleanGrp.proxies)) {
          let strippedProviderAlias = false
          const usedProvidersFromAliases = new Set()
          cleanGrp.proxies = cleanGrp.proxies.filter((m) => {
            if (typeof m !== 'string' || !m) return false
            if (syntheticAliasNames.has(m)) {
              strippedProviderAlias = true
              const pm = /^A \| ([^|]+) \| /.exec(m)
              if (pm && rawProviderNames.includes(pm[1])) {
                usedProvidersFromAliases.add(pm[1])
              }
              return false
            }
            return true
          })
          if (strippedProviderAlias) {
            const providersToUse =
              usedProvidersFromAliases.size > 0
                ? [...usedProvidersFromAliases]
                : rawProviderNames
            if (providersToUse.length > 0) {
              const existingUse = Array.isArray(cleanGrp.use) ? cleanGrp.use : []
              cleanGrp.use = [...new Set([...existingUse, ...providersToUse])]
            }
          }
        }
        createdGroups.push(cleanGrp)
      } else {
        const added = (Array.isArray(grp.proxies) ? grp.proxies : []).filter(
          (m) =>
            typeof m === 'string' &&
            m &&
            !prevMembers.has(m) &&
            !syntheticAliasNames.has(m),
        )
        if (added.length > 0) {
          groupAppends.push({ name: grp.name, add: added })
        }
      }
    }

    const composedCatchAll = findCatchAllRule(composed?.profile?.rules)
    const catchAllRule =
      composedCatchAll && composedCatchAll !== baseCatchAll
        ? composedCatchAll
        : null

    const targetGroup =
      typeof composed?.group === 'string' && composed.group
        ? composed.group
        : 'Proxies'

    return {
      uid: safeUid,
      removeOverlay: overlayProxies.length === 0,
      expectedBaseCatchAll: baseCatchAll || '',
      targetGroup,
      proxies: overlayProxies,
      createdGroups,
      groupAppends,
      catchAllRule,
    }
  }

  function getActiveConfig(uidOverride) {
    const uid = uidOverride || getCurrentUid()
    if (!uid) return null
    const loaded = loadParsedBaseWithProviders(uid)
    if (!loaded) return null
    const { parsedBase, providerNodes } = loaded
    if (!profilePublisher) return parsedBase
    return profilePublisher.applyOverlayToParsedBase(parsedBase, uid, {
      providerNodes,
    })
  }

  /**
   * N3 single-commit-point transactional reload:
   * 1. Verifies live active UID and live base YAML SHA-256 against `baseFingerprint`.
   * 2. Stages candidate file (including `removed: true` tombstone when removing last exit).
   * 3. Durably writes `pending-commit.json` BEFORE sending `reload-request`.
   * 4. On explicit Rust rejection (not timeout/rollbackFailed), cleans up `pending-commit.json`.
   * 5. On timeout / lost confirmation / shutdown cut, preserves `pending-commit.json` and
   *    persists `uncertain-state.json` so restart reconciles deterministically against
   *    Rust's authoritative `runtime-overlay/<uid>.json`.
   */
  async function reloadCoreConfigForProfile({
    targetUid,
    revision = 0,
    prevRevision = 0,
    baseFingerprint = '',
    nextEntry = null,
    prevEntry = null,
  } = {}) {
    const uid = sanitizeUidForFilename(targetUid || getCurrentUid())
    if (!uid) {
      throw new Error('Cannot reload overlay: missing target profile UID')
    }
    const liveCurrentUid = getCurrentUid()
    if (liveCurrentUid !== uid) {
      const err = new Error(
        `当前激活订阅已从 "${uid}" 切换为 "${liveCurrentUid || 'none'}"，已取消本次覆盖层重载`,
      )
      err.code = 'PROFILE_CHANGED'
      throw err
    }

    const actualBaseFp = sha256Text(readBaseProfileYaml(uid))
    if (baseFingerprint && actualBaseFp !== baseFingerprint) {
      const err = new Error(
        `基础订阅 "${uid}" 已在提交前变更，已取消过期覆盖层重载`,
      )
      err.code = 'BASE_PROFILE_CHANGED'
      throw err
    }

    const payload = buildOverlayPayloadForProfile(uid)
    const opId = `${nowFn()}-${crypto.randomBytes(6).toString('hex')}`
    const effectiveFp = baseFingerprint || actualBaseFp
    const candidateFile = `${uid}.candidate.${opId}.json`
    const candidateAbs = path.join(overlayDir, candidateFile)

    const candidateBody = payload.removeOverlay
      ? {
          version: 1,
          uid,
          revision: Number(revision || 0),
          opId,
          baseFingerprint: effectiveFp,
          expectedBaseCatchAll: payload.expectedBaseCatchAll,
          removed: true,
          targetGroup: '',
          proxies: [],
          createdGroups: [],
          groupAppends: [],
          catchAllRule: null,
        }
      : {
          version: 1,
          uid,
          revision: Number(revision || 0),
          opId,
          baseFingerprint: effectiveFp,
          expectedBaseCatchAll: payload.expectedBaseCatchAll,
          removed: false,
          targetGroup: payload.targetGroup,
          proxies: payload.proxies,
          createdGroups: payload.createdGroups,
          groupAppends: payload.groupAppends,
          catchAllRule: payload.catchAllRule,
        }

    const uidPendingPath = pendingCommitPathFor(uid)
    if (uidPendingPath && fs.existsSync(uidPendingPath)) {
      const err = new Error(
        `订阅 "${uid}" 仍有未确认的覆盖层提交，已拒绝覆盖原待决日志`,
      )
      err.code = 'PENDING_COMMIT_UNRESOLVED'
      throw err
    }

    atomicWriteJson(candidateAbs, candidateBody)
    atomicWriteJson(uidPendingPath, {
      version: 1,
      uid,
      opId,
      revision: Number(revision || 0),
      expectedPrevRevision: Number(prevRevision || 0),
      baseFingerprint: effectiveFp,
      removeOverlay: Boolean(payload.removeOverlay),
      nextEntry: nextEntry ? structuredClone(nextEntry) : null,
      prevEntry: prevEntry ? structuredClone(prevEntry) : null,
      createdAt: nowFn(),
    })

    try {
      const reply = await requestParent(
        'reload-request',
        {
          uid,
          opId,
          revision: Number(revision || 0),
          expectedPrevRevision: Number(prevRevision || 0),
          baseFingerprint: effectiveFp,
          candidateFile,
          removeOverlay: Boolean(payload.removeOverlay),
        },
        reloadTimeoutMs,
      )
      return {
        ok: true,
        committedOpId: reply?.committedOpId || opId,
        committedRevision: Number(reply?.committedRevision ?? revision),
      }
    } catch (err) {
      try {
        if (fs.existsSync(candidateAbs)) {
          fs.rmSync(candidateAbs, { force: true })
        }
      } catch {}

      const uncertain =
        err?.code === 'PARENT_IPC_TIMEOUT' ||
        err?.code === 'SHUTDOWN_TIMEOUT' ||
        Boolean(err?.rollbackFailed)
      if (uncertain) {
        err.rollbackFailed = true
        const reason = `reload-request uncertain (${uid}, opId=${opId}): ${err?.message || err}`
        persistUncertainState(uid, reason, {
          opId,
          revision: Number(revision || 0),
        })
        profilePublisher?.markStateUncertain(reason, uid)
      } else {
        // Explicit synchronous rejection from Rust before commit -> safe to clear ONLY this (uid, opId).
        clearPendingCommit(uid, opId)
      }
      throw err
    }
  }

  /**
   * Reconciles a single profile's pending transaction against Rust's single commit
   * point (`runtime-overlay/<uid>.json`).
   * - `allowRevertUncommitted: true` is ONLY used on startup (after previous Rust exited).
   * - In-process (`allowRevertUncommitted: false`, before any new write):
   *   - If Rust ALREADY committed `pending.opId`, adopts `nextEntry` and clears this UID's journal.
   *   - Otherwise preserves `pending-commits/<uid>.json` untouched and blocks overwriting it.
   */
  function reconcileSingleProfilePending(
    uid,
    { allowRevertUncommitted = false } = {},
  ) {
    const safeUid = sanitizeUidForFilename(uid)
    if (!safeUid) {
      return { status: 'clean', action: 'clean' }
    }
    const uidPendingPath = pendingCommitPathFor(safeUid)
    const uidUncertainPath = uncertainStatePathFor(safeUid)
    const pendingRes = readJsonStrict(uidPendingPath)
    const uncertainRes = readJsonStrict(uidUncertainPath)

    if (pendingRes.exists) {
      if (
        pendingRes.error ||
        !pendingRes.data ||
        sanitizeUidForFilename(pendingRes.data.uid) !== safeUid
      ) {
        const reason = `订阅 ${safeUid} 的待决提交日志损坏，已保持自动发布暂停等待人工核对`
        persistUncertainState(safeUid, reason)
        profilePublisher?.markStateUncertain(reason, safeUid)
        return {
          status: 'unresolved',
          action: 'paused_corrupt_pending',
          uid: safeUid,
          reason,
        }
      }
      const pending = pendingRes.data
      const livePath = path.join(overlayDir, `${safeUid}.json`)
      const liveRes = readJsonStrict(livePath)
      if (liveRes.error) {
        const reason = `运行覆盖层 ${safeUid}.json 损坏，无法对账，已暂停自动发布`
        persistUncertainState(safeUid, reason, { opId: pending.opId })
        profilePublisher?.markStateUncertain(reason, safeUid)
        return {
          status: 'unresolved',
          action: 'paused_corrupt_overlay',
          uid: safeUid,
          reason,
        }
      }

      const committed = liveRes.data
      const committedMatchedNew =
        Boolean(committed) &&
        committed.opId === pending.opId &&
        Number(committed.revision) === Number(pending.revision)

      if (committedMatchedNew) {
        profilePublisher?.reconcileProfileEntry(safeUid, pending.nextEntry, {
          clearPaused: true,
          opId: pending.opId,
        })
        clearPendingCommit(safeUid, pending.opId)
        clearUncertainState(safeUid)
        logToParent(
          'INFO',
          `Reconciled committed overlay opId=${pending.opId} (uid=${safeUid}, rev=${pending.revision}, removed=${Boolean(pending.removeOverlay)}).`,
        )
        return {
          status: 'resolved',
          action: 'adopted_committed',
          uid: safeUid,
          revision: pending.revision,
        }
      }

      if (!allowRevertUncommitted) {
        const reason = `订阅 ${safeUid} 存在未确认的在途覆盖层提交（opId=${pending.opId}），已保留本地变更待重启或状态确认后同步`
        persistUncertainState(safeUid, reason, {
          opId: pending.opId,
          revision: Number(pending.revision || 0),
        })
        profilePublisher?.markStateUncertain(reason, safeUid)
        return {
          status: 'unresolved',
          action: 'pending_in_flight',
          uid: safeUid,
          reason,
        }
      }

      const expectedPrevRev = Number(pending.expectedPrevRevision || 0)
      const committedMatchesPrev =
        (!committed && expectedPrevRev === 0) ||
        (Boolean(committed) &&
          Number(committed.revision || 0) === expectedPrevRev &&
          committed.opId !== pending.opId)

      if (committedMatchesPrev) {
        const currentEntry = profilePublisher?.getProfileEntry(safeUid)
        if (Number(currentEntry?.revision || 0) !== expectedPrevRev) {
          profilePublisher?.reconcileProfileEntry(safeUid, pending.prevEntry, {
            clearPaused: true,
            opId: pending.opId,
          })
        } else {
          clearPendingCommit(safeUid, pending.opId)
          clearUncertainState(safeUid)
          profilePublisher?.clearProfileUncertain(safeUid)
          profilePublisher?.gcRetiredFavorites()
        }
        logToParent(
          'INFO',
          `Reconciled uncommitted overlay opId=${pending.opId} (uid=${safeUid}, kept prev rev=${expectedPrevRev}).`,
        )
        return {
          status: 'resolved',
          action: 'kept_previous',
          uid: safeUid,
          revision: expectedPrevRev,
        }
      }

      const reason = `覆盖层对账版本冲突（uid=${safeUid}, pendingRev=${pending.revision}, liveRev=${committed?.revision ?? 'none'}），已暂停自动发布`
      persistUncertainState(safeUid, reason, { opId: pending.opId })
      profilePublisher?.markStateUncertain(reason, safeUid)
      return {
        status: 'unresolved',
        action: 'paused_conflict',
        uid: safeUid,
        reason,
      }
    }

    if (uncertainRes.exists) {
      const reason =
        uncertainRes.data?.reason ||
        `订阅 ${safeUid} 上次提交状态未确认，已保持自动发布暂停`
      profilePublisher?.markStateUncertain(reason, safeUid)
      return {
        status: 'unresolved',
        action: 'kept_paused',
        uid: safeUid,
        reason,
      }
    }

    return { status: 'clean', action: 'clean', uid: safeUid }
  }

  async function beforeProfileWriteGuard(uid) {
    const safeUid = sanitizeUidForFilename(uid)
    if (!safeUid) return
    const res = reconcileSingleProfilePending(safeUid, {
      allowRevertUncommitted: false,
    })
    if (res.status === 'unresolved') {
      const err = new Error(
        res.reason || `订阅 "${safeUid}" 存在未确认的覆盖层提交`,
      )
      err.code = 'PENDING_COMMIT_UNRESOLVED'
      throw err
    }
  }

  /**
   * N3 GC guard: protects every favorite `refKey` referenced in ANY profile's
   * pending commit (`nextEntry` OR `prevEntry`) so deleting a shared favorite
   * on profile V can never garbage-collect a `retired-favorites/` backing file
   * still needed to reconcile profile U. Fails closed (`deferGc: true`) if any
   * pending journal cannot be read cleanly.
   */
  function getPendingProtectedFavoriteKeys() {
    const keys = new Set()
    const filesToInspect = []
    if (fs.existsSync(legacyPendingCommitPath)) {
      filesToInspect.push(legacyPendingCommitPath)
    }
    try {
      if (fs.existsSync(pendingCommitsDir)) {
        for (const entry of fs.readdirSync(pendingCommitsDir, {
          withFileTypes: true,
        })) {
          if (entry.isFile() && entry.name.endsWith('.json')) {
            filesToInspect.push(path.join(pendingCommitsDir, entry.name))
          }
        }
      }
    } catch {
      return { deferGc: true, keys: [] }
    }
    for (const filePath of filesToInspect) {
      const res = readJsonStrict(filePath)
      if (res.error || !res.data || typeof res.data !== 'object' || Array.isArray(res.data)) {
        return { deferGc: true, keys: [] }
      }
      // N3 memo: Match reconcileSingleProfilePending's structural validation so
      // an externally replaced `{}` or mismatched/missing `uid`/`opId` fails
      // closed and defers GC instead of treating it as empty references.
      const dataUid = sanitizeUidForFilename(res.data.uid)
      const isPerUidFile = path.dirname(filePath) === pendingCommitsDir
      const expectedFileUid = isPerUidFile
        ? sanitizeUidForFilename(path.basename(filePath, '.json'))
        : dataUid
      const hasValidOpId =
        typeof res.data.opId === 'string' && res.data.opId.trim().length > 0
      if (!dataUid || (isPerUidFile && dataUid !== expectedFileUid) || !hasValidOpId) {
        return { deferGc: true, keys: [] }
      }
      for (const entry of [res.data.nextEntry, res.data.prevEntry]) {
        for (const ref of entry?.refs || []) {
          if (ref?.sourceKind === 'favorite' && typeof ref.refKey === 'string' && ref.refKey) {
            keys.add(path.basename(ref.refKey))
          }
        }
      }
    }
    return { deferGc: false, keys: [...keys] }
  }

  profilePublisher = createProfilePublisher({
    engineDir: resolvedEngineDir,
    composerLib,
    getCurrentUid,
    readBaseProfileYaml,
    getPendingProtectedFavoriteKeys,
    beforeProfileWrite: beforeProfileWriteGuard,
    writeManifestJson: (filePath, data, meta = {}) => {
      atomicWriteJson(filePath, data)
      if (meta?.uid) {
        clearPendingCommit(meta.uid, meta.opId)
        clearUncertainState(meta.uid)
      }
    },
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
        const live = await requestParent(
          'live-proxies-request',
          {},
          liveProxiesTimeoutMs,
        ).catch(() => null)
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
      readExcludedFavoriteKeysForEngine(resolvedEngineDir, qualityLib),
    getExcludedIdentities: () =>
      readExcludedIdentitiesForEngine(resolvedEngineDir, qualityLib),
    resolveRefIdentity: (ref, node) => {
      let labels = {}
      try {
        const labelsPath = path.join(resolvedEngineDir, 'stable-labels.json')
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
    reloadCoreConfig: (opts) => reloadCoreConfigForProfile(opts),
    runSerialized: runConfigMutation,
    writeLog: logToParent,
  })

  /**
   * N3 deterministic per-UID startup reconciliation against Rust's single commit
   * point (`runtime-overlay/<uid>.json`) + N2 baseline fingerprint drift detection.
   * Runs BEFORE scheduler / auto-publish starts.
   */
  function reconcilePendingStateOnStartup() {
    // 1. Migrate or pause on legacy root-level pending-commit.json / uncertain-state.json
    const legacyPendingRes = readJsonStrict(legacyPendingCommitPath)
    if (legacyPendingRes.exists) {
      const legacyUid = sanitizeUidForFilename(legacyPendingRes.data?.uid)
      if (legacyPendingRes.error || !legacyUid) {
        const reason = '待决提交日志损坏，已保持自动发布暂停等待人工核对'
        persistUncertainState('', reason)
        profilePublisher.markStateUncertain(reason)
        return { action: 'paused_corrupt_pending' }
      }
      const migratedPath = pendingCommitPathFor(legacyUid)
      if (migratedPath && !fs.existsSync(migratedPath)) {
        fs.renameSync(legacyPendingCommitPath, migratedPath)
      } else {
        try {
          fs.rmSync(legacyPendingCommitPath, { force: true })
        } catch {}
      }
    }

    const legacyUncertainRes = readJsonStrict(legacyUncertainStatePath)
    if (legacyUncertainRes.exists) {
      const legacyUid = sanitizeUidForFilename(legacyUncertainRes.data?.uid)
      if (legacyUid) {
        const migratedPath = uncertainStatePathFor(legacyUid)
        if (migratedPath && !fs.existsSync(migratedPath)) {
          fs.renameSync(legacyUncertainStatePath, migratedPath)
        } else {
          try {
            fs.rmSync(legacyUncertainStatePath, { force: true })
          } catch {}
        }
      } else {
        const reason =
          legacyUncertainRes.data?.reason || '上次提交状态未确认，已保持自动发布暂停'
        profilePublisher.markStateUncertain(reason)
      }
    }

    // 2. Reconcile ALL per-UID pending-commits and uncertain-states
    const trackedUids = new Set()
    for (const dir of [pendingCommitsDir, uncertainStatesDir]) {
      try {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
          if (!entry.isFile() || !entry.name.endsWith('.json')) continue
          const uid = sanitizeUidForFilename(entry.name.slice(0, -5))
          if (uid) trackedUids.add(uid)
        }
      } catch {}
    }

    const byProfile = {}
    let primaryResult = null
    const currentUid = sanitizeUidForFilename(getCurrentUid())
    for (const uid of trackedUids) {
      const res = reconcileSingleProfilePending(uid, {
        allowRevertUncommitted: true,
      })
      byProfile[uid] = res
      if (uid === currentUid || !primaryResult) {
        primaryResult = res
      }
    }

    // 3. First-time migration helper & N2 baseline drift check for active profile
    let baselineDrifted = false
    if (currentUid && (!byProfile[currentUid] || byProfile[currentUid].status !== 'unresolved')) {
      try {
        const livePath = path.join(overlayDir, `${currentUid}.json`)
        const entry = profilePublisher.getProfileEntry(currentUid)
        const rawBase = readBaseProfileYaml(currentUid)
        const actualFp = rawBase ? sha256Text(rawBase) : ''
        if (entry && Array.isArray(entry.refs) && entry.refs.length > 0) {
          if (!fs.existsSync(livePath)) {
            const payload = buildOverlayPayloadForProfile(currentUid)
            if (!payload.removeOverlay) {
              atomicWriteJson(livePath, {
                version: 1,
                uid: currentUid,
                revision: Number(entry.revision || 0),
                opId: 'startup-materialize',
                baseFingerprint: actualFp || String(entry.baseFingerprint || ''),
                expectedBaseCatchAll: payload.expectedBaseCatchAll,
                removed: false,
                targetGroup: payload.targetGroup,
                proxies: payload.proxies,
                createdGroups: payload.createdGroups,
                groupAppends: payload.groupAppends,
                catchAllRule: payload.catchAllRule,
              })
            }
          } else if (actualFp) {
            const liveRes = readJsonStrict(livePath)
            const liveData = liveRes.data
            if (
              liveData &&
              !liveData.removed &&
              liveData.baseFingerprint &&
              liveData.baseFingerprint !== actualFp
            ) {
              baselineDrifted = true
              logToParent(
                'WARN',
                `Detected base profile fingerprint drift on startup for uid=${currentUid} (overlayFp=${String(liveData.baseFingerprint).slice(0, 12)}, actualFp=${actualFp.slice(0, 12)}); recomposition required.`,
              )
            }
          }
        }
      } catch (err) {
        logToParent(
          'WARN',
          `Initial runtime overlay check skipped: ${err?.message || err}`,
        )
      }
    }

    const baselineDriftedUid = baselineDrifted ? currentUid : ''
    if (primaryResult && primaryResult.action !== 'clean') {
      return {
        ...primaryResult,
        byProfile,
        baselineDrifted,
        baselineDriftedUid,
      }
    }
    if (baselineDrifted) {
      return {
        action: 'baseline_drifted',
        uid: currentUid,
        byProfile,
        baselineDrifted: true,
        baselineDriftedUid,
      }
    }
    return {
      action: 'clean',
      byProfile,
      baselineDrifted: false,
      baselineDriftedUid: '',
    }
  }

  async function reconcileStaleBaseline(uidOverride) {
    const targetUid = sanitizeUidForFilename(uidOverride || getCurrentUid())
    if (!targetUid) return { ok: false, skipped: 'no_active_profile' }
    try {
      return await profilePublisher.reconcileStaleBaseline({
        targetUid,
        isUpToDate: (uid, actualFp) => {
          const livePath = path.join(overlayDir, `${uid}.json`)
          const liveRes = readJsonStrict(livePath)
          return Boolean(
            liveRes.exists &&
              !liveRes.error &&
              liveRes.data &&
              !liveRes.data.removed &&
              liveRes.data.baseFingerprint === actualFp,
          )
        },
      })
    } catch (err) {
      logToParent(
        'WARN',
        `Stale baseline recomposition failed for ${targetUid} (preserving updated subscription route): ${err?.message || err}`,
      )
      return {
        ok: false,
        error: err?.message || String(err),
        code: err?.code,
      }
    }
  }

  const startupReconciliation = reconcilePendingStateOnStartup()

  const nativeMutex = createRuntimeMutexGuard({
    ...(typeof _inspectOs === 'function' ? { inspectOs: _inspectOs } : {}),
    getManagedPids: () => [process.pid, process.ppid].filter((p) => Number.isInteger(p) && p > 0),
    // R27-01c: NEVER add `path.dirname(resolvedMihomoBin)` to `ownAppDirs` so a
    // shared Mihomo binary directory never masks external original Clash Verge!
    getOwnAppDirs: () =>
      [
        resolvedAppHome,
        resolvedEngineDir,
        ...(Array.isArray(ownAppDirs) ? ownAppDirs : []),
      ].filter(Boolean),
    pollIntervalMs: 0,
    logger: logToParent,
  })
  nativeMutex.evaluateNow({ markActive: true, reason: 'native_host_startup' })

  lineEngine = createLineEngine({
    mihomoBin: resolvedMihomoBin,
    coreHome: resolvedAppHome,
    engineDir: resolvedEngineDir,
    predecessorStateDir: predecessorStateDir || undefined,
    composerLib,
    qualityLib,
    getActiveConfig: () => getActiveConfig(),
    getCurrentUid,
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
    autoSchedule,
    nowFn,
    _patrolRunner,
    _screenRunner,
    _screenProbe,
    writeLog: logToParent,
  })

  if (bindHttp) {
    server = http.createServer(async (req, res) => {
      const sendJson = (status, data) => {
        if (res.writableEnded || res.destroyed) return
        res.writeHead(status, {
          'Content-Type': 'application/json; charset=utf-8',
        })
        res.end(JSON.stringify(data))
      }
      try {
        if (shuttingDown) {
          sendJson(503, { error: 'Engine shutting down' })
          return
        }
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
        if (
          pathname === '/api/line-engine/patrol/start' &&
          req.method === 'POST'
        ) {
          const st = await lineEngine.startPatrol()
          sendJson(200, st)
          return
        }
        if (
          pathname === '/api/line-engine/patrol/stop' &&
          req.method === 'POST'
        ) {
          const st = lineEngine.stopPatrol()
          sendJson(200, st)
          return
        }
        if (
          pathname === '/api/line-engine/screen/start' &&
          req.method === 'POST'
        ) {
          const body = await readJsonBody(req)
          const st = await lineEngine.startScreen({
            skipDownload: Boolean(body?.skipDownload),
          })
          sendJson(200, st)
          return
        }
        if (
          pathname === '/api/line-engine/screen/stop' &&
          req.method === 'POST'
        ) {
          const st = lineEngine.stopScreen()
          sendJson(200, st)
          return
        }
        if (
          pathname === '/api/line-engine/conditions' &&
          req.method === 'POST'
        ) {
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
        if (pathname === '/api/line-engine/primary' && req.method === 'POST') {
          const body = await readJsonBody(req)
          const out = lineEngine.togglePrimary({
            key: typeof body?.key === 'string' ? body.key : '',
            label: typeof body?.label === 'string' ? body.label : '',
            primary: Boolean(body?.primary),
          })
          sendJson(200, out)
          return
        }
        if (pathname === '/api/line-archive/stamp' && req.method === 'GET') {
          sendJson(200, { stamp: readArchiveStamp(resolvedEngineDir) })
          return
        }
        if (pathname === '/api/line-archive/bundle' && req.method === 'GET') {
          sendJson(200, { files: readArchiveSnapshot(resolvedEngineDir) })
          return
        }
        if (
          pathname === '/api/line-engine/protection/status' &&
          req.method === 'GET'
        ) {
          const mutexStatus = nativeMutex.getLastResult()
          sendJson(200, {
            capabilities: buildProtectionCapabilityMatrix({
              mutexStatus,
            }),
            runtimeMutex: mutexStatus,
          })
          return
        }
        if (
          pathname === '/api/line-engine/protection/check-conflict' &&
          req.method === 'POST'
        ) {
          const body = await readJsonBody(req)
          const resMutex = nativeMutex.evaluateNow({
            reason:
              typeof body?.reason === 'string' && body.reason
                ? body.reason
                : 'native_host_check',
          })
          sendJson(200, resMutex)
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
    port = typeof addr === 'object' && addr ? addr.port : 0
    if (!port) throw new Error('Failed to bind native engine host port')
  }

  /**
   * N4 shared-deadline bounded shutdown:
   * - Reserves a tail margin (min 500ms or 15% of budget) for persisting uncertain state,
   *   cancelling dangling parent IPC, forcibly closing stuck HTTP connections, and
   *   emitting `shutdown-ack` BEFORE Rust's hard-kill deadline.
   */
  async function gracefulShutdown({ timeoutMs = 6000 } = {}) {
    if (shutdownPromise) return shutdownPromise
    shuttingDown = true
    const budgetMs = Math.max(250, Number(timeoutMs) || 6000)
    const tailMarginMs = Math.min(500, Math.max(80, Math.floor(budgetMs * 0.15)))
    const drainDeadline = Date.now() + Math.max(100, budgetMs - tailMarginMs)

    shutdownPromise = (async () => {
      nativeMutex.dispose()
      const drainBudget = Math.max(50, drainDeadline - Date.now())
      const drain = await lineEngine.disposeAndWait(drainBudget)

      const remainingForQueue = Math.max(0, drainDeadline - Date.now())
      let mutationSettled = true
      if (remainingForQueue > 0) {
        let qTimer = null
        await Promise.race([
          mutationQueue,
          new Promise((resolve) => {
            qTimer = setTimeout(() => {
              mutationSettled = false
              resolve()
            }, remainingForQueue)
          }),
        ])
        if (qTimer) clearTimeout(qTimer)
      } else {
        // Probe whether mutationQueue is already resolved without waiting.
        mutationSettled = await Promise.race([
          mutationQueue.then(() => true),
          new Promise((resolve) => setTimeout(() => resolve(false), 10)),
        ])
      }

      // Cancel dangling parent IPC requests FIRST so in-flight HTTP handlers unwind
      // cleanly and never stall `server.close()`.
      let hadDanglingReload = false
      for (const [id, pending] of pendingParentRequests.entries()) {
        clearTimeout(pending.timer)
        if (pending.type === 'reload-request') {
          hadDanglingReload = true
          persistUncertainState(
            pending.uid || '',
            '关停超时时仍有在途重载请求，重启后将按覆盖层版本对账',
            {
              opId: pending.opId || undefined,
              revision: pending.revision || undefined,
            },
          )
        }
        const err = new Error('Engine shutdown deadline reached')
        err.code = 'SHUTDOWN_TIMEOUT'
        pending.reject(err)
        pendingParentRequests.delete(id)
      }
      if (hadDanglingReload) {
        mutationSettled = false
        // Yield a microtask turn so the unwinding catch block finishes cleanly.
        await new Promise((resolve) => setTimeout(resolve, 15))
      }

      if (server) {
        await Promise.race([
          new Promise((resolve) => {
            let forceTimer = null
            const done = () => {
              if (forceTimer) clearTimeout(forceTimer)
              resolve()
            }
            try {
              server.close(done)
              if (typeof server.closeAllConnections === 'function') {
                if (hadDanglingReload) {
                  server.closeAllConnections()
                } else {
                  // Allow already-completed HTTP responses a brief grace window to flush.
                  forceTimer = setTimeout(() => {
                    try {
                      server.closeAllConnections()
                    } catch {}
                  }, 150)
                  if (typeof forceTimer.unref === 'function') forceTimer.unref()
                }
              }
            } catch {
              done()
            }
          }),
          new Promise((resolve) => setTimeout(resolve, 250)),
        ])
      }

      if (!hadDanglingReload) {
        sweepStaleOverlayCandidates(overlayDir)
      }

      const settled = Boolean(
        drain.settled && mutationSettled && !hadDanglingReload,
      )
      const summary = {
        settled,
        timedOut: !settled,
        patrolRunning: Boolean(drain.patrolRunning),
        screenRunning: Boolean(drain.screenRunning),
      }
      sendParentMessage({ type: 'shutdown-ack', ...summary })
      return summary
    })()
    return shutdownPromise
  }

  return {
    port,
    token,
    engineDir: resolvedEngineDir,
    overlayDir,
    pendingCommitsDir,
    uncertainStatesDir,
    pendingCommitPathFor,
    uncertainStatePathFor,
    startupReconciliation,
    lineEngine,
    profilePublisher,
    composerLib,
    qualityLib,
    loadParsedBaseWithProviders,
    resolveRoleSetsForProfile,
    buildOverlayPayloadForProfile,
    getActiveConfig,
    reconcileStaleBaseline,
    handleParentReply,
    gracefulShutdown,
  }
}

async function main() {
  const host = await createNativeEngineHost({
    appHome: process.env.VFC_APP_HOME,
    engineDir: process.env.VFC_ENGINE_DIR,
    mihomoBin: process.env.VFC_MIHOMO_BIN,
    predecessorStateDir: process.env.VFC_PREDECESSOR_STATE_DIR || '',
    bindHttp: true,
  })

  let exiting = false
  const runShutdownAndExit = async (timeoutMs = 6000) => {
    if (exiting) return
    exiting = true
    try {
      await host.gracefulShutdown({ timeoutMs })
    } catch {}
    process.stdout.write('', () => {
      process.exit(0)
    })
    setTimeout(() => process.exit(0), 200).unref()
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
      void runShutdownAndExit(Number(msg.timeoutMs) || 6000)
      return
    }
    if (msg?.type === 'profile-updated') {
      void host.reconcileStaleBaseline(
        typeof msg.uid === 'string' ? msg.uid : undefined,
      )
      return
    }
    host.handleParentReply(msg)
  })
  rl.on('close', () => {
    void runShutdownAndExit(4000)
  })
  process.stdin.on('end', () => {
    void runShutdownAndExit(4000)
  })

  process.stdout.write(
    JSON.stringify({ type: 'ready', port: host.port, token: host.token }) + '\n',
  )
  if (host.startupReconciliation?.baselineDriftedUid) {
    void host.reconcileStaleBaseline(
      host.startupReconciliation.baselineDriftedUid,
    )
  }
}

if (require.main === module) {
  main().catch((err) => {
    process.stderr.write(`[native-engine-host] fatal: ${err?.stack || err}\n`)
    process.exit(1)
  })
}

module.exports = {
  createNativeEngineHost,
  readArchiveStamp,
  readArchiveSnapshot,
  sanitizeUidForFilename,
}
