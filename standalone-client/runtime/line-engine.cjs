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
  SOURCE_META_MAX_AGE_MS,
  DEFAULT_SOURCE_COUNTRIES,
  DEFAULT_MIN_ADVERTISED_MBPS,
  DEFAULT_MAX_TOTAL_USERS,
  atomicWrite,
  computeOvpnContentHash,
  computeProxyConfigFingerprint,
  evaluateSourceQualification,
  fetchVpnGateCandidates,
  httpGetViaProxy,
  httpGetViaProxyWithMeta,
  httpsDownloadViaProxy,
  loadCachedOvpnCandidates,
  parseOvpnToMihomoNode,
  probeEndpointViaProxy,
  readSourceMetaStore,
} = require('./ovpn-feed.cjs')
const {
  buildFavoriteRef,
  resolveVerifiedRoleSets,
} = require('./profile-publisher.cjs')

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
  'IpObservedAt',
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

const hostOf = (node) => {
  const raw = String(node?.server || '')
    .trim()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '')
  if (!raw) return ''
  // C1 · P1-09: Canonicalize IPv6 literals per RFC 5952 via WHATWG URL so
  // equivalent forms like `[2001:db8::1]` and `2001:0db8:0:0:0:0:0:1` map to
  // the exact same normalized host and never count as two independent fronts.
  if (net.isIPv6(raw)) {
    try {
      return new URL(`http://[${raw}]`).hostname.replace(/^\[|\]$/g, '').toLowerCase()
    } catch {}
  }
  return raw.toLowerCase()
}

const CANONICAL_OVPN_ID_RE = /^OVPN (TCP|UDP) ([^:\s]+):(\d+) ([a-f0-9]{8})$/i
const CANONICAL_HTTPS_ID_RE = /^HTTPS ([^:\s]+):(\d+) ([a-f0-9]{8})$/i

function endpointFromProfileId(id) {
  const trimmed = String(id || '').trim()
  let m = CANONICAL_OVPN_ID_RE.exec(trimmed)
  if (m) {
    const proto = m[1].toLowerCase()
    const server = hostOf({ server: m[2] })
    const port = Number(m[3])
    if (server && Number.isInteger(port) && port > 0) {
      return `openvpn|${proto}||${server}:${port}`
    }
  }
  m = CANONICAL_HTTPS_ID_RE.exec(trimmed)
  if (m) {
    const server = hostOf({ server: m[1] })
    const port = Number(m[2])
    if (server && Number.isInteger(port) && port > 0) {
      return `http||tls|${server}:${port}`
    }
  }
  return ''
}

function isCanonicalProfileId(value) {
  const trimmed = String(value || '').trim()
  return CANONICAL_OVPN_ID_RE.test(trimmed) || CANONICAL_HTTPS_ID_RE.test(trimmed)
}

function nodeEndpointKey(node, composerLib) {
  if (!node || typeof node !== 'object') return ''
  if (typeof composerLib?.nodeEndpointSignature === 'function') {
    const sig = composerLib.nodeEndpointSignature(node)
    if (sig) return sig
  }
  const type = String(node.type || '').trim().toLowerCase()
  const proto = String(node.proto || '').trim().toLowerCase()
  const tls = node.tls === true ? 'tls' : ''
  const server = hostOf(node)
  const port = Number(node.port || 0)
  if (!type || !server || !Number.isInteger(port) || port <= 0) return ''
  return `${type}|${proto}|${tls}|${server}:${port}`
}

function patrolResultKey(node, composerLib) {
  const name = typeof node?.name === 'string' ? node.name : ''
  const ep = nodeEndpointKey(node, composerLib)
  return ep ? `${name}::${ep}` : name
}

/**
 * Interleaves front candidates round-robin by normalized host, keeping HK/TW
 * regional fronts first while retaining non-regional fronts for cross-host
 * secondary patrol verification and batched fallback (C1 · P1-09).
 */
function interleaveByHost(list) {
  const buckets = new Map()
  for (const node of list || []) {
    const h = hostOf(node)
    if (!h) continue
    let arr = buckets.get(h)
    if (!arr) {
      arr = []
      buckets.set(h, arr)
    }
    arr.push(node)
  }
  const interleaved = []
  let depth = 0
  let added = true
  while (added) {
    added = false
    for (const arr of buckets.values()) {
      if (depth < arr.length) {
        interleaved.push(arr[depth])
        added = true
      }
    }
    depth += 1
  }
  return interleaved
}

function orderFrontCandidatesByHost(fronts, composerLib) {
  const regional = []
  const other = []
  for (const node of fronts || []) {
    if (!hostOf(node)) continue
    if (composerLib?.isRegionalFront?.(node)) {
      regional.push(node)
    } else {
      other.push(node)
    }
  }
  return [...interleaveByHost(regional), ...interleaveByHost(other)]
}

/**
 * Selects a live front entry in bounded batches across the host-interleaved
 * front list (never permanently dropping candidates past index 8 while still
 * capping total attempts and respecting abort signals) (C1 · P1-09).
 */
async function selectLiveEntryWithDeps(
  fronts,
  signal,
  {
    startEntryFn,
    checkIpFn,
    batchSize = 8,
    maxAttempts = 24,
  } = {},
) {
  const list = Array.isArray(fronts) ? fronts : []
  const limit = Math.min(list.length, Math.max(1, Number(maxAttempts) || 24))
  const step = Math.max(1, Number(batchSize) || 8)
  for (let offset = 0; offset < limit; offset += step) {
    const batch = list.slice(offset, Math.min(offset + step, limit))
    for (const front of batch) {
      signal?.throwIfAborted?.()
      let entry
      try {
        entry = await startEntryFn(front, signal)
        await checkIpFn(entry.port, signal, front)
        return entry
      } catch (err) {
        if (entry && typeof entry.dispose === 'function') {
          await entry.dispose()
        }
        if (signal?.aborted) throw err
      }
    }
  }
  throw new Error('没有可用的前置 A 节点来执行巡检/筛选。')
}

const DEFAULT_BASE_BACKOFF_MS = 5 * 60 * 1000
const DEFAULT_MAX_BACKOFF_MS = 60 * 60 * 1000

/**
 * Persistent, clock-injectable scheduler state machine for patrol & screening
 * (C2 · P2-08): separates attempt / finish / success timestamps, honours user
 * cancellation across full intervals, applies bounded exponential backoff on
 * consecutive failures, and recalculates cleanly on interval edits or restart.
 */
function createTaskScheduler({
  stateFile,
  nowFn = () => Date.now(),
  baseBackoffMs = DEFAULT_BASE_BACKOFF_MS,
  maxBackoffMs = DEFAULT_MAX_BACKOFF_MS,
} = {}) {
  const emptyTask = () => ({
    lastAttemptAt: null,
    lastFinishedAt: null,
    lastSuccessAt: null,
    lastOutcome: 'idle',
    lastError: '',
    consecutiveFailures: 0,
    nextAutoRunAt: null,
  })
  const loadState = () => {
    const raw = stateFile ? readJsonSafe(stateFile, null) : null
    const clean = (src) => {
      if (!src || typeof src !== 'object') return emptyTask()
      return {
        lastAttemptAt: Number.isFinite(src.lastAttemptAt)
          ? Number(src.lastAttemptAt)
          : null,
        lastFinishedAt: Number.isFinite(src.lastFinishedAt)
          ? Number(src.lastFinishedAt)
          : null,
        lastSuccessAt: Number.isFinite(src.lastSuccessAt)
          ? Number(src.lastSuccessAt)
          : null,
        lastOutcome: ['idle', 'succeeded', 'failed', 'cancelled'].includes(
          src.lastOutcome,
        )
          ? src.lastOutcome
          : 'idle',
        lastError: typeof src.lastError === 'string' ? src.lastError : '',
        consecutiveFailures:
          Number.isInteger(src.consecutiveFailures) &&
          src.consecutiveFailures >= 0
            ? src.consecutiveFailures
            : 0,
        nextAutoRunAt: Number.isFinite(src.nextAutoRunAt)
          ? Number(src.nextAutoRunAt)
          : null,
      }
    }
    return {
      version: 1,
      patrol: clean(raw?.patrol),
      screen: clean(raw?.screen),
    }
  }

  const state = loadState()

  const persist = () => {
    if (!stateFile) return
    try {
      atomicWrite(stateFile, JSON.stringify(state, null, 2))
    } catch {}
  }

  const computeFailureBackoffMs = (failures) => {
    const count = Math.max(1, Number(failures) || 1)
    const exp = baseBackoffMs * Math.pow(2, count - 1)
    return Math.min(maxBackoffMs, exp)
  }

  return {
    getTask(task) {
      return { ...(state[task] || emptyTask()) }
    },
    seedLastSuccess(task, ts) {
      const t = state[task]
      if (!t || !Number.isFinite(ts) || t.lastSuccessAt !== null) return
      t.lastSuccessAt = Number(ts)
    },
    onStart(task, now = nowFn()) {
      const t = state[task]
      if (!t) return
      t.lastAttemptAt = now
      persist()
    },
    onSucceeded(task, intervalMs, now = nowFn()) {
      const t = state[task]
      if (!t) return
      t.lastFinishedAt = now
      t.lastSuccessAt = now
      t.lastOutcome = 'succeeded'
      t.lastError = ''
      t.consecutiveFailures = 0
      t.nextAutoRunAt = intervalMs > 0 ? now + intervalMs : null
      persist()
    },
    onCancelled(task, intervalMs, now = nowFn()) {
      const t = state[task]
      if (!t) return
      t.lastFinishedAt = now
      t.lastOutcome = 'cancelled'
      t.lastError = ''
      t.consecutiveFailures = 0
      t.nextAutoRunAt = intervalMs > 0 ? now + intervalMs : null
      persist()
    },
    onFailed(task, intervalMs, errMsg, now = nowFn()) {
      const t = state[task]
      if (!t) return
      t.lastFinishedAt = now
      t.lastOutcome = 'failed'
      t.lastError = String(errMsg || '')
      t.consecutiveFailures = (t.consecutiveFailures || 0) + 1
      const backoffMs = computeFailureBackoffMs(t.consecutiveFailures)
      t.nextAutoRunAt = intervalMs > 0 ? now + backoffMs : null
      persist()
    },
    onIntervalChanged(task, intervalMs, now = nowFn()) {
      const t = state[task]
      if (!t) return
      if (!(intervalMs > 0)) {
        t.nextAutoRunAt = null
      } else if (t.lastOutcome === 'failed' && t.consecutiveFailures > 0) {
        const anchor = t.lastFinishedAt ?? now
        const backoffMs = computeFailureBackoffMs(t.consecutiveFailures)
        t.nextAutoRunAt = anchor + backoffMs
      } else {
        const anchor = t.lastFinishedAt ?? t.lastSuccessAt
        t.nextAutoRunAt = anchor !== null ? anchor + intervalMs : now
      }
      persist()
    },
    shouldAutoRun(task, intervalMs, now = nowFn()) {
      if (!(intervalMs > 0)) return false
      const t = state[task]
      if (!t) return false
      if (t.nextAutoRunAt !== null) {
        return now >= t.nextAutoRunAt
      }
      const anchor = t.lastFinishedAt ?? t.lastSuccessAt ?? 0
      return now - anchor >= intervalMs
    },
  }
}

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

function normalizeTargetCountries(cond, fallback = null) {
  const raw =
    Array.isArray(cond?.targetCountries) && cond.targetCountries.length > 0
      ? cond.targetCountries
      : Array.isArray(cond?.countries) && cond.countries.length > 0
        ? cond.countries
        : fallback
  if (!Array.isArray(raw) || raw.length === 0) return undefined
  const clean = raw
    .map((c) => String(c || '').trim().toUpperCase())
    .filter(Boolean)
  return clean.length > 0 ? clean : undefined
}

function normalizeEngineConditions(cond = {}) {
  const targetCountries = normalizeTargetCountries(cond)
  if (!targetCountries) return { ...cond }
  return {
    ...cond,
    countries: targetCountries,
    targetCountries,
  }
}

function defaultEngineConditions(qualityLib) {
  const base = qualityLib.createDefaultScreeningConditions()
  return normalizeEngineConditions({
    ...base,
    favoriteMode: 'manual',
    parallel: 3,
    speedTestMiB: 8,
    maxProfiles: 0,
    patrolIntervalMinutes: 60,
    screenIntervalHours: 0,
    countries: ['JP'],
    targetCountries: ['JP'],
    maxTotalUsers: 100000,
    minAdvertisedMbps: 700,
  })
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

function clearPassCooldown(engineDir, profileId) {
  const normalized = String(profileId || '').trim().toUpperCase()
  if (!normalized) return false
  const file = path.join(
    engineDir,
    'retest-cooldown',
    `${sha256(normalized)}.json`,
  )
  if (!fs.existsSync(file)) return false
  fs.rmSync(file, { force: true })
  return true
}

function readQualityState(engineDir) {
  const file = path.join(engineDir, 'quality-state.json')
  const raw = readJsonSafe(file, null)
  if (raw && typeof raw === 'object' && raw.entries && typeof raw.entries === 'object') {
    return { version: 1, entries: raw.entries }
  }
  return { version: 1, entries: {} }
}

function writeQualityState(engineDir, state) {
  const file = path.join(engineDir, 'quality-state.json')
  atomicWrite(
    file,
    JSON.stringify(
      { version: 1, entries: state?.entries || {} },
      null,
      2,
    ),
  )
}

function resolveNodeIdentity(node, labels = {}, qualityLib, composerLib) {
  const extracted = qualityLib?.extractNodeIdentity?.(node)
  if (extracted?.identity) {
    return {
      identity: extracted.identity.toUpperCase(),
      protocol: extracted.protocol,
    }
  }
  const name = typeof node?.name === 'string' ? node.name.trim() : ''
  const ep = nodeEndpointKey(node, composerLib)
  if (name && labels && typeof labels === 'object') {
    for (const [id, mapped] of Object.entries(labels)) {
      if (mapped === name || id.toUpperCase() === name.toUpperCase()) {
        // C1 · P1-09: Only bind a label-mapped canonical ID when the concrete
        // node endpoint matches (or no endpoint conflict exists). Otherwise two
        // same-name different-endpoint nodes would collide in quality-state.json.
        const idEp = endpointFromProfileId(id)
        if (ep && idEp && ep !== idEp) {
          continue
        }
        const upper = id.toUpperCase()
        return {
          identity: upper,
          protocol: upper.startsWith('HTTPS ') ? 'https' : 'openvpn',
        }
      }
    }
  }
  if (isCanonicalProfileId(name)) {
    const nameEp = endpointFromProfileId(name)
    if (!ep || !nameEp || ep === nameEp) {
      const upper = name.toUpperCase()
      return {
        identity: upper,
        protocol: upper.startsWith('HTTPS ') ? 'https' : 'openvpn',
      }
    }
  }
  return {
    identity: sha256(ep ? `${name}::${ep}` : name).toUpperCase(),
    protocol: node?.type === 'http' && node?.tls === true ? 'https' : 'openvpn',
  }
}

function mapEnginePatrolState(state) {
  if (state === 'ok' || state === 'recovered') return 'ok'
  if (state === 'failed') return 'offline'
  if (state === 'noIp') return 'no_ip'
  return 'error'
}

/**
 * Persists patrol observations into `quality-state.json` (A2 / P1-07) using
 * `qualityLib.recordPatrolOutcome`. Whenever IP drift or offline recovery
 * invalidates a prior cooldown, the on-disk cooldown file is also removed so
 * restarts faithfully preserve re-screen eligibility.
 */
function syncPatrolQualityState({
  engineDir,
  nodes,
  rows,
  labels = {},
  favoriteIds = new Set(),
  now = Date.now(),
  qualityLib,
  composerLib,
}) {
  const state = readQualityState(engineDir)
  const rowByEndpointKey = new Map()
  const rowByNameKey = new Map()
  for (const row of rows || []) {
    if (!row?.key) continue
    if (typeof row.endpoint === 'string' && row.endpoint) {
      rowByEndpointKey.set(`${row.key}::${row.endpoint}`, row)
    }
    if (!rowByNameKey.has(row.key)) {
      rowByNameKey.set(row.key, row)
    }
  }
  const updatedIds = []
  const clearedCooldownIds = []

  for (const node of nodes || []) {
    if (!node?.name) continue
    const nameKey = sha256(node.name)
    const ep = nodeEndpointKey(node, composerLib)
    const row =
      (ep ? rowByEndpointKey.get(`${nameKey}::${ep}`) : undefined) ||
      rowByNameKey.get(nameKey)
    if (!row || row.state === 'pending') continue
    const { identity, protocol } = resolveNodeIdentity(
      node,
      labels,
      qualityLib,
      composerLib,
    )
    const existing = state.entries[identity]
    const baseEntry = existing
      ? {
          ...structuredClone(existing),
          identity,
          displayName: node.name || existing.displayName,
          favorite: favoriteIds.has(identity),
        }
      : qualityLib.createQualityEntry({
          identity,
          protocol,
          displayName: node.name,
          source: protocol === 'https' ? 'urnetwork' : 'engine',
          favorite: favoriteIds.has(identity),
        })

    const rowAt = Number.isFinite(row.at) ? row.at : now
    const updated = qualityLib.recordPatrolOutcome(
      baseEntry,
      {
        state: mapEnginePatrolState(row.state),
        ip: row.ip,
        latencyMs: Number.isFinite(row.ms) ? row.ms : null,
      },
      rowAt,
    )
    state.entries[identity] = updated
    updatedIds.push(identity)

    if (!qualityLib.shouldSkipForCooldown(updated, rowAt)) {
      if (clearPassCooldown(engineDir, identity)) {
        clearedCooldownIds.push(identity)
      }
    }
  }

  writeQualityState(engineDir, state)
  return { state, updatedIds, clearedCooldownIds }
}

/**
 * Persists ALL screening rows (`Passed`, `Filtered`, `Failed` / incomplete)
 * into `quality-state.json` (A1 + A2) via `qualityLib.applyScreeningResult`.
 * - New IP with incomplete quality immediately invalidates old score & cooldown.
 * - Confirmed-bad favorites record `quality.status === 'rejected'` while their
 *   `favorites/<hash>.json` file remains untouched (Option 1).
 */
function syncScreeningQualityState({
  engineDir,
  rows,
  labels = {},
  favoriteIds = new Set(),
  conditions,
  now = Date.now(),
  qualityLib,
  persist = true,
}) {
  const normConditions = normalizeEngineConditions(conditions)
  const state = readQualityState(engineDir)
  const appliedOutcomes = new Map()
  const cooldownClears = []
  for (const row of rows || []) {
    const identity = String(row?.Profile || '').trim().toUpperCase()
    if (!identity) continue
    const protocol = identity.startsWith('HTTPS ') ? 'https' : 'openvpn'
    const existing = state.entries[identity]
    const baseEntry = existing
      ? {
          ...structuredClone(existing),
          identity,
          displayName: labels[identity] || existing.displayName || row.Profile,
          favorite: favoriteIds.has(identity),
        }
      : qualityLib.createQualityEntry({
          identity,
          protocol,
          displayName: labels[identity] || row.Profile,
          source: protocol === 'https' ? 'urnetwork' : 'engine',
          favorite: favoriteIds.has(identity),
        })

    const parsedTs = row.CheckedAt ? Date.parse(row.CheckedAt) : Number.NaN
    const rowNow = Number.isFinite(parsedTs) ? parsedTs : now
    const parsedIpObsTs = row.IpObservedAt
      ? Date.parse(row.IpObservedAt)
      : Number.NaN
    const ipObservedAt = Number.isFinite(parsedIpObsTs) ? parsedIpObsTs : rowNow
    const location =
      [row.Country, row.Region, row.City].filter(Boolean).join(' ') || undefined
    const stepFailed = row.Status === 'Failed'

    const { entry: updated, verdict } = qualityLib.applyScreeningResult(
      baseEntry,
      {
        exitIp: row.ExitIP ?? null,
        countryCode: row.Country ?? null,
        location,
        fraudScore: row.FraudScore ?? null,
        residential: row.Residential ?? null,
        speedMbps: Number.isFinite(row.Mbps) ? row.Mbps : null,
        delayMs: Number.isFinite(row.DelayMs) ? row.DelayMs : null,
        stepFailed,
        ipObservedAt,
      },
      normConditions,
      rowNow,
    )
    state.entries[identity] = updated

    const freshDecisive =
      !stepFailed &&
      (verdict.verdict === 'passed' ||
        verdict.verdict === 'rejected' ||
        verdict.verdict === 'below_threshold') &&
      updated.quality.measuredAt === rowNow
    const freshPassed =
      freshDecisive &&
      row.Status === 'Passed' &&
      updated.quality.status === 'passed' &&
      updated.liveStatus === 'online'
    const freshPruneEligible =
      freshDecisive &&
      Boolean(verdict.pruneEligible) &&
      updated.quality.status === 'rejected'
    appliedOutcomes.set(identity, {
      entry: updated,
      verdict,
      freshDecisive,
      freshPassed,
      freshPruneEligible,
    })

    if (!qualityLib.shouldSkipForCooldown(updated, now)) {
      if (persist) {
        clearPassCooldown(engineDir, identity)
      } else {
        cooldownClears.push(identity)
      }
    }
  }
  if (persist) {
    writeQualityState(engineDir, state)
  }
  return { state, appliedOutcomes, cooldownClears }
}

function readPrimaryKeys(engineDir) {
  const file = path.join(engineDir, 'primary-lines.json')
  const raw = readJsonSafe(file, null)
  if (!raw || !Array.isArray(raw.keys)) return []
  const seen = new Set()
  const out = []
  for (const k of raw.keys) {
    if (typeof k === 'string' && /^[a-f0-9]{64}$/.test(k) && !seen.has(k)) {
      seen.add(k)
      out.push(k)
    }
  }
  return out
}

function writePrimaryKeys(engineDir, keys, now = Date.now()) {
  const seen = new Set()
  const clean = []
  for (const k of keys || []) {
    if (typeof k === 'string' && /^[a-f0-9]{64}$/.test(k) && !seen.has(k)) {
      seen.add(k)
      clean.push(k)
    }
  }
  atomicWrite(
    path.join(engineDir, 'primary-lines.json'),
    JSON.stringify({ version: 1, keys: clean, updatedAt: now }, null, 2),
  )
  return clean
}

function readEffectivePrimaryKeys(engineDir) {
  const favDir = path.join(engineDir, 'favorites')
  const existingFavs = new Set()
  if (fs.existsSync(favDir)) {
    for (const entry of fs.readdirSync(favDir, { withFileTypes: true })) {
      if (entry.isFile() && /^[a-f0-9]{64}\.json$/.test(entry.name)) {
        existingFavs.add(entry.name.slice(0, 64))
      }
    }
  }
  return readPrimaryKeys(engineDir).filter((k) => existingFavs.has(k))
}

/**
 * Selects screening candidates respecting R27-02 source qualification (when
 * `sourceMeta` / `enforceSourceGate` is provided), persisted `quality-state.json`
 * re-screen markers (IP drift / offline recovery), AND 30-day cooldowns (A2).
 *
 * When source gate is enforced, EVERY candidate (normal, favorite, primary,
 * forced-recheck) must hold valid, unexpired, fingerprint-matching `source-meta`
 * before entering automatic screening. Disqualified/missing-meta items remain
 * visible for manual selection and are never deleted here.
 */
function planScreeningCandidates({
  cached,
  favoriteIds = new Set(),
  cooldowns = new Set(),
  qualityState,
  sourceMeta = null,
  enforceSourceGate = Boolean(sourceMeta),
  sourceCountries = DEFAULT_SOURCE_COUNTRIES,
  minAdvertisedMbps = DEFAULT_MIN_ADVERTISED_MBPS,
  maxTotalUsers = DEFAULT_MAX_TOTAL_USERS,
  sourceMetaMaxAgeMs = SOURCE_META_MAX_AGE_MS,
  now = Date.now(),
  qualityLib,
}) {
  const toTest = []
  const skippedByCooldown = []
  const skippedBySourceGate = []
  const recheckForced = []
  const entries = qualityState?.entries || {}
  const metaEntries = sourceMeta?.entries || {}

  for (const item of cached || []) {
    const id = String(item?.node?.name || '').trim().toUpperCase()
    if (!id) continue
    let minQualityMeasuredAt = 0
    if (enforceSourceGate) {
      const qual = evaluateSourceQualification(metaEntries[id], {
        expectedConfigHash: item.contentHash || '',
        expectedProxyFingerprint:
          item.proxyFingerprint || computeProxyConfigFingerprint(item.node),
        hashMatchesFilename: item.hashMatchesFilename,
        countries: sourceCountries,
        minAdvertisedMbps,
        maxTotalUsers,
        maxAgeMs: sourceMetaMaxAgeMs,
        now,
      })
      if (!qual.eligible) {
        skippedBySourceGate.push({
          id,
          status: qual.status,
          reason: qual.reason,
        })
        continue
      }
      minQualityMeasuredAt = Number(qual.minQualityMeasuredAt || 0)
    }
    if (favoriteIds.has(id)) {
      toTest.push(item.node)
      continue
    }
    const existing = entries[id]
    // R27-02a: When a source re-qualifies after revocation/invalid/expiry gap,
    // any prior pass cooldown predating the new qualification epoch MUST NOT
    // block mandatory full re-screening.
    const predatesSourceEpoch = Boolean(
      minQualityMeasuredAt > 0 &&
        (!existing ||
          !Number.isFinite(Number(existing?.quality?.measuredAt)) ||
          Number(existing.quality.measuredAt) < minQualityMeasuredAt),
    )
    if (predatesSourceEpoch) {
      recheckForced.push(id)
      toTest.push(item.node)
      continue
    }
    if (existing) {
      const candidate = { ...existing, favorite: false }
      if (
        candidate.liveStatus === 'recheck_needed' ||
        candidate.recheckReason ||
        candidate.quality?.status === 'invalidated_by_ip_change'
      ) {
        recheckForced.push(id)
        toTest.push(item.node)
        continue
      }
      if (candidate.cooldownUntil === undefined && cooldowns.has(id)) {
        candidate.cooldownUntil = now + COOLDOWN_MS
      }
      if (qualityLib.shouldSkipForCooldown(candidate, now)) {
        skippedByCooldown.push(id)
        continue
      }
      toTest.push(item.node)
      continue
    }
    if (cooldowns.has(id)) {
      skippedByCooldown.push(id)
      continue
    }
    toTest.push(item.node)
  }

  return { toTest, skippedByCooldown, skippedBySourceGate, recheckForced }
}

function getExcludedFavoriteKeysFromQualityState({
  favorites,
  labels = {},
  qualityState,
  qualityLib,
}) {
  const excluded = new Set()
  const entries = qualityState?.entries || {}
  const isRejected =
    typeof qualityLib?.isRejectedForPublish === 'function'
      ? qualityLib.isRejectedForPublish
      : (entry) => entry?.quality?.status === 'rejected'
  for (const fav of favorites || []) {
    if (!fav?.name) continue
    const { identity } = resolveNodeIdentity(fav, labels, qualityLib)
    if (entries[identity] && isRejected(entries[identity])) {
      excluded.add(sha256(fav.name))
    }
  }
  return excluded
}

function readExcludedFavoriteKeysForEngine(engineDir, qualityLib) {
  const favorites = readFavoriteNodes(engineDir)
  const labels = readJsonSafe(path.join(engineDir, 'stable-labels.json'), {})
  const qualityState = readQualityState(engineDir)
  return getExcludedFavoriteKeysFromQualityState({
    favorites,
    labels,
    qualityState,
    qualityLib,
  })
}

function extractNodeEndpointSig(node) {
  if (!node || typeof node !== 'object') return ''
  const type = String(node.type || '').toLowerCase()
  const proto = String(node.proto || '').toLowerCase()
  const server = String(node.server || '').trim().toLowerCase()
  const port = Number(node.port || 0)
  if (!type || !server || !Number.isInteger(port) || port <= 0) return ''
  return `${type}|${proto}|${server}:${port}`
}

/**
 * Checks whether writing a favorite under `refKey` (`sha256(displayName)`)
 * would overwrite a DIFFERENT node identity/endpoint currently persisted in
 * `favorites/`, `retired-favorites/`, or `published-overlay.json` (A3-1).
 */
function checkDiskFavoriteIdentityConflict({
  engineDir,
  refKey,
  incomingNode,
  incomingId,
  labels = {},
  qualityLib,
}) {
  const safeKey = path.basename(String(refKey || ''))
  if (!safeKey) return { conflict: false }
  const normIncomingId = String(incomingId || '').trim().toUpperCase()
  const incomingSig = extractNodeEndpointSig(incomingNode)

  const checkDiskNode = (filePath, sourceLabel) => {
    const existing = readJsonSafe(filePath, null)
    if (!existing || typeof existing !== 'object') return null
    const existingExtracted = qualityLib?.extractNodeIdentity?.(existing)?.identity
    const existingId = existingExtracted
      ? existingExtracted.toUpperCase()
      : ''
    const existingSig = extractNodeEndpointSig(existing)
    if (normIncomingId && existingId && normIncomingId !== existingId) {
      return {
        conflict: true,
        source: sourceLabel,
        existingIdentity: existingId,
        incomingIdentity: normIncomingId,
      }
    }
    if (incomingSig && existingSig && incomingSig !== existingSig) {
      return {
        conflict: true,
        source: sourceLabel,
        existingIdentity: existingId || existingSig,
        incomingIdentity: normIncomingId || incomingSig,
      }
    }
    return null
  }

  const favConflict = checkDiskNode(
    path.join(engineDir, 'favorites', `${safeKey}.json`),
    'favorites',
  )
  if (favConflict) return favConflict

  const retiredConflict = checkDiskNode(
    path.join(engineDir, 'retired-favorites', `${safeKey}.json`),
    'retired-favorites',
  )
  if (retiredConflict) return retiredConflict

  const overlay = readJsonSafe(
    path.join(engineDir, 'published-overlay.json'),
    null,
  )
  for (const [uid, entry] of Object.entries(overlay?.byProfile || {})) {
    for (const ref of entry?.refs || []) {
      const sameKey =
        (ref?.sourceKind === 'favorite' &&
          path.basename(String(ref.refKey || '')) === safeKey) ||
        (typeof ref?.name === 'string' &&
          incomingNode?.name &&
          ref.name === incomingNode.name)
      if (!sameKey) continue
      const heldId =
        (typeof ref.identity === 'string' && ref.identity.trim().toUpperCase()) ||
        resolveNodeIdentity(
          { name: ref?.name || '' },
          labels,
          qualityLib,
        ).identity
      if (normIncomingId && heldId && normIncomingId !== heldId) {
        return {
          conflict: true,
          source: `profile:${uid}`,
          existingIdentity: heldId,
          incomingIdentity: normIncomingId,
        }
      }
    }
  }
  return { conflict: false }
}

function readExcludedIdentitiesForEngine(engineDir, qualityLib) {
  const qualityState = readQualityState(engineDir)
  const excluded = new Set()
  const isRejected =
    typeof qualityLib?.isRejectedForPublish === 'function'
      ? qualityLib.isRejectedForPublish
      : (entry) => entry?.quality?.status === 'rejected'
  for (const [id, entry] of Object.entries(qualityState?.entries || {})) {
    if (entry && isRejected(entry)) {
      excluded.add(String(id).trim().toUpperCase())
    }
  }
  return excluded
}

/**
 * F1 · P2-06: Per-egress-scope rate-limit tracker decoupled from geo caching.
 * - Scopes backoff windows by egress path (`front:<host>` / `exit:<ep>` / custom)
 *   so rate-limiting on one front/exit NEVER suppresses independent exits.
 * - Honors explicit `Retry-After` / `X-Ttl` seconds up to `maxRetryAfterSec`
 *   (default 3600s, never cutting 600s down to 300s).
 * - Applies conservative `defaultRetryAfterSec` (60s) when `X-Rl=0` or `429`
 *   arrives without a retry-after header.
 */
function createServiceRateLimiter({
  defaultRetryAfterSec = 60,
  maxRetryAfterSec = 3600,
  maxScopes = 2048,
  nowFn = () => Date.now(),
} = {}) {
  const scopes = new Map() // scopeKey -> { until, reason }

  function normScope(scopeKey) {
    return typeof scopeKey === 'string' && scopeKey.trim()
      ? scopeKey.trim().toLowerCase()
      : 'default'
  }

  function pruneExpired(now) {
    for (const [k, v] of scopes) {
      if (v.until <= now) scopes.delete(k)
    }
  }

  function isLimited(scopeKey = 'default') {
    const k = normScope(scopeKey)
    const entry = scopes.get(k)
    if (!entry) return false
    const now = nowFn()
    if (entry.until <= now) {
      scopes.delete(k)
      return false
    }
    return true
  }

  function getLimitInfo(scopeKey = 'default') {
    const k = normScope(scopeKey)
    const entry = scopes.get(k)
    if (!entry) return null
    const now = nowFn()
    if (entry.until <= now) {
      scopes.delete(k)
      return null
    }
    return { until: entry.until, remainingMs: entry.until - now, reason: entry.reason }
  }

  function recordLimit(scopeKey = 'default', retryAfterSec = null, reason = 'rate_limited') {
    const k = normScope(scopeKey)
    const now = nowFn()
    const sec =
      typeof retryAfterSec === 'number' &&
      Number.isFinite(retryAfterSec) &&
      retryAfterSec > 0
        ? Math.min(maxRetryAfterSec, Math.max(1, Math.ceil(retryAfterSec)))
        : defaultRetryAfterSec
    const until = now + sec * 1000
    const existing = scopes.get(k)
    if (!existing || until > existing.until) {
      scopes.delete(k)
      scopes.set(k, { until, reason })
    }
    if (scopes.size > maxScopes) {
      pruneExpired(now)
      while (scopes.size > maxScopes) {
        const oldest = scopes.keys().next().value
        if (oldest === undefined) break
        scopes.delete(oldest)
      }
    }
    return until
  }

  return {
    isLimited,
    getLimitInfo,
    recordLimit,
    clear: () => scopes.clear(),
  }
}

/**
 * F1 · P2-06: Bounded LRU + TTL geolocation cache for `ip-api.com?lang=zh-CN`
 * with in-flight request deduplication and decoupled per-scope rate-limit
 * backoff (`429` / `X-Rl=0` with or without `X-Ttl`). Strictly resolves
 * region/city metadata for an ALREADY-OBSERVED IP; NEVER caches failures or
 * substitutes for live exit IP observation.
 */
function createIpGeoCache({
  maxEntries = 2048,
  ttlMs = 24 * 60 * 60 * 1000,
  defaultRateLimitSec = 60,
  nowFn = () => Date.now(),
  rateLimiter = null,
  fetchGeoFn,
} = {}) {
  const limit = Math.max(1, Math.floor(Number(maxEntries) || 2048))
  const ttl = Math.max(1000, Number(ttlMs) || 24 * 60 * 60 * 1000)
  const limiter =
    rateLimiter ||
    createServiceRateLimiter({ defaultRetryAfterSec: defaultRateLimitSec, nowFn })
  const cache = new Map() // ip -> { geo, expiresAt }
  const inFlight = new Map() // ip -> Promise<{ geo, source, rateLimited }>

  function normalizeKey(ip) {
    const trimmed = String(ip || '').trim()
    return net.isIP(trimmed) ? trimmed.toLowerCase() : ''
  }

  function getCached(key, now) {
    const hit = cache.get(key)
    if (!hit) return null
    if (hit.expiresAt <= now) {
      cache.delete(key)
      return null
    }
    // Promote on LRU read
    cache.delete(key)
    cache.set(key, hit)
    return hit.geo
  }

  function putCached(key, geo, now) {
    cache.delete(key)
    cache.set(key, { geo, expiresAt: now + ttl })
    while (cache.size > limit) {
      const oldestKey = cache.keys().next().value
      if (oldestKey === undefined) break
      cache.delete(oldestKey)
    }
  }

  async function lookup(exitIp, proxyPort, signal, { scopeKey = 'default' } = {}) {
    const key = normalizeKey(exitIp)
    if (!key) return { geo: null, source: 'invalid_ip', rateLimited: false }
    const now = nowFn()
    const cached = getCached(key, now)
    if (cached) {
      return { geo: cached, source: 'cache', rateLimited: false }
    }
    if (limiter.isLimited(scopeKey)) {
      return { geo: null, source: 'rate_limited', rateLimited: true }
    }
    if (inFlight.has(key)) {
      return inFlight.get(key)
    }
    const task = (async () => {
      try {
        const res = await fetchGeoFn(key, proxyPort, signal)
        const doneAt = nowFn()
        if (res?.rateLimitRemaining === 0) {
          limiter.recordLimit(scopeKey, res?.retryAfterSec ?? null, 'x-rl-zero')
        }
        const parsed =
          typeof res?.body === 'string'
            ? JSON.parse(res.body)
            : res && typeof res === 'object' && 'status' in res
              ? res
              : null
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
          if (geo.countryCode || geo.regionName || geo.city) {
            putCached(key, geo, doneAt)
            return { geo, source: 'ip-api', rateLimited: false }
          }
        }
        return { geo: null, source: 'invalid_reply', rateLimited: false }
      } catch (err) {
        if (signal?.aborted) throw err
        const status = err?.statusCode
        const is429 = status === 429 || /HTTP 429/i.test(String(err?.message || ''))
        if (is429) {
          limiter.recordLimit(scopeKey, err?.retryAfterSec ?? null, 'http-429')
          return { geo: null, source: 'rate_limited', rateLimited: true }
        }
        return { geo: null, source: 'error', rateLimited: false }
      } finally {
        inFlight.delete(key)
      }
    })()
    inFlight.set(key, task)
    return task
  }

  return {
    lookup,
    size: () => cache.size,
    getRateLimitedUntil: (scopeKey = 'default') =>
      limiter.getLimitInfo(scopeKey)?.until ?? 0,
    clear: () => {
      cache.clear()
      limiter.clear()
    },
  }
}

/**
 * Stage 0 protocol-verified TCP pre-filter through the temporary `entry` front proxy:
 * - Probes non-favorite TCP candidates using real protocol handshakes
 *   (`openvpn-tcp` P_CONTROL_HARD_RESET_CLIENT_V2 or `https` TLS ClientHello)
 *   so an optimistic local Mihomo `200 Connection Established` is NEVER mistaken
 *   for an upstream connection.
 * - Three-way classification:
 *   * `reachable`: authentic remote protocol reply -> keep in `survivors`, count `reachableCount`.
 *   * `rejected`: explicit EOF/close/non-200/non-matching reply before timeout -> drop into `dropped`.
 *   * `unknown`: timeout without explicit close -> DO NOT false-drop; keep in `survivors`, count `unknownCount`.
 * - Passes favorites and UDP candidates directly to `survivors`.
 * - If every probed TCP candidate failed with explicit rejection (or none reachable
 *   and at least one dropped), verifies front health; if degraded, returns ALL
 *   input nodes in exact original order (`frontDegraded: true`).
 * - Never deletes `.ovpn` files or creates cooldowns (non-decisive pre-filter).
 */
async function preProbeScreeningCandidates({
  nodes,
  favoriteIds = new Set(),
  proxyPort,
  concurrency = 16,
  timeoutMs = 4500,
  signal,
  probeFn = probeEndpointViaProxy,
  connectFn = null,
  verifyFrontFn = null,
  onProgress = null,
}) {
  const activeProbeFn = typeof connectFn === 'function' ? connectFn : probeFn
  const toProbe = []
  const passthrough = []
  let skippedFavorites = 0
  let skippedUdp = 0

  for (const node of nodes || []) {
    const id = String(node?.name || '').trim().toUpperCase()
    if (favoriteIds.has(id)) {
      skippedFavorites += 1
      passthrough.push(node)
      continue
    }
    const isOvpnTcp =
      node?.type === 'openvpn' &&
      String(node?.proto || '').toLowerCase().startsWith('tcp')
    const isHttps = node?.type === 'http' && node?.tls === true
    if ((!isOvpnTcp && !isHttps) || !node?.server || !node?.port) {
      skippedUdp += 1
      passthrough.push(node)
      continue
    }
    toProbe.push({ node, protocol: isHttps ? 'https' : 'openvpn-tcp' })
  }

  if (toProbe.length === 0) {
    return {
      survivors: [...(nodes || [])],
      dropped: [],
      probedCount: 0,
      reachableCount: 0,
      unknownCount: 0,
      skippedFavorites,
      skippedUdp,
      frontDegraded: false,
    }
  }

  const workerCount = Math.max(
    1,
    Math.min(24, Math.floor(Number(concurrency) || 16), toProbe.length),
  )
  const outcomes = new Array(toProbe.length).fill('unknown')
  let cursor = 0
  let done = 0
  let droppedCount = 0
  let reachableCount = 0
  let unknownCount = 0

  const workers = Array.from({ length: workerCount }, async () => {
    while (cursor < toProbe.length) {
      signal?.throwIfAborted?.()
      const idx = cursor++
      const { node, protocol } = toProbe[idx]
      let status = 'unknown'
      try {
        const res = await activeProbeFn({
          host: node.server,
          port: node.port,
          protocol,
          proxyPort,
          timeout: timeoutMs,
          signal,
        })
        if (res?.aborted || res?.status === 'aborted') {
          signal?.throwIfAborted?.()
        }
        if (res?.status === 'reachable' || res?.status === 'rejected' || res?.status === 'unknown') {
          status = res.status
        } else if (res?.reachable === true) {
          status = 'reachable'
        } else if (res?.reason === 'timeout') {
          status = 'unknown'
        } else {
          status = 'rejected'
        }
      } catch (err) {
        if (signal?.aborted) throw err
        status = 'unknown'
      }
      outcomes[idx] = status
      done += 1
      if (status === 'reachable') reachableCount += 1
      else if (status === 'rejected') droppedCount += 1
      else unknownCount += 1
      onProgress?.({
        done,
        total: toProbe.length,
        dropped: droppedCount,
        reachable: reachableCount,
        unknown: unknownCount,
      })
    }
  })
  await Promise.all(workers)
  signal?.throwIfAborted?.()

  const droppedSet = new Set()
  const droppedNodes = []
  for (let i = 0; i < toProbe.length; i++) {
    if (outcomes[i] === 'rejected') {
      droppedSet.add(toProbe[i].node)
      droppedNodes.push(toProbe[i].node)
    }
  }

  // Safety guard: if 0 probed nodes proved reachable and at least one was dropped,
  // verify front proxy health before dropping anything so a dead front never wipes
  // the candidate pool. Preserve exact original input order on fallback!
  if (
    reachableCount === 0 &&
    droppedNodes.length > 0 &&
    typeof verifyFrontFn === 'function'
  ) {
    try {
      await verifyFrontFn(proxyPort, signal)
    } catch (err) {
      if (signal?.aborted) throw err
      return {
        survivors: [...(nodes || [])],
        dropped: [],
        probedCount: toProbe.length,
        reachableCount: 0,
        unknownCount: toProbe.length,
        skippedFavorites,
        skippedUdp,
        frontDegraded: true,
      }
    }
  }

  // Preserve original relative ordering; keep passthrough + reachable + unknown
  const survivors = (nodes || []).filter((n) => !droppedSet.has(n))
  return {
    survivors,
    dropped: droppedNodes,
    probedCount: toProbe.length,
    reachableCount,
    unknownCount,
    skippedFavorites,
    skippedUdp,
    frontDegraded: false,
  }
}

/**
 * Pure injectable single-candidate screening pipeline (A2-1):
 * - Preserves verified `ExitIP` (plus any valid partial fields) BEFORE throwing
 *   on incomplete IPPure data, so downstream quality state immediately
 *   invalidates any prior IP's score.
 * - Keeps `row.Status = 'Failed'` whenever IPPure, delay, or download speed
 *   test fails so failed attempts never pass or enter cooldown.
 */
async function screenCandidateWithDeps({
  bench,
  slot,
  node,
  frontName,
  entryPort,
  cond,
  signal,
  mihomoApiFn = mihomoApi,
  httpsDownloadFn = httpsDownloadViaProxy,
  lookupGeoFn = async () => null,
  nowFn = () => Date.now(),
  qualityLib,
}) {
  const row = {
    Profile: node.name,
    Status: 'Failed',
    Front: frontName,
    CheckedAt: new Date(nowFn()).toISOString(),
  }
  const proxyName =
    typeof bench?.benchNameOf === 'function'
      ? bench.benchNameOf(node)
      : node.name
  try {
    const q = `?url=${encodeURIComponent(DELAY_URL)}&timeout=16000`
    const delayRes = await mihomoApiFn(
      bench.endpoint,
      `/proxies/${encodeURIComponent(proxyName)}/delay${q}`,
      { timeout: 18000, signal },
    )
    row.DelayMs = delayRes.delay
    await mihomoApiFn(
      bench.endpoint,
      `/proxies/${encodeURIComponent(slot.name)}`,
      { method: 'PUT', body: { name: proxyName }, signal },
    )
    const quality = JSON.parse(
      await httpsDownloadFn({
        host: 'my.ippure.com',
        reqPath: '/v1/info',
        proxyPort: slot.port,
        timeout: 12000,
        maxBytes: 65536,
        signal,
      }),
    )
    // A2-1: Preserve verified IP & partial fields BEFORE validating completeness
    // so an incomplete reply on a NEW IP still invalidates the old IP's score!
    const normalizedIp = qualityLib?.normalizeIp
      ? qualityLib.normalizeIp(quality?.ip)
      : net.isIP(quality?.ip)
        ? String(quality.ip).trim()
        : undefined
    if (normalizedIp) {
      row.ExitIP = normalizedIp
      row.IpObservedAt = new Date(nowFn()).toISOString()
    }
    if (
      typeof quality?.fraudScore === 'number' &&
      Number.isFinite(quality.fraudScore) &&
      quality.fraudScore >= 0 &&
      quality.fraudScore <= 100
    ) {
      row.FraudScore = quality.fraudScore
    }
    if (typeof quality?.isResidential === 'boolean') {
      row.Residential = quality.isResidential
    }
    if (quality?.countryCode) row.Country = quality.countryCode
    if (quality?.region) row.Region = quality.region
    if (quality?.city) row.City = quality.city
    if (quality?.asn) row.ASN = quality.asn
    if (quality?.asOrganization) row.ASOrganization = quality.asOrganization

    if (
      !normalizedIp ||
      typeof quality?.isResidential !== 'boolean' ||
      typeof quality?.fraudScore !== 'number' ||
      !Number.isFinite(quality.fraudScore) ||
      quality.fraudScore < 0 ||
      quality.fraudScore > 100
    ) {
      throw new Error('IPPure 返回的数据不完整')
    }
    // Refresh DelayMs against google.co.jp once the tunnel is warmed up
    try {
      const warmQ = `?url=${encodeURIComponent(DELAY_URL)}&timeout=10000`
      const warmRes = await mihomoApiFn(
        bench.endpoint,
        `/proxies/${encodeURIComponent(node.name)}/delay${warmQ}`,
        { timeout: 12000, signal },
      )
      if (Number.isFinite(warmRes?.delay) && warmRes.delay > 0) {
        row.DelayMs = warmRes.delay
      }
    } catch {
      signal?.throwIfAborted?.()
    }

    const normCond = normalizeEngineConditions(cond)
    const targetCountries =
      normalizeTargetCountries(normCond, DEFAULT_SOURCE_COUNTRIES)

    const coreCheck = qualityLib.evaluateCoreQuality(
      {
        exitIp: row.ExitIP,
        countryCode: row.Country,
        fraudScore: row.FraudScore,
        residential: row.Residential,
        delayMs: row.DelayMs,
      },
      { ...normCond, minMbps: 0, targetCountries },
    )
    if (coreCheck.verdict !== 'passed') {
      row.Status = 'Filtered'
      row.Detail = coreCheck.reasons.join(', ')
      row._pruneEligible = coreCheck.pruneEligible
      return row
    }

    // Enrich passed node display location with ip-api.com lang=zh-CN (regionName + city).
    // R27-02c: Display enrichment NEVER overwrites authoritative IPPure `row.Country`
    // and NEVER vetoes pass/prune/failover qualification!
    const ipApiGeo = await lookupGeoFn(row.ExitIP, entryPort, signal)
    if (ipApiGeo) {
      if (ipApiGeo.regionName) row.Region = ipApiGeo.regionName
      if (ipApiGeo.city) row.City = ipApiGeo.city
    }

    const speedBytes =
      Math.max(1, Math.min(64, Number(normCond.speedTestMiB || 8))) * 1024 * 1024
    const speedRes = JSON.parse(
      await httpsDownloadFn({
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
        countryCode: row.Country,
        fraudScore: row.FraudScore,
        residential: row.Residential,
        speedMbps: row.Mbps,
        delayMs: row.DelayMs,
      },
      { ...normCond, targetCountries },
    )
    row.Status = fullCheck.verdict === 'passed' ? 'Passed' : 'Filtered'
    if (fullCheck.verdict !== 'passed') {
      row.Detail = fullCheck.reasons.join(', ')
      row._pruneEligible = fullCheck.pruneEligible
    }
  } catch (err) {
    if (signal?.aborted) throw err
    row.Status = 'Failed'
    row.Detail = err?.message || String(err)
  } finally {
    row.CheckedAt = new Date(nowFn()).toISOString()
  }
  return row
}

/**
 * Shared post-screening settlement (A2-2 + A3-1):
 * - Synchronizes `quality-state.json` FIRST so stale screening rows cannot
 *   drive auto-favorite, cooldown, publish, or pruning.
 * - Distinguishes a validly completed screening round with an empty eligible
 *   publish set (e.g. `tested` with 0 passes after screening `rows.length > 0`)
 *   from an aborted/empty-cache round so stale overlay refs are cleaned up
 *   while active exits stay protected.
 */
async function settleScreeningRound({
  engineDir,
  rows,
  byProfileId,
  conditions: rawCond,
  sourceMeta = null,
  readSourceMetaFn = null,
  enforceSourceGate = Boolean(sourceMeta || readSourceMetaFn),
  sourceMetaMaxAgeMs = SOURCE_META_MAX_AGE_MS,
  publishBaseline,
  onPublishExits,
  verifyPublishBaseline,
  getReferencedCandidateFiles,
  signal,
  onEnterCommit,
  now = Date.now(),
  nowFn = null,
  qualityLib,
  composerLib,
}) {
  signal?.throwIfAborted?.()
  const cond = normalizeEngineConditions(rawCond)
  const sourceCountries =
    normalizeTargetCountries(cond, DEFAULT_SOURCE_COUNTRIES)
  const minAdvertisedMbps = cond.minAdvertisedMbps ?? DEFAULT_MIN_ADVERTISED_MBPS
  const maxTotalUsers = cond.maxTotalUsers ?? DEFAULT_MAX_TOTAL_USERS
  const labelsFile = path.join(engineDir, 'stable-labels.json')
  const sourceMetaFile = path.join(engineDir, 'source-meta.json')

  const preExistingFavorites = readFavoriteNodes(engineDir)
  const initialLabels = readJsonSafe(labelsFile, {})
  const preExistingFavIds = new Set(
    preExistingFavorites
      .map((n) =>
        resolveNodeIdentity(n, initialLabels, qualityLib, composerLib).identity,
      )
      .filter(Boolean),
  )

  const {
    state: baseQualityStateAfter,
    appliedOutcomes,
    cooldownClears,
  } = syncScreeningQualityState({
    engineDir,
    rows,
    labels: initialLabels,
    favoriteIds: preExistingFavIds,
    conditions: cond,
    now,
    qualityLib,
    persist: false,
  })

  // A2-2: Measured rows that produced a fresh, non-superseded Passed state.
  // R27-02b: Keep "measured passed" (`freshPassedRows`) strictly distinct from
  // "allowed automatic side effects at commit" (`staged.autoEligiblePassedRows`)
  // so expired, revoked, or mid-screening-tampered configs NEVER trigger
  // auto-favorite, pass cooldown, or automatic candidate publish!
  const freshPassedRows = sortScreenRows(rows).filter((r) => {
    const id = String(r?.Profile || '').trim().toUpperCase()
    return appliedOutcomes.get(id)?.freshPassed === true
  })

  const buildStagedCommitPlan = (commitNow) => {
    const labels = readJsonSafe(labelsFile, {})
    const diskFavorites = readFavoriteNodes(engineDir)
    const diskQualityState = readQualityState(engineDir)
    const diskFavIds = new Set(
      diskFavorites
        .map((n) =>
          resolveNodeIdentity(n, labels, qualityLib, composerLib).identity,
        )
        .filter(Boolean),
    )
    const qualityStateAfter = structuredClone(baseQualityStateAfter)

    // R27-02b: Always read authoritative current source-meta at commit time;
    // NEVER fall back to a stale pre-lock snapshot when `source-meta.json`
    // is missing from disk! Callers needing pure in-memory data may pass an
    // explicit `readSourceMetaFn`.
    const activeSourceMeta = enforceSourceGate
      ? typeof readSourceMetaFn === 'function'
        ? readSourceMetaFn()
        : readSourceMetaStore(sourceMetaFile)
      : null
    const metaEntries = activeSourceMeta?.entries || {}

    const verifiedByProfileId = new Map()
    const autoEligiblePassedRows = []
    const sourceBlockedAtCommit = []

    for (const row of freshPassedRows) {
      const id = String(row?.Profile || '').trim().toUpperCase()
      const origItem = byProfileId?.get?.(id)
      if (!enforceSourceGate) {
        autoEligiblePassedRows.push(row)
        if (origItem) verifiedByProfileId.set(id, origItem)
        continue
      }

      // R27-02b: Re-read ACTUAL disk `.ovpn` file right before commit and verify:
      // 1) content hash matches what was screened (no mid-flight swap under same filename),
      // 2) filename 16-hex prefix matches content hash,
      // 3) fresh `source-meta` is still eligible & unexpired at `commitNow`.
      let checkHash = origItem?.contentHash || ''
      let checkProxyFp =
        origItem?.proxyFingerprint ||
        (origItem?.node ? computeProxyConfigFingerprint(origItem.node) : '')
      let checkHashMatchesFilename = origItem?.hashMatchesFilename
      let freshNode = origItem?.node || null

      if (origItem?.fullPath) {
        if (!fs.existsSync(origItem.fullPath)) {
          sourceBlockedAtCommit.push({
            id,
            status: 'missing_file',
            reason: 'candidate_file_missing_at_commit',
          })
          continue
        }
        try {
          const rawText = fs.readFileSync(origItem.fullPath, 'utf8')
          const baseName = path.basename(origItem.fullPath)
          const parsedNode = parseOvpnToMihomoNode(baseName, rawText)
          if (!parsedNode) {
            sourceBlockedAtCommit.push({
              id,
              status: 'invalid_file',
              reason: 'candidate_file_unparseable_at_commit',
            })
            continue
          }
          const diskHash = computeOvpnContentHash(rawText)
          const idMatch = /-([a-f0-9]{16})\.ovpn$/i.exec(baseName)
          const fnPrefix = idMatch ? idMatch[1].toUpperCase() : ''
          const fnMatches = Boolean(fnPrefix && diskHash.startsWith(fnPrefix))
          if (origItem.contentHash && diskHash !== origItem.contentHash) {
            sourceBlockedAtCommit.push({
              id,
              status: 'fingerprint_mismatch',
              reason: 'file_changed_during_screening',
            })
            continue
          }
          checkHash = diskHash
          checkProxyFp = computeProxyConfigFingerprint(parsedNode)
          checkHashMatchesFilename = fnMatches
          freshNode = parsedNode
        } catch {
          sourceBlockedAtCommit.push({
            id,
            status: 'invalid_file',
            reason: 'candidate_file_read_failed_at_commit',
          })
          continue
        }
      }

      const qual = evaluateSourceQualification(metaEntries[id], {
        expectedConfigHash: checkHash,
        expectedProxyFingerprint: checkProxyFp,
        hashMatchesFilename: checkHashMatchesFilename,
        countries: sourceCountries,
        minAdvertisedMbps,
        maxTotalUsers,
        maxAgeMs: sourceMetaMaxAgeMs,
        now: commitNow,
      })
      if (!qual.eligible) {
        sourceBlockedAtCommit.push({
          id,
          status: qual.status,
          reason: qual.reason,
        })
        continue
      }

      autoEligiblePassedRows.push(row)
      if (origItem) {
        verifiedByProfileId.set(id, {
          ...origItem,
          node: freshNode || origItem.node,
          contentHash: checkHash,
          proxyFingerprint: checkProxyFp,
          hashMatchesFilename: checkHashMatchesFilename,
        })
      }
    }

    // R27-02b: Commit-blocked passed rows MUST NOT add/extend `quality-state.json`
    // pass cooldown OR smuggle an uncommitted `passed` verdict into quality-state
    // (the CSV report still preserves the raw measurement). Restore the exact
    // prior quality entry if one existed (preserving prior valid state & user
    // freezes untouched), or remove the newly created uncommitted entry.
    for (const blocked of sourceBlockedAtCommit) {
      const priorEntry = diskQualityState?.entries?.[blocked.id]
      if (priorEntry) {
        qualityStateAfter.entries[blocked.id] = structuredClone(priorEntry)
      } else {
        delete qualityStateAfter.entries[blocked.id]
      }
    }

    // C2 · P2-08 + R27-02b: Stage local disk side effects ONLY for
    // `autoEligiblePassedRows` (never auto-favorite or write pass-cooldown for
    // expired/revoked/tampered rows). Keep pre-existing manual favorites separate!
    const pendingFavWrites = []
    const pendingCooldownClears = new Set(cooldownClears || [])
    const pendingCooldownWrites = []
    const nextFavorites = [...diskFavorites]
    const nextFavIds = new Set(diskFavIds)
    const autoFavorite = cond.favoriteMode === 'auto'

    for (const row of autoEligiblePassedRows) {
      const id = row.Profile.toUpperCase()
      if (!labels[id]) {
        labels[id] = formatDisplayLabel(row)
      }
      const finalLabel = labels[id]
      if (autoFavorite) {
        const item = verifiedByProfileId.get(id)
        let addedAutoFavorite = false
        let autoFavoriteConflicted = false
        if (item && !nextFavIds.has(id)) {
          const savedNode = structuredClone(item.node)
          delete savedNode['dialer-proxy']
          savedNode.name = finalLabel
          const favHash = sha256(finalLabel)
          const conflict = checkDiskFavoriteIdentityConflict({
            engineDir,
            refKey: favHash,
            incomingNode: savedNode,
            incomingId: id,
            labels,
            qualityLib,
          })
          if (!conflict.conflict) {
            pendingFavWrites.push({ favHash, savedNode })
            nextFavorites.push(savedNode)
            nextFavIds.add(id)
            addedAutoFavorite = true
          } else {
            autoFavoriteConflicted = true
          }
        }
        if (
          addedAutoFavorite ||
          (!autoFavoriteConflicted && nextFavIds.has(id))
        ) {
          pendingCooldownClears.add(id)
          if (qualityStateAfter.entries[id]) {
            qualityStateAfter.entries[id].favorite = true
            qualityStateAfter.entries[id].displayName = finalLabel
            qualityStateAfter.entries[id].cooldownUntil = undefined
          }
        } else if (autoFavoriteConflicted) {
          pendingCooldownWrites.push({ id, label: finalLabel })
          if (qualityStateAfter.entries[id]) {
            qualityStateAfter.entries[id].favorite = false
            qualityStateAfter.entries[id].displayName = finalLabel
          }
        }
      } else if (!nextFavIds.has(id)) {
        pendingCooldownWrites.push({ id, label: finalLabel })
        if (qualityStateAfter.entries[id]) {
          qualityStateAfter.entries[id].displayName = finalLabel
        }
      }
    }

    const built = buildEnginePublishPlan({
      latestFavorites: nextFavorites,
      passedRows: autoEligiblePassedRows,
      byProfileId: verifiedByProfileId,
      labels,
      qualityState: qualityStateAfter,
      conditions: cond,
      sourceMeta: activeSourceMeta,
      enforceSourceGate,
      sourceCountries,
      minAdvertisedMbps,
      maxTotalUsers,
      sourceMetaMaxAgeMs,
      now: commitNow,
      qualityLib,
    })

    return {
      labels,
      qualityStateAfter,
      pendingFavWrites,
      pendingCooldownClears,
      pendingCooldownWrites,
      autoEligiblePassedRows,
      sourceBlockedAtCommit,
      ...built,
    }
  }

  let staged = buildStagedCommitPlan(now)

  let localCommitted = false
  let enteredCommit = false
  const markEnteredCommit = () => {
    if (enteredCommit) return
    enteredCommit = true
    if (typeof onEnterCommit === 'function') onEnterCommit()
  }
  const commitLocalSideEffects = () => {
    if (localCommitted) return
    if (!enteredCommit) signal?.throwIfAborted?.()
    // Re-verify inside the serialized publish lock with fresh time, source-meta,
    // and actual disk files immediately before committing local side effects!
    const commitNow = typeof nowFn === 'function' ? nowFn() : now
    staged = buildStagedCommitPlan(commitNow)
    localCommitted = true
    for (const { favHash, savedNode } of staged.pendingFavWrites) {
      atomicWrite(
        path.join(engineDir, 'favorites', `${favHash}.json`),
        JSON.stringify(savedNode, null, 2),
      )
    }
    for (const id of staged.pendingCooldownClears) {
      clearPassCooldown(engineDir, id)
    }
    for (const { id, label } of staged.pendingCooldownWrites) {
      rememberPassCooldown(engineDir, id, label, commitNow)
    }
    atomicWrite(labelsFile, JSON.stringify(staged.labels, null, 2))
    writeQualityState(engineDir, staged.qualityStateAfter)
    return {
      refs: staged.publishRefs,
      exits: staged.publishExits,
      excludedFavoriteKeys: staged.excludedFavoriteKeys,
    }
  }

  const passedIds = freshPassedRows.map((row) =>
    String(row.Profile || '').trim().toUpperCase(),
  )
  const passedKeys = freshPassedRows.map((row) => {
    const id = row.Profile.toUpperCase()
    return sha256(staged.labels[id] || formatDisplayLabel(row))
  })

  // A3-1 + A3-2: Explicitly distinguish a completed screening round that produced
  // at least one fresh decisive verdict from no_candidates / all_failed / all_stale.
  let freshDecisiveCount = 0
  let failedCount = 0
  for (const row of rows || []) {
    const id = String(row?.Profile || '').trim().toUpperCase()
    if (row?.Status === 'Failed') failedCount++
    if (appliedOutcomes.get(id)?.freshDecisive === true) freshDecisiveCount++
  }
  const roundOutcome =
    !Array.isArray(rows) || rows.length === 0
      ? 'no_candidates'
      : freshDecisiveCount > 0
        ? 'completed'
        : failedCount === rows.length
          ? 'all_failed'
          : 'all_stale'

  let published = 0
  let publishSkipped = null
  const shouldPublish = roundOutcome === 'completed'

  if (shouldPublish && typeof onPublishExits === 'function') {
    signal?.throwIfAborted?.()
    if (!signal) {
      commitLocalSideEffects()
    }
    const pubOutcome = await onPublishExits({
      baseline: publishBaseline,
      refs: staged.publishRefs,
      exits: staged.publishExits,
      publishMode: cond.publishMode,
      excludedFavoriteKeys: staged.excludedFavoriteKeys,
      signal,
      onBeforeCommit: commitLocalSideEffects,
      onEnterCommit: markEnteredCommit,
    })
    if (!enteredCommit && signal?.aborted) {
      throw signal.reason || new Error('Screening cancelled by user')
    }
    // Fallback for lightweight unit-test mocks that do not invoke onEnterCommit/onBeforeCommit.
    markEnteredCommit()
    commitLocalSideEffects()
    if (pubOutcome && typeof pubOutcome === 'object') {
      published = Number(pubOutcome.published || 0)
      publishSkipped = pubOutcome.skipped || null
    } else {
      published = staged.publishExits.length
      publishSkipped = null
    }
  } else {
    signal?.throwIfAborted?.()
    markEnteredCommit()
    commitLocalSideEffects()
    publishSkipped = roundOutcome
    if (typeof verifyPublishBaseline === 'function') {
      const baseCheck = verifyPublishBaseline(publishBaseline)
      if (baseCheck && !baseCheck.valid) {
        publishSkipped = baseCheck.reason || 'baseline_changed'
      }
    }
  }

  // Confirmed bad quality pruning AFTER publish settles cleanly (R-P2-03 + A2-2):
  if (!enteredCommit) signal?.throwIfAborted?.()
  let pruned = 0
  if (!publishSkipped) {
    const protectedFiles =
      typeof getReferencedCandidateFiles === 'function'
        ? getReferencedCandidateFiles()
        : new Set()
    for (const row of rows || []) {
      const id = String(row?.Profile || '').trim().toUpperCase()
      if (!appliedOutcomes.get(id)?.freshPruneEligible) continue
      if (preExistingFavIds.has(id)) continue
      const item = byProfileId?.get?.(id)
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

  return {
    plan: staged.plan,
    roundOutcome,
    freshPassedRows,
    autoEligiblePassedRows: staged.autoEligiblePassedRows,
    sourceBlockedAtCommit: staged.sourceBlockedAtCommit,
    passedIds,
    passedKeys,
    published,
    publishSkipped,
    pruned,
    excludedFavoriteKeys: staged.excludedFavoriteKeys,
    qualityState: staged.qualityStateAfter,
  }
}

/**
 * Builds the Node engine publish payload using the EXACT shared
 * `qualityLib.selectPublishPlan` used by frontend preview (A3 / P1-08).
 */
function buildEnginePublishPlan({
  latestFavorites,
  passedRows,
  byProfileId,
  labels = {},
  qualityState,
  conditions: rawConditions,
  sourceMeta = null,
  enforceSourceGate = Boolean(sourceMeta),
  sourceCountries = DEFAULT_SOURCE_COUNTRIES,
  minAdvertisedMbps = DEFAULT_MIN_ADVERTISED_MBPS,
  maxTotalUsers = DEFAULT_MAX_TOTAL_USERS,
  sourceMetaMaxAgeMs = SOURCE_META_MAX_AGE_MS,
  activeProtectedNames = [],
  now = Date.now(),
  qualityLib,
}) {
  const conditions = normalizeEngineConditions(rawConditions)
  const stateEntries = qualityState?.entries || {}
  const metaEntries = sourceMeta?.entries || {}
  const entryById = new Map()
  const sourceById = new Map()
  const nameToIdentity = new Map()

  for (const fav of latestFavorites || []) {
    if (!fav?.name) continue
    const { identity, protocol } = resolveNodeIdentity(fav, labels, qualityLib)
    const existing = stateEntries[identity]
    const entry = existing
      ? {
          ...structuredClone(existing),
          identity,
          displayName: fav.name,
          favorite: true,
        }
      : qualityLib.createQualityEntry({
          identity,
          protocol,
          displayName: fav.name,
          source: protocol === 'https' ? 'urnetwork' : 'engine',
          favorite: true,
        })
    entryById.set(identity, entry)
    sourceById.set(identity, {
      node: fav,
      ref: buildFavoriteRef(fav, {
        name: fav.name,
        refKey: sha256(fav.name),
        identity,
      }),
    })
    nameToIdentity.set(fav.name, identity)
  }

  const currentRoundPassedIds = new Set()
  for (const row of passedRows || []) {
    const identity = String(row?.Profile || '').trim().toUpperCase()
    if (!identity) continue
    const item = byProfileId?.get?.(identity)
    // R27-02: Re-verify source qualification & full config fingerprint before
    // admitting a non-favorite candidate into automatic round publication.
    if (enforceSourceGate && !entryById.get(identity)?.favorite) {
      const qual = evaluateSourceQualification(metaEntries[identity], {
        expectedConfigHash: item?.contentHash || '',
        expectedProxyFingerprint:
          item?.proxyFingerprint ||
          (item?.node ? computeProxyConfigFingerprint(item.node) : ''),
        hashMatchesFilename: item?.hashMatchesFilename,
        countries: sourceCountries,
        minAdvertisedMbps,
        maxTotalUsers,
        maxAgeMs: sourceMetaMaxAgeMs,
        now,
      })
      if (!qual.eligible) continue
    }
    const name = labels[identity] || formatDisplayLabel(row)
    currentRoundPassedIds.add(identity)

    let entry = entryById.get(identity)
    if (!entry && stateEntries[identity]) {
      entry = {
        ...structuredClone(stateEntries[identity]),
        identity,
        displayName: name,
      }
    }
    if (!entry) {
      const protocol = identity.startsWith('HTTPS ') ? 'https' : 'openvpn'
      const created = qualityLib.createQualityEntry({
        identity,
        protocol,
        displayName: name,
        source: protocol === 'https' ? 'urnetwork' : 'engine',
        favorite: false,
      })
      const parsedTs = row.CheckedAt ? Date.parse(row.CheckedAt) : Number.NaN
      entry = qualityLib.applyScreeningResult(
        created,
        {
          exitIp: row.ExitIP ?? null,
          countryCode: row.Country ?? null,
          fraudScore: row.FraudScore ?? null,
          residential: row.Residential ?? null,
          speedMbps: Number.isFinite(row.Mbps) ? row.Mbps : null,
          delayMs: Number.isFinite(row.DelayMs) ? row.DelayMs : null,
        },
        conditions,
        Number.isFinite(parsedTs) ? parsedTs : now,
      ).entry
    }
    entry.inLatestRound = true
    if (!entry.favorite) entry.displayName = name
    entryById.set(identity, entry)
    nameToIdentity.set(name, identity)

    if (item && !sourceById.has(identity)) {
      sourceById.set(identity, {
        node: { ...item.node, name },
        ref: {
          name,
          sourceKind: 'candidate',
          refFile: path.basename(item.fullPath),
          identity,
          ...(item.contentHash ? { expectedContentHash: item.contentHash } : {}),
        },
      })
    }
  }

  const activeProtectedIds = new Set()
  for (const activeName of activeProtectedNames || []) {
    if (!activeName) continue
    const mapped =
      nameToIdentity.get(activeName) ||
      resolveNodeIdentity({ name: activeName }, labels, qualityLib).identity
    if (mapped) activeProtectedIds.add(mapped)
  }

  const plan = qualityLib.selectPublishPlan({
    entries: [...entryById.values()],
    conditions,
    currentRoundPassedIds,
    activeProtectedIds,
    availableSourceIds: new Set(sourceById.keys()),
  })

  const publishExits = []
  const publishRefs = []
  const seenNames = new Set()
  for (const entry of plan.selected) {
    const src = sourceById.get(entry.identity.trim().toUpperCase())
    if (!src || !src.node?.name || seenNames.has(src.node.name)) continue
    seenNames.add(src.node.name)
    publishExits.push(src.node)
    if (src.ref) publishRefs.push(src.ref)
  }

  const excludedFavoriteKeys = new Set(
    plan.excludedRejectedFavorites.map((entry) => sha256(entry.displayName)),
  )

  return {
    plan,
    publishExits,
    publishRefs,
    excludedFavoriteKeys,
  }
}

/**
 * R27-02 engine-level automatic failover candidate selector:
 * Re-verifies every persisted favorite's actual proxy config fingerprint against
 * `source-meta.json` (plus threshold & expiry checks), combines with persisted
 * `primary-lines.json` and `quality-state.json`, and delegates to
 * `qualityLib.selectAutoFailoverCandidates`.
 */
function selectEngineAutoFailoverCandidates({
  engineDir,
  favorites = null,
  labels = null,
  qualityState = null,
  sourceMeta = null,
  primaryKeys = null,
  conditions,
  sourceCountries = DEFAULT_SOURCE_COUNTRIES,
  minAdvertisedMbps = DEFAULT_MIN_ADVERTISED_MBPS,
  maxTotalUsers = DEFAULT_MAX_TOTAL_USERS,
  sourceMetaMaxAgeMs = SOURCE_META_MAX_AGE_MS,
  maxQualityAgeMs,
  now = Date.now(),
  qualityLib,
  composerLib,
}) {
  const favNodes = Array.isArray(favorites)
    ? favorites
    : readFavoriteNodes(engineDir)
  const effectiveLabels =
    labels || readJsonSafe(path.join(engineDir, 'stable-labels.json'), {})
  const qState = qualityState || readQualityState(engineDir)
  const metaStore =
    sourceMeta || readSourceMetaStore(path.join(engineDir, 'source-meta.json'))
  const metaEntries = metaStore?.entries || {}
  const effectivePrimaryKeySet = new Set(
    Array.isArray(primaryKeys) ? primaryKeys : readEffectivePrimaryKeys(engineDir),
  )

  const cachedById = new Map()
  for (const item of loadCachedOvpnCandidates(path.join(engineDir, 'profiles'))) {
    const id = String(item?.node?.name || '').trim().toUpperCase()
    if (id) cachedById.set(id, item)
  }

  const primaryIds = new Set()
  const sourceEligibilityById = new Map()
  const minQualityMeasuredAtById = new Map()
  const entryById = new Map()

  for (const [id, entry] of Object.entries(qState?.entries || {})) {
    if (!entry) continue
    entryById.set(id.toUpperCase(), {
      ...structuredClone(entry),
      identity: id.toUpperCase(),
      favorite: false,
      primary: false,
    })
  }

  for (const fav of favNodes) {
    if (!fav?.name) continue
    const refKey = sha256(fav.name)
    const { identity, protocol } = resolveNodeIdentity(
      fav,
      effectiveLabels,
      qualityLib,
      composerLib,
    )
    if (!identity) continue
    const upperId = identity.toUpperCase()
    const isPrimary = effectivePrimaryKeySet.has(refKey)
    if (isPrimary) primaryIds.add(upperId)

    const existing = entryById.get(upperId)
    const merged = existing
      ? {
          ...existing,
          displayName: fav.name,
          favorite: true,
          primary: isPrimary,
        }
      : {
          ...qualityLib.createQualityEntry({
            identity: upperId,
            protocol,
            displayName: fav.name,
            source: protocol === 'https' ? 'urnetwork' : 'engine',
            favorite: true,
          }),
          primary: isPrimary,
        }
    entryById.set(upperId, merged)

    const cachedItem = cachedById.get(upperId)
    const favFp = computeProxyConfigFingerprint(fav)
    const qual = evaluateSourceQualification(metaEntries[upperId], {
      ...(cachedItem
        ? {
            expectedConfigHash: cachedItem.contentHash,
            hashMatchesFilename: cachedItem.hashMatchesFilename,
          }
        : {}),
      expectedProxyFingerprint: favFp,
      countries: sourceCountries,
      minAdvertisedMbps,
      maxTotalUsers,
      maxAgeMs: sourceMetaMaxAgeMs,
      now,
    })
    sourceEligibilityById.set(upperId, qual.status)
    if (qual.eligible && qual.minQualityMeasuredAt > 0) {
      minQualityMeasuredAtById.set(upperId, qual.minQualityMeasuredAt)
    }
  }

  for (const id of entryById.keys()) {
    if (sourceEligibilityById.has(id)) continue
    const cachedItem = cachedById.get(id)
    const qual = evaluateSourceQualification(metaEntries[id], {
      ...(cachedItem
        ? {
            expectedConfigHash: cachedItem.contentHash,
            expectedProxyFingerprint: cachedItem.proxyFingerprint,
            hashMatchesFilename: cachedItem.hashMatchesFilename,
          }
        : {}),
      countries: sourceCountries,
      minAdvertisedMbps,
      maxTotalUsers,
      maxAgeMs: sourceMetaMaxAgeMs,
      now,
    })
    sourceEligibilityById.set(id, qual.status)
    if (qual.eligible && qual.minQualityMeasuredAt > 0) {
      minQualityMeasuredAtById.set(id, qual.minQualityMeasuredAt)
    }
  }

  const effectiveCond = normalizeEngineConditions({
    ...conditions,
    targetCountries:
      normalizeTargetCountries(conditions, sourceCountries),
  })

  return qualityLib.selectAutoFailoverCandidates({
    entries: [...entryById.values()],
    conditions: effectiveCond,
    primaryIds,
    sourceEligibilityById,
    minQualityMeasuredAtById,
    maxQualityAgeMs,
    now,
  })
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
  const at =
    (Number.isFinite(ok?.at) ? ok.at : undefined) ??
    (Number.isFinite(second?.at) ? second.at : undefined) ??
    (Number.isFinite(first?.at) ? first.at : undefined)
  if (ok) {
    return {
      key,
      state: first?.ip ? 'ok' : 'recovered',
      ip: ok.ip,
      ms: ok.ms,
      ...(at !== undefined ? { at } : {}),
    }
  }
  if (first?.reachable || second?.reachable) {
    return { key, state: 'noIp', ...(at !== undefined ? { at } : {}) }
  }
  if (first?.missed && second?.missed) {
    return { key, state: 'failed', ...(at !== undefined ? { at } : {}) }
  }
  return {
    key,
    state: first?.missed || second?.missed ? 'pending' : 'unknown',
    ...(at !== undefined ? { at } : {}),
  }
}

function isIpLookupServiceError(err) {
  if (!err) return false
  if (err.hadLookupServiceError === true) return true
  if (err.code === 'INVALID_IP_REPLY') return true
  const msg = String(err.message || '')
  return /^ip-api\.com HTTP /i.test(msg) || /^my\.ippure\.com HTTP /i.test(msg)
}

async function readPublicIpWithDeps(
  port,
  signal,
  {
    httpGetFn = null,
    httpGetWithMetaFn = null,
    httpsDownloadFn = httpsDownloadViaProxy,
    rateLimiter = null,
    scopeKey = 'default',
    returnMeta = false,
  } = {},
) {
  // Primary: ip-api.com (free JSON endpoint uses HTTP; HTTPS returns 403 on free tier).
  let primaryErr = null
  let primarySkippedRateLimit = false
  if (rateLimiter?.isLimited?.(scopeKey)) {
    primarySkippedRateLimit = true
    const err = new Error('ip-api.com HTTP 429 (rate-limit backoff active)')
    err.statusCode = 429
    err.hadLookupServiceError = true
    primaryErr = err
  } else {
    try {
      let text = ''
      if (typeof httpGetWithMetaFn === 'function') {
        const res = await httpGetWithMetaFn({
          host: 'ip-api.com',
          reqPath: '/json/?fields=status,query',
          proxyPort: port,
          timeout: 9000,
          maxBytes: 32768,
          signal,
        })
        if (res?.rateLimitRemaining === 0) {
          rateLimiter?.recordLimit?.(
            scopeKey,
            res?.retryAfterSec ?? null,
            'x-rl-zero',
          )
        }
        text = String(res?.body ?? '')
      } else if (typeof httpGetFn === 'function') {
        text = await httpGetFn({
          host: 'ip-api.com',
          reqPath: '/json/?fields=status,query',
          proxyPort: port,
          timeout: 9000,
          maxBytes: 32768,
          signal,
        })
      } else {
        const res = await httpGetViaProxyWithMeta({
          host: 'ip-api.com',
          reqPath: '/json/?fields=status,query',
          proxyPort: port,
          timeout: 9000,
          maxBytes: 32768,
          signal,
        })
        if (res?.rateLimitRemaining === 0) {
          rateLimiter?.recordLimit?.(
            scopeKey,
            res?.retryAfterSec ?? null,
            'x-rl-zero',
          )
        }
        text = String(res?.body ?? '')
      }
      let parsed
      try {
        parsed = JSON.parse(text)
      } catch {
        const err = new Error('Invalid IP lookup JSON')
        err.code = 'INVALID_IP_REPLY'
        throw err
      }
      const ip =
        parsed?.status === 'success' && typeof parsed?.query === 'string'
          ? parsed.query.trim()
          : ''
      if (net.isIP(ip)) {
        return returnMeta
          ? { ip, source: 'ip-api', primaryRateLimited: false }
          : ip
      }
      const err = new Error('Missing exit IP')
      err.code = 'INVALID_IP_REPLY'
      primaryErr = err
    } catch (err) {
      signal?.throwIfAborted?.()
      const is429 =
        err?.statusCode === 429 || /HTTP 429/i.test(String(err?.message || ''))
      if (is429) {
        rateLimiter?.recordLimit?.(
          scopeKey,
          err?.retryAfterSec ?? null,
          'http-429',
        )
      }
      primaryErr = err
    }
  }

  // Fallback: IPPure (HTTPS) when ip-api.com fails or is in rate-limit backoff.
  let fallbackErr = null
  try {
    const text = await httpsDownloadFn({
      host: 'my.ippure.com',
      reqPath: '/v1/info',
      proxyPort: port,
      timeout: 9000,
      maxBytes: 65536,
      signal,
    })
    let parsed
    try {
      parsed = JSON.parse(text)
    } catch {
      const err = new Error('Invalid IPPure JSON')
      err.code = 'INVALID_IP_REPLY'
      throw err
    }
    const ip = typeof parsed?.ip === 'string' ? parsed.ip.trim() : ''
    if (net.isIP(ip)) {
      return returnMeta
        ? {
            ip,
            source: 'ippure',
            primaryRateLimited: primarySkippedRateLimit || primaryErr?.statusCode === 429,
          }
        : ip
    }
    const err = new Error('Missing exit IP')
    err.code = 'INVALID_IP_REPLY'
    fallbackErr = err
  } catch (err) {
    signal?.throwIfAborted?.()
    fallbackErr = err
  }

  // IP1: Preserve lookup-service classification across BOTH attempts so a
  // fallback network timeout never masks a primary rate-limit/invalid-reply
  // into a false offline verdict.
  const combined =
    fallbackErr ||
    primaryErr ||
    Object.assign(new Error('Missing exit IP'), { code: 'INVALID_IP_REPLY' })
  const out = new Error(combined.message || 'Missing exit IP')
  out.code = combined.code
  out.primaryError = primaryErr
  out.fallbackError = fallbackErr
  out.primarySkippedRateLimit = primarySkippedRateLimit
  out.hadLookupServiceError =
    primarySkippedRateLimit ||
    isIpLookupServiceError(primaryErr) ||
    isIpLookupServiceError(fallbackErr)
  throw out
}

function parseCsvQuotedRows(text) {
  const source =
    typeof text === 'string' && text.charCodeAt(0) === 0xfeff
      ? text.slice(1)
      : String(text ?? '')
  const rows = []
  let row = []
  let offset = 0
  const field = /"((?:""|[^"])*)"(,|\r?\n|$)/y
  while (offset < source.length) {
    field.lastIndex = offset
    const match = field.exec(source)
    if (!match) return null
    row.push(match[1].replaceAll('""', '"'))
    offset = field.lastIndex
    if (match[2] !== ',') {
      rows.push(row)
      row = []
    }
  }
  if (row.length) rows.push(row)
  return rows
}

function readStableLabelsById(labelsFile) {
  const labelsRaw = readJsonSafe(labelsFile, {})
  const labelsById = new Map()
  if (labelsRaw && typeof labelsRaw === 'object') {
    for (const [k, v] of Object.entries(labelsRaw)) {
      if (typeof v === 'string' && v.startsWith('OVPN ')) {
        labelsById.set(String(k).trim().toUpperCase(), v)
      }
    }
  }
  return labelsById
}

function recoverLastPassedIdsForRound(
  engineDir,
  labelsFile,
  roundName,
  settledKeys,
) {
  if (!roundName || !Array.isArray(settledKeys) || settledKeys.length === 0) {
    return null
  }
  const csvPath = path.join(engineDir, 'reports', roundName, 'results.csv')
  try {
    const stat = fs.statSync(csvPath)
    if (!stat.isFile() || stat.size > 12 * 1024 * 1024) return null
    const rows = parseCsvQuotedRows(fs.readFileSync(csvPath, 'utf8'))
    if (!rows || rows.length === 0) return null
    const header = rows[0]
    const statusIdx = header.indexOf('Status')
    const profileIdx = header.indexOf('Profile')
    if (statusIdx < 0 || profileIdx < 0) return null
    const keySet = new Set(settledKeys)
    const labelsById = readStableLabelsById(labelsFile)
    const recovered = []
    const seen = new Set()
    for (let i = 1; i < rows.length; i++) {
      const r = rows[i]
      if (r.length !== header.length) continue
      if (String(r[statusIdx] || '').trim() !== 'Passed') continue
      const id = String(r[profileIdx] || '').trim().toUpperCase()
      if (!id || seen.has(id)) continue
      const key = sha256(labelsById.get(id) || id)
      if (keySet.has(key)) {
        seen.add(id)
        recovered.push(id)
      }
    }
    return recovered.length > 0 ? recovered : null
  } catch {
    return null
  }
}

function recoverLegacyLastPassedFromReports(
  engineDir,
  labelsFile,
  { excludeRound = null } = {},
) {
  const reportsRoot = path.join(engineDir, 'reports')
  if (!fs.existsSync(reportsRoot)) {
    return {
      lastPassedHistoryState: 'none',
      lastPassedRound: null,
      lastPassedAt: null,
      lastPassedCount: 0,
      lastPassedIds: [],
      lastPassedKeys: [],
    }
  }
  let roundDirs = []
  try {
    roundDirs = fs
      .readdirSync(reportsRoot)
      .filter((name) => /^\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d_[a-f0-9]{6}$/.test(name))
      .sort()
      .reverse()
      .slice(0, 100)
  } catch {
    return {
      lastPassedHistoryState: 'legacy_unknown',
      lastPassedRound: null,
      lastPassedAt: null,
      lastPassedCount: 0,
      lastPassedIds: [],
      lastPassedKeys: [],
    }
  }
  if (roundDirs.length === 0) {
    return {
      lastPassedHistoryState: 'none',
      lastPassedRound: null,
      lastPassedAt: null,
      lastPassedCount: 0,
      lastPassedIds: [],
      lastPassedKeys: [],
    }
  }
  const labelsById = readStableLabelsById(labelsFile)
  let hadUnreadable = false
  for (const roundName of roundDirs) {
    if (excludeRound && roundName === excludeRound) continue
    const csvPath = path.join(reportsRoot, roundName, 'results.csv')
    try {
      const stat = fs.statSync(csvPath)
      if (!stat.isFile() || stat.size > 12 * 1024 * 1024) {
        hadUnreadable = true
        continue
      }
      const text = fs.readFileSync(csvPath, 'utf8')
      const rows = parseCsvQuotedRows(text)
      if (!rows || rows.length === 0) {
        hadUnreadable = true
        continue
      }
      const header = rows[0]
      const statusIdx = header.indexOf('Status')
      const profileIdx = header.indexOf('Profile')
      const checkedIdx = header.indexOf('CheckedAt')
      if (statusIdx < 0 || profileIdx < 0) {
        hadUnreadable = true
        continue
      }
      const passedIdSet = new Set()
      let maxCheckedAt = Number.NaN
      for (let i = 1; i < rows.length; i++) {
        const r = rows[i]
        if (r.length !== header.length) continue
        if (String(r[statusIdx] || '').trim() !== 'Passed') continue
        const id = String(r[profileIdx] || '').trim().toUpperCase()
        if (!id) continue
        passedIdSet.add(id)
        if (checkedIdx >= 0) {
          const ts = Date.parse(String(r[checkedIdx] || '').trim())
          if (Number.isFinite(ts) && (!Number.isFinite(maxCheckedAt) || ts > maxCheckedAt)) {
            maxCheckedAt = ts
          }
        }
      }
      if (passedIdSet.size > 0) {
        const passedIds = [...passedIdSet]
        const passedKeys = passedIds.map((id) => sha256(labelsById.get(id) || id))
        const roundAt = Number.isFinite(maxCheckedAt)
          ? maxCheckedAt
          : Number.isFinite(stat.mtimeMs)
            ? Math.floor(stat.mtimeMs)
            : null
        return {
          lastPassedHistoryState: 'known',
          lastPassedRound: roundName,
          lastPassedAt: roundAt,
          lastPassedCount: passedIds.length,
          lastPassedIds: passedIds,
          lastPassedKeys: passedKeys,
        }
      }
    } catch {
      hadUnreadable = true
    }
  }
  return {
    lastPassedHistoryState: hadUnreadable ? 'legacy_unknown' : 'none',
    lastPassedRound: null,
    lastPassedAt: null,
    lastPassedCount: 0,
    lastPassedIds: [],
    lastPassedKeys: [],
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
  getAttachedExitNames,
  getRoleContext,
  capturePublishBaseline,
  verifyPublishBaseline,
  getReferencedCandidateFiles,
  getPublishStatus,
  onPublishExits,
  onAddFavoriteAtomic,
  onEnsureExitInProfile,
  onRetireFavorite,
  nowFn = () => Date.now(),
  autoSchedule = true,
  _patrolRunner,
  _screenRunner,
  _screenProbe,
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
  const schedulerFile = path.join(engineDir, 'scheduler-state.json')
  const scheduler = createTaskScheduler({
    stateFile: schedulerFile,
    nowFn,
  })
  const savedHistorySeed = readJsonSafe(historyFile, null)
  if (Number.isFinite(savedHistorySeed?.history?.[0]?.at)) {
    scheduler.seedLastSuccess('patrol', savedHistorySeed.history[0].at)
  }
  const savedLastScreen = readJsonSafe(lastScreenFile, null)
  const savedScreenWasSuccess = Boolean(
    savedLastScreen &&
      savedLastScreen.status !== 'failed' &&
      savedLastScreen.status !== 'cancelled',
  )
  const seedScreenSuccessAt = Number.isFinite(savedLastScreen?.lastSuccessAt)
    ? Number(savedLastScreen.lastSuccessAt)
    : savedScreenWasSuccess && Number.isFinite(savedLastScreen?.lastAt)
      ? Number(savedLastScreen.lastAt)
      : null
  if (Number.isFinite(seedScreenSuccessAt)) {
    scheduler.seedLastSuccess('screen', seedScreenSuccessAt)
  }
  let disposed = false

  function loadConditions() {
    const defaults = defaultEngineConditions(qualityLib)
    const saved = readJsonSafe(conditionsFile, {})
    return normalizeEngineConditions({
      ...defaults,
      ...(saved && typeof saved === 'object' ? saved : {}),
    })
  }

  let conditions = loadConditions()
  let patrolAbort = null
  let screenAbort = null
  let activePatrolPromise = null
  let activeScreenPromise = null
  let screenCommitLocked = false
  let patrolState = {
    running: false,
    stage: 'idle',
    done: 0,
    total: 0,
    lastAt: null,
    lastIssue: '',
  }
  const savedLastScreenInit = savedLastScreen
  const initScreenSched = scheduler.getTask('screen')
  const initLastFailedOrCancelled =
    initScreenSched.lastOutcome === 'failed' ||
    initScreenSched.lastOutcome === 'cancelled' ||
    savedLastScreenInit?.status === 'failed' ||
    savedLastScreenInit?.status === 'cancelled'
  const explicitInitHistoryState =
    savedLastScreenInit?.lastPassedHistoryState === 'known' ||
    savedLastScreenInit?.lastPassedHistoryState === 'none' ||
    savedLastScreenInit?.lastPassedHistoryState === 'legacy_unknown'
      ? savedLastScreenInit.lastPassedHistoryState
      : null
  const directInitLastPassedRound =
    typeof savedLastScreenInit?.lastPassedRound === 'string' &&
    savedLastScreenInit.lastPassedRound
      ? savedLastScreenInit.lastPassedRound
      : savedScreenWasSuccess &&
          Number(savedLastScreenInit?.passed || 0) > 0 &&
          typeof savedLastScreenInit?.reportRound === 'string'
        ? savedLastScreenInit.reportRound
        : null
  let initLastPassedHistoryState = explicitInitHistoryState
  let initLastPassedRound = directInitLastPassedRound
  let initLastPassedAt = Number.isFinite(savedLastScreenInit?.lastPassedAt)
    ? Number(savedLastScreenInit.lastPassedAt)
    : initLastPassedRound && Number.isFinite(savedLastScreenInit?.lastAt)
      ? Number(savedLastScreenInit.lastAt)
      : null
  let initLastPassedCount = Number.isFinite(
    savedLastScreenInit?.lastPassedCount,
  )
    ? Number(savedLastScreenInit.lastPassedCount)
    : initLastPassedRound
      ? Number(savedLastScreenInit?.passed || 0)
      : 0
  let initLastPassedKeys = Array.isArray(savedLastScreenInit?.lastPassedKeys)
    ? savedLastScreenInit.lastPassedKeys
    : initLastPassedRound && Array.isArray(savedLastScreenInit?.passedKeys)
      ? savedLastScreenInit.passedKeys
      : []
  const rawSavedLastPassedIds = Array.isArray(savedLastScreenInit?.lastPassedIds)
    ? savedLastScreenInit.lastPassedIds
        .filter((v) => typeof v === 'string' && v.trim())
        .map((v) => v.trim().toUpperCase())
    : null
  const hasUsableSavedLastPassedIds =
    rawSavedLastPassedIds !== null &&
    !(
      rawSavedLastPassedIds.length === 0 &&
      initLastPassedCount > 0 &&
      initLastPassedKeys.length > 0
    )
  let initLastPassedIds = hasUsableSavedLastPassedIds
    ? rawSavedLastPassedIds
    : initLastPassedRound &&
        savedLastScreenInit?.reportRound === initLastPassedRound &&
        Array.isArray(savedLastScreenInit?.passedIds)
      ? savedLastScreenInit.passedIds
          .filter((v) => typeof v === 'string' && v.trim())
          .map((v) => v.trim().toUpperCase())
      : initLastPassedRound && initLastPassedKeys.length > 0
        ? recoverLastPassedIdsForRound(
            engineDir,
            labelsFile,
            initLastPassedRound,
            initLastPassedKeys,
          )
        : null

  if (initLastPassedRound) {
    initLastPassedHistoryState = 'known'
  } else if (initLastPassedHistoryState === 'none') {
    initLastPassedRound = null
    initLastPassedAt = null
    initLastPassedCount = 0
    initLastPassedIds = []
    initLastPassedKeys = []
  } else {
    // D3 v2->v3 upgrade migration: recover the most recent readable passed report
    // instead of turning unknown legacy history into confirmed `null`.
    const excludeZeroRound =
      savedLastScreenInit &&
      Number(savedLastScreenInit.passed || 0) === 0 &&
      typeof savedLastScreenInit.reportRound === 'string' &&
      savedLastScreenInit.reportRound
        ? savedLastScreenInit.reportRound
        : null
    const recovered = recoverLegacyLastPassedFromReports(engineDir, labelsFile, {
      excludeRound: excludeZeroRound,
    })
    initLastPassedHistoryState = recovered.lastPassedHistoryState
    initLastPassedRound = recovered.lastPassedRound
    initLastPassedAt = recovered.lastPassedAt
    initLastPassedCount = recovered.lastPassedCount
    initLastPassedIds = recovered.lastPassedIds
    initLastPassedKeys = recovered.lastPassedKeys
  }

  let screenState = {
    running: false,
    stage: 'idle',
    cancellable: true,
    done: 0,
    total: 0,
    totalTested: initLastFailedOrCancelled
      ? Number(savedLastScreenInit?.total || 0)
      : Number(savedLastScreenInit?.total || 0),
    preProbeTotal: initLastFailedOrCancelled
      ? 0
      : Number(savedLastScreenInit?.preProbeTotal || 0),
    preProbeDropped: initLastFailedOrCancelled
      ? 0
      : Number(savedLastScreenInit?.preProbeDropped || 0),
    preProbeUnknown: initLastFailedOrCancelled
      ? 0
      : Number(savedLastScreenInit?.preProbeUnknown || 0),
    preProbeFrontDegraded: initLastFailedOrCancelled
      ? false
      : Boolean(savedLastScreenInit?.preProbeFrontDegraded),
    passed: initLastFailedOrCancelled
      ? 0
      : Number(savedLastScreenInit?.passed || 0),
    pruned: initLastFailedOrCancelled
      ? 0
      : Number(savedLastScreenInit?.pruned || 0),
    published: initLastFailedOrCancelled
      ? 0
      : Number(savedLastScreenInit?.published || 0),
    publishSkipped: initLastFailedOrCancelled
      ? null
      : savedLastScreenInit?.publishSkipped || null,
    passedKeys:
      !initLastFailedOrCancelled &&
      Array.isArray(savedLastScreenInit?.passedKeys)
        ? savedLastScreenInit.passedKeys
        : [],
    lastAt:
      initScreenSched.lastFinishedAt ??
      savedLastScreenInit?.lastAt ??
      null,
    lastStatus:
      (initLastFailedOrCancelled &&
      (initScreenSched.lastOutcome === 'failed' ||
        initScreenSched.lastOutcome === 'cancelled')
        ? initScreenSched.lastOutcome
        : savedLastScreenInit?.status) || null,
    lastReportRound: initLastFailedOrCancelled
      ? null
      : savedLastScreenInit?.reportRound || null,
    downloadFailed: Boolean(savedLastScreenInit?.downloadFailed),
    downloadError:
      typeof savedLastScreenInit?.downloadError === 'string'
        ? savedLastScreenInit.downloadError
        : '',
    lastPassedHistoryState: initLastPassedHistoryState,
    lastPassedRound: initLastPassedRound,
    lastPassedAt: initLastPassedAt,
    lastPassedCount: initLastPassedCount,
    lastPassedIds: initLastPassedIds,
    lastPassedKeys: initLastPassedKeys,
    lastError:
      typeof savedLastScreenInit?.error === 'string'
        ? savedLastScreenInit.error
        : initScreenSched.lastError || '',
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

  function buildRoleContext() {
    const cfg = getActiveConfig() || {}
    if (typeof getRoleContext === 'function') {
      const resolved = getRoleContext(cfg) || {}
      return {
        attachedExitNames: new Set(
          Array.isArray(resolved.attachedExitNames)
            ? resolved.attachedExitNames.filter(
                (name) => typeof name === 'string' && name,
              )
            : [],
        ),
        confirmedFrontNames: new Set(
          Array.isArray(resolved.confirmedFrontNames)
            ? resolved.confirmedFrontNames.filter(
                (name) => typeof name === 'string' && name,
              )
            : [],
        ),
      }
    }
    const favoriteNodes = readFavoriteNodes(engineDir)
    const verified = resolveVerifiedRoleSets({
      cfg,
      profileItem: null,
      overlayExits: [],
      favoriteNodes,
      composerLib,
    })
    const attachedExitNames = new Set(verified.attachedExitNames)
    if (typeof getAttachedExitNames === 'function') {
      for (const name of getAttachedExitNames() || []) {
        if (typeof name === 'string' && name) attachedExitNames.add(name)
      }
    }
    return {
      attachedExitNames,
      confirmedFrontNames: new Set(verified.confirmedFrontNames),
    }
  }

  function getFrontCandidates() {
    const cfg = getActiveConfig() || {}
    const proxies = Array.isArray(cfg.proxies) ? cfg.proxies : []
    const roleCtx = buildRoleContext()
    const fronts = proxies.filter(
      (n) => composerLib.classifyProxyRole(n, roleCtx) === 'front' && hostOf(n),
    )
    // C1 · P1-09: Prefer HK/TW regional fronts while keeping non-regional fronts
    // available and interleaving distinct hosts so cross-host fallback works.
    return orderFrontCandidatesByHost(fronts, composerLib)
  }

  function getExitNodesForPatrol() {
    // C1 memo: Deduplicate by concrete `(name, endpoint)` so an active profile exit
    // sharing a display name with a different-endpoint global favorite is never dropped.
    const map = new Map()
    for (const fav of readFavoriteNodes(engineDir)) {
      const k = patrolResultKey(fav, composerLib)
      if (!map.has(k)) map.set(k, fav)
    }
    const cfg = getActiveConfig() || {}
    const proxies = Array.isArray(cfg.proxies) ? cfg.proxies : []
    const roleCtx = buildRoleContext()
    for (const node of proxies) {
      if (composerLib.classifyProxyRole(node, roleCtx) === 'exit') {
        const k = patrolResultKey(node, composerLib)
        if (!map.has(k)) map.set(k, node)
      }
    }
    return [...map.values()]
  }

  async function startEntryCore(frontNode, signal) {
    const activeCfg = getActiveConfig() || {}
    const entryHosts = composerLib.extractEntryHosts?.(activeCfg)
    const reservedPorts = await reservePorts(entryHosts ? 2 : 1)
    const port = reservedPorts[0]
    const hostsDnsPort = entryHosts ? reservedPorts[1] : undefined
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
      const entryDns = composerLib.extractEntryDns(
        activeCfg,
        hostsDnsPort ? { hostsDnsPort } : undefined,
      )
      const cfg = {
        'allow-lan': false,
        mode: 'rule',
        'log-level': 'error',
        ...(entryDns ? { dns: entryDns } : {}),
        ...(entryHosts ? { hosts: entryHosts } : {}),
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
      let spawnErr = null
      child = spawn(mihomoBin, ['-d', dir, '-f', file], {
        windowsHide: true,
        stdio: 'ignore',
      })
      child.on('error', (err) => {
        spawnErr = err
      })
      for (let i = 0; i < 40; i++) {
        signal.throwIfAborted()
        if (spawnErr) throw spawnErr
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
      const usedNames = new Set(['Production-Front'])
      const benchNameByKey = new Map()
      const benchProxies = nodes.map((n, idx) => {
        const baseName = typeof n.name === 'string' && n.name ? n.name : `Exit-${idx}`
        let benchName = baseName
        if (usedNames.has(benchName)) {
          let suffix = idx + 1
          while (usedNames.has(`${baseName} #${suffix}`)) suffix++
          benchName = `${baseName} #${suffix}`
        }
        usedNames.add(benchName)
        benchNameByKey.set(patrolResultKey(n, composerLib), benchName)
        return {
          ...structuredClone(n),
          name: benchName,
          'dialer-proxy': 'Production-Front',
        }
      })
      const benchNameOf = (node) =>
        benchNameByKey.get(patrolResultKey(node, composerLib)) || node.name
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
          ...benchProxies,
        ],
        'proxy-groups': slots.map((s) => ({
          name: s.name,
          type: 'select',
          proxies: benchProxies.map((n) => n.name),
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
      let spawnErr = null
      child = spawn(mihomoBin, ['-d', dir, '-f', file], {
        windowsHide: true,
        stdio: 'ignore',
      })
      child.on('error', (err) => {
        spawnErr = err
      })
      for (let i = 0; i < 40; i++) {
        signal.throwIfAborted()
        if (spawnErr) throw spawnErr
        if (child.exitCode !== null) {
          throw new Error(`Bench Mihomo exited with code ${child.exitCode}`)
        }
        try {
          await mihomoApi(endpoint, '/version', { timeout: 400, signal })
          return { endpoint, slots, benchNameOf, dispose }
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

  const ipApiRateLimiter = createServiceRateLimiter({ nowFn })

  async function readPublicIp(port, signal, scopeKey = 'default') {
    return readPublicIpWithDeps(port, signal, {
      httpGetWithMetaFn: httpGetViaProxyWithMeta,
      httpsDownloadFn: httpsDownloadViaProxy,
      rateLimiter: ipApiRateLimiter,
      scopeKey,
    })
  }

  async function selectLiveEntry(fronts, signal) {
    return selectLiveEntryWithDeps(fronts, signal, {
      startEntryFn: startEntryCore,
      checkIpFn: (port, sig, front) =>
        readPublicIp(port, sig, front ? `front:${hostOf(front)}` : 'entry'),
      batchSize: 8,
      maxAttempts: 24,
    })
  }

  async function inspectOnePatrolNode(bench, slot, node, signal) {
    const route = (name) => `/proxies/${encodeURIComponent(name)}`
    const proxyName =
      typeof bench?.benchNameOf === 'function'
        ? bench.benchNameOf(node)
        : node.name
    await mihomoApi(bench.endpoint, route(slot.name), {
      method: 'PUT',
      body: { name: proxyName },
      signal,
    })
    let lookupError = false
    try {
      const nodeScope = `exit:${nodeEndpointKey(node, composerLib) || node.name}`
      const ip = await readPublicIp(slot.port, signal, nodeScope)
      const ipObservedAt = Date.now()
      // Tunnel is now established; measure real latency to DELAY_URL (google.co.jp).
      let ms
      try {
        const q = `/delay?url=${encodeURIComponent(DELAY_URL)}&timeout=12000`
        const res = await mihomoApi(bench.endpoint, route(proxyName) + q, {
          timeout: 14000,
          signal,
        })
        if (Number.isFinite(res?.delay) && res.delay > 0) {
          ms = Math.round(res.delay)
        }
      } catch (delayErr) {
        signal.throwIfAborted()
      }
      return ms !== undefined
        ? { ip, ms, at: ipObservedAt }
        : { ip, at: ipObservedAt }
    } catch (err) {
      signal.throwIfAborted()
      lookupError = isIpLookupServiceError(err)
    }
    try {
      const q = `/delay?url=${encodeURIComponent(DELAY_URL)}&timeout=6000`
      const res = await mihomoApi(bench.endpoint, route(proxyName) + q, {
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
          const rKey = patrolResultKey(node, composerLib)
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
          results.set(rKey, {
            ...value,
            at: Number.isFinite(value?.at) ? value.at : nowFn(),
          })
          activeKeys.delete(key)
          writePatrolStatus(stage, results.size, nodes.length, [...activeKeys])
        }
      })
      await Promise.all(workers)
      signal.throwIfAborted()

      // Verify front A is still healthy; never blame B when A failed
      if ([...results.values()].some((v) => v.missed)) {
        try {
          await readPublicIp(entry.port, signal, `front:${entry.host}`)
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
      } catch (disposeErr) {
        writeLog(
          'WARN',
          `Patrol bench cleanup failed: ${disposeErr?.message || disposeErr}`,
        )
      }
      try {
        await entry.dispose()
      } catch (disposeErr) {
        writeLog(
          'WARN',
          `Patrol entry cleanup failed: ${disposeErr?.message || disposeErr}`,
        )
      }
    }
  }

  const getCurrentPatrolIntervalMs = () =>
    Math.max(0, Number(conditions.patrolIntervalMinutes || 0)) * 60000

  const getCurrentScreenIntervalMs = () =>
    Math.max(0, Number(conditions.screenIntervalHours || 0)) * 3600000

  async function startPatrol() {
    if (disposed || patrolState.running) return getStatus()
    if (screenState.running) {
      throw new Error('正在执行拉取与筛选，请等待完成后再巡检。')
    }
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
    scheduler.onStart('patrol', nowFn())
    writePatrolStatus('starting', 0, nodes.length, [])
    writeLog(
      'INFO',
      `Built-in patrol started: ${nodes.length} exit(s), ${fronts.length} front(s).`,
    )

    const patrolJob = (async () => {
      try {
        if (typeof _patrolRunner === 'function') {
          await _patrolRunner({ nodes, fronts, signal })
          signal.throwIfAborted()
          const finishedAt = nowFn()
          patrolState.lastAt = finishedAt
          patrolState.lastIssue = ''
          scheduler.onSucceeded('patrol', getCurrentPatrolIntervalMs(), finishedAt)
          return
        }
        const first = await runPatrolPath(fronts, nodes, signal, 'primary')
        const retryNodes = nodes.filter(
          (n) => !first.results.get(patrolResultKey(n, composerLib))?.ip,
        )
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
        signal.throwIfAborted()
        const rows = nodes.map((node) => {
          const rKey = patrolResultKey(node, composerLib)
          const ep = nodeEndpointKey(node, composerLib)
          const combined = combinePatrolObservation(
            node,
            first.results.get(rKey),
            second?.results.get(rKey),
          )
          return ep ? { ...combined, endpoint: ep } : combined
        })
        const issue = rows.every((r) => r.state === 'unknown')
          ? 'measurement'
          : retryNodes.length && !second
            ? 'single'
            : ''
        const saved = readJsonSafe(historyFile, { history: [] })
        const prior = Array.isArray(saved?.history) ? saved.history : []
        const finishedAt = nowFn()
        const entry = {
          at: finishedAt,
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
        const patrolLabels = readJsonSafe(labelsFile, {})
        const patrolFavoriteIds = new Set(
          readFavoriteNodes(engineDir).map(
            (fav) =>
              resolveNodeIdentity(fav, patrolLabels, qualityLib, composerLib)
                .identity,
          ),
        )
        syncPatrolQualityState({
          engineDir,
          nodes,
          rows,
          labels: patrolLabels,
          favoriteIds: patrolFavoriteIds,
          now: entry.at,
          qualityLib,
          composerLib,
        })
        patrolState.lastAt = entry.at
        patrolState.lastIssue = issue
        scheduler.onSucceeded('patrol', getCurrentPatrolIntervalMs(), finishedAt)
        writeLog(
          'INFO',
          `Built-in patrol finished: ${rows.filter((r) => r.state === 'ok' || r.state === 'recovered').length}/${rows.length} online.`,
        )
      } catch (err) {
        const finishedAt = nowFn()
        if (signal.aborted) {
          scheduler.onCancelled('patrol', getCurrentPatrolIntervalMs(), finishedAt)
        } else {
          patrolState.lastIssue = err?.message || String(err)
          scheduler.onFailed(
            'patrol',
            getCurrentPatrolIntervalMs(),
            patrolState.lastIssue,
            finishedAt,
          )
          writeLog('ERROR', `Built-in patrol failed: ${patrolState.lastIssue}`)
        }
      } finally {
        patrolState.running = false
        patrolAbort = null
        activePatrolPromise = null
        writePatrolStatus('idle', 0, 0, [])
      }
    })()
    activePatrolPromise = patrolJob
    patrolJob.catch(() => {})

    return getStatus()
  }

  function stopPatrol() {
    if (patrolAbort) {
      patrolAbort.abort(new Error('Patrol cancelled by user'))
    }
    return getStatus()
  }

  const ipGeoCache = createIpGeoCache({
    maxEntries: 2048,
    ttlMs: 24 * 60 * 60 * 1000,
    nowFn,
    rateLimiter: ipApiRateLimiter,
    fetchGeoFn: (exitIp, proxyPort, signal) =>
      httpGetViaProxyWithMeta({
        host: 'ip-api.com',
        reqPath: `/json/${encodeURIComponent(exitIp)}?lang=zh-CN&fields=status,countryCode,regionName,city`,
        proxyPort,
        timeout: 6500,
        maxBytes: 32768,
        signal,
      }),
  })

  /**
   * Resolves Chinese regionName + city via ip-api.com (HTTP free endpoint with lang=zh-CN),
   * backed by bounded LRU+TTL cache, in-flight deduplication, and scoped 429/X-Rl backoff (F1 · P2-06).
   * Falls back cleanly to null so IPPure geo (or unknown) is preserved without failing a node.
   */
  async function lookupIpApiGeo(exitIp, proxyPort, signal, scopeKey = 'geo-entry') {
    const res = await ipGeoCache.lookup(exitIp, proxyPort, signal, { scopeKey })
    return res.geo
  }

  async function testOneScreeningCandidate(
    bench,
    slot,
    node,
    frontName,
    entryPort,
    cond,
    signal,
    frontScope = 'geo-entry',
  ) {
    return screenCandidateWithDeps({
      bench,
      slot,
      node,
      frontName,
      entryPort,
      cond,
      signal,
      mihomoApiFn: mihomoApi,
      httpsDownloadFn: httpsDownloadViaProxy,
      lookupGeoFn: (ip, p, sig) => lookupIpApiGeo(ip, p, sig, frontScope),
      qualityLib,
    })
  }

  async function startScreen({ skipDownload = false } = {}) {
    if (disposed || screenState.running) return getStatus()
    if (patrolState.running) {
      throw new Error('正在执行线路巡检，请等待巡检完成后再筛选。')
    }
    const fronts = getFrontCandidates()
    if (!fronts.length) {
      throw new Error('当前配置中没有可用的前置 A 节点，无法拉取和筛选。')
    }

    const publishBaseline =
      typeof capturePublishBaseline === 'function'
        ? capturePublishBaseline()
        : null
    screenAbort = new AbortController()
    screenCommitLocked = false
    const signal = screenAbort.signal
    const cond = loadConditions()
    conditions = cond
    scheduler.onStart('screen', nowFn())
    screenState = {
      ...screenState,
      running: true,
      stage: 'entry',
      cancellable: true,
      done: 0,
      total: 0,
      preProbeDone: 0,
      preProbeTotal: 0,
      preProbeDropped: 0,
      preProbeUnknown: 0,
      preProbeFrontDegraded: false,
      totalTested: 0,
      passed: 0,
      pruned: 0,
      published: 0,
      publishSkipped: null,
      passedKeys: [],
      downloadFailed: false,
      downloadError: '',
      lastError: '',
    }
    writeLog('INFO', 'Built-in VPN Gate fetch & screen started.')

    const screenJob = (async () => {
      let entry
      let bench
      let downloadFailed = false
      let downloadError = ''
      try {
        if (typeof _screenRunner === 'function') {
          const custom = await _screenRunner({ fronts, cond, signal })
          signal.throwIfAborted()
          const finishedAt = nowFn()
          const cPassed = Number(custom?.passed || 0)
          const cPublished = Number(custom?.published || 0)
          const cKeys = Array.isArray(custom?.passedKeys)
            ? custom.passedKeys
            : []
          screenState.passed = cPassed
          screenState.published = cPublished
          screenState.passedKeys = cKeys
          screenState.totalTested = Number(custom?.total ?? cPassed)
          screenState.lastAt = finishedAt
          screenState.lastStatus =
            custom?.status || (cPassed > 0 ? 'passed' : 'zero_passed')
          screenState.downloadFailed = Boolean(custom?.downloadFailed)
          screenState.downloadError = String(custom?.downloadError || '')
          if (cPassed > 0) {
            screenState.lastPassedAt = finishedAt
            screenState.lastPassedCount = cPassed
            screenState.lastPassedKeys = cKeys
            if (typeof custom?.reportRound === 'string') {
              screenState.lastPassedRound = custom.reportRound
            }
          }
          scheduler.onSucceeded('screen', getCurrentScreenIntervalMs(), finishedAt)
          return
        }

        let rows = []
        let byProfileId = new Map()
        let totalTested = 0

        if (typeof _screenProbe === 'function') {
          const probed = await _screenProbe({ fronts, cond, signal })
          entry = probed?.entry
          bench = probed?.bench
          rows = Array.isArray(probed?.rows) ? probed.rows : []
          byProfileId =
            probed?.byProfileId instanceof Map ? probed.byProfileId : new Map()
          totalTested = Number.isFinite(probed?.total)
            ? probed.total
            : rows.length
          downloadFailed = Boolean(probed?.downloadFailed)
          downloadError = String(probed?.downloadError || '')
        } else {
          entry = await selectLiveEntry(fronts, signal)
          const profilesDir = path.join(engineDir, 'profiles')

          if (!skipDownload) {
            screenState.stage = 'fetching'
            try {
              const feed = await fetchVpnGateCandidates({
                profilesDir,
                sourceMetaFile: path.join(engineDir, 'source-meta.json'),
                proxyPort: entry.port,
                countries: cond.countries || DEFAULT_SOURCE_COUNTRIES,
                maxTotalUsers: cond.maxTotalUsers ?? DEFAULT_MAX_TOTAL_USERS,
                minAdvertisedMbps:
                  cond.minAdvertisedMbps ?? DEFAULT_MIN_ADVERTISED_MBPS,
                now: nowFn(),
                signal,
              })
              writeLog(
                'INFO',
                `VPN Gate feed fetched: eligible=${feed.eligible}, disqualified=${feed.disqualified}, invalidMeta=${feed.invalidMeta}, added=${feed.added}, metaRevoked=${feed.metaRevoked}`,
              )
            } catch (err) {
              if (signal.aborted) throw err
              downloadFailed = true
              downloadError = String(err?.message || err).slice(0, 200)
              screenState.downloadFailed = true
              screenState.downloadError = downloadError
              writeLog(
                'WARN',
                `VPN Gate fetch failed (retaining cached candidates): ${downloadError}`,
              )
            }
          }

          const favorites = readFavoriteNodes(engineDir)
          const preScreenLabels = readJsonSafe(labelsFile, {})
          const favIds = new Set(
            favorites
              .map(
                (n) =>
                  resolveNodeIdentity(
                    n,
                    preScreenLabels,
                    qualityLib,
                    composerLib,
                  ).identity,
              )
              .filter(Boolean),
          )
          const cooldowns = readActiveCooldowns(engineDir)
          const qualityStateBefore = readQualityState(engineDir)
          const sourceMetaStore = readSourceMetaStore(
            path.join(engineDir, 'source-meta.json'),
          )
          const cached = loadCachedOvpnCandidates(profilesDir)

          for (const item of cached) {
            byProfileId.set(item.node.name.toUpperCase(), item)
          }
          const { toTest } = planScreeningCandidates({
            cached,
            favoriteIds: favIds,
            cooldowns,
            qualityState: qualityStateBefore,
            sourceMeta: sourceMetaStore,
            enforceSourceGate: true,
            sourceCountries: cond.countries || DEFAULT_SOURCE_COUNTRIES,
            minAdvertisedMbps:
              cond.minAdvertisedMbps ?? DEFAULT_MIN_ADVERTISED_MBPS,
            maxTotalUsers: cond.maxTotalUsers ?? DEFAULT_MAX_TOTAL_USERS,
            now: nowFn(),
            qualityLib,
          })
          const limitedRaw =
            cond.maxProfiles > 0 ? toTest.slice(0, cond.maxProfiles) : toTest

          // Stage 0: Protocol-verified front-proxy TCP pre-filter for non-favorite
          // TCP candidates before spawning full OpenVPN handshakes in bench Mihomo.
          screenState.stage = 'preprobing'
          screenState.preProbeDone = 0
          screenState.preProbeTotal = 0
          screenState.preProbeDropped = 0
          screenState.preProbeUnknown = 0
          screenState.preProbeFrontDegraded = false
          const preProbe = await preProbeScreeningCandidates({
            nodes: limitedRaw,
            favoriteIds: favIds,
            proxyPort: entry.port,
            concurrency: 16,
            timeoutMs: 4500,
            signal,
            verifyFrontFn: (p, sig) =>
              readPublicIp(p, sig, `front:${entry.host}`),
            onProgress: ({ done, total, dropped, unknown }) => {
              screenState.preProbeDone = done
              screenState.preProbeTotal = total
              screenState.preProbeDropped = dropped
              screenState.preProbeUnknown = unknown
              screenState.done = done
              screenState.total = total
            },
          })
          screenState.preProbeDone = preProbe.probedCount
          screenState.preProbeTotal = preProbe.probedCount
          screenState.preProbeDropped = preProbe.dropped.length
          screenState.preProbeUnknown = preProbe.unknownCount
          screenState.preProbeFrontDegraded = Boolean(preProbe.frontDegraded)
          if (preProbe.probedCount > 0) {
            writeLog(
              'INFO',
              `Stage 0 TCP pre-probe finished: probed=${preProbe.probedCount}, reachable=${preProbe.reachableCount}, unknown=${preProbe.unknownCount}, dropped=${preProbe.dropped.length}, skippedFav=${preProbe.skippedFavorites}, skippedUdp=${preProbe.skippedUdp}${preProbe.frontDegraded ? ' (front degraded; kept all)' : ''}`,
            )
          }

          const limited = preProbe.survivors

          screenState.stage = 'screening'
          screenState.total = limited.length
          screenState.done = 0
          totalTested = limited.length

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
                  `front:${entry.host}`,
                )
                rows.push(row)
                screenState.done = rows.length
                if (row.Status === 'Passed') screenState.passed++
              }
            })
            await Promise.all(workers)
          }
        }

        signal.throwIfAborted()
        screenState.stage = 'publishing'

        const settled = await settleScreeningRound({
          engineDir,
          rows,
          byProfileId,
          conditions: cond,
          ...(typeof _screenProbe === 'function'
            ? {}
            : {
                enforceSourceGate: true,
              }),
          publishBaseline,
          onPublishExits,
          verifyPublishBaseline,
          getReferencedCandidateFiles,
          signal,
          onEnterCommit: () => {
            screenCommitLocked = true
            screenState.stage = 'committing'
            screenState.cancellable = false
          },
          now: nowFn(),
          nowFn,
          qualityLib,
          composerLib,
        })
        if (!screenCommitLocked) {
          signal.throwIfAborted()
        }

        // Save CSV report round AFTER publish/settle commits cleanly so a run
        // cancelled before the commit boundary leaves zero disk artifacts, while
        // an already-committed run always records its real report and outcome.
        const savedReport =
          rows.length > 0 ? saveReportRound(engineDir, rows) : null

        screenState.totalTested = totalTested
        screenState.passed = settled.freshPassedRows.length
        screenState.passedKeys = settled.passedKeys
        screenState.published = settled.published
        screenState.publishSkipped = settled.publishSkipped
        screenState.pruned = settled.pruned
        screenState.downloadFailed = downloadFailed
        screenState.downloadError = downloadError

        screenState.lastAt = nowFn()
        screenState.lastStatus = settled.roundOutcome
        screenState.lastReportRound = savedReport?.round || null
        if (settled.freshPassedRows.length > 0) {
          screenState.lastPassedHistoryState = 'known'
          screenState.lastPassedRound =
            savedReport?.round || screenState.lastPassedRound
          screenState.lastPassedAt = screenState.lastAt
          screenState.lastPassedCount = settled.freshPassedRows.length
          screenState.lastPassedIds = [...settled.passedIds]
          screenState.lastPassedKeys = [...settled.passedKeys]
        }
        atomicWrite(
          lastScreenFile,
          JSON.stringify({
            version: 3,
            taskId: savedReport?.round || `task-${screenState.lastAt}`,
            reportRound: savedReport?.round || null,
            lastAt: screenState.lastAt,
            lastSuccessAt: screenState.lastAt,
            status: settled.roundOutcome,
            total: totalTested,
            ...(screenState.preProbeTotal > 0
              ? {
                  preProbeTotal: screenState.preProbeTotal,
                  preProbeDropped: screenState.preProbeDropped,
                  preProbeUnknown: screenState.preProbeUnknown,
                  preProbeFrontDegraded: screenState.preProbeFrontDegraded,
                }
              : {}),
            passed: settled.freshPassedRows.length,
            pruned: settled.pruned,
            published: screenState.published,
            publishSkipped: screenState.publishSkipped,
            passedIds: settled.passedIds,
            passedKeys: settled.passedKeys,
            downloadFailed,
            ...(downloadError ? { downloadError } : {}),
            lastPassedHistoryState: screenState.lastPassedHistoryState,
            lastPassedRound: screenState.lastPassedRound,
            lastPassedAt: screenState.lastPassedAt,
            lastPassedCount: screenState.lastPassedCount,
            ...(Array.isArray(screenState.lastPassedIds)
              ? { lastPassedIds: screenState.lastPassedIds }
              : {}),
            lastPassedKeys: screenState.lastPassedKeys,
          }),
        )
        scheduler.onSucceeded(
          'screen',
          getCurrentScreenIntervalMs(),
          screenState.lastAt,
        )
        writeLog(
          'INFO',
          `Built-in screen finished: tested=${rows.length}, passed=${settled.freshPassedRows.length}, pruned=${settled.pruned}, published=${screenState.published}`,
        )
      } catch (err) {
        const finishedAt = nowFn()
        const isCancelled = Boolean(signal.aborted && !screenCommitLocked)
        screenState.totalTested = 0
        screenState.passed = 0
        screenState.pruned = 0
        screenState.published = 0
        screenState.publishSkipped = null
        screenState.passedKeys = []
        screenState.lastAt = finishedAt
        screenState.lastReportRound = null
        screenState.downloadFailed = downloadFailed
        screenState.downloadError = downloadError
        if (isCancelled) {
          screenState.lastStatus = 'cancelled'
          screenState.lastError = ''
          scheduler.onCancelled(
            'screen',
            getCurrentScreenIntervalMs(),
            finishedAt,
          )
        } else {
          screenState.lastStatus = 'failed'
          screenState.lastError = err?.message || String(err)
          scheduler.onFailed(
            'screen',
            getCurrentScreenIntervalMs(),
            screenState.lastError,
            finishedAt,
          )
          writeLog('ERROR', `Built-in screen failed: ${screenState.lastError}`)
        }
        // D3 + C2 memo: Persist attempt outcome (`cancelled` / `failed`) while
        // preserving `lastPassedRound` / `lastPassedAt` / `lastPassedCount` so
        // restart never reverts counts to an older successful round.
        try {
          const prevSummary = readJsonSafe(lastScreenFile, null)
          const prevSuccessAt = Number.isFinite(prevSummary?.lastSuccessAt)
            ? Number(prevSummary.lastSuccessAt)
            : prevSummary &&
                prevSummary.status !== 'failed' &&
                prevSummary.status !== 'cancelled' &&
                Number.isFinite(prevSummary.lastAt)
              ? Number(prevSummary.lastAt)
              : null
          atomicWrite(
            lastScreenFile,
            JSON.stringify({
              version: 3,
              taskId: `${isCancelled ? 'cancelled' : 'failed'}-${finishedAt}`,
              reportRound: null,
              lastAt: finishedAt,
              ...(prevSuccessAt !== null ? { lastSuccessAt: prevSuccessAt } : {}),
              status: isCancelled ? 'cancelled' : 'failed',
              total: 0,
              passed: 0,
              pruned: 0,
              published: 0,
              publishSkipped: null,
              passedIds: [],
              passedKeys: [],
              downloadFailed,
              ...(downloadError ? { downloadError } : {}),
              ...(screenState.lastError ? { error: screenState.lastError } : {}),
              lastPassedHistoryState: screenState.lastPassedHistoryState,
              lastPassedRound: screenState.lastPassedRound,
              lastPassedAt: screenState.lastPassedAt,
              lastPassedCount: screenState.lastPassedCount,
              ...(Array.isArray(screenState.lastPassedIds)
                ? { lastPassedIds: screenState.lastPassedIds }
                : {}),
              lastPassedKeys: screenState.lastPassedKeys,
            }),
          )
        } catch {}
      } finally {
        try {
          await bench?.dispose()
        } catch (disposeErr) {
          writeLog(
            'WARN',
            `Screen bench cleanup failed: ${disposeErr?.message || disposeErr}`,
          )
        }
        try {
          await entry?.dispose()
        } catch (disposeErr) {
          writeLog(
            'WARN',
            `Screen entry cleanup failed: ${disposeErr?.message || disposeErr}`,
          )
        }
        // C2 · P2-08: Unconditionally release running flag & abort controller
        // even if temporary bench/entry directory cleanup throws EBUSY.
        screenCommitLocked = false
        screenState.running = false
        screenState.stage = 'idle'
        screenState.cancellable = true
        screenAbort = null
        activeScreenPromise = null
      }
    })()
    activeScreenPromise = screenJob
    screenJob.catch(() => {})

    return getStatus()
  }

  function stopScreen() {
    if (screenState.running && screenCommitLocked) {
      return {
        ...getStatus(),
        cancelAccepted: false,
        cancelRejectedReason: 'committing',
      }
    }
    if (screenAbort) {
      screenAbort.abort(new Error('Screening cancelled by user'))
    }
    return {
      ...getStatus(),
      cancelAccepted: true,
    }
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
    const prevPatrolMins = Number(conditions.patrolIntervalMinutes || 0)
    const prevScreenHrs = Number(conditions.screenIntervalHours || 0)
    conditions = next
    atomicWrite(conditionsFile, JSON.stringify(conditions, null, 2))
    if (Number(next.patrolIntervalMinutes || 0) !== prevPatrolMins) {
      scheduler.onIntervalChanged(
        'patrol',
        Number(next.patrolIntervalMinutes || 0) * 60000,
        nowFn(),
      )
    }
    if (Number(next.screenIntervalHours || 0) !== prevScreenHrs) {
      scheduler.onIntervalChanged(
        'screen',
        Number(next.screenIntervalHours || 0) * 3600000,
        nowFn(),
      )
    }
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
      // Keep quality-state.json favorite & primary flags in sync on unfavorite (R27-02)
      const prevPrimaries = readPrimaryKeys(engineDir)
      if (prevPrimaries.includes(hash)) {
        writePrimaryKeys(
          engineDir,
          prevPrimaries.filter((k) => k !== hash),
          nowFn(),
        )
      }
      const qState = readQualityState(engineDir)
      let qChanged = false
      for (const entry of Object.values(qState.entries)) {
        if (entry?.displayName && sha256(entry.displayName) === hash) {
          entry.favorite = false
          entry.primary = false
          qChanged = true
        }
      }
      if (qChanged) writeQualityState(engineDir, qState)
      invalidateStatusCache()
      const overlayStatus =
        typeof getPublishStatus === 'function' ? getPublishStatus() : null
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
        ...(overlayStatus ? { overlay: overlayStatus } : {}),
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

    const idInfo = qualityLib.extractNodeIdentity(savedNode)
    const profileKey = matchedProfileId || idInfo?.identity?.toUpperCase() || ''
    const endpointSig = extractNodeEndpointSig(savedNode)

    // A3-1: Check for cross-profile same-display-name identity conflict BEFORE
    // modifying stable-labels.json, retest-cooldown, quality-state.json, or disk favorites!
    const preConflict = checkDiskFavoriteIdentityConflict({
      engineDir,
      refKey: finalHash,
      incomingNode: savedNode,
      incomingId: profileKey,
      labels,
      qualityLib,
    })
    if (preConflict.conflict) {
      const err = new Error(
        `同名节点身份冲突：名称 "${cleanLabel}" 已被另一条线路（${preConflict.existingIdentity}）占用，已保留原节点并中止收藏。`,
      )
      err.code = 'FAVORITE_IDENTITY_CONFLICT'
      err.conflict = preConflict
      writeLog(
        'WARN',
        `Rejected toggleFavorite due to cross-identity name conflict (${cleanLabel}: existing=${preConflict.existingIdentity}, incoming=${preConflict.incomingIdentity}).`,
      )
      throw err
    }

    // Ensure stable-labels.json has the unique mapping BEFORE `addFavoriteAtomic`
    // verifies read-back provenance for custom/no-8-hex-suffix OpenVPN display names.
    let wroteNewLabel = false
    if (profileKey && !labels[profileKey]) {
      labels[profileKey] = cleanLabel
      atomicWrite(labelsFile, JSON.stringify(labels, null, 2))
      wroteNewLabel = true
    }

    let synced = true
    let syncError = ''
    let skipped = ''
    const favRefPayload = buildFavoriteRef(savedNode, {
      name: cleanLabel,
      refKey: finalHash,
      identity: profileKey,
    }) || {
      name: cleanLabel,
      sourceKind: 'favorite',
      refKey: finalHash,
      ...(endpointSig ? { endpoint: endpointSig } : {}),
    }
    try {
      if (typeof onAddFavoriteAtomic === 'function') {
        // R-P0-04 + A3-1: Atomic conflict check + favorite JSON write + overlay sync
        // inside the SAME serialized lock BEFORE touching cooldown/quality-state.
        const res = await onAddFavoriteAtomic({
          refKey: finalHash,
          node: savedNode,
          ref: favRefPayload,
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
              ref: favRefPayload,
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
    } catch (err) {
      if (wroteNewLabel && profileKey) {
        delete labels[profileKey]
        atomicWrite(labelsFile, JSON.stringify(labels, null, 2))
      }
      throw err
    }

    // Only update cooldown and quality-state.json AFTER favorite write succeeded
    // with zero identity conflict.
    if (profileKey) {
      clearPassCooldown(engineDir, profileKey)
      const qState = readQualityState(engineDir)
      if (qState.entries[profileKey]) {
        qState.entries[profileKey].favorite = true
        qState.entries[profileKey].cooldownUntil = undefined
        writeQualityState(engineDir, qState)
      }
    }

    invalidateStatusCache()
    const overlayStatus =
      typeof getPublishStatus === 'function' ? getPublishStatus() : null
    writeLog(
      'INFO',
      `Added favorite line (${finalHash.slice(0, 8)}, synced=${synced}${skipped ? `, skipped=${skipped}` : ''}).`,
    )
    return {
      ok: true,
      favorite: true,
      key: finalHash,
      synced,
      ...(overlayStatus ? { overlay: overlayStatus } : {}),
      ...(skipped ? { skipped } : {}),
      ...(syncError ? { syncError } : {}),
    }
  }

  /**
   * R27-02: Independently persist user-designated manual primary favorites
   * (`primary-lines.json` + mirrored `quality-state.json` flag) without mutating
   * node display names, proxy groups, base user YAML, or active chain selection.
   */
  function togglePrimary({ key, label, primary }) {
    const cleanLabel = typeof label === 'string' ? label.trim() : ''
    const hash =
      typeof key === 'string' && /^[a-f0-9]{64}$/.test(key)
        ? key
        : cleanLabel
          ? sha256(cleanLabel)
          : ''
    if (!hash) throw new Error('无效的线路标识。')

    const wantPrimary = Boolean(primary)
    const favFile = path.join(engineDir, 'favorites', `${hash}.json`)
    if (wantPrimary && !fs.existsSync(favFile)) {
      const err = new Error('只有已收藏线路才能手动设为主力。')
      err.code = 'PRIMARY_REQUIRES_FAVORITE'
      err.statusCode = 400
      throw err
    }

    const currentKeys = readEffectivePrimaryKeys(engineDir)
    const nextKeys = wantPrimary
      ? currentKeys.includes(hash)
        ? currentKeys
        : [...currentKeys, hash]
      : currentKeys.filter((k) => k !== hash)
    writePrimaryKeys(engineDir, nextKeys, nowFn())

    const qState = readQualityState(engineDir)
    let qChanged = false
    for (const entry of Object.values(qState.entries)) {
      if (entry?.displayName && sha256(entry.displayName) === hash) {
        entry.primary = wantPrimary
        qChanged = true
      }
    }
    if (qChanged) writeQualityState(engineDir, qState)

    writeLog(
      'INFO',
      `${wantPrimary ? 'Designated' : 'Cleared'} manual primary favorite (${hash.slice(0, 8)}, totalPrimaries=${nextKeys.length}).`,
    )
    return {
      ok: true,
      key: hash,
      primary: wantPrimary,
      primaryKeys: nextKeys,
    }
  }

  function getAutoFailoverCandidates(options = {}) {
    return selectEngineAutoFailoverCandidates({
      engineDir,
      conditions,
      sourceCountries: conditions.countries || DEFAULT_SOURCE_COUNTRIES,
      minAdvertisedMbps:
        conditions.minAdvertisedMbps ?? DEFAULT_MIN_ADVERTISED_MBPS,
      maxTotalUsers: conditions.maxTotalUsers ?? DEFAULT_MAX_TOTAL_USERS,
      now: options.now ?? nowFn(),
      maxQualityAgeMs: options.maxQualityAgeMs,
      qualityLib,
      composerLib,
    })
  }

  // E3 · UI-05: Lightweight stat-signature cache for `getStatus()` counts &
  // history fallback so 1.5s status polls never synchronously re-parse all
  // `.ovpn`, `favorites/*.json`, `retest-cooldown/*.json`, or `patrol-history.json`
  // when nothing on disk has changed.
  const statusCache = {
    favorites: { sig: null, count: 0, parses: 0 },
    profiles: { sig: null, count: 0, parses: 0 },
    cooldowns: { sig: null, count: 0, nextExpiryAt: null, parses: 0 },
    history: { sig: null, latestAt: null, parses: 0 },
  }

  function invalidateStatusCache() {
    statusCache.favorites.sig = null
    statusCache.profiles.sig = null
    statusCache.cooldowns.sig = null
    statusCache.history.sig = null
  }

  function fileStatSignature(filePath) {
    try {
      const st = fs.statSync(filePath)
      return `${st.size}:${st.mtimeMs}`
    } catch {
      return 'missing'
    }
  }

  function dirEntriesSignature(dirPath, filterFn) {
    try {
      const entries = fs.readdirSync(dirPath, { withFileTypes: true })
      const parts = []
      for (const entry of entries) {
        if (!entry.isFile() || !filterFn(entry.name)) continue
        try {
          const st = fs.statSync(path.join(dirPath, entry.name))
          parts.push(`${entry.name}:${st.size}:${st.mtimeMs}`)
        } catch {}
      }
      parts.sort()
      return parts.join('|')
    } catch {
      return 'missing'
    }
  }

  function getCachedFavoriteCount() {
    const dir = path.join(engineDir, 'favorites')
    const sig = dirEntriesSignature(dir, (name) => HASH_JSON_RE.test(name))
    if (statusCache.favorites.sig === sig) {
      return statusCache.favorites.count
    }
    statusCache.favorites.parses += 1
    statusCache.favorites.count = readFavoriteNodes(engineDir).length
    statusCache.favorites.sig = sig
    return statusCache.favorites.count
  }

  function getCachedProfileCount() {
    const dir = path.join(engineDir, 'profiles')
    const sig = dirEntriesSignature(dir, (name) => /\.ovpn$/i.test(name))
    if (statusCache.profiles.sig === sig) {
      return statusCache.profiles.count
    }
    statusCache.profiles.parses += 1
    statusCache.profiles.count = loadCachedOvpnCandidates(dir).length
    statusCache.profiles.sig = sig
    return statusCache.profiles.count
  }

  function getCachedCooldownCount(now) {
    const dir = path.join(engineDir, 'retest-cooldown')
    const sig = dirEntriesSignature(dir, (name) => HASH_JSON_RE.test(name))
    const expiryDue =
      statusCache.cooldowns.nextExpiryAt !== null &&
      now >= statusCache.cooldowns.nextExpiryAt
    if (statusCache.cooldowns.sig === sig && !expiryDue) {
      return statusCache.cooldowns.count
    }
    statusCache.cooldowns.parses += 1
    let active = 0
    let nextExpiryAt = null
    if (fs.existsSync(dir)) {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (!entry.isFile() || !HASH_JSON_RE.test(entry.name)) continue
        const full = path.join(dir, entry.name)
        const rec = readJsonSafe(full, null)
        if (
          !rec ||
          typeof rec.profile !== 'string' ||
          !Number.isFinite(rec.until)
        ) {
          continue
        }
        if (rec.until > now) {
          active += 1
          if (nextExpiryAt === null || rec.until < nextExpiryAt) {
            nextExpiryAt = rec.until
          }
        } else {
          fs.rmSync(full, { force: true })
        }
      }
    }
    statusCache.cooldowns.count = active
    statusCache.cooldowns.nextExpiryAt = nextExpiryAt
    statusCache.cooldowns.sig = dirEntriesSignature(dir, (name) =>
      HASH_JSON_RE.test(name),
    )
    return active
  }

  function getCachedHistoryLatestAt() {
    const sig = fileStatSignature(historyFile)
    if (statusCache.history.sig === sig) {
      return statusCache.history.latestAt
    }
    statusCache.history.parses += 1
    const savedHistory = readJsonSafe(historyFile, { history: [] })
    statusCache.history.latestAt = savedHistory?.history?.[0]?.at || null
    statusCache.history.sig = sig
    return statusCache.history.latestAt
  }

  function getStatusCacheStats() {
    return {
      favoritesParses: statusCache.favorites.parses,
      profilesParses: statusCache.profiles.parses,
      cooldownsParses: statusCache.cooldowns.parses,
      historyParses: statusCache.history.parses,
    }
  }

  function getStatus() {
    const now = nowFn()
    const patrolSched = scheduler.getTask('patrol')
    const screenSched = scheduler.getTask('screen')
    const latestPatrolAt =
      patrolState.lastAt ||
      patrolSched.lastSuccessAt ||
      getCachedHistoryLatestAt() ||
      null
    const favCount = getCachedFavoriteCount()
    const cachedCount = getCachedProfileCount()
    const frozenCount = getCachedCooldownCount(now)
    const overlayStatus =
      typeof getPublishStatus === 'function' ? getPublishStatus() : null
    return {
      engineDir,
      ...(overlayStatus ? { overlay: overlayStatus } : {}),
      patrol: {
        ...patrolState,
        lastAt: latestPatrolAt,
        lastAttemptAt: patrolSched.lastAttemptAt,
        lastFinishedAt: patrolSched.lastFinishedAt,
        lastSuccessAt: patrolSched.lastSuccessAt ?? latestPatrolAt,
        lastOutcome: patrolSched.lastOutcome,
        consecutiveFailures: patrolSched.consecutiveFailures,
        nextAutoRunAt: patrolSched.nextAutoRunAt,
      },
      screen: {
        ...screenState,
        lastAttemptAt: screenSched.lastAttemptAt ?? screenState.lastAt,
        lastFinishedAt: screenSched.lastFinishedAt ?? screenState.lastAt,
        lastSuccessAt: screenSched.lastSuccessAt ?? screenState.lastPassedAt,
        lastOutcome: screenSched.lastOutcome ?? screenState.lastStatus,
        consecutiveFailures: screenSched.consecutiveFailures,
        nextAutoRunAt: screenSched.nextAutoRunAt,
      },
      conditions: { ...conditions },
      primaries: readEffectivePrimaryKeys(engineDir),
      counts: {
        favorites: favCount,
        primaries: readEffectivePrimaryKeys(engineDir).length,
        cachedProfiles: cachedCount,
        frozenCooldowns: frozenCount,
      },
    }
  }

  function runScheduledTick() {
    if (disposed) return { triggered: null }
    const now = nowFn()
    const patrolMins = Number(conditions.patrolIntervalMinutes || 0)
    if (
      patrolMins > 0 &&
      !patrolState.running &&
      !screenState.running &&
      scheduler.shouldAutoRun('patrol', patrolMins * 60000, now) &&
      getExitNodesForPatrol().length > 0 &&
      getFrontCandidates().length > 0
    ) {
      startPatrol().catch(() => {})
      return { triggered: 'patrol' }
    }
    const screenHrs = Number(conditions.screenIntervalHours || 0)
    if (
      screenHrs > 0 &&
      !screenState.running &&
      !patrolState.running &&
      scheduler.shouldAutoRun('screen', screenHrs * 3600000, now) &&
      getFrontCandidates().length > 0
    ) {
      startScreen().catch(() => {})
      return { triggered: 'screen' }
    }
    return { triggered: null }
  }

  // Lightweight background scheduler for automatic patrol & screening (C2 · P2-08)
  const scheduleTimer = autoSchedule
    ? setInterval(() => {
        runScheduledTick()
      }, 30000)
    : null

  function dispose() {
    disposed = true
    if (scheduleTimer) clearInterval(scheduleTimer)
    stopPatrol()
    stopScreen()
  }

  async function disposeAndWait(timeoutMs = 8000) {
    dispose()
    const pending = [activePatrolPromise, activeScreenPromise].filter(Boolean)
    if (!pending.length) {
      return {
        settled: true,
        patrolRunning: patrolState.running,
        screenRunning: screenState.running,
      }
    }
    let timer = null
    let timedOut = false
    try {
      await Promise.race([
        Promise.allSettled(pending),
        new Promise((resolve) => {
          timer = setTimeout(() => {
            timedOut = true
            resolve()
          }, Math.max(50, Number(timeoutMs) || 8000))
        }),
      ])
    } finally {
      if (timer) clearTimeout(timer)
    }
    return {
      settled: !timedOut && !patrolState.running && !screenState.running,
      patrolRunning: patrolState.running,
      screenRunning: screenState.running,
    }
  }

  return {
    getStatus,
    getStatusCacheStats,
    getFrontCandidates,
    getExitNodesForPatrol,
    runScheduledTick,
    updateConditions,
    toggleFavorite,
    togglePrimary,
    getAutoFailoverCandidates,
    startPatrol,
    stopPatrol,
    startScreen,
    stopScreen,
    dispose,
    disposeAndWait,
  }
}

module.exports = {
  createLineEngine,
  combinePatrolObservation,
  isIpLookupServiceError,
  readPublicIpWithDeps,
  hostOf,
  patrolResultKey,
  orderFrontCandidatesByHost,
  selectLiveEntryWithDeps,
  createTaskScheduler,
  seedEngineDirFromPredecessor,
  readQualityState,
  writeQualityState,
  resolveNodeIdentity,
  syncPatrolQualityState,
  syncScreeningQualityState,
  planScreeningCandidates,
  getExcludedFavoriteKeysFromQualityState,
  readExcludedFavoriteKeysForEngine,
  readExcludedIdentitiesForEngine,
  checkDiskFavoriteIdentityConflict,
  buildEnginePublishPlan,
  readPrimaryKeys,
  writePrimaryKeys,
  readEffectivePrimaryKeys,
  selectEngineAutoFailoverCandidates,
  createServiceRateLimiter,
  createIpGeoCache,
  preProbeScreeningCandidates,
  screenCandidateWithDeps,
  settleScreeningRound,
}
