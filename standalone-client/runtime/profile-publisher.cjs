'use strict'

const crypto = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const {
  computeOvpnContentHash,
  parseOvpnToMihomoNode,
} = require('./ovpn-feed.cjs')

function sha256Text(text) {
  return crypto
    .createHash('sha256')
    .update(String(text || ''), 'utf8')
    .digest('hex')
}

function atomicWriteJson(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true })
  const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8')
  fs.renameSync(tmp, filePath)
}

function readJsonSafe(filePath, fallback) {
  try {
    if (fs.existsSync(filePath)) {
      return JSON.parse(fs.readFileSync(filePath, 'utf8'))
    }
  } catch {}
  return fallback
}

function extractConcreteNodeIdentity(node) {
  if (!node || typeof node !== 'object' || typeof node.type !== 'string') {
    return ''
  }
  const kind = node.type.toLowerCase()
  const name = typeof node.name === 'string' ? node.name : ''
  const digest =
    /(?: \| |^(?:OVPN (?:TCP|UDP)|HTTPS) \S+ )([a-f0-9]{8})$/i.exec(name)?.[1]
  if (digest && typeof node.server === 'string' && node.port !== undefined) {
    const server = node.server.trim().toUpperCase()
    const port = Number(node.port)
    if (!server || !Number.isInteger(port) || port < 1 || port > 65535) {
      return ''
    }
    if (kind === 'openvpn' && typeof node.proto === 'string') {
      const proto = node.proto.trim().toUpperCase()
      if (proto === 'TCP' || proto === 'UDP') {
        return `OVPN ${proto} ${server}:${port} ${digest.toUpperCase()}`
      }
    }
    if (kind === 'http' && node.tls === true) {
      return `HTTPS ${server}:${port} ${digest.toUpperCase()}`
    }
  }
  return ''
}

function concreteNodeEndpointSignature(node) {
  if (!node || typeof node !== 'object') return ''
  const type = String(node.type || '').toLowerCase()
  const proto = String(node.proto || '').toLowerCase()
  const server = String(node.server || '').trim().toLowerCase()
  const port = Number(node.port || 0)
  if (!type || !server || !Number.isInteger(port) || port <= 0) return ''
  return `${type}|${proto}|${server}:${port}`
}

const LEGACY_HASH_IDENTITY_RE = /^[A-F0-9]{64}$/
const OVPN_IDENTITY_RE = /^OVPN (TCP|UDP) ([^:\s]+):(\d+) ([A-F0-9]{8})$/
const HTTPS_IDENTITY_RE = /^HTTPS ([^:\s]+):(\d+) ([A-F0-9]{8})$/

function parseDeclaredProfileIdentity(identity) {
  const upper = String(identity || '').trim().toUpperCase()
  if (!upper) return null
  const ovpn = OVPN_IDENTITY_RE.exec(upper)
  if (ovpn) {
    const port = Number(ovpn[3])
    if (Number.isInteger(port) && port >= 1 && port <= 65535) {
      return {
        kind: 'openvpn',
        proto: ovpn[1],
        server: ovpn[2],
        port,
        digest: ovpn[4],
        canonical: upper,
      }
    }
  }
  const https = HTTPS_IDENTITY_RE.exec(upper)
  if (https) {
    const port = Number(https[2])
    if (Number.isInteger(port) && port >= 1 && port <= 65535) {
      return {
        kind: 'https',
        proto: '',
        server: https[1],
        port,
        digest: https[3],
        canonical: upper,
      }
    }
  }
  return null
}

function isConcreteExitNodeValid(node) {
  if (!node || typeof node !== 'object' || typeof node.type !== 'string') {
    return false
  }
  const kind = node.type.toLowerCase()
  const server = typeof node.server === 'string' ? node.server.trim() : ''
  const port = Number(node.port)
  if (!server || !Number.isInteger(port) || port < 1 || port > 65535) {
    return false
  }
  if (kind === 'openvpn') {
    const proto = typeof node.proto === 'string' ? node.proto.trim().toUpperCase() : ''
    return proto === 'TCP' || proto === 'UDP'
  }
  if (kind === 'http') {
    return node.tls === true
  }
  return false
}

function doesNodeMatchParsedProfileIdentity(node, parsedId) {
  if (!parsedId || !isConcreteExitNodeValid(node)) return false
  const actualServer = String(node.server || '').trim().toUpperCase()
  const actualPort = Number(node.port)
  if (actualServer !== parsedId.server || actualPort !== parsedId.port) {
    return false
  }
  if (parsedId.kind === 'openvpn') {
    const actualProto = String(node.proto || '').trim().toUpperCase()
    return (
      String(node.type || '').toLowerCase() === 'openvpn' &&
      actualProto === parsedId.proto
    )
  }
  if (parsedId.kind === 'https') {
    return String(node.type || '').toLowerCase() === 'http' && node.tls === true
  }
  return false
}

/**
 * Shared pure constructor for persisted favorite overlay references (A3-1).
 * Used identically by manual `toggleFavorite` / `addFavoriteAtomic`, background
 * `buildEnginePublishPlan`, and disk merge `listCurrentDiskFavoriteRefs`.
 *
 * Grouping keys (such as `"HTTPS | TOKYO"` or 64-hex label hashes) stay strictly
 * separate from persisted verification fields:
 * - Only verified canonical Profile IDs (`OVPN TCP|UDP <server>:<port> <8HEX>`
 *   or `HTTPS <server>:<port> <8HEX>`) matching the concrete node are written
 *   into `ref.identity`.
 * - Plain-name nodes without an 8-hex Profile ID persist their verified
 *   `endpoint` signature instead and omit `ref.identity`.
 */
function buildFavoriteRef(node, opts = {}) {
  const name =
    typeof opts.name === 'string' && opts.name.trim()
      ? opts.name.trim()
      : typeof node?.name === 'string'
        ? node.name.trim()
        : ''
  if (!name) return null
  const refKey =
    typeof opts.refKey === 'string' && opts.refKey.trim()
      ? path.basename(opts.refKey.trim())
      : sha256Text(name)
  const declaredId =
    typeof opts.identity === 'string' && opts.identity.trim()
      ? opts.identity.trim().toUpperCase()
      : ''
  const parsedDeclared = parseDeclaredProfileIdentity(declaredId)
  const concreteFromNode = extractConcreteNodeIdentity(node)
  let verifiedIdentity = ''
  if (
    parsedDeclared &&
    (!node || doesNodeMatchParsedProfileIdentity(node, parsedDeclared))
  ) {
    verifiedIdentity = parsedDeclared.canonical
  } else if (concreteFromNode) {
    verifiedIdentity = concreteFromNode
  }
  const endpointSig = isConcreteExitNodeValid(node)
    ? concreteNodeEndpointSignature(node)
    : ''
  const ref = {
    name,
    sourceKind: 'favorite',
    refKey,
  }
  if (verifiedIdentity) {
    ref.identity = verifiedIdentity
  } else if (endpointSig) {
    ref.endpoint = endpointSig
  }
  return ref
}

function inspectStableLabelMappings(engineDir, displayName) {
  const labels = readJsonSafe(path.join(engineDir, 'stable-labels.json'), null)
  if (!labels || typeof labels !== 'object' || Array.isArray(labels)) {
    return []
  }
  const matched = []
  for (const [id, mapped] of Object.entries(labels)) {
    if (mapped !== displayName) continue
    const upper = String(id || '').trim().toUpperCase()
    if (upper && !matched.includes(upper)) {
      matched.push(upper)
    }
  }
  return matched
}

function hasUniqueStableLabelMapping(engineDir, expectedIdentity, displayName) {
  const matched = inspectStableLabelMappings(engineDir, displayName)
  return matched.length === 1 && matched[0] === expectedIdentity
}

const LEGACY_UPPERCASE_DISPLAY_PREFIX_RE = /^(?:OVPN (?:TCP|UDP)|HTTPS) /i

function isLegacyLabelConsistentWithBindings(engineDir, parsed, ref) {
  // Check refKey === sha256(ref.name) and disk node name matches ref.name.
  const expectedKey = sha256Text(ref.name).toLowerCase()
  if (path.basename(String(ref.refKey || '')).toLowerCase() !== expectedKey) {
    return false
  }
  if (typeof parsed.name !== 'string' || parsed.name.trim() !== ref.name.trim()) {
    return false
  }
  // If disk node carries an explicit 8-hex Profile ID, it must NOT be accepted
  // through a legacy non-Profile-ID fallback.
  if (extractConcreteNodeIdentity(parsed)) {
    return false
  }
  // Check historical stable-labels.json bindings: reject ambiguous multi-source
  // bindings or bindings that contradict the concrete disk node.
  const mappedIds = inspectStableLabelMappings(engineDir, ref.name)
  if (mappedIds.length > 1) return false
  if (mappedIds.length === 1) {
    const parsedMapped = parseDeclaredProfileIdentity(mappedIds[0])
    if (!parsedMapped || !doesNodeMatchParsedProfileIdentity(parsed, parsedMapped)) {
      return false
    }
  }
  return true
}

function doesDiskFavoriteMatchDeclaredIdentity(
  engineDir,
  parsed,
  ref,
  expectedIdentity,
) {
  if (!isConcreteExitNodeValid(parsed)) return false
  const withRefName = structuredClone(parsed)
  delete withRefName['dialer-proxy']
  withRefName.name = ref.name

  const expectedEndpoint =
    typeof ref.endpoint === 'string' ? ref.endpoint.trim().toLowerCase() : ''
  if (expectedEndpoint) {
    const actualEndpoint = concreteNodeEndpointSignature(withRefName)
    if (!actualEndpoint || actualEndpoint !== expectedEndpoint) return false
  }

  // Case 1: Legacy 64-hex SHA-256 label hash stored in older manifests (e.g. `Tokyo` from 423f1ac)
  if (LEGACY_HASH_IDENTITY_RE.test(expectedIdentity)) {
    const expectedHash = sha256Text(ref.name).toUpperCase()
    if (expectedIdentity !== expectedHash) return false
    return isLegacyLabelConsistentWithBindings(engineDir, parsed, ref)
  }

  // Case 2: Concrete Profile identity (`OVPN ... <8HEX>` or `HTTPS ... <8HEX>`)
  const rawActual = extractConcreteNodeIdentity(parsed)
  const actual = rawActual || extractConcreteNodeIdentity(withRefName)
  if (actual) {
    return actual === expectedIdentity
  }

  // Case 3: Legacy/custom display name without 8-hex suffix (e.g. `OVPN TCP | JP Tokyo`)
  // Verify exact concrete node fields (type, proto/tls, server, port) match the
  // declared Profile identity AND stable-labels.json uniquely maps that identity
  // to this display name (proving same provenance without accepting corrupt or
  // wrong-endpoint files).
  const parsedExpected = parseDeclaredProfileIdentity(expectedIdentity)
  if (parsedExpected) {
    if (!doesNodeMatchParsedProfileIdentity(parsed, parsedExpected)) {
      return false
    }
    return hasUniqueStableLabelMapping(engineDir, parsedExpected.canonical, ref.name)
  }

  // Case 4: Legacy 423f1ac uppercase display name (`HTTPS | TOKYO`, `OVPN TCP | ...`)
  // emitted by old `resolveNodeIdentity` name-prefix fallback before A3-1 separated
  // grouping keys from persisted ref verification fields.
  const upperRefName = ref.name.trim().toUpperCase()
  if (
    expectedIdentity === upperRefName &&
    LEGACY_UPPERCASE_DISPLAY_PREFIX_RE.test(ref.name.trim())
  ) {
    if (!isLegacyLabelConsistentWithBindings(engineDir, parsed, ref)) {
      return false
    }
    const kind = String(parsed.type || '').toLowerCase()
    if (expectedIdentity.startsWith('HTTPS ')) {
      return kind === 'http' && parsed.tls === true
    }
    if (expectedIdentity.startsWith('OVPN TCP ')) {
      return kind === 'openvpn' && String(parsed.proto || '').toUpperCase() === 'TCP'
    }
    if (expectedIdentity.startsWith('OVPN UDP ')) {
      return kind === 'openvpn' && String(parsed.proto || '').toUpperCase() === 'UDP'
    }
  }

  return false
}

/**
 * Resolves a single lightweight non-secret overlay reference strictly from
 * persisted files on disk (`favorites/`, `retired-favorites/`, or `profiles/`),
 * returning both the resolved node and an explicit diagnostic reason
 * (`ok` | `missing` | `identity_mismatch`).
 *
 * When `ref.identity` is declared:
 * - Both OpenVPN and domain/IPv4 HTTPS identities are compared in canonical
 *   uppercase form so valid domain HTTPS favorites never fail verification.
 * - Legacy no-8-hex-suffix favorites (`OVPN TCP | JP Tokyo` with unique
 *   `stable-labels.json` provenance + exact `type/proto/server/port` match, or
 *   legacy 64-hex label-hash manifests like `HTTPS | Tokyo`) remain readable on
 *   upgrade while still rejecting corrupt/missing-proto or wrong-endpoint files.
 * - Exact matching backing files (including `retired-favorites/` when a
 *   corrupted/unverifiable `favorites/` copy exists) take precedence.
 * - Both `favorite` AND `candidate` refs fail closed on identity mismatch.
 */
function resolveSingleExitRefWithMeta(engineDir, ref) {
  if (!ref || typeof ref.name !== 'string' || !ref.name) {
    return { node: null, reason: 'missing' }
  }
  const expectedIdentity =
    typeof ref.identity === 'string' && ref.identity.trim()
      ? ref.identity.trim().toUpperCase()
      : ''
  const expectedEndpoint =
    typeof ref.endpoint === 'string' ? ref.endpoint.trim().toLowerCase() : ''

  if (ref.sourceKind === 'favorite' && typeof ref.refKey === 'string') {
    const safeKey = path.basename(ref.refKey)
    const favPath = path.join(engineDir, 'favorites', `${safeKey}.json`)
    const retiredPath = path.join(
      engineDir,
      'retired-favorites',
      `${safeKey}.json`,
    )
    const candidates = [
      readJsonSafe(favPath, null),
      readJsonSafe(retiredPath, null),
    ].filter((item) => item && typeof item === 'object')

    if (candidates.length === 0) {
      return { node: null, reason: 'missing' }
    }

    if (expectedIdentity) {
      const matchedNodes = []
      for (const parsed of candidates) {
        if (
          doesDiskFavoriteMatchDeclaredIdentity(
            engineDir,
            parsed,
            ref,
            expectedIdentity,
          )
        ) {
          const withRefName = structuredClone(parsed)
          delete withRefName['dialer-proxy']
          withRefName.name = ref.name
          matchedNodes.push(withRefName)
        }
      }
      if (matchedNodes.length === 0) {
        return { node: null, reason: 'identity_mismatch' }
      }
      // For legacy non-Profile-ID refs without an explicit endpoint, fail closed
      // if multiple distinct endpoints exist on disk and cannot be disambiguated.
      if (!parseDeclaredProfileIdentity(expectedIdentity) && !expectedEndpoint) {
        const distinctEndpoints = new Set(
          matchedNodes.map((n) => concreteNodeEndpointSignature(n)).filter(Boolean),
        )
        if (distinctEndpoints.size > 1) {
          return { node: null, reason: 'identity_mismatch' }
        }
      }
      return { node: matchedNodes[0], reason: 'ok' }
    }

    if (expectedEndpoint) {
      for (const parsed of candidates) {
        if (!isConcreteExitNodeValid(parsed)) continue
        const withRefName = structuredClone(parsed)
        delete withRefName['dialer-proxy']
        withRefName.name = ref.name
        if (concreteNodeEndpointSignature(withRefName) === expectedEndpoint) {
          return { node: withRefName, reason: 'ok' }
        }
      }
      return { node: null, reason: 'identity_mismatch' }
    }

    const first = structuredClone(candidates[0])
    delete first['dialer-proxy']
    first.name = ref.name
    return { node: first, reason: 'ok' }
  }

  if (ref.sourceKind === 'candidate' && typeof ref.refFile === 'string') {
    const candPath = path.join(engineDir, 'profiles', path.basename(ref.refFile))
    if (!fs.existsSync(candPath)) {
      return { node: null, reason: 'missing' }
    }
    try {
      const text = fs.readFileSync(candPath, 'utf8')
      if (ref.expectedContentHash) {
        const actualHash = computeOvpnContentHash(text)
        if (actualHash !== String(ref.expectedContentHash).trim().toUpperCase()) {
          return { node: null, reason: 'content_hash_mismatch' }
        }
      }
      const parsed = parseOvpnToMihomoNode(path.basename(candPath), text)
      if (!parsed) return { node: null, reason: 'missing' }
      if (expectedIdentity) {
        const actual = extractConcreteNodeIdentity(parsed)
        if (!actual || actual !== expectedIdentity) {
          return { node: null, reason: 'identity_mismatch' }
        }
      }
      delete parsed['dialer-proxy']
      parsed.name = ref.name
      return { node: parsed, reason: 'ok' }
    } catch {
      return { node: null, reason: 'missing' }
    }
  }

  return { node: null, reason: 'missing' }
}

function resolveSingleExitRef(engineDir, ref) {
  return resolveSingleExitRefWithMeta(engineDir, ref).node
}

function resolveExitRefs(engineDir, refs = []) {
  const resolved = []
  const seenNames = new Set()
  for (const ref of refs) {
    if (!ref?.name || seenNames.has(ref.name)) continue
    const node = resolveSingleExitRef(engineDir, ref)
    if (node) {
      seenNames.add(node.name)
      resolved.push(node)
    }
  }
  return resolved
}

/**
 * Manages layered runtime exit publishing so the user's base profile YAML is
 * NEVER overwritten by background screening or favorite sync.
 *
 * Guarantees (P0-03, R-P0-03, R-P0-04, R-P0-05, R-P1-05, R-P1-06):
 * - All mutations (including favorite file write/retire + overlay reload) run
 *   inside the shared `runSerialized` config mutation queue.
 * - Protected active nodes include multi-hop chain hops, single-hop selected
 *   exits, and live fixed/now exits so unfavoriting or publishing never evicts
 *   the user's active exit without notice.
 * - Leaving a retired favorite automatically triggers `cleanupRetiredUnlocked()`
 *   to drop its overlay ref and garbage-collect `retired-favorites/`.
 * - Inner reload rollback failure OR outer manifest write rollback failure sets
 *   `autoPublishPaused = true` and surfaces the error loudly.
 * - Required / manually added refs fail explicitly if missing on disk instead of
 *   silently publishing 0 and wiping the previous manifest (R-P1-06).
 */
function createProfilePublisher({
  engineDir,
  composerLib,
  getCurrentUid,
  readBaseProfileYaml,
  getProtectedActiveNodeNames,
  getActiveChainNodeNames,
  getExcludedFavoriteKeys,
  getExcludedIdentities,
  getPendingProtectedFavoriteKeys,
  resolveRefIdentity,
  reloadCoreConfig,
  beforeProfileWrite,
  runSerialized = (fn) => fn(),
  writeManifestJson = atomicWriteJson,
  writeLog,
}) {
  const manifestPath = path.join(engineDir, 'published-overlay.json')
  let manifest = readJsonSafe(manifestPath, { version: 1, byProfile: {} })
  if (!manifest || typeof manifest !== 'object' || !manifest.byProfile) {
    manifest = { version: 1, byProfile: {} }
  }
  let stagedByProfile = null
  const pausedByProfile = new Map()
  let globalPauseReason = ''

  function getPauseState(uid) {
    if (uid) {
      if (pausedByProfile.has(uid)) {
        return { paused: true, reason: pausedByProfile.get(uid) || '' }
      }
      if (globalPauseReason) {
        return { paused: true, reason: globalPauseReason }
      }
      return { paused: false, reason: '' }
    }
    if (globalPauseReason) {
      return { paused: true, reason: globalPauseReason }
    }
    if (pausedByProfile.size > 0) {
      const firstReason = pausedByProfile.values().next().value || ''
      return { paused: true, reason: firstReason }
    }
    return { paused: false, reason: '' }
  }

  async function collectProtectedNodeNames(uid) {
    const names = new Set()
    if (typeof getProtectedActiveNodeNames === 'function') {
      const list = await getProtectedActiveNodeNames(uid)
      for (const n of list || []) if (n) names.add(n)
    }
    if (typeof getActiveChainNodeNames === 'function') {
      const list = await getActiveChainNodeNames(uid)
      for (const n of list || []) if (n) names.add(n)
    }
    return names
  }

  function getRefsForProfile(uid) {
    const map = stagedByProfile || manifest.byProfile
    const entry = map?.[uid]
    return Array.isArray(entry?.refs) ? entry.refs : []
  }

  function getOverlayExitsForProfile(uid) {
    const refs = getRefsForProfile(uid)
    if (refs.length === 0) return []
    return resolveExitRefs(engineDir, refs)
  }

  function getReferencedCandidateFiles() {
    const files = new Set()
    for (const entry of Object.values(manifest.byProfile || {})) {
      for (const ref of entry?.refs || []) {
        if (ref?.sourceKind === 'candidate' && ref.refFile) {
          files.add(path.basename(ref.refFile))
        }
      }
    }
    return files
  }

  function getReferencedFavoriteKeys() {
    const keys = new Set()
    for (const entry of Object.values(manifest.byProfile || {})) {
      for (const ref of entry?.refs || []) {
        if (ref?.sourceKind === 'favorite' && ref.refKey) {
          keys.add(path.basename(ref.refKey))
        }
      }
    }
    return keys
  }

  function gcRetiredFavorites() {
    const retiredDir = path.join(engineDir, 'retired-favorites')
    if (!fs.existsSync(retiredDir)) return
    const referenced = getReferencedFavoriteKeys()
    if (typeof getPendingProtectedFavoriteKeys === 'function') {
      try {
        const pendingGuard = getPendingProtectedFavoriteKeys()
        if (pendingGuard?.deferGc) {
          return
        }
        for (const k of pendingGuard?.keys || []) {
          if (typeof k === 'string' && k) {
            referenced.add(path.basename(k))
          }
        }
      } catch {
        // Fail closed: cannot reliably inspect pending commits -> defer GC.
        return
      }
    }
    try {
      for (const file of fs.readdirSync(retiredDir)) {
        if (!file.endsWith('.json')) continue
        const key = file.slice(0, -5)
        if (!referenced.has(key)) {
          fs.rmSync(path.join(retiredDir, file), { force: true })
        }
      }
    } catch {}
  }

  function listCurrentDiskFavoriteRefs() {
    const favDir = path.join(engineDir, 'favorites')
    if (!fs.existsSync(favDir)) return []
    const refs = []
    try {
      for (const file of fs.readdirSync(favDir)) {
        if (!file.endsWith('.json')) continue
        const key = file.slice(0, -5)
        const parsed = readJsonSafe(path.join(favDir, file), null)
        if (parsed && typeof parsed.name === 'string' && parsed.name) {
          const baseRef = {
            name: parsed.name,
            sourceKind: 'favorite',
            refKey: key,
          }
          const resolvedId = resolveIdentityForRef(baseRef, parsed)
          const built = buildFavoriteRef(parsed, {
            name: parsed.name,
            refKey: key,
            identity: resolvedId,
          })
          if (built) refs.push(built)
        }
      }
    } catch {}
    return refs
  }

  function isRetiredFavoriteRef(ref) {
    if (!ref || ref.sourceKind !== 'favorite' || typeof ref.refKey !== 'string') {
      return false
    }
    const safeKey = path.basename(ref.refKey)
    const favPath = path.join(engineDir, 'favorites', `${safeKey}.json`)
    const retiredPath = path.join(
      engineDir,
      'retired-favorites',
      `${safeKey}.json`,
    )
    return !fs.existsSync(favPath) && fs.existsSync(retiredPath)
  }

  function applyOverlayToParsedBase(parsedBase, uid, options = {}) {
    const overlayExits = getOverlayExitsForProfile(uid)
    if (overlayExits.length === 0) return parsedBase

    const baseProxyByName = new Map(
      (Array.isArray(parsedBase.proxies) ? parsedBase.proxies : [])
        .filter((p) => p?.name)
        .map((p) => [p.name, p]),
    )
    const freshExits = []
    for (const exitNode of overlayExits) {
      if (!exitNode?.name) continue
      const existingBase = baseProxyByName.get(exitNode.name)
      if (existingBase) {
        const baseEp = concreteNodeEndpointSignature(existingBase)
        const exitEp = concreteNodeEndpointSignature(exitNode)
        if (baseEp && exitEp && baseEp !== exitEp) {
          writeLog?.(
            'WARN',
            `Skipped overlay exit "${exitNode.name}" due to name collision with base subscription proxy (${baseEp} vs ${exitEp}).`,
          )
        }
        continue
      }
      freshExits.push(exitNode)
    }
    if (freshExits.length === 0) return parsedBase

    const composeOpts = options?.providerNodes
      ? { providerNodes: options.providerNodes }
      : {}
    const composed = composerLib.composeChainProfile(
      parsedBase,
      freshExits,
      composeOpts,
    )
    return composerLib.parseProfileYaml(composed.yaml)
  }

  function captureBaseline() {
    const uid = getCurrentUid()
    if (!uid) return null
    const baseYaml = readBaseProfileYaml(uid)
    return {
      uid,
      baseFingerprint: sha256Text(baseYaml),
      manifestRevision: Number(manifest.byProfile?.[uid]?.revision || 0),
      capturedAt: Date.now(),
    }
  }

  function verifyBaseline(baseline) {
    if (!baseline) return { valid: true, reason: null }
    const currentUid = getCurrentUid()
    if (baseline.uid && currentUid !== baseline.uid) {
      return { valid: false, reason: 'profile_switched' }
    }
    if (baseline.uid && baseline.baseFingerprint) {
      try {
        const currentFingerprint = sha256Text(readBaseProfileYaml(baseline.uid))
        if (currentFingerprint !== baseline.baseFingerprint) {
          return { valid: false, reason: 'base_profile_modified' }
        }
      } catch {
        return { valid: false, reason: 'base_profile_missing' }
      }
    }
    return { valid: true, reason: null }
  }

  function markStateUncertain(reason, uid) {
    const text = String(
      reason || '运行时配置恢复失败，状态不确定，已暂停自动发布',
    )
    if (typeof uid === 'string' && uid.trim()) {
      pausedByProfile.set(uid.trim(), text)
    } else {
      globalPauseReason = text
    }
    writeLog?.(
      'ERROR',
      `CRITICAL: Runtime state marked uncertain${uid ? ` (${uid})` : ''}; pausing auto-publish: ${text}`,
    )
  }

  function clearProfileUncertain(uid) {
    if (typeof uid === 'string' && uid.trim()) {
      pausedByProfile.delete(uid.trim())
    } else {
      globalPauseReason = ''
      pausedByProfile.clear()
    }
  }

  async function commitOverlayUnlocked({
    targetUid,
    currentFingerprint,
    nextRefs,
    requiredRefNames = new Set(),
    isAutoPublish = false,
    allowEmptyReplace = false,
    precomputedProtectedNodes = null,
    signal,
  }) {
    const pauseState = getPauseState(targetUid)
    if (isAutoPublish && pauseState.paused) {
      throw new Error(
        `自动发布已暂停（上次恢复失败）：${pauseState.reason || '请检查运行配置后重试'}`,
      )
    }

    // R-P0-05 + R-P1-06 + A3-1: Reserve ALL active protected single-hop/fixed/chain
    // exits FIRST with their verified identity & endpoint so NO incoming same-name
    // candidate or favorite for a different node can ever hijack an active exit!
    const prevManifest = structuredClone(manifest)
    const prevEntry = prevManifest.byProfile[targetUid]
    const protectedNodes =
      precomputedProtectedNodes instanceof Set
        ? precomputedProtectedNodes
        : await collectProtectedNodeNames(targetUid)
    if (!precomputedProtectedNodes && signal?.aborted) {
      throw signal.reason || new Error('Publish cancelled')
    }
    // N3: Re-verify same-UID base YAML did not mutate while awaiting protected nodes.
    if (currentFingerprint) {
      const latestFingerprint = sha256Text(readBaseProfileYaml(targetUid))
      if (latestFingerprint !== currentFingerprint) {
        const err = new Error(
          `基础订阅 "${targetUid}" 在提交前已变更，已中止本次覆盖层发布`,
        )
        err.code = 'BASE_PROFILE_CHANGED'
        throw err
      }
    }
    const protectedPrevByName = new Map()
    const mergedRequired = new Set(requiredRefNames)
    for (const prevRef of prevEntry?.refs || []) {
      if (!prevRef?.name || !protectedNodes.has(prevRef.name)) continue
      const prevMeta = resolveSingleExitRefWithMeta(engineDir, prevRef)
      const prevNode = prevMeta.node
      const prevId =
        parseDeclaredProfileIdentity(prevRef.identity)?.canonical ||
        extractConcreteNodeIdentity(prevNode)
      const prevEndpoint =
        (typeof prevRef.endpoint === 'string' && prevRef.endpoint.trim().toLowerCase()) ||
        concreteNodeEndpointSignature(prevNode)
      protectedPrevByName.set(prevRef.name, {
        ref: prevRef,
        id: prevId,
        endpoint: prevEndpoint,
      })
      mergedRequired.add(prevRef.name)
    }

    const isVerifiedSameProtectedSource = (incomingRef, prevInfo) => {
      const incMeta = resolveSingleExitRefWithMeta(engineDir, incomingRef)
      if (!incMeta.node) return false
      const incId =
        parseDeclaredProfileIdentity(incomingRef.identity)?.canonical ||
        extractConcreteNodeIdentity(incMeta.node)
      const incEndpoint = concreteNodeEndpointSignature(incMeta.node)
      if (prevInfo.id && incId) {
        if (prevInfo.id !== incId) return false
        if (
          prevInfo.endpoint &&
          incEndpoint &&
          prevInfo.endpoint !== incEndpoint
        ) {
          return false
        }
        return true
      }
      return Boolean(
        prevInfo.endpoint && incEndpoint && prevInfo.endpoint === incEndpoint,
      )
    }

    const mergedRefs = []
    const mergedNames = new Set()
    for (const ref of nextRefs || []) {
      if (!ref?.name || mergedNames.has(ref.name)) continue
      const prevInfo = protectedPrevByName.get(ref.name)
      if (prevInfo && !isVerifiedSameProtectedSource(ref, prevInfo)) {
        // Keep the protected previous exit intact rather than letting a
        // conflicting same-name candidate/favorite replace it.
        writeLog?.(
          'WARN',
          `Preserved active exit "${ref.name}" (${prevInfo.id || prevInfo.endpoint || 'protected'}) against conflicting incoming ref.`,
        )
        mergedNames.add(prevInfo.ref.name)
        mergedRefs.push(prevInfo.ref)
        continue
      }
      mergedNames.add(ref.name)
      mergedRefs.push(ref)
    }
    for (const prevInfo of protectedPrevByName.values()) {
      if (!mergedNames.has(prevInfo.ref.name)) {
        mergedNames.add(prevInfo.ref.name)
        mergedRefs.push(prevInfo.ref)
      }
    }

    // R-P1-06 + A3-1: Verify every ref resolves from persisted disk storage AND
    // matches declared identity/protected endpoint before reload; report distinct
    // diagnostics for missing files vs identity mismatch.
    const validRefs = []
    const missingNames = []
    const failureReasons = new Map()
    const resolvedByName = new Map()
    const seen = new Set()
    for (const ref of mergedRefs) {
      if (!ref?.name || seen.has(ref.name)) continue
      const meta = resolveSingleExitRefWithMeta(engineDir, ref)
      if (!meta.node) {
        missingNames.push(ref.name)
        failureReasons.set(ref.name, meta.reason)
        writeLog?.(
          'WARN',
          meta.reason === 'identity_mismatch'
            ? `Rejected overlay ref "${ref.name}" (disk node identity does not match declared identity "${ref.identity || ''}").`
            : `Unresolvable overlay ref "${ref.name}" (source file missing on disk).`,
        )
        continue
      }
      seen.add(ref.name)
      resolvedByName.set(ref.name, meta.node)
      validRefs.push(ref)
    }

    for (const reqName of mergedRequired) {
      if (!seen.has(reqName)) {
        const reason = failureReasons.get(reqName)
        if (reason === 'identity_mismatch') {
          throw new Error(
            `无法发布出口 "${reqName}"：磁盘源文件身份与受保护引用不一致。`,
          )
        }
        throw new Error(
          `无法发布出口 "${reqName}"：磁盘持久化源文件不存在。`,
        )
      }
      const prevInfo = protectedPrevByName.get(reqName)
      if (prevInfo) {
        const finalNode = resolvedByName.get(reqName)
        const finalId = extractConcreteNodeIdentity(finalNode)
        const finalEndpoint = concreteNodeEndpointSignature(finalNode)
        if (
          (prevInfo.id && finalId && prevInfo.id !== finalId) ||
          (prevInfo.endpoint &&
            finalEndpoint &&
            prevInfo.endpoint !== finalEndpoint)
        ) {
          throw new Error(
            `中止发布：活动出口 "${reqName}" 解析结果与受保护身份不一致（期望 ${prevInfo.id || prevInfo.endpoint}，实际 ${finalId || finalEndpoint}）。`,
          )
        }
      }
    }
    if (!allowEmptyReplace && mergedRefs.length > 0 && validRefs.length === 0) {
      throw new Error(
        `中止发布：请求的 ${mergedRefs.length} 条出口引用均无法从磁盘解析（${missingNames.slice(0, 3).join(', ')}），保留旧清单。`,
      )
    }

    const nextManifest = {
      version: 1,
      byProfile: {
        ...prevManifest.byProfile,
        [targetUid]: {
          revision: Number(prevEntry?.revision || 0) + 1,
          baseFingerprint: currentFingerprint,
          updatedAt: Date.now(),
          refs: validRefs,
        },
      },
    }

    stagedByProfile = nextManifest.byProfile
    const prevRevision = Number(prevEntry?.revision || 0)
    const nextRevision = nextManifest.byProfile[targetUid].revision
    let coreReloaded = false
    try {
      const reloadRes = await reloadCoreConfig({
        strictExistingSelections: true,
        targetUid,
        revision: nextRevision,
        prevRevision,
        baseFingerprint: currentFingerprint,
        nextEntry: structuredClone(nextManifest.byProfile[targetUid]),
        prevEntry: prevEntry ? structuredClone(prevEntry) : null,
      })
      coreReloaded = true
      writeManifestJson(manifestPath, nextManifest, {
        uid: targetUid,
        opId: reloadRes?.committedOpId,
      })
      manifest = nextManifest
      stagedByProfile = null
      pausedByProfile.delete(targetUid)
      gcRetiredFavorites()
      writeLog?.(
        'INFO',
        `Published ${validRefs.length} layered exit(s) to runtime overlay for profile ${targetUid} (rev=${nextManifest.byProfile[targetUid].revision}, base YAML untouched).`,
      )
      return {
        ok: true,
        skipped: null,
        published: validRefs.length,
        missingCount: missingNames.length,
        revision: nextManifest.byProfile[targetUid].revision,
      }
    } catch (err) {
      stagedByProfile = null
      manifest = prevManifest
      if (err?.rollbackFailed) {
        // Inner reloadCoreConfig already tried to roll back Mihomo and failed (R-P0-03)
        markStateUncertain(err.rollbackError || err.message || String(err), targetUid)
        throw err
      }
      if (coreReloaded) {
        try {
          await reloadCoreConfig({
            strictExistingSelections: true,
            targetUid,
            revision: prevRevision,
            prevRevision: nextRevision,
            baseFingerprint: currentFingerprint,
            nextEntry: prevEntry ? structuredClone(prevEntry) : null,
            prevEntry: structuredClone(nextManifest.byProfile[targetUid]),
          })
          writeLog?.(
            'WARN',
            `Rolled back Mihomo to previous overlay after manifest commit error: ${err?.message || err}`,
          )
        } catch (rollbackErr) {
          markStateUncertain(
            rollbackErr?.message || String(rollbackErr),
            targetUid,
          )
        }
      }
      throw err
    }
  }

  /**
   * Serialized transactional publish (R-P0-03, R-P0-04):
   * - Runs inside `runSerialized`.
   * - Respects `publishMode`: only merges latest disk favorites when
   *   `publishMode !== 'tested'` (or explicit `mergeLatestFavorites: true`).
   * - Always protects active single-hop, fixed, and multi-hop chain exits.
   */
  async function collectExcludedFavoriteKeys(explicitKeys) {
    const excluded = new Set()
    if (explicitKeys) {
      for (const k of explicitKeys) {
        if (typeof k === 'string' && k) excluded.add(path.basename(k))
      }
    }
    if (typeof getExcludedFavoriteKeys === 'function') {
      const dynamicKeys = await getExcludedFavoriteKeys()
      for (const k of dynamicKeys || []) {
        if (typeof k === 'string' && k) excluded.add(path.basename(k))
      }
    }
    return excluded
  }

  function isExcludedFavoriteRef(ref, excludedFavKeySet) {
    return Boolean(
      ref?.sourceKind === 'favorite' &&
        typeof ref.refKey === 'string' &&
        ref.refKey &&
        excludedFavKeySet.has(path.basename(ref.refKey)),
    )
  }

  async function collectExcludedIdentities() {
    const excluded = new Set()
    if (typeof getExcludedIdentities === 'function') {
      const dynamicIds = await getExcludedIdentities()
      for (const id of dynamicIds || []) {
        if (typeof id === 'string' && id.trim()) {
          excluded.add(id.trim().toUpperCase())
        }
      }
    }
    return excluded
  }

  function resolveIdentityForRef(ref, nodeHint) {
    if (typeof ref?.identity === 'string' && ref.identity.trim()) {
      return ref.identity.trim().toUpperCase()
    }
    const node = nodeHint || resolveSingleExitRef(engineDir, ref)
    if (typeof resolveRefIdentity === 'function') {
      const resolved = resolveRefIdentity(ref, node)
      if (typeof resolved === 'string' && resolved.trim()) {
        return resolved.trim().toUpperCase()
      }
    }
    if (node && typeof node.name === 'string' && typeof node.type === 'string') {
      const digest =
        /(?: \| |^(?:OVPN (?:TCP|UDP)|HTTPS) \S+ )([a-f0-9]{8})$/i.exec(
          node.name,
        )?.[1]
      if (digest && typeof node.server === 'string' && node.port !== undefined) {
        const kind = node.type.toLowerCase()
        if (kind === 'openvpn' && typeof node.proto === 'string') {
          return `OVPN ${node.proto.toUpperCase()} ${node.server}:${Number(node.port)} ${digest.toUpperCase()}`
        }
        if (kind === 'http' && node.tls === true) {
          return `HTTPS ${node.server.trim().toLowerCase()}:${Number(node.port)} ${digest.toUpperCase()}`
        }
      }
    }
    if (
      ref?.sourceKind === 'candidate' &&
      typeof ref.refFile === 'string'
    ) {
      const parsed = resolveSingleExitRef(engineDir, ref)
      if (parsed && typeof parsed.server === 'string' && parsed.port) {
        const fileHash = /-([a-f0-9]{16})\.ovpn$/i.exec(ref.refFile)?.[1]
        if (fileHash && parsed.proto) {
          return `OVPN ${String(parsed.proto).toUpperCase()} ${parsed.server}:${Number(parsed.port)} ${fileHash.slice(0, 8).toUpperCase()}`
        }
      }
    }
    return ''
  }

  function isRefRejectedByQuality(ref, excludedFavKeySet, excludedIdSet, nodeHint) {
    if (excludedIdSet && excludedIdSet.size > 0) {
      const id = resolveIdentityForRef(ref, nodeHint)
      if (id) {
        return excludedIdSet.has(id)
      }
    }
    return isExcludedFavoriteRef(ref, excludedFavKeySet)
  }

  async function publishOverlay({
    baseline,
    refs,
    publishMode = 'combined',
    mergeLatestFavorites = publishMode !== 'tested',
    excludedFavoriteKeys,
    isAutoPublish = true,
    signal,
    onBeforeCommit,
    onEnterCommit,
  }) {
    if (signal?.aborted) {
      throw signal.reason || new Error('Publish cancelled')
    }
    return runSerialized(async () => {
      if (signal?.aborted) {
        throw signal.reason || new Error('Publish cancelled')
      }
      const targetUid = baseline?.uid || getCurrentUid()
      if (!targetUid) {
        return { ok: false, skipped: 'no_active_profile', published: 0 }
      }
      if (typeof beforeProfileWrite === 'function') {
        await beforeProfileWrite(targetUid)
      }

      const check = verifyBaseline(baseline)
      if (!check.valid) {
        writeLog?.(
          'WARN',
          `Skipped auto-publish for profile ${targetUid}: ${check.reason}.`,
        )
        return { ok: false, skipped: check.reason, published: 0 }
      }

      const currentBaseYaml = readBaseProfileYaml(targetUid)
      const currentFingerprint = sha256Text(currentBaseYaml)
      // Single async active-node lookup inside the serial lock; reused in
      // commitOverlayUnlocked so there is NO second cancellable gap after commit starts.
      const protectedNodes = await collectProtectedNodeNames(targetUid)

      // C2 · P2-08 FINAL CANCELLATION DECISION POINT:
      // Every abort up to here exits cleanly with 0 reloads and 0 disk mutations.
      // Once this check passes, we synchronously cross the non-cancellable commit
      // boundary (`onEnterCommit`) before executing any irreversible write/reload.
      if (signal?.aborted) {
        throw signal.reason || new Error('Publish cancelled')
      }
      if (typeof onEnterCommit === 'function') {
        onEnterCommit()
      }
      let effectiveRefs = refs
      let effectiveExcludedFavKeys = excludedFavoriteKeys
      if (typeof onBeforeCommit === 'function') {
        const beforeRes = await onBeforeCommit()
        if (beforeRes && typeof beforeRes === 'object') {
          if (Array.isArray(beforeRes.refs)) effectiveRefs = beforeRes.refs
          if (beforeRes.excludedFavoriteKeys) {
            effectiveExcludedFavKeys = beforeRes.excludedFavoriteKeys
          }
        }
      }
      const excludedFavKeySet =
        await collectExcludedFavoriteKeys(effectiveExcludedFavKeys)
      const excludedIdSet = await collectExcludedIdentities()

      const prevEntry = manifest.byProfile[targetUid]
      // A3-1: Index active protected refs BEFORE merging incoming candidates or
      // disk favorites so a same-name candidate for a DIFFERENT node can never
      // claim the slot ahead of a protected active exit!
      const protectedPrevMap = new Map()
      const requiredRefNames = new Set()
      for (const prevRef of prevEntry?.refs || []) {
        if (!prevRef?.name || !protectedNodes.has(prevRef.name)) continue
        const prevNode = resolveSingleExitRef(engineDir, prevRef)
        protectedPrevMap.set(prevRef.name, {
          ref: prevRef,
          id:
            parseDeclaredProfileIdentity(prevRef.identity)?.canonical ||
            extractConcreteNodeIdentity(prevNode),
          endpoint:
            (typeof prevRef.endpoint === 'string' &&
              prevRef.endpoint.trim().toLowerCase()) ||
            concreteNodeEndpointSignature(prevNode),
        })
        requiredRefNames.add(prevRef.name)
      }

      const conflictsWithProtected = (ref) => {
        const prevInfo = protectedPrevMap.get(ref?.name)
        if (!prevInfo) return false
        const incNode = resolveSingleExitRef(engineDir, ref)
        if (!incNode) return true
        const incId =
          parseDeclaredProfileIdentity(ref.identity)?.canonical ||
          extractConcreteNodeIdentity(incNode)
        const incEndpoint = concreteNodeEndpointSignature(incNode)
        if (prevInfo.id && incId) {
          if (prevInfo.id !== incId) return true
          if (
            prevInfo.endpoint &&
            incEndpoint &&
            prevInfo.endpoint !== incEndpoint
          ) {
            return true
          }
          return false
        }
        return !(
          prevInfo.endpoint &&
          incEndpoint &&
          prevInfo.endpoint === incEndpoint
        )
      }

      const nextRefs = []
      const seen = new Set()
      const pushRef = (ref) => {
        if (!ref?.name || seen.has(ref.name)) return
        seen.add(ref.name)
        nextRefs.push(ref)
      }

      for (const ref of effectiveRefs || []) {
        if (isRefRejectedByQuality(ref, excludedFavKeySet, excludedIdSet)) {
          continue
        }
        if (conflictsWithProtected(ref)) {
          const prevInfo = protectedPrevMap.get(ref.name)
          writeLog?.(
            'WARN',
            `Skipped conflicting publish ref "${ref.name}" to protect active exit (${prevInfo?.id || prevInfo?.endpoint || 'protected'}).`,
          )
          pushRef(prevInfo.ref)
          continue
        }
        pushRef(ref)
      }

      if (mergeLatestFavorites) {
        for (const favRef of listCurrentDiskFavoriteRefs()) {
          if (
            isRefRejectedByQuality(favRef, excludedFavKeySet, excludedIdSet)
          ) {
            continue
          }
          if (conflictsWithProtected(favRef)) {
            pushRef(protectedPrevMap.get(favRef.name).ref)
            continue
          }
          pushRef(favRef)
        }
      }

      for (const prevInfo of protectedPrevMap.values()) {
        pushRef(prevInfo.ref)
      }

      return commitOverlayUnlocked({
        targetUid,
        currentFingerprint,
        nextRefs,
        requiredRefNames,
        isAutoPublish,
        allowEmptyReplace: nextRefs.length === 0,
        precomputedProtectedNodes: protectedNodes,
      })
    })
  }

  /**
   * Cross-profile same-name source conflict check (A3-1):
   * Verifies BEFORE writing `favorites/<safeKey>.json` or removing
   * `retired-favorites/<safeKey>.json` that no existing favorite file, retired
   * backing file, or active overlay reference across ANY profile belongs to a
   * different node identity/endpoint under the same display-name key.
   */
  function checkFavoriteKeyConflictUnlocked({
    safeKey,
    incomingNode,
    incomingRef,
  }) {
    const rawIncomingId =
      extractConcreteNodeIdentity(incomingNode) ||
      resolveIdentityForRef(incomingRef, incomingNode)
    const incomingId =
      parseDeclaredProfileIdentity(rawIncomingId)?.canonical ||
      extractConcreteNodeIdentity(incomingNode) ||
      ''
    const incomingEndpoint = concreteNodeEndpointSignature(incomingNode)

    const compareAgainstNode = (existingNode, sourceLabel) => {
      if (!existingNode || typeof existingNode !== 'object') return null
      const existingId = extractConcreteNodeIdentity(existingNode)
      const existingEndpoint = concreteNodeEndpointSignature(existingNode)
      if (incomingId && existingId && incomingId !== existingId) {
        return {
          conflict: true,
          source: sourceLabel,
          existingIdentity: existingId,
          incomingIdentity: incomingId,
        }
      }
      if (
        incomingEndpoint &&
        existingEndpoint &&
        incomingEndpoint !== existingEndpoint
      ) {
        return {
          conflict: true,
          source: sourceLabel,
          existingIdentity: existingId || existingEndpoint,
          incomingIdentity: incomingId || incomingEndpoint,
        }
      }
      // If an existing disk backing file exists but we cannot verify equality
      // (e.g. only one side has a verifiable identity), fail closed to protect it.
      if (
        (existingId && !incomingId) ||
        (!existingId && incomingId && !existingEndpoint)
      ) {
        return {
          conflict: true,
          source: sourceLabel,
          existingIdentity: existingId || 'unverified',
          incomingIdentity: incomingId || 'unverified',
        }
      }
      return null
    }

    const favPath = path.join(engineDir, 'favorites', `${safeKey}.json`)
    const retiredPath = path.join(
      engineDir,
      'retired-favorites',
      `${safeKey}.json`,
    )
    const existingFav = readJsonSafe(favPath, null)
    const favConflict = compareAgainstNode(existingFav, 'favorites')
    if (favConflict) return favConflict

    const existingRetired = readJsonSafe(retiredPath, null)
    const retiredConflict = compareAgainstNode(
      existingRetired,
      'retired-favorites',
    )
    if (retiredConflict) return retiredConflict

    const allProfileMaps = [manifest.byProfile, stagedByProfile].filter(Boolean)
    for (const byProfile of allProfileMaps) {
      for (const [profileUid, entry] of Object.entries(byProfile)) {
        for (const heldRef of entry?.refs || []) {
          const sameKey =
            (heldRef?.sourceKind === 'favorite' &&
              path.basename(String(heldRef.refKey || '')) === safeKey) ||
            (typeof heldRef?.name === 'string' &&
              heldRef.name === incomingRef?.name)
          if (!sameKey) continue
          const heldNode = resolveSingleExitRef(engineDir, heldRef)
          const heldId =
            parseDeclaredProfileIdentity(heldRef.identity)?.canonical ||
            extractConcreteNodeIdentity(heldNode) ||
            ''
          const heldEndpoint =
            (typeof heldRef.endpoint === 'string' &&
              heldRef.endpoint.trim().toLowerCase()) ||
            concreteNodeEndpointSignature(heldNode)
          if (incomingId && heldId && incomingId !== heldId) {
            return {
              conflict: true,
              source: `profile:${profileUid}`,
              existingIdentity: heldId,
              incomingIdentity: incomingId,
            }
          }
          if (
            incomingEndpoint &&
            heldEndpoint &&
            incomingEndpoint !== heldEndpoint
          ) {
            return {
              conflict: true,
              source: `profile:${profileUid}`,
              existingIdentity: heldId || heldEndpoint,
              incomingIdentity: incomingId || incomingEndpoint,
            }
          }
        }
      }
    }
    return { conflict: false }
  }

  /**
   * Atomically writes the favorite JSON file AND updates the overlay inside
   * the SAME `runSerialized` boundary so rapid unfavorite -> re-favorite calls
   * can never interleave (R-P0-04). Refuses cross-profile same-name identity
   * conflicts BEFORE touching `favorites/` or `retired-favorites/` (A3-1).
   */
  async function addFavoriteAtomic({ refKey, node, ref, targetUid }) {
    return runSerialized(async () => {
      const safeKey = path.basename(String(refKey || ''))
      if (!safeKey || !node || !ref?.name) {
        throw new Error('无效的收藏节点参数')
      }
      const conflictCheck = checkFavoriteKeyConflictUnlocked({
        safeKey,
        incomingNode: node,
        incomingRef: ref,
      })
      if (conflictCheck.conflict) {
        const err = new Error(
          `同名节点身份冲突：名称 "${ref.name}" 已被另一条线路（${conflictCheck.existingIdentity}）占用，已保留原节点并中止覆盖。`,
        )
        err.code = 'FAVORITE_IDENTITY_CONFLICT'
        err.conflict = conflictCheck
        writeLog?.(
          'WARN',
          `Blocked cross-identity favorite overwrite for "${ref.name}" (${conflictCheck.source}: existing=${conflictCheck.existingIdentity}, incoming=${conflictCheck.incomingIdentity}).`,
        )
        throw err
      }

      const favPath = path.join(engineDir, 'favorites', `${safeKey}.json`)
      const retiredPath = path.join(
        engineDir,
        'retired-favorites',
        `${safeKey}.json`,
      )
      atomicWriteJson(favPath, node)
      fs.rmSync(retiredPath, { force: true })

      const uid = getCurrentUid()
      if (!uid) {
        return { ok: true, synced: false, skipped: 'no_active_profile' }
      }
      if (targetUid && uid !== targetUid) {
        writeLog?.(
          'INFO',
          `Saved shared favorite "${ref.name}" without mutating newly switched profile ${uid} (intent was ${targetUid}).`,
        )
        return { ok: true, synced: false, skipped: 'profile_switched' }
      }
      if (typeof beforeProfileWrite === 'function') {
        try {
          await beforeProfileWrite(uid)
        } catch (err) {
          return {
            ok: true,
            synced: false,
            syncError: err?.message || String(err),
          }
        }
      }
      const existingRefs = getRefsForProfile(uid)
      const excludedFavKeySet = await collectExcludedFavoriteKeys()
      const excludedIdSet = await collectExcludedIdentities()
      const rawResolvedId = resolveIdentityForRef(ref, node)
      // A3-1: Build canonical favorite ref through the single shared pure helper.
      const enrichedRef =
        buildFavoriteRef(node, {
          name: ref.name,
          refKey: safeKey,
          identity: rawResolvedId,
        }) || {
          name: ref.name,
          sourceKind: 'favorite',
          refKey: safeKey,
        }

      // A3-1 Option 1: Always verify quality eligibility BEFORE `alreadyPresent`
      // so a rejected candidate/favorite ref never slips through as `synced: true`.
      if (
        isRefRejectedByQuality(
          enrichedRef,
          excludedFavKeySet,
          excludedIdSet,
          node,
        )
      ) {
        writeLog?.(
          'INFO',
          `Saved favorite "${ref.name}" on disk without publishing to overlay (quality_rejected).`,
        )
        return { ok: true, synced: false, skipped: 'quality_rejected' }
      }

      const targetEndpoint = concreteNodeEndpointSignature(node)
      const existingIdx = existingRefs.findIndex((r) => r.name === ref.name)
      if (existingIdx >= 0) {
        const existingRef = existingRefs[existingIdx]
        const existingMeta = resolveSingleExitRefWithMeta(engineDir, existingRef)
        const existingEndpoint = concreteNodeEndpointSignature(existingMeta.node)
        const resolvesToTarget = Boolean(
          existingMeta.node &&
            (!targetEndpoint || existingEndpoint === targetEndpoint),
        )
        const matchesCanonicalFormat =
          existingRef.sourceKind === 'favorite' &&
          existingRef.refKey === enrichedRef.refKey &&
          (existingRef.identity || '') === (enrichedRef.identity || '') &&
          (existingRef.endpoint || '') === (enrichedRef.endpoint || '')

        if (resolvesToTarget && matchesCanonicalFormat) {
          return { ok: true, synced: true, alreadyPresent: true }
        }

        // Repair/upgrade candidate, unresolvable, or legacy-format refs inside
        // this same serialized transaction (conflict guard already verified above).
        const upgradedRefs = existingRefs.map((r, i) =>
          i === existingIdx ? enrichedRef : r,
        )
        const currentBaseYaml = readBaseProfileYaml(uid)
        const currentFingerprint = sha256Text(currentBaseYaml)
        try {
          await commitOverlayUnlocked({
            targetUid: uid,
            currentFingerprint,
            nextRefs: upgradedRefs,
            requiredRefNames: new Set([enrichedRef.name]),
            isAutoPublish: false,
          })
          return {
            ok: true,
            synced: true,
            ...(existingRef.sourceKind === 'candidate'
              ? { upgradedFromCandidate: true }
              : { repairedRef: true }),
          }
        } catch (err) {
          return {
            ok: true,
            synced: false,
            syncError: err?.message || String(err),
          }
        }
      }
      const currentBaseYaml = readBaseProfileYaml(uid)
      const currentFingerprint = sha256Text(currentBaseYaml)
      try {
        await commitOverlayUnlocked({
          targetUid: uid,
          currentFingerprint,
          nextRefs: [...existingRefs, enrichedRef],
          requiredRefNames: new Set([enrichedRef.name]),
          isAutoPublish: false,
        })
        return { ok: true, synced: true }
      } catch (err) {
        // Favorite file remains safely saved on disk; surface sync error clearly
        return {
          ok: true,
          synced: false,
          syncError: err?.message || String(err),
        }
      }
    })
  }

  async function ensureFavoriteInOverlay({ ref, targetUid }) {
    return runSerialized(async () => {
      const uid = getCurrentUid()
      if (!uid || !ref?.name) {
        return { ok: false, skipped: 'no_active_profile' }
      }
      if (targetUid && uid !== targetUid) {
        return { ok: false, skipped: 'profile_switched' }
      }
      if (typeof beforeProfileWrite === 'function') {
        await beforeProfileWrite(uid)
      }
      const existingRefs = getRefsForProfile(uid)
      const excludedFavKeySet = await collectExcludedFavoriteKeys()
      const excludedIdSet = await collectExcludedIdentities()
      if (isRefRejectedByQuality(ref, excludedFavKeySet, excludedIdSet)) {
        return { ok: false, skipped: 'quality_rejected' }
      }
      if (existingRefs.some((r) => r.name === ref.name)) {
        return { ok: true, alreadyPresent: true }
      }
      const currentBaseYaml = readBaseProfileYaml(uid)
      const currentFingerprint = sha256Text(currentBaseYaml)
      return commitOverlayUnlocked({
        targetUid: uid,
        currentFingerprint,
        nextRefs: [...existingRefs, ref],
        requiredRefNames: new Set([ref.name]),
        isAutoPublish: false,
      })
    })
  }

  /**
   * Safe unfavorite lifecycle (R-P0-05 + R-P1-05):
   * - Protects active single-hop selected, fixed, AND multi-hop chain exits.
   * - Moves backing file to `retired-favorites/` immediately so `favorites/`
   *   reflects unfavorited state while disk resolution stays intact if active.
   * - If `targetUid` changed while queued, retires shared favorite without
   *   mutating the newly switched profile's overlay.
   * - If not currently active, removes overlay ref and GCs `retired-favorites/`.
   */
  async function retireFavoriteFromOverlay({ refKey, targetUid }) {
    return runSerialized(async () => {
      const safeKey = path.basename(String(refKey || ''))
      if (!safeKey) return { ok: true, removedFromOverlay: false }
      const uid = getCurrentUid()
      const favPath = path.join(engineDir, 'favorites', `${safeKey}.json`)
      const retiredDir = path.join(engineDir, 'retired-favorites')
      const retiredPath = path.join(retiredDir, `${safeKey}.json`)

      if (fs.existsSync(favPath)) {
        fs.mkdirSync(retiredDir, { recursive: true })
        fs.renameSync(favPath, retiredPath)
      }

      if (!uid) {
        gcRetiredFavorites()
        return { ok: true, removedFromOverlay: false }
      }
      if (targetUid && uid !== targetUid) {
        gcRetiredFavorites()
        writeLog?.(
          'INFO',
          `Retired shared favorite (${safeKey.slice(0, 8)}) without mutating newly switched profile ${uid} (intent was ${targetUid}).`,
        )
        return {
          ok: true,
          removedFromOverlay: false,
          skipped: 'profile_switched',
        }
      }
      if (typeof beforeProfileWrite === 'function') {
        await beforeProfileWrite(uid)
      }

      const existingRefs = getRefsForProfile(uid)
      const currentBaseYaml = readBaseProfileYaml(uid)
      const currentFingerprint = sha256Text(currentBaseYaml)
      const protectedNodes = await collectProtectedNodeNames(uid)
      const matchingRefs = existingRefs.filter(
        (r) => r?.sourceKind === 'favorite' && r.refKey === safeKey,
      )
      if (matchingRefs.length === 0) {
        gcRetiredFavorites()
        return { ok: true, removedFromOverlay: false }
      }

      const stillInUse = matchingRefs.some((r) => protectedNodes.has(r.name))
      if (stillInUse) {
        return {
          ok: true,
          removedFromOverlay: false,
          keptForActiveSelection: true,
          keptForActiveChain: true,
        }
      }

      const nextRefs = existingRefs.filter(
        (r) => !(r?.sourceKind === 'favorite' && r.refKey === safeKey),
      )
      await commitOverlayUnlocked({
        targetUid: uid,
        currentFingerprint,
        nextRefs,
        isAutoPublish: false,
        allowEmptyReplace: true,
        precomputedProtectedNodes: protectedNodes,
      })
      return {
        ok: true,
        removedFromOverlay: true,
        keptForActiveSelection: false,
        keptForActiveChain: false,
      }
    })
  }

  /**
   * Called inside an already-held `runSerialized` lock whenever the user
   * switches nodes or leaves a proxy chain (R-P1-05): automatically drops any
   * retired favorite refs that are no longer actively used and GCs their files.
   */
  async function cleanupRetiredUnlocked(uid) {
    const targetUid = uid || getCurrentUid()
    if (!targetUid) return { cleaned: 0 }
    if (typeof beforeProfileWrite === 'function') {
      await beforeProfileWrite(targetUid)
    }
    const existingRefs = getRefsForProfile(targetUid)
    if (existingRefs.length === 0) {
      gcRetiredFavorites()
      return { cleaned: 0 }
    }
    const currentBaseYaml = readBaseProfileYaml(targetUid)
    const currentFingerprint = sha256Text(currentBaseYaml)
    const protectedNodes = await collectProtectedNodeNames(targetUid)
    const excludedFavKeySet = await collectExcludedFavoriteKeys()
    const excludedIdSet = await collectExcludedIdentities()
    const nextRefs = existingRefs.filter((ref) => {
      if (
        !isRetiredFavoriteRef(ref) &&
        !isRefRejectedByQuality(ref, excludedFavKeySet, excludedIdSet)
      ) {
        return true
      }
      return protectedNodes.has(ref.name)
    })
    const removedCount = existingRefs.length - nextRefs.length
    if (removedCount === 0) {
      gcRetiredFavorites()
      return { cleaned: 0 }
    }
    await commitOverlayUnlocked({
      targetUid,
      currentFingerprint,
      nextRefs,
      isAutoPublish: false,
      allowEmptyReplace: true,
      precomputedProtectedNodes: protectedNodes,
    })
    return { cleaned: removedCount }
  }

  /**
   * Re-composes and re-commits existing overlay refs against an updated base
   * profile YAML through the exact same single commit point (N2).
   * Always runs `beforeProfileWrite(uid)` inside the serial queue FIRST so a
   * previously committed-but-unacknowledged pending transaction is adopted
   * before checking `existingRefs` or `isUpToDate`.
   */
  async function reconcileStaleBaseline({ targetUid, isUpToDate } = {}) {
    return runSerialized(async () => {
      const uid = targetUid || getCurrentUid()
      if (!uid) return { ok: false, skipped: 'no_active_profile' }
      if (getCurrentUid() !== uid) {
        return { ok: false, skipped: 'profile_switched' }
      }
      if (typeof beforeProfileWrite === 'function') {
        await beforeProfileWrite(uid)
      }
      const existingRefs = getRefsForProfile(uid)
      if (existingRefs.length === 0) {
        return { ok: true, skipped: 'empty_refs', published: 0 }
      }
      const currentBaseYaml = readBaseProfileYaml(uid)
      if (!currentBaseYaml) {
        return { ok: false, skipped: 'base_profile_missing' }
      }
      const currentFingerprint = sha256Text(currentBaseYaml)
      if (
        typeof isUpToDate === 'function' &&
        isUpToDate(uid, currentFingerprint)
      ) {
        return { ok: true, skipped: 'up_to_date', published: existingRefs.length }
      }
      return commitOverlayUnlocked({
        targetUid: uid,
        currentFingerprint,
        nextRefs: existingRefs,
        isAutoPublish: false,
        allowEmptyReplace: false,
      })
    })
  }

  return {
    sha256Text,
    captureBaseline,
    verifyBaseline,
    getRefsForProfile,
    getOverlayExitsForProfile,
    getReferencedCandidateFiles,
    getReferencedFavoriteKeys,
    gcRetiredFavorites,
    isAutoPublishPaused: (uid) => getPauseState(uid),
    getPublishStatus: (uidOverride) => {
      const uid = uidOverride || getCurrentUid() || ''
      const entry = uid ? manifest.byProfile?.[uid] : null
      const pause = getPauseState(uid || undefined)
      return {
        uid,
        revision: Number(entry?.revision || 0),
        updatedAt: Number(entry?.updatedAt || 0) || null,
        paused: Boolean(pause.paused),
        pauseReason: pause.reason || '',
      }
    },
    getProfileEntry: (uid) => {
      const entry = manifest.byProfile?.[uid]
      return entry ? structuredClone(entry) : null
    },
    reconcileProfileEntry: (uid, entry, { clearPaused = true, opId } = {}) => {
      if (!uid) return
      const nextByProfile = { ...(manifest.byProfile || {}) }
      if (entry && typeof entry === 'object') {
        nextByProfile[uid] = structuredClone(entry)
      } else {
        delete nextByProfile[uid]
      }
      const nextManifest = { version: 1, byProfile: nextByProfile }
      writeManifestJson(manifestPath, nextManifest, { uid, opId })
      manifest = nextManifest
      stagedByProfile = null
      if (clearPaused) {
        pausedByProfile.delete(uid)
      }
      gcRetiredFavorites()
    },
    markStateUncertain,
    clearProfileUncertain,
    applyOverlayToParsedBase,
    publishOverlay,
    addFavoriteAtomic,
    ensureFavoriteInOverlay,
    retireFavoriteFromOverlay,
    cleanupRetiredUnlocked,
    reconcileStaleBaseline,
  }
}

function sanitizeComposedMeta(meta) {
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return undefined
  const cleanList = (arr) =>
    Array.isArray(arr)
      ? arr
          .filter(
            (item) =>
              item &&
              typeof item === 'object' &&
              typeof item.name === 'string' &&
              item.name.trim() &&
              typeof item.endpoint === 'string' &&
              item.endpoint.trim(),
          )
          .map((item) => ({
            name: item.name.trim(),
            endpoint: item.endpoint.trim().toLowerCase(),
          }))
      : []
  const targetGroup =
    typeof meta.targetGroup === 'string' ? meta.targetGroup.trim() : ''
  const catchAllGroup =
    typeof meta.catchAllGroup === 'string' ? meta.catchAllGroup.trim() : ''
  const exits = cleanList(meta.exits)
  const baseFronts = cleanList(meta.baseFronts)
  if (!targetGroup && !catchAllGroup && exits.length === 0 && baseFronts.length === 0) {
    return undefined
  }
  return {
    ...(targetGroup ? { targetGroup } : {}),
    ...(catchAllGroup ? { catchAllGroup } : {}),
    exits,
    baseFronts,
  }
}

/**
 * Resolves endpoint-verified exit and confirmed base-front name sets for a
 * specific profile (B3 · P1-05). Used identically by runtime config projection
 * (`desktop-client.cjs`) and engine candidate selection (`line-engine.cjs`) so:
 * - Unfavorited plain-name HTTPS exits saved via ChainComposeDialog retain their
 *   exit role across switch, reload, and restart.
 * - Base subscription TLS fronts (even named `HTTPS Tokyo`) retain their front role.
 * - Global favorites ONLY mark a proxy in THIS profile as exit when BOTH display
 *   name AND concrete endpoint (type/proto/tls/server/port) match, preventing
 *   cross-profile same-name pollution.
 */
function resolveVerifiedRoleSets({
  cfg,
  profileItem,
  overlayExits = [],
  favoriteNodes = [],
  composerLib,
}) {
  const attachedExitNames = new Set()
  const confirmedFrontNames = new Set()
  const proxies = Array.isArray(cfg?.proxies) ? cfg.proxies : []
  const proxyByName = new Map()
  for (const p of proxies) {
    if (p && typeof p === 'object' && typeof p.name === 'string' && p.name) {
      proxyByName.set(p.name, p)
    }
  }
  const epOf = (node) =>
    typeof composerLib?.nodeEndpointSignature === 'function'
      ? composerLib.nodeEndpointSignature(node)
      : concreteNodeEndpointSignature(node)
  const canExit = (node) =>
    typeof composerLib?.canUseAsExit === 'function'
      ? composerLib.canUseAsExit(node)
      : isConcreteExitNodeValid(node)

  const composedMeta = profileItem?.composedMeta
  if (Array.isArray(composedMeta?.baseFronts)) {
    for (const bf of composedMeta.baseFronts) {
      if (!bf?.name || !bf?.endpoint) continue
      const live = proxyByName.get(bf.name)
      if (!live) continue
      if (epOf(live) === String(bf.endpoint).trim().toLowerCase()) {
        confirmedFrontNames.add(bf.name)
      }
    }
  }

  if (Array.isArray(composedMeta?.exits)) {
    for (const ex of composedMeta.exits) {
      if (!ex?.name || !ex?.endpoint) continue
      const live = proxyByName.get(ex.name)
      if (!live || !canExit(live)) continue
      if (epOf(live) === String(ex.endpoint).trim().toLowerCase()) {
        attachedExitNames.add(ex.name)
        confirmedFrontNames.delete(ex.name)
      }
    }
  }

  for (const ov of overlayExits || []) {
    if (!ov?.name) continue
    const live = proxyByName.get(ov.name)
    if (!live || !canExit(live)) continue
    const ovEp = epOf(ov)
    const liveEp = epOf(live)
    if (ovEp && liveEp && ovEp === liveEp) {
      attachedExitNames.add(ov.name)
      confirmedFrontNames.delete(ov.name)
    }
  }

  for (const fav of favoriteNodes || []) {
    if (!fav?.name) continue
    const live = proxyByName.get(fav.name)
    if (!live || !canExit(live)) continue
    const favEp = epOf(fav)
    const liveEp = epOf(live)
    if (favEp && liveEp && favEp === liveEp) {
      attachedExitNames.add(fav.name)
      confirmedFrontNames.delete(fav.name)
    }
  }

  return {
    attachedExitNames: [...attachedExitNames],
    confirmedFrontNames: [...confirmedFrontNames],
    composedTargetGroup:
      typeof composedMeta?.targetGroup === 'string' && composedMeta.targetGroup
        ? composedMeta.targetGroup
        : undefined,
    composedCatchAllGroup:
      typeof composedMeta?.catchAllGroup === 'string' &&
      composedMeta.catchAllGroup
        ? composedMeta.catchAllGroup
        : undefined,
  }
}

module.exports = {
  sha256Text,
  buildFavoriteRef,
  sanitizeComposedMeta,
  resolveVerifiedRoleSets,
  resolveSingleExitRef,
  resolveExitRefs,
  createProfilePublisher,
}
