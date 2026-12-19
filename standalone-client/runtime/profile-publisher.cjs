'use strict'

const crypto = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const { parseOvpnToMihomoNode } = require('./ovpn-feed.cjs')

function sha256Text(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex')
}

function atomicWriteJson(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true })
  const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}`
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

/**
 * Resolves lightweight non-secret overlay exit references back into Mihomo
 * proxy objects on demand from `engineDir/favorites` or `engineDir/profiles`.
 * Published manifest files therefore never duplicate private keys or certs.
 */
function resolveExitRefs(engineDir, refs = [], fallbackNodesByName = new Map()) {
  const resolved = []
  const seenNames = new Set()

  for (const ref of refs) {
    if (!ref || typeof ref.name !== 'string' || !ref.name) continue
    if (seenNames.has(ref.name)) continue

    let node = null
    if (ref.sourceKind === 'favorite' && typeof ref.refKey === 'string') {
      const favPath = path.join(engineDir, 'favorites', `${ref.refKey}.json`)
      const parsed = readJsonSafe(favPath, null)
      if (parsed && typeof parsed === 'object') {
        node = structuredClone(parsed)
        delete node['dialer-proxy']
        node.name = ref.name
      }
    } else if (ref.sourceKind === 'candidate' && typeof ref.refFile === 'string') {
      const candPath = path.join(engineDir, 'profiles', path.basename(ref.refFile))
      if (fs.existsSync(candPath)) {
        try {
          const text = fs.readFileSync(candPath, 'utf8')
          const parsed = parseOvpnToMihomoNode(path.basename(candPath), text)
          if (parsed) {
            delete parsed['dialer-proxy']
            parsed.name = ref.name
            node = parsed
          }
        } catch {}
      }
    }

    if (!node && fallbackNodesByName.has(ref.name)) {
      node = structuredClone(fallbackNodesByName.get(ref.name))
      delete node['dialer-proxy']
      node.name = ref.name
    }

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
 * Ownership guarantee:
 * - Only exits listed in `published-overlay.json` are owned by the engine.
 * - Any user-manual OpenVPN, imported Clash node, or unknown node in the base
 *   YAML is always preserved untouched.
 * - Active proxy chain hops are never silently evicted during publish.
 */
function createProfilePublisher({
  engineDir,
  composerLib,
  getCurrentUid,
  readBaseProfileYaml,
  getActiveChainNodeNames,
  reloadCoreConfig,
  writeLog,
}) {
  const manifestPath = path.join(engineDir, 'published-overlay.json')
  let manifest = readJsonSafe(manifestPath, { version: 1, byProfile: {} })
  if (!manifest || typeof manifest !== 'object' || !manifest.byProfile) {
    manifest = { version: 1, byProfile: {} }
  }
  // Optional in-memory override during staged validation/reload before disk commit
  let stagedByProfile = null

  function getRefsForProfile(uid) {
    const map = stagedByProfile || manifest.byProfile
    const entry = map?.[uid]
    return Array.isArray(entry?.refs) ? entry.refs : []
  }

  function getOverlayExitsForProfile(uid, extraNodesByName = new Map()) {
    const refs = getRefsForProfile(uid)
    if (refs.length === 0) return []
    return resolveExitRefs(engineDir, refs, extraNodesByName)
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

  /**
   * Composes engine-owned overlay exits on top of the parsed base profile in
   * memory ONLY. Never mutates or removes any node from the base profile.
   */
  function applyOverlayToParsedBase(parsedBase, uid, extraNodesByName = new Map()) {
    const overlayExits = getOverlayExitsForProfile(uid, extraNodesByName)
    if (overlayExits.length === 0) return parsedBase

    const existingNames = new Set(
      (Array.isArray(parsedBase.proxies) ? parsedBase.proxies : [])
        .map((p) => p?.name)
        .filter(Boolean),
    )
    // Never overwrite or duplicate a base node that already exists with the same name
    const freshExits = overlayExits.filter((e) => e?.name && !existingNames.has(e.name))
    if (freshExits.length === 0) return parsedBase

    const composed = composerLib.composeChainProfile(parsedBase, freshExits)
    return composerLib.parseProfileYaml(composed.yaml)
  }

  function captureBaseline() {
    const uid = getCurrentUid()
    if (!uid) return null
    const baseYaml = readBaseProfileYaml(uid)
    return {
      uid,
      baseFingerprint: sha256Text(baseYaml),
      capturedAt: Date.now(),
    }
  }

  /**
   * Transactional publish:
   * 1. Verify target UID and base YAML fingerprint still match baseline.
   * 2. Preserve any engine-owned exit currently referenced by an active chain.
   * 3. Stage candidate overlay in memory -> validate & hot-reload Mihomo.
   * 4. Commit manifest to disk ONLY after Mihomo reload succeeds; roll back on error.
   */
  async function publishOverlay({ baseline, refs, resolvedNodes = [] }) {
    const targetUid = baseline?.uid || getCurrentUid()
    if (!targetUid) {
      return { ok: false, skipped: 'no_active_profile', published: 0 }
    }

    const currentUid = getCurrentUid()
    if (baseline?.uid && currentUid !== baseline.uid) {
      writeLog?.(
        'WARN',
        `Skipped auto-publish: active profile switched during screening (${baseline.uid} -> ${currentUid}).`,
      )
      return { ok: false, skipped: 'profile_switched', published: 0 }
    }

    const currentBaseYaml = readBaseProfileYaml(targetUid)
    const currentFingerprint = sha256Text(currentBaseYaml)
    if (baseline?.baseFingerprint && currentFingerprint !== baseline.baseFingerprint) {
      writeLog?.(
        'WARN',
        `Skipped auto-publish: base profile ${targetUid} was edited during screening.`,
      )
      return { ok: false, skipped: 'base_profile_modified', published: 0 }
    }

    const activeChainNodes = new Set(
      typeof getActiveChainNodeNames === 'function'
        ? getActiveChainNodeNames(targetUid)
        : [],
    )
    const prevEntry = manifest.byProfile[targetUid]
    const nextRefs = []
    const seen = new Set()
    for (const ref of refs || []) {
      if (!ref?.name || seen.has(ref.name)) continue
      seen.add(ref.name)
      nextRefs.push(ref)
    }
    // Never silently drop an engine-owned exit that is currently used by an active chain
    for (const prevRef of prevEntry?.refs || []) {
      if (
        prevRef?.name &&
        activeChainNodes.has(prevRef.name) &&
        !seen.has(prevRef.name)
      ) {
        seen.add(prevRef.name)
        nextRefs.push(prevRef)
      }
    }

    const extraNodesByName = new Map()
    for (const node of resolvedNodes) {
      if (node?.name) extraNodesByName.set(node.name, node)
    }

    const nextByProfile = {
      ...manifest.byProfile,
      [targetUid]: {
        revision: Number(prevEntry?.revision || 0) + 1,
        baseFingerprint: currentFingerprint,
        updatedAt: Date.now(),
        refs: nextRefs,
      },
    }

    stagedByProfile = nextByProfile
    try {
      await reloadCoreConfig(extraNodesByName)
      manifest = { version: 1, byProfile: nextByProfile }
      atomicWriteJson(manifestPath, manifest)
      writeLog?.(
        'INFO',
        `Published ${nextRefs.length} layered exit(s) to runtime overlay for profile ${targetUid} (base YAML untouched).`,
      )
      return {
        ok: true,
        skipped: null,
        published: nextRefs.length,
        revision: nextByProfile[targetUid].revision,
      }
    } catch (err) {
      stagedByProfile = null
      throw err
    } finally {
      stagedByProfile = null
    }
  }

  /**
   * Ensures a single newly favorited exit is included in the current profile's
   * runtime overlay without touching the base YAML.
   */
  async function ensureFavoriteInOverlay({ ref, node }) {
    const uid = getCurrentUid()
    if (!uid || !ref?.name) return { ok: false, skipped: 'no_active_profile' }
    const existingRefs = getRefsForProfile(uid)
    if (existingRefs.some((r) => r.name === ref.name)) {
      return { ok: true, alreadyPresent: true }
    }
    const baseline = captureBaseline()
    return publishOverlay({
      baseline,
      refs: [...existingRefs, ref],
      resolvedNodes: node ? [node] : [],
    })
  }

  return {
    sha256Text,
    captureBaseline,
    getRefsForProfile,
    getOverlayExitsForProfile,
    getReferencedCandidateFiles,
    applyOverlayToParsedBase,
    publishOverlay,
    ensureFavoriteInOverlay,
  }
}

module.exports = {
  sha256Text,
  createProfilePublisher,
}
