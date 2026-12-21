'use strict'

const crypto = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const { parseOvpnToMihomoNode } = require('./ovpn-feed.cjs')

function sha256Text(text) {
  return crypto
    .createHash('sha256')
    .update(String(text || ''), 'utf8')
    .digest('hex')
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
 * Resolves a single lightweight non-secret overlay reference strictly from
 * persisted files on disk (`favorites/`, `retired-favorites/`, or `profiles/`).
 * Never relies on transient in-memory objects so restarts always restore the
 * exact same node set (R-P1-06).
 */
function resolveSingleExitRef(engineDir, ref) {
  if (!ref || typeof ref.name !== 'string' || !ref.name) return null

  if (ref.sourceKind === 'favorite' && typeof ref.refKey === 'string') {
    const safeKey = path.basename(ref.refKey)
    const favPath = path.join(engineDir, 'favorites', `${safeKey}.json`)
    const retiredPath = path.join(
      engineDir,
      'retired-favorites',
      `${safeKey}.json`,
    )
    const parsed =
      readJsonSafe(favPath, null) || readJsonSafe(retiredPath, null)
    if (parsed && typeof parsed === 'object') {
      const node = structuredClone(parsed)
      delete node['dialer-proxy']
      node.name = ref.name
      return node
    }
    return null
  }

  if (ref.sourceKind === 'candidate' && typeof ref.refFile === 'string') {
    const candPath = path.join(engineDir, 'profiles', path.basename(ref.refFile))
    if (fs.existsSync(candPath)) {
      try {
        const text = fs.readFileSync(candPath, 'utf8')
        const parsed = parseOvpnToMihomoNode(path.basename(candPath), text)
        if (parsed) {
          delete parsed['dialer-proxy']
          parsed.name = ref.name
          return parsed
        }
      } catch {}
    }
    return null
  }

  return null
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
 * Guarantees (P0-03, R-P0-03, R-P0-04, R-P1-05, R-P1-06):
 * - All mutations run inside the shared `runSerialized` config mutation queue.
 * - Manifest write happens BEFORE committing in-memory state; if manifest write
 *   fails after Mihomo reload, both memory and Mihomo roll back to the previous
 *   confirmed manifest. If rollback also fails, auto-publishing pauses with an
 *   explicit error and never switches to DIRECT.
 * - Unfavoriting a line still referenced by an active chain/overlay moves its
 *   JSON to `retired-favorites/` instead of deleting a live dependency; unused
 *   retired files are garbage-collected once unreferenced.
 * - Every published ref is verified resolvable from disk before reload so
 *   restarting the publisher restores 100% of nodes identically.
 */
function createProfilePublisher({
  engineDir,
  composerLib,
  getCurrentUid,
  readBaseProfileYaml,
  getActiveChainNodeNames,
  reloadCoreConfig,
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
  let autoPublishPaused = false
  let autoPublishPauseReason = ''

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
          refs.push({
            name: parsed.name,
            sourceKind: 'favorite',
            refKey: key,
          })
        }
      }
    } catch {}
    return refs
  }

  /**
   * Composes engine-owned overlay exits on top of the parsed base profile in
   * memory ONLY. Never mutates or removes any node from the base profile.
   */
  function applyOverlayToParsedBase(parsedBase, uid) {
    const overlayExits = getOverlayExitsForProfile(uid)
    if (overlayExits.length === 0) return parsedBase

    const existingNames = new Set(
      (Array.isArray(parsedBase.proxies) ? parsedBase.proxies : [])
        .map((p) => p?.name)
        .filter(Boolean),
    )
    const freshExits = overlayExits.filter(
      (e) => e?.name && !existingNames.has(e.name),
    )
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
      manifestRevision: Number(manifest.byProfile?.[uid]?.revision || 0),
      capturedAt: Date.now(),
    }
  }

  async function commitOverlayUnlocked({
    targetUid,
    currentFingerprint,
    nextRefs,
    isAutoPublish = false,
  }) {
    if (isAutoPublish && autoPublishPaused) {
      throw new Error(
        `自动发布已暂停（上次恢复失败）：${autoPublishPauseReason || '请检查运行配置后重试'}`,
      )
    }

    // R-P1-06: Verify every ref resolves from persisted disk storage before reload
    const validRefs = []
    const seen = new Set()
    for (const ref of nextRefs) {
      if (!ref?.name || seen.has(ref.name)) continue
      const resolved = resolveSingleExitRef(engineDir, ref)
      if (!resolved) {
        writeLog?.(
          'WARN',
          `Skipped unresolvable overlay ref "${ref.name}" (source file missing on disk).`,
        )
        continue
      }
      seen.add(ref.name)
      validRefs.push(ref)
    }

    const prevManifest = structuredClone(manifest)
    const prevEntry = prevManifest.byProfile[targetUid]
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
    let coreReloaded = false
    try {
      await reloadCoreConfig()
      coreReloaded = true
      // Persist manifest BEFORE advancing in-memory confirmed manifest (R-P0-03)
      writeManifestJson(manifestPath, nextManifest)
      manifest = nextManifest
      stagedByProfile = null
      autoPublishPaused = false
      autoPublishPauseReason = ''
      gcRetiredFavorites()
      writeLog?.(
        'INFO',
        `Published ${validRefs.length} layered exit(s) to runtime overlay for profile ${targetUid} (rev=${nextManifest.byProfile[targetUid].revision}, base YAML untouched).`,
      )
      return {
        ok: true,
        skipped: null,
        published: validRefs.length,
        revision: nextManifest.byProfile[targetUid].revision,
      }
    } catch (err) {
      stagedByProfile = null
      manifest = prevManifest
      if (coreReloaded) {
        // Manifest write failed AFTER Mihomo already loaded candidate config:
        // roll back Mihomo to previous confirmed manifest immediately (R-P0-03).
        try {
          await reloadCoreConfig()
          writeLog?.(
            'WARN',
            `Rolled back Mihomo to previous overlay after manifest commit error: ${err?.message || err}`,
          )
        } catch (rollbackErr) {
          autoPublishPaused = true
          autoPublishPauseReason = rollbackErr?.message || String(rollbackErr)
          writeLog?.(
            'ERROR',
            `CRITICAL: Overlay rollback failed; pausing auto-publish: ${autoPublishPauseReason}`,
          )
        }
      }
      throw err
    }
  }

  /**
   * Serialized transactional publish (R-P0-03, R-P0-04):
   * - Runs inside `runSerialized` so it can never race with favorite sync,
   *   profile switch, profile edit, or proxy-chain changes.
   * - Re-checks active UID & base YAML fingerprint inside the lock.
   * - Merges any newly added disk favorites when `mergeLatestFavorites` is true
   *   so a concurrent manual favorite added during screening is NEVER dropped.
   */
  async function publishOverlay({
    baseline,
    refs,
    mergeLatestFavorites = true,
    isAutoPublish = true,
  }) {
    return runSerialized(async () => {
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
      if (
        baseline?.baseFingerprint &&
        currentFingerprint !== baseline.baseFingerprint
      ) {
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
      const pushRef = (ref) => {
        if (!ref?.name || seen.has(ref.name)) return
        seen.add(ref.name)
        nextRefs.push(ref)
      }

      for (const ref of refs || []) pushRef(ref)

      // R-P0-04: Always preserve any favorites present on disk at commit time so
      // a manual favorite added while screening was in flight is never overwritten.
      if (mergeLatestFavorites) {
        for (const favRef of listCurrentDiskFavoriteRefs()) {
          pushRef(favRef)
        }
      }

      // Never silently drop an engine-owned exit currently referenced by an active chain
      for (const prevRef of prevEntry?.refs || []) {
        if (prevRef?.name && activeChainNodes.has(prevRef.name)) {
          pushRef(prevRef)
        }
      }

      return commitOverlayUnlocked({
        targetUid,
        currentFingerprint,
        nextRefs,
        isAutoPublish,
      })
    })
  }

  /**
   * Serialized favorite addition to the active profile overlay.
   */
  async function ensureFavoriteInOverlay({ ref }) {
    return runSerialized(async () => {
      const uid = getCurrentUid()
      if (!uid || !ref?.name) {
        return { ok: false, skipped: 'no_active_profile' }
      }
      const existingRefs = getRefsForProfile(uid)
      if (existingRefs.some((r) => r.name === ref.name)) {
        return { ok: true, alreadyPresent: true }
      }
      const currentBaseYaml = readBaseProfileYaml(uid)
      const currentFingerprint = sha256Text(currentBaseYaml)
      return commitOverlayUnlocked({
        targetUid: uid,
        currentFingerprint,
        nextRefs: [...existingRefs, ref],
        isAutoPublish: false,
      })
    })
  }

  /**
   * Safe unfavorite lifecycle (R-P1-05):
   * - Removes the favorite ref from the active overlay unless it is currently
   *   used by an active proxy chain.
   * - If still referenced by any profile's overlay (e.g. active chain), preserves
   *   the backing JSON in `retired-favorites/<refKey>.json` so restarts and
   *   reloads never see a broken reference; once unreferenced, deletes it.
   */
  async function retireFavoriteFromOverlay({ refKey }) {
    return runSerialized(async () => {
      const safeKey = path.basename(String(refKey || ''))
      if (!safeKey) return { ok: true, removedFromOverlay: false }
      const uid = getCurrentUid()
      const favPath = path.join(engineDir, 'favorites', `${safeKey}.json`)
      const retiredDir = path.join(engineDir, 'retired-favorites')
      const retiredPath = path.join(retiredDir, `${safeKey}.json`)

      // First move backing JSON to retired-favorites so favorites/ immediately
      // reflects unfavorited status while keeping disk resolution intact during reload.
      if (fs.existsSync(favPath)) {
        fs.mkdirSync(retiredDir, { recursive: true })
        fs.renameSync(favPath, retiredPath)
      }

      if (!uid) {
        gcRetiredFavorites()
        return { ok: true, removedFromOverlay: false }
      }

      const existingRefs = getRefsForProfile(uid)
      const activeChainNodes = new Set(
        typeof getActiveChainNodeNames === 'function'
          ? getActiveChainNodeNames(uid)
          : [],
      )
      const matchingRefs = existingRefs.filter(
        (r) => r?.sourceKind === 'favorite' && r.refKey === safeKey,
      )
      if (matchingRefs.length === 0) {
        gcRetiredFavorites()
        return { ok: true, removedFromOverlay: false }
      }

      const stillInActiveChain = matchingRefs.some((r) =>
        activeChainNodes.has(r.name),
      )
      if (stillInActiveChain) {
        // Keep overlay ref intact while chain is actively using this exit;
        // retired-favorites/<safeKey>.json keeps disk resolution valid until chain changes.
        return { ok: true, removedFromOverlay: false, keptForActiveChain: true }
      }

      const nextRefs = existingRefs.filter(
        (r) => !(r?.sourceKind === 'favorite' && r.refKey === safeKey),
      )
      const currentBaseYaml = readBaseProfileYaml(uid)
      const currentFingerprint = sha256Text(currentBaseYaml)
      await commitOverlayUnlocked({
        targetUid: uid,
        currentFingerprint,
        nextRefs,
        isAutoPublish: false,
      })
      return { ok: true, removedFromOverlay: true, keptForActiveChain: false }
    })
  }

  return {
    sha256Text,
    captureBaseline,
    getRefsForProfile,
    getOverlayExitsForProfile,
    getReferencedCandidateFiles,
    getReferencedFavoriteKeys,
    isAutoPublishPaused: () => ({
      paused: autoPublishPaused,
      reason: autoPublishPauseReason,
    }),
    applyOverlayToParsedBase,
    publishOverlay,
    ensureFavoriteInOverlay,
    retireFavoriteFromOverlay,
  }
}

module.exports = {
  sha256Text,
  resolveSingleExitRef,
  resolveExitRefs,
  createProfilePublisher,
}
