'use strict'

const fs = require('node:fs')
const path = require('node:path')
const os = require('node:os')
const crypto = require('node:crypto')

const DEFAULT_CLASH_VERGE_DIR = path.join(
  process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'),
  'io.github.clash-verge-rev.clash-verge-rev',
)

const DEFAULT_GEO_FALLBACK_DIR =
  'C:\\Users\\AmamiyaYuko\\Documents\\Codex\\2026-11-23\\markdown-1-c-users-amamiyayuko-documents\\outputs\\OpenVPN-Portable\\subscription-service\\state\\validation-home'

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true })
}

function copyIfExists(src, dst) {
  if (!fs.existsSync(src)) return false
  ensureDir(path.dirname(dst))
  fs.copyFileSync(src, dst)
  return true
}

function copyDirRecursiveReadOnly(srcDir, dstDir) {
  if (!fs.existsSync(srcDir)) return
  const stat = fs.statSync(srcDir)
  if (!stat.isDirectory()) return
  ensureDir(dstDir)
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const from = path.join(srcDir, entry.name)
    const to = path.join(dstDir, entry.name)
    if (entry.isDirectory()) {
      copyDirRecursiveReadOnly(from, to)
    } else if (entry.isFile()) {
      fs.copyFileSync(from, to)
    }
  }
}

function sha256Text(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex')
}

function atomicWriteFile(filePath, content) {
  ensureDir(path.dirname(filePath))
  const tmp = `${filePath}.tmp-${process.pid}-${Date.now()}`
  fs.writeFileSync(tmp, content, 'utf8')
  fs.renameSync(tmp, filePath)
}

function readExistingRegistry(stateDir) {
  const registryFile = path.join(stateDir, 'profiles.json')
  if (!fs.existsSync(registryFile)) return { current: '', items: [] }
  let parsed
  try {
    parsed = JSON.parse(fs.readFileSync(registryFile, 'utf8'))
  } catch (err) {
    throw new Error(
      `现有独立端订阅登记 profiles.json 已损坏，已中止重新导入以防覆盖数据：${err?.message || err}`,
    )
  }
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.items)) {
    throw new Error(
      '现有独立端订阅登记 profiles.json 格式异常，已中止重新导入以防覆盖数据。',
    )
  }
  return {
    current: typeof parsed.current === 'string' ? parsed.current : '',
    items: parsed.items,
  }
}

/**
 * Performs a strictly READ-ONLY incremental import of Clash Verge profiles and
 * geo assets into our own isolated state directory.
 * - Never modifies the source Clash Verge directory.
 * - Preserves all user-created / locally composed standalone profiles.
 * - Preserves locally modified copies of previously imported profiles.
 */
function importClashVergeProfiles({
  sourceDir = DEFAULT_CLASH_VERGE_DIR,
  stateDir,
  yamlLib,
  validateYaml,
  writeRegistryFile = atomicWriteFile,
  rollbackWriter = atomicWriteFile,
}) {
  const profilesDir = path.join(stateDir, 'profiles')
  const coreHome = path.join(stateDir, 'core-home')
  ensureDir(profilesDir)
  ensureDir(coreHome)

  const existingRegistry = readExistingRegistry(stateDir)
  const existingByUid = new Map(existingRegistry.items.map((item) => [item.uid, item]))
  let preservedLocalCount = 0
  let preservedModifiedCount = 0
  let preservedUnregisteredCount = 0
  let skippedInvalidCount = 0
  const writtenBackups = new Map()

  function writeProfileTracked(dstPath, content) {
    if (!writtenBackups.has(dstPath)) {
      writtenBackups.set(
        dstPath,
        fs.existsSync(dstPath) ? fs.readFileSync(dstPath, 'utf8') : null,
      )
    }
    atomicWriteFile(dstPath, content)
  }

  function rollbackWrittenProfiles() {
    const rollbackErrors = []
    for (const [dstPath, prevContent] of writtenBackups.entries()) {
      try {
        if (prevContent === null) {
          fs.rmSync(dstPath, { force: true })
        } else {
          rollbackWriter(dstPath, prevContent)
        }
      } catch (rollbackErr) {
        rollbackErrors.push({
          path: dstPath,
          error: rollbackErr?.message || String(rollbackErr),
        })
      }
    }
    return rollbackErrors
  }

  // 1. Copy Geo databases (from Clash Verge dir first, fallback to predecessor geo dir)
  for (const geo of ['ASN.mmdb', 'Country.mmdb', 'geoip.dat', 'geosite.dat']) {
    const copied = copyIfExists(
      path.join(sourceDir, geo),
      path.join(coreHome, geo),
    )
    if (!copied) {
      copyIfExists(
        path.join(DEFAULT_GEO_FALLBACK_DIR, geo),
        path.join(coreHome, geo),
      )
    }
  }

  // Copy auxiliary provider/openvpn cache subdirectories if referenced by relative paths
  for (const sub of [
    'profiles',
    'proxies',
    'ruleset',
    'rulesets',
    'providers',
    'openvpn-native',
  ]) {
    const candidate = path.join(sourceDir, sub)
    if (fs.existsSync(candidate)) {
      copyDirRecursiveReadOnly(candidate, path.join(coreHome, sub))
    }
  }

  // 2. Read preferred mixed-port from Clash Verge verge.yaml / config.yaml (read-only)
  let importedMixedPort = 7897
  try {
    const vergePath = path.join(sourceDir, 'verge.yaml')
    if (fs.existsSync(vergePath)) {
      const v = yamlLib.load(fs.readFileSync(vergePath, 'utf8'))
      if (Number.isInteger(v?.verge_mixed_port) && v.verge_mixed_port > 0) {
        importedMixedPort = v.verge_mixed_port
      }
    }
  } catch {}
  try {
    const cfgPath = path.join(sourceDir, 'config.yaml')
    if (fs.existsSync(cfgPath)) {
      const c = yamlLib.load(fs.readFileSync(cfgPath, 'utf8'))
      if (Number.isInteger(c?.['mixed-port']) && c['mixed-port'] > 0) {
        importedMixedPort = c['mixed-port']
      }
    }
  } catch {}

  const importedItems = []
  const importedUids = new Set()
  let currentUid = ''
  let importedCount = 0

  function shouldPreserveExistingFile(uid, dstPath) {
    if (!fs.existsSync(dstPath)) return { preserve: false, unregistered: false }
    const prev = existingByUid.get(uid)
    // Existing YAML on disk without any registry record has no trustworthy
    // provenance: preserve it instead of silently overwriting (R-P0-02).
    if (!prev) return { preserve: true, unregistered: true }
    // Without explicit import source & baseline hash (e.g. legacy 0a86e67 registry
    // or user-created local profile), always preserve the existing file.
    if (prev.source !== 'clash-verge-import') {
      return { preserve: true, unregistered: false }
    }
    if (typeof prev.importedSha256 !== 'string' || !prev.importedSha256) {
      return { preserve: true, unregistered: false }
    }
    const currentHash = sha256Text(fs.readFileSync(dstPath, 'utf8'))
    return { preserve: currentHash !== prev.importedSha256, unregistered: false }
  }

  function mergeStandaloneSelections(prev, rawSelected, rawChains) {
    // Distinguish missing field from explicitly emptied `selected: []` or
    // `proxy_chains: {}` so cleared standalone selections/chains are NEVER
    // resurrected from upstream on re-import (R-P0-02).
    const hasOwnSelected =
      Boolean(prev) && Object.prototype.hasOwnProperty.call(prev, 'selected')
    const selected = hasOwnSelected
      ? Array.isArray(prev.selected)
        ? structuredClone(prev.selected)
        : prev.selected
      : Array.isArray(rawSelected)
        ? structuredClone(rawSelected)
        : undefined
    const hasOwnChains =
      Boolean(prev) && Object.prototype.hasOwnProperty.call(prev, 'proxy_chains')
    const proxy_chains = hasOwnChains
      ? prev.proxy_chains && typeof prev.proxy_chains === 'object'
        ? structuredClone(prev.proxy_chains)
        : {}
      : rawChains && typeof rawChains === 'object'
        ? structuredClone(rawChains)
        : {}
    return { selected, proxy_chains }
  }

  // 3. Import clash-verge.yaml (the already-merged real runtime Clash config!) first as a reliable runnable profile
  const runtimeYamlPath = path.join(sourceDir, 'clash-verge.yaml')
  let runtimeUid = ''
  if (fs.existsSync(runtimeYamlPath)) {
    runtimeUid = 'imported-clash-runtime'
    const dstFileName = `${runtimeUid}.yaml`
    const dstPath = path.join(profilesDir, dstFileName)
    const prev = existingByUid.get(runtimeUid)
    try {
      const runtimeText = fs.readFileSync(runtimeYamlPath, 'utf8')
      validateYaml(runtimeText)
      const check = shouldPreserveExistingFile(runtimeUid, dstPath)
      if (check.preserve) {
        if (check.unregistered) {
          preservedUnregisteredCount++
          importedItems.push({
            uid: runtimeUid,
            type: 'local',
            source: 'standalone-preserved',
            name: '当前 Clash 运行配置（保留既有本地文件）',
            desc: '检测到未登记的既有本地配置文件，重导时已自动保留未覆盖',
            file: dstFileName,
            updated: Math.floor(Date.now() / 1000),
            proxy_chains: {},
          })
        } else {
          preservedModifiedCount++
          importedItems.push(prev)
        }
      } else {
        writeProfileTracked(dstPath, runtimeText)
        const { selected, proxy_chains } = mergeStandaloneSelections(
          prev,
          undefined,
          {},
        )
        importedItems.push({
          uid: runtimeUid,
          type: 'local',
          source: 'clash-verge-import',
          importedSha256: sha256Text(runtimeText),
          name: '当前 Clash 运行配置（已导入）',
          desc: '只读导入自原 Clash Verge 最终生效配置（含规则与代理链）',
          file: dstFileName,
          updated: Math.floor(Date.now() / 1000),
          ...(selected !== undefined ? { selected } : {}),
          proxy_chains,
        })
      }
      importedUids.add(runtimeUid)
      importedCount++
    } catch {
      skippedInvalidCount++
      if (prev) {
        importedItems.push(prev)
        importedUids.add(runtimeUid)
      } else {
        runtimeUid = ''
      }
    }
  }

  // 4. Import individual profiles from profiles.yaml (read-only copy; validates before committing)
  const profilesYamlPath = path.join(sourceDir, 'profiles.yaml')
  let originalCurrent = ''
  let originalChainsByUid = new Map()
  if (fs.existsSync(profilesYamlPath)) {
    try {
      const prfDoc = yamlLib.load(fs.readFileSync(profilesYamlPath, 'utf8'))
      originalCurrent =
        typeof prfDoc?.current === 'string' ? prfDoc.current : ''
      const rawItems = Array.isArray(prfDoc?.items) ? prfDoc.items : []
      for (const raw of rawItems) {
        if (!raw || !['local', 'remote'].includes(raw.type) || !raw.file)
          continue
        const srcFile = path.join(sourceDir, 'profiles', raw.file)
        if (!fs.existsSync(srcFile)) continue
        const uid = raw.uid || `imp-${crypto.randomBytes(4).toString('hex')}`
        const dstFileName = `${uid}.yaml`
        const dstPath = path.join(profilesDir, dstFileName)
        const prev = existingByUid.get(uid)
        const chains =
          raw.proxy_chains && typeof raw.proxy_chains === 'object'
            ? structuredClone(raw.proxy_chains)
            : {}
        originalChainsByUid.set(uid, chains)
        const check = shouldPreserveExistingFile(uid, dstPath)
        if (check.preserve) {
          if (check.unregistered) {
            preservedUnregisteredCount++
            importedItems.push({
              uid,
              type: 'local',
              source: 'standalone-preserved',
              name: raw.name || uid,
              desc: '检测到未登记的既有本地配置文件，重导时已自动保留未覆盖',
              file: dstFileName,
              updated: Math.floor(Date.now() / 1000),
              proxy_chains: {},
            })
          } else {
            preservedModifiedCount++
            importedItems.push(prev)
          }
        } else {
          const srcText = fs.readFileSync(srcFile, 'utf8')
          try {
            validateYaml(srcText)
          } catch {
            skippedInvalidCount++
            if (prev) {
              importedItems.push(prev)
              importedUids.add(uid)
            }
            continue
          }
          writeProfileTracked(dstPath, srcText)
          const { selected, proxy_chains } = mergeStandaloneSelections(
            prev,
            raw.selected,
            chains,
          )
          importedItems.push({
            uid,
            type: 'local',
            source: 'clash-verge-import',
            importedSha256: sha256Text(srcText),
            name: raw.name || uid,
            desc: raw.desc || '导入自原 Clash Verge 订阅',
            file: dstFileName,
            updated: raw.updated || Math.floor(Date.now() / 1000),
            ...(selected !== undefined ? { selected } : {}),
            proxy_chains,
          })
        }
        importedUids.add(uid)
        importedCount++
      }
    } catch {}
  }

  // Merge: keep all locally created / composed standalone profiles and any previously
  // imported profiles that were deleted upstream (never silently drop user copies)
  const items = [...importedItems]
  for (const prev of existingRegistry.items) {
    if (!prev?.uid || importedUids.has(prev.uid)) continue
    items.push(prev)
    preservedLocalCount++
  }

  // Prefer existing standalone current profile if still present; otherwise prefer
  // the original active profile if it validates cleanly with real Mihomo -t.
  if (
    existingRegistry.current &&
    items.some((i) => i.uid === existingRegistry.current)
  ) {
    currentUid = existingRegistry.current
  }
  if (!currentUid && originalCurrent && items.some((i) => i.uid === originalCurrent)) {
    const activeItem = items.find((i) => i.uid === originalCurrent)
    try {
      const text = fs.readFileSync(
        path.join(profilesDir, activeItem.file),
        'utf8',
      )
      validateYaml(text)
      currentUid = originalCurrent
    } catch {
      if (runtimeUid) {
        const rtItem = items.find((i) => i.uid === runtimeUid)
        if (rtItem && originalChainsByUid.has(originalCurrent)) {
          rtItem.proxy_chains = originalChainsByUid.get(originalCurrent)
        }
        currentUid = runtimeUid
      }
    }
  }
  if (!currentUid && runtimeUid) currentUid = runtimeUid
  if (!currentUid && items.length > 0) currentUid = items[0].uid

  // Save our isolated profiles registry atomically; restore written YAML files on failure (R-P0-02)
  const registry = {
    current: currentUid,
    items,
  }
  try {
    writeRegistryFile(
      path.join(stateDir, 'profiles.json'),
      JSON.stringify(registry, null, 2),
    )
  } catch (err) {
    const rollbackErrors = rollbackWrittenProfiles()
    if (rollbackErrors.length > 0) {
      err.rollbackFailed = true
      err.rollbackErrors = rollbackErrors
      err.message = `${err.message} (rollback failed for ${rollbackErrors.length} file(s): ${rollbackErrors.map((e) => path.basename(e.path)).join(', ')})`
    }
    throw err
  }

  return {
    importedCount,
    preservedLocalCount,
    preservedModifiedCount,
    preservedUnregisteredCount,
    skippedInvalidCount,
    currentUid,
    mixedPort: importedMixedPort,
    registry,
  }
}

module.exports = {
  DEFAULT_CLASH_VERGE_DIR,
  DEFAULT_GEO_FALLBACK_DIR,
  importClashVergeProfiles,
}
