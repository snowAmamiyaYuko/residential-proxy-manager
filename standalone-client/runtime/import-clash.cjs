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

/**
 * Performs a strictly READ-ONLY import of Clash Verge profiles and geo assets
 * into our own isolated state directory. Never modifies the source directory
 * and never prints or logs secret contents.
 */
function importClashVergeProfiles({
  sourceDir = DEFAULT_CLASH_VERGE_DIR,
  stateDir,
  yamlLib,
  validateYaml,
}) {
  const profilesDir = path.join(stateDir, 'profiles')
  const coreHome = path.join(stateDir, 'core-home')
  ensureDir(profilesDir)
  ensureDir(coreHome)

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

  const items = []
  let currentUid = ''
  let importedCount = 0

  // 3. Import clash-verge.yaml (the already-merged real runtime Clash config!) first as a reliable runnable profile
  const runtimeYamlPath = path.join(sourceDir, 'clash-verge.yaml')
  let runtimeUid = ''
  if (fs.existsSync(runtimeYamlPath)) {
    try {
      const runtimeText = fs.readFileSync(runtimeYamlPath, 'utf8')
      validateYaml(runtimeText)
      runtimeUid = 'imported-clash-runtime'
      fs.writeFileSync(
        path.join(profilesDir, `${runtimeUid}.yaml`),
        runtimeText,
        'utf8',
      )
      items.push({
        uid: runtimeUid,
        type: 'local',
        name: '当前 Clash 运行配置（已导入）',
        desc: '只读导入自原 Clash Verge 最终生效配置（含规则与代理链）',
        file: `${runtimeUid}.yaml`,
        updated: Math.floor(Date.now() / 1000),
        proxy_chains: {},
      })
      importedCount++
    } catch {
      // Fallback to individual profiles below
    }
  }

  // 4. Import individual profiles from profiles.yaml (read-only copy; strips nothing, keeps proxy_chains)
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
        fs.copyFileSync(srcFile, path.join(profilesDir, dstFileName))
        const chains =
          raw.proxy_chains && typeof raw.proxy_chains === 'object'
            ? structuredClone(raw.proxy_chains)
            : {}
        originalChainsByUid.set(uid, chains)
        items.push({
          uid,
          type: 'local',
          name: raw.name || uid,
          desc: raw.desc || '导入自原 Clash Verge 订阅',
          file: dstFileName,
          updated: raw.updated || Math.floor(Date.now() / 1000),
          selected: Array.isArray(raw.selected) ? raw.selected : undefined,
          proxy_chains: chains,
        })
        importedCount++
      }
    } catch {}
  }

  // Prefer the original active profile if it validates cleanly with real Mihomo -t;
  // otherwise select the imported runtime config so the user lands directly on a working configuration!
  if (originalCurrent && items.some((i) => i.uid === originalCurrent)) {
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
        // Carry over saved proxy_chains metadata onto the imported runtime profile for display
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

  // Save our isolated profiles registry
  const registry = {
    current: currentUid,
    items,
  }
  fs.writeFileSync(
    path.join(stateDir, 'profiles.json'),
    JSON.stringify(registry, null, 2),
    'utf8',
  )

  return {
    importedCount,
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
