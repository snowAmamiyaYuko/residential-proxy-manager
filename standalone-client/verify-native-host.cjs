'use strict'

const assert = require('node:assert/strict')
const crypto = require('node:crypto')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const readline = require('node:readline')
const { execFileSync, spawn } = require('node:child_process')

const REPO_ROOT = path.resolve(__dirname, '..')
const { createNativeEngineHost } = require('./runtime/native-engine-host.cjs')
const {
  combinePatrolObservation,
  isIpLookupServiceError,
  readPublicIpWithDeps,
} = require('./runtime/line-engine.cjs')

const { parseOvpnToMihomoNode } = require('./runtime/ovpn-feed.cjs')

function sha256(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex')
}

function writeSyntheticCandidate(
  engineDir,
  { label, server, port, proto = 'udp4', fileName, alsoFavorite = false },
) {
  const key = sha256(label)
  const digest16 = sha256(`${label}|${server}|${port}`).slice(0, 16)
  const ovpnText = [
    'client',
    'dev tun',
    `proto ${proto}`,
    `remote ${server} ${port}`,
    'cipher AES-128-CBC',
    'auth SHA1',
    '<ca>',
    '-----BEGIN CERTIFICATE-----',
    'SYNTHETIC-CA',
    '-----END CERTIFICATE-----',
    '</ca>',
    '<cert>',
    '-----BEGIN CERTIFICATE-----',
    'SYNTHETIC-CERT',
    '-----END CERTIFICATE-----',
    '</cert>',
    '<key>',
    '-----BEGIN PRIVATE KEY-----',
    'SYNTHETIC-KEY',
    '-----END PRIVATE KEY-----',
    '</key>',
  ].join('\n')
  const profDir = path.join(engineDir, 'profiles')
  fs.mkdirSync(profDir, { recursive: true })
  const ovpnName =
    fileName ||
    `${label.toLowerCase().replace(/[^a-z0-9]+/g, '_')}-${digest16}.ovpn`
  fs.writeFileSync(path.join(profDir, ovpnName), ovpnText, 'utf8')
  const parsedNode = parseOvpnToMihomoNode(ovpnName, ovpnText)
  assert.ok(parsedNode, `Failed to parse synthetic ovpn for ${label}`)

  const labelsPath = path.join(engineDir, 'stable-labels.json')
  const labels = fs.existsSync(labelsPath)
    ? JSON.parse(fs.readFileSync(labelsPath, 'utf8'))
    : {}
  labels[parsedNode.name] = label
  fs.writeFileSync(labelsPath, JSON.stringify(labels, null, 2), 'utf8')

  const node = { ...parsedNode, name: label }
  if (alsoFavorite) {
    const favDir = path.join(engineDir, 'favorites')
    fs.mkdirSync(favDir, { recursive: true })
    fs.writeFileSync(
      path.join(favDir, `${key}.json`),
      JSON.stringify(node, null, 2),
      'utf8',
    )
  }
  return { key, node, profileId: parsedNode.name, ovpnFile: ovpnName }
}

function writeSyntheticAppHome(appHome, { current, profiles }) {
  const profilesDir = path.join(appHome, 'profiles')
  fs.mkdirSync(profilesDir, { recursive: true })
  const itemsYaml = profiles
    .map(
      (p) =>
        `- uid: ${p.uid}\n  type: local\n  name: ${p.name}\n  file: ${p.file}\n  updated: 1798270000`,
    )
    .join('\n')
  fs.writeFileSync(
    path.join(appHome, 'profiles.yaml'),
    `current: ${current}\nitems:\n${itemsYaml}\n`,
    'utf8',
  )
  for (const p of profiles) {
    fs.writeFileSync(path.join(profilesDir, p.file), p.yaml, 'utf8')
  }
}

/**
 * Simulated Rust parent applying the exact N3 contract:
 * - Reads current profile from profiles.yaml
 * - Rejects PROFILE_CHANGED without touching U's live file
 * - Commits candidate -> live atomically (or removes live on removeOverlay)
 */
function createSimulatedRustParent({
  appHome,
  overlayDir,
  onReload,
  onLiveProxies,
} = {}) {
  const events = []
  let activeNames = []
  let hostRef = null
  const setHost = (h) => {
    hostRef = h
  }
  const setActiveNames = (names) => {
    activeNames = [...names]
  }
  const send = (msg) => {
    events.push(msg)
    if (msg.type === 'live-proxies-request') {
      const run = async () => {
        if (typeof onLiveProxies === 'function') {
          const custom = await onLiveProxies(msg)
          if (custom) {
            hostRef.handleParentReply({
              type: 'live-proxies-response',
              id: msg.id,
              ...custom,
            })
            return
          }
        }
        hostRef.handleParentReply({
          type: 'live-proxies-response',
          id: msg.id,
          ok: true,
          activeNames,
        })
      }
      void run()
      return
    }
    if (msg.type === 'reload-request') {
      const run = async () => {
        if (typeof onReload === 'function') {
          const decision = await onReload(msg)
          if (decision === 'DROP') return // simulate IPC timeout
          if (decision && decision.ok === false) {
            if (msg.candidateFile) {
              const candAbs = path.join(overlayDir, msg.candidateFile)
              try {
                if (fs.existsSync(candAbs)) fs.rmSync(candAbs, { force: true })
              } catch {}
            }
            hostRef.handleParentReply({
              type: 'reload-response',
              id: msg.id,
              ...decision,
            })
            return
          }
        }
        // Check active UID in profiles.yaml (mirrors Rust Config::profiles)
        const rawProfiles = fs.readFileSync(
          path.join(appHome, 'profiles.yaml'),
          'utf8',
        )
        const m = /^current:\s*(\S+)/m.exec(rawProfiles)
        const activeUid = m ? m[1].trim() : ''
        if (activeUid !== msg.uid) {
          if (msg.candidateFile) {
            const candAbs = path.join(overlayDir, msg.candidateFile)
            try {
              if (fs.existsSync(candAbs)) fs.rmSync(candAbs, { force: true })
            } catch {}
          }
          hostRef.handleParentReply({
            type: 'reload-response',
            id: msg.id,
            ok: false,
            code: 'PROFILE_CHANGED',
            error: `Profile changed: target=${msg.uid} active=${activeUid}`,
          })
          return
        }
        const livePath = path.join(overlayDir, `${msg.uid}.json`)
        if (msg.removeOverlay) {
          if (fs.existsSync(livePath)) fs.rmSync(livePath, { force: true })
        } else {
          const candAbs = path.join(overlayDir, msg.candidateFile)
          assert.ok(fs.existsSync(candAbs), 'Candidate overlay must exist before commit')
          fs.renameSync(candAbs, livePath)
        }
        hostRef.handleParentReply({
          type: 'reload-response',
          id: msg.id,
          ok: true,
        })
      }
      void run()
    }
  }
  return { events, send, setHost, setActiveNames }
}

async function testN1OutOfRepoIsolatedBundle() {
  execFileSync(
    process.execPath,
    [path.join(REPO_ROOT, 'scripts', 'prepare-line-engine-bundle.mjs')],
    { cwd: REPO_ROOT, stdio: 'pipe' },
  )
  const stagedDir = path.join(REPO_ROOT, 'src-tauri', 'resources', 'line-engine')
  const isolatedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-n1-isolated-'))
  let child = null
  try {
    // Verify zero node_modules in any ancestor of isolatedRoot
    let cur = isolatedRoot
    while (true) {
      assert.equal(
        fs.existsSync(path.join(cur, 'node_modules')),
        false,
        `Unexpected ancestor node_modules at ${cur}`,
      )
      const parent = path.dirname(cur)
      if (parent === cur) break
      cur = parent
    }

    const bundleCopy = path.join(isolatedRoot, 'resources', 'line-engine')
    fs.cpSync(stagedDir, bundleCopy, { recursive: true })

    const appHome = path.join(isolatedRoot, 'appdata')
    const engineDir = path.join(appHome, 'line-engine')
    writeSyntheticAppHome(appHome, {
      current: 'u1',
      profiles: [
        {
          uid: 'u1',
          name: 'Synth',
          file: 'u1.yaml',
          yaml: `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Alpha\n    type: select\n    proxies:\n      - HK-01\nrules:\n  - MATCH,Alpha\n`,
        },
      ],
    })
    const fav = writeSyntheticCandidate(engineDir, {
      label: 'Tokyo',
      server: '192.0.2.10',
      port: 1194,
    })

    const hostScriptPath = path.join(bundleCopy, 'native-engine-host.cjs')
    // On Windows, Tauri's resource_dir() returns a `\\?\` verbatim path.
    // Exercise that exact verbatim prefix so ERR_INVALID_FILE_URL_PATH can never regress.
    const spawnHostArg =
      process.platform === 'win32'
        ? `\\\\?\\${path.resolve(hostScriptPath)}`
        : hostScriptPath
    child = spawn(
      process.execPath,
      [spawnHostArg],
      {
        cwd: isolatedRoot,
        env: {
          PATH: process.env.PATH,
          SystemRoot: process.env.SystemRoot,
          TEMP: process.env.TEMP,
          TMP: process.env.TMP,
          VFC_APP_HOME: appHome,
          VFC_ENGINE_DIR: engineDir,
          VFC_MIHOMO_BIN: 'mihomo',
        },
        stdio: ['pipe', 'pipe', 'pipe'],
      },
    )
    let stderr = ''
    child.stderr.on('data', (c) => {
      stderr += c.toString()
    })

    const rl = readline.createInterface({ input: child.stdout })
    const reloadEvents = []
    let ackMsg = null
    const ready = await new Promise((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error(`N1 ready timeout; stderr=${stderr}`)),
        10000,
      )
      rl.on('line', (line) => {
        let msg
        try {
          msg = JSON.parse(line)
        } catch {
          return
        }
        if (msg.type === 'ready') {
          clearTimeout(timer)
          resolve(msg)
        } else if (msg.type === 'live-proxies-request') {
          child.stdin.write(
            JSON.stringify({
              type: 'live-proxies-response',
              id: msg.id,
              ok: true,
              activeNames: ['HK-01'],
            }) + '\n',
          )
        } else if (msg.type === 'reload-request') {
          reloadEvents.push(msg)
          const overlayDir = path.join(engineDir, 'runtime-overlay')
          const livePath = path.join(overlayDir, `${msg.uid}.json`)
          if (msg.removeOverlay) {
            if (fs.existsSync(livePath)) fs.rmSync(livePath, { force: true })
          } else {
            fs.renameSync(path.join(overlayDir, msg.candidateFile), livePath)
          }
          child.stdin.write(
            JSON.stringify({ type: 'reload-response', id: msg.id, ok: true }) + '\n',
          )
        } else if (msg.type === 'shutdown-ack') {
          ackMsg = msg
        }
      })
      child.once('exit', (code) => {
        clearTimeout(timer)
        reject(new Error(`N1 exited before ready code=${code} stderr=${stderr}`))
      })
    })

    const unauth = await fetch(`http://127.0.0.1:${ready.port}/api/line-engine/status`)
    assert.equal(unauth.status, 401)

    const headers = {
      Authorization: `Bearer ${ready.token}`,
      'Content-Type': 'application/json',
    }
    const statusRes = await fetch(`http://127.0.0.1:${ready.port}/api/line-engine/status`, {
      headers,
    })
    assert.equal(statusRes.status, 200)
    const statusJson = await statusRes.json()
    assert.equal(statusJson.counts.favorites, 0)
    assert.equal(statusJson.counts.cachedProfiles, 1)

    // Real business call outside repo: re-sync favorite into overlay via HTTP
    const favRes = await fetch(`http://127.0.0.1:${ready.port}/api/line-engine/favorite`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ key: fav.key, label: 'Tokyo', favorite: true }),
    })
    const favJson = await favRes.json()
    assert.equal(favRes.status, 200, `favorite failed (${favRes.status}): ${JSON.stringify(favJson)}`)
    assert.equal(favJson.ok, true)
    assert.equal(favJson.synced, true)
    assert.equal(reloadEvents.length, 1)
    assert.equal(reloadEvents[0].uid, 'u1')

    const committedOverlay = JSON.parse(
      fs.readFileSync(path.join(engineDir, 'runtime-overlay', 'u1.json'), 'utf8'),
    )
    assert.equal(committedOverlay.targetGroup, 'Alpha')
    assert.deepEqual(
      committedOverlay.proxies.map((p) => p.name),
      ['Tokyo'],
    )

    const exitCode = await new Promise((resolve) => {
      child.once('exit', resolve)
      child.stdin.write(JSON.stringify({ type: 'shutdown', timeoutMs: 3000 }) + '\n')
    })
    assert.equal(exitCode, 0)
    assert.equal(ackMsg?.settled, true)
    console.log('[PASS] N1 out-of-repo isolated bundle startup, auth, real favorite overlay sync, and clean shutdown verified.')
  } finally {
    if (child && child.exitCode === null) {
      try {
        child.kill()
      } catch {}
      await new Promise((r) => {
        child.once('exit', r)
        setTimeout(r, 1000)
      })
    }
    try {
      fs.rmSync(isolatedRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 })
    } catch {}
  }
}

async function testN2RealSharedModulesAndProviders() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-n2-'))
  try {
    const appHome = path.join(tmp, 'appdata')
    const engineDir = path.join(appHome, 'line-engine')
    const overlayDir = path.join(engineDir, 'runtime-overlay')
    const baseYaml = `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Alpha\n    type: select\n    proxies:\n      - HK-01\nrules:\n  - MATCH,Alpha\n`
    const provSubYaml = `proxy-providers:\n  airport:\n    type: file\n    path: providers/airport.yaml\nproxy-groups:\n  - name: Alpha\n    type: select\n    use:\n      - airport\nrules:\n  - MATCH,Alpha\n`
    fs.mkdirSync(path.join(appHome, 'providers'), { recursive: true })
    fs.writeFileSync(
      path.join(appHome, 'providers', 'airport.yaml'),
      `proxies:\n  - name: SG-Prov\n    type: http\n    server: 198.51.100.2\n    port: 443\n`,
      'utf8',
    )
    writeSyntheticAppHome(appHome, {
      current: 'u1',
      profiles: [
        { uid: 'u1', name: 'Main', file: 'u1.yaml', yaml: baseYaml },
        { uid: 'u2', name: 'ProviderOnly', file: 'u2.yaml', yaml: provSubYaml },
      ],
    })
    const fav = writeSyntheticCandidate(engineDir, {
      label: 'Tokyo',
      server: '192.0.2.10',
      port: 1194,
      alsoFavorite: true,
    })

    let patrolSawFronts = []
    let screenSawFronts = []
    const parent = createSimulatedRustParent({ appHome, overlayDir })
    const host = await createNativeEngineHost({
      appHome,
      engineDir,
      mihomoBin: 'mihomo',
      sendParentMessage: parent.send,
      autoSchedule: false,
      bindHttp: false,
      _patrolRunner: async ({ fronts }) => {
        patrolSawFronts = fronts.map((f) => f.name)
      },
      _screenRunner: async ({ fronts }) => {
        screenSawFronts = fronts.map((f) => f.name)
        return { passed: 0, published: 0, passedKeys: [] }
      },
    })
    parent.setHost(host)

    // 1. Without any overlay yet, fronts are found cleanly and patrol/screen start without error.
    assert.deepEqual(
      host.lineEngine.getFrontCandidates().map((f) => f.name),
      ['HK-01'],
    )
    await host.lineEngine.startPatrol()
    await new Promise((r) => setTimeout(r, 30))
    assert.deepEqual(patrolSawFronts, ['HK-01'])

    await host.lineEngine.startScreen({ skipDownload: true })
    await new Promise((r) => setTimeout(r, 30))
    assert.deepEqual(screenSawFronts, ['HK-01'])

    // 2. Provider-only profile u2 expands concrete front A | airport | SG-Prov
    const loadedProv = host.loadParsedBaseWithProviders('u2')
    assert.ok(loadedProv.providerNodes.airport.length === 1)
    assert.ok(
      loadedProv.parsedBase.proxies.some((p) => p.name === 'A | airport | SG-Prov'),
    )
    const alphaGroup = loadedProv.parsedBase['proxy-groups'].find((g) => g.name === 'Alpha')
    assert.ok(alphaGroup.proxies.includes('A | airport | SG-Prov'))

    // 3. Favorite sync writes ONLY exit Tokyo with targetGroup=Alpha (never HK-01, never base YAML edit)
    const addRes = await host.lineEngine.toggleFavorite({
      key: fav.key,
      label: 'Tokyo',
      favorite: true,
    })
    assert.equal(addRes.ok, true)
    assert.equal(addRes.synced, true)
    assert.equal(
      fs.readFileSync(path.join(appHome, 'profiles', 'u1.yaml'), 'utf8'),
      baseYaml,
    )
    const liveOverlay = JSON.parse(
      fs.readFileSync(path.join(overlayDir, 'u1.json'), 'utf8'),
    )
    assert.equal(liveOverlay.targetGroup, 'Alpha')
    assert.deepEqual(
      liveOverlay.proxies.map((p) => p.name),
      ['Tokyo'],
    )

    // 4. Restart host -> manifest, overlay, and getActiveConfig remain consistent
    await host.gracefulShutdown({ timeoutMs: 2000 })
    const parent2 = createSimulatedRustParent({ appHome, overlayDir })
    const host2 = await createNativeEngineHost({
      appHome,
      engineDir,
      mihomoBin: 'mihomo',
      sendParentMessage: parent2.send,
      autoSchedule: false,
      bindHttp: false,
    })
    parent2.setHost(host2)
    assert.equal(host2.profilePublisher.getRefsForProfile('u1').length, 1)
    const activeAfterRestart = host2.getActiveConfig('u1')
    assert.ok(activeAfterRestart.proxies.some((p) => p.name === 'Tokyo'))
    assert.ok(activeAfterRestart.proxies.some((p) => p.name === 'HK-01'))

    // 5. Unfavorite last exit removes overlay file and clears manifest cleanly
    const remRes = await host2.lineEngine.toggleFavorite({
      key: fav.key,
      label: 'Tokyo',
      favorite: false,
    })
    assert.equal(remRes.ok, true)
    assert.equal(remRes.synced, true)
    assert.equal(host2.profilePublisher.getRefsForProfile('u1').length, 0)
    assert.equal(fs.existsSync(path.join(overlayDir, 'u1.json')), false)

    await host2.gracefulShutdown({ timeoutMs: 2000 })
    console.log('[PASS] N2 real shared module parity (fronts, file provider expansion, Alpha targetGroup, restart consistency, unfavorite cleanup) verified.')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
}

async function testN3TransactionalCommitRollbackAndProfileSwitch() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-n3-'))
  try {
    const appHome = path.join(tmp, 'appdata')
    const engineDir = path.join(appHome, 'line-engine')
    const overlayDir = path.join(engineDir, 'runtime-overlay')
    const yamlU = `proxies:\n  - name: FrontU\n    type: http\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxies\n    type: select\n    proxies:\n      - FrontU\nrules:\n  - MATCH,Proxies\n`
    const yamlV = `proxies:\n  - name: FrontV\n    type: http\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxies\n    type: select\n    proxies:\n      - FrontV\nrules:\n  - MATCH,Proxies\n`
    writeSyntheticAppHome(appHome, {
      current: 'U',
      profiles: [
        { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU },
        { uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV },
      ],
    })
    const fav = writeSyntheticCandidate(engineDir, {
      label: 'Osaka',
      server: '192.0.2.20',
      port: 1194,
    })

    // Setup initial valid overlay on U
    let reloadMode = 'OK'
    let switchDuringLiveProxies = false
    const parent = createSimulatedRustParent({
      appHome,
      overlayDir,
      onLiveProxies: async () => {
        if (switchDuringLiveProxies) {
          switchDuringLiveProxies = false
          writeSyntheticAppHome(appHome, {
            current: 'V',
            profiles: [
              { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU },
              { uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV },
            ],
          })
        }
        return { ok: true, activeNames: ['FrontU'] }
      },
      onReload: async () => {
        if (reloadMode === 'REJECT') {
          return { ok: false, error: 'Simulated Mihomo validation rejection' }
        }
        if (reloadMode === 'DROP') return 'DROP'
        return null
      },
    })
    const host = await createNativeEngineHost({
      appHome,
      engineDir,
      mihomoBin: 'mihomo',
      sendParentMessage: parent.send,
      autoSchedule: false,
      bindHttp: false,
      reloadTimeoutMs: 180,
    })
    parent.setHost(host)

    const initAdd = await host.lineEngine.toggleFavorite({
      key: fav.key,
      label: 'Osaka',
      favorite: true,
    })
    assert.equal(initAdd.synced, true)
    const liveUPath = path.join(overlayDir, 'U.json')
    const initialLiveBytes = fs.readFileSync(liveUPath, 'utf8')
    assert.equal(host.profilePublisher.getRefsForProfile('U').length, 1)

    // Case 3a: Unfavorite last non-active favorite, parent rejects reload ->
    // manifest stays 1 AND live U.json is UNTOUCHED!
    reloadMode = 'REJECT'
    const rejRes = await host.lineEngine.toggleFavorite({
      key: fav.key,
      label: 'Osaka',
      favorite: false,
    })
    assert.equal(rejRes.synced, false)
    assert.equal(host.profilePublisher.getRefsForProfile('U').length, 1)
    assert.equal(fs.existsSync(liveUPath), true)
    assert.equal(fs.readFileSync(liveUPath, 'utf8'), initialLiveBytes)

    // Re-add favorite on disk so Case 3b can retire it again
    writeSyntheticCandidate(engineDir, {
      label: 'Osaka',
      server: '192.0.2.20',
      port: 1194,
      alsoFavorite: true,
    })

    // Case 3b: Profile switches U -> V while waiting for live-proxies-request ->
    // host does NOT send reload-request to V, U manifest stays 1, live U.json intact, V untouched.
    reloadMode = 'OK'
    switchDuringLiveProxies = true
    const reloadCountBeforeSwitch = parent.events.filter(
      (e) => e.type === 'reload-request',
    ).length
    const switchRes = await host.lineEngine.toggleFavorite({
      key: fav.key,
      label: 'Osaka',
      favorite: false,
    })
    assert.equal(switchRes.synced, false)
    const reloadEventsAfterSwitch = parent.events
      .filter((e) => e.type === 'reload-request')
      .slice(reloadCountBeforeSwitch)
    assert.equal(
      reloadEventsAfterSwitch.some((e) => e.uid === 'V'),
      false,
      'Must never request reload for switched profile V',
    )
    assert.equal(host.profilePublisher.getRefsForProfile('U').length, 1)
    assert.equal(fs.readFileSync(liveUPath, 'utf8'), initialLiveBytes)
    assert.equal(fs.existsSync(path.join(overlayDir, 'V.json')), false)

    // Case 3c: Switch back to U, simulate lost parent confirmation (timeout) ->
    // live U.json stays intact, candidate cleaned, publisher pauses auto-publish.
    writeSyntheticAppHome(appHome, {
      current: 'U',
      profiles: [
        { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU },
        { uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV },
      ],
    })
    const fav2 = writeSyntheticCandidate(engineDir, {
      label: 'Sapporo',
      server: '192.0.2.21',
      port: 1194,
    })
    reloadMode = 'DROP'
    const dropRes = await host.lineEngine.toggleFavorite({
      key: fav2.key,
      label: 'Sapporo',
      favorite: true,
    })
    assert.equal(dropRes.synced, false)
    assert.equal(fs.readFileSync(liveUPath, 'utf8'), initialLiveBytes)
    const leftovers = fs
      .readdirSync(overlayDir)
      .filter((f) => f.includes('.candidate.'))
    assert.deepEqual(leftovers, [])
    assert.equal(host.profilePublisher.isAutoPublishPaused().paused, true)

    await host.gracefulShutdown({ timeoutMs: 2000 })
    console.log('[PASS] N3 transactional candidate overlay, rejection rollback, U->V switch guard, and timeout uncertainty pause verified.')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
}

async function testN4OrderedBoundedShutdown() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-n4-'))
  try {
    const baseYaml = `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxies\n    type: select\n    proxies:\n      - HK-01\nrules:\n  - MATCH,Proxies\n`

    // 4a: Shutdown while patrol is running -> child/temp cleaned BEFORE shutdown-ack
    {
      const appHome = path.join(tmp, 'patrol-case')
      const engineDir = path.join(appHome, 'line-engine')
      const overlayDir = path.join(engineDir, 'runtime-overlay')
      writeSyntheticAppHome(appHome, {
        current: 'u1',
        profiles: [{ uid: 'u1', name: 'U1', file: 'u1.yaml', yaml: baseYaml }],
      })
      writeSyntheticCandidate(engineDir, {
        label: 'Tokyo',
        server: '192.0.2.10',
        port: 1194,
        alsoFavorite: true,
      })
      let childCleaned = false
      let patrolStartedResolve
      const patrolStarted = new Promise((r) => {
        patrolStartedResolve = r
      })
      const parent = createSimulatedRustParent({ appHome, overlayDir })
      const host = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent.send,
        autoSchedule: false,
        bindHttp: true,
        _patrolRunner: async ({ signal }) => {
          patrolStartedResolve()
          try {
            await new Promise((_, reject) => {
              signal.addEventListener('abort', () => reject(signal.reason), {
                once: true,
              })
            })
          } finally {
            await new Promise((r) => setTimeout(r, 80))
            childCleaned = true
          }
        },
      })
      parent.setHost(host)
      await host.lineEngine.startPatrol()
      await patrolStarted
      const shutdownPromise = host.gracefulShutdown({ timeoutMs: 3000 })
      // New HTTP requests rejected immediately with 503 during shutdown
      const duringShutdown = await fetch(
        `http://127.0.0.1:${host.port}/api/line-engine/status`,
        { headers: { Authorization: `Bearer ${host.token}` } },
      )
      assert.equal(duringShutdown.status, 503)
      const summary = await shutdownPromise
      assert.equal(childCleaned, true, 'Patrol async finally must complete before shutdown resolves')
      assert.equal(summary.settled, true)
      assert.equal(summary.patrolRunning, false)
    }

    // 4b: Shutdown during pre-commit screen -> bench cleanup finishes BEFORE shutdown-ack
    {
      const appHome = path.join(tmp, 'screen-case')
      const engineDir = path.join(appHome, 'line-engine')
      const overlayDir = path.join(engineDir, 'runtime-overlay')
      writeSyntheticAppHome(appHome, {
        current: 'u1',
        profiles: [{ uid: 'u1', name: 'U1', file: 'u1.yaml', yaml: baseYaml }],
      })
      let benchCleaned = false
      let screenStartedResolve
      const screenStarted = new Promise((r) => {
        screenStartedResolve = r
      })
      const parent = createSimulatedRustParent({ appHome, overlayDir })
      const host = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent.send,
        autoSchedule: false,
        bindHttp: false,
        _screenRunner: async ({ signal }) => {
          screenStartedResolve()
          try {
            await new Promise((_, reject) => {
              signal.addEventListener('abort', () => reject(signal.reason), {
                once: true,
              })
            })
          } finally {
            await new Promise((r) => setTimeout(r, 80))
            benchCleaned = true
          }
        },
      })
      parent.setHost(host)
      await host.lineEngine.startScreen({ skipDownload: true })
      await screenStarted
      const summary = await host.gracefulShutdown({ timeoutMs: 3000 })
      assert.equal(benchCleaned, true, 'Screen async finally must complete before shutdown resolves')
      assert.equal(summary.settled, true)
      assert.equal(summary.screenRunning, false)
    }

    // 4c: Shutdown AFTER screen crossed commit boundary (during reload-request) ->
    // parent IPC stays open, commit finishes cleanly, live overlay & manifest both committed!
    {
      const appHome = path.join(tmp, 'commit-case')
      const engineDir = path.join(appHome, 'line-engine')
      const overlayDir = path.join(engineDir, 'runtime-overlay')
      writeSyntheticAppHome(appHome, {
        current: 'u1',
        profiles: [{ uid: 'u1', name: 'U1', file: 'u1.yaml', yaml: baseYaml }],
      })
      let releaseReload
      let reloadEnteredResolve
      const reloadEntered = new Promise((r) => {
        reloadEnteredResolve = r
      })
      const parent = createSimulatedRustParent({
        appHome,
        overlayDir,
        onReload: async () => {
          reloadEnteredResolve()
          await new Promise((r) => {
            releaseReload = r
          })
          return null // proceed to commit
        },
      })
      const yoko = writeSyntheticCandidate(engineDir, {
        label: 'Yokohama',
        server: '192.0.2.88',
        port: 1194,
      })
      const host = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent.send,
        autoSchedule: false,
        bindHttp: false,
        _screenProbe: async () => {
          const fullPath = path.join(engineDir, 'profiles', yoko.ovpnFile)
          const byProfileId = new Map([
            [
              yoko.profileId,
              {
                node: yoko.node,
                fullPath,
              },
            ],
          ])
          return {
            total: 1,
            byProfileId,
            rows: [
              {
                Profile: yoko.profileId,
                Status: 'Passed',
                ExitIP: '198.51.100.88',
                FraudScore: 1,
                Residential: true,
                Mbps: 42.5,
                DelayMs: 90,
                Country: 'JP',
                Region: 'Kanagawa',
                City: 'Yokohama',
                CheckedAt: new Date().toISOString(),
              },
            ],
            bench: { dispose: async () => {} },
            entry: { dispose: async () => {} },
          }
        },
      })
      parent.setHost(host)
      host.lineEngine.updateConditions({ favoriteMode: 'auto', publishMode: 'combined' })
      await host.lineEngine.startScreen({ skipDownload: true })
      await Promise.race([
        reloadEntered,
        new Promise((_, reject) =>
          setTimeout(() => reject(new Error('N4c timed out waiting for committing reload')), 4000),
        ),
      ])

      // Trigger shutdown while already inside committing reload!
      const shutdownPromise = host.gracefulShutdown({ timeoutMs: 4000 })
      await new Promise((r) => setTimeout(r, 40))
      releaseReload()
      const summary = await shutdownPromise

      assert.equal(summary.settled, true)
      assert.equal(summary.screenRunning, false)
      assert.equal(host.profilePublisher.getRefsForProfile('u1').length, 1)
      assert.equal(fs.existsSync(path.join(overlayDir, 'u1.json')), true)
    }

    console.log('[PASS] N4 ordered bounded shutdown across patrol, pre-commit screen, and committing reload verified.')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
}

async function testIP1MixedFallbackClassification() {
  // 1. Primary ip-api rate limit (HTTP 429) + Fallback IPPure timeout ->
  // must preserve hadLookupServiceError = true (NOT false offline!)
  let caught1 = null
  try {
    await readPublicIpWithDeps(1080, undefined, {
      httpGetFn: async () => {
        throw new Error('ip-api.com HTTP 429')
      },
      httpsDownloadFn: async () => {
        throw new Error('my.ippure.com timed out')
      },
    })
  } catch (err) {
    caught1 = err
  }
  assert.ok(caught1, 'Expected error when both ip-api and IPPure fail')
  const toPatrolProbeOutcome = (err) =>
    !isIpLookupServiceError(err) ? { missed: true } : { unknown: true }
  assert.equal(isIpLookupServiceError(caught1), true)
  const obs1 = combinePatrolObservation(
    { name: 'Tokyo' },
    toPatrolProbeOutcome(caught1),
    toPatrolProbeOutcome(caught1),
  )
  assert.equal(obs1.state, 'unknown')

  // 2. Primary ip-api rate limit + Fallback IPPure valid IP -> returns IP cleanly
  const ip2 = await readPublicIpWithDeps(1080, undefined, {
    httpGetFn: async () => {
      throw new Error('ip-api.com HTTP 429')
    },
    httpsDownloadFn: async () => JSON.stringify({ ip: '198.51.100.77' }),
  })
  assert.equal(ip2, '198.51.100.77')

  // 3. Primary invalid reply + Fallback ECONNRESET -> still lookup-service error
  let caught3 = null
  try {
    await readPublicIpWithDeps(1080, undefined, {
      httpGetFn: async () => JSON.stringify({ status: 'fail', message: 'quota' }),
      httpsDownloadFn: async () => {
        throw new Error('read ECONNRESET')
      },
    })
  } catch (err) {
    caught3 = err
  }
  assert.ok(caught3)
  assert.equal(isIpLookupServiceError(caught3), true)

  // 4. Both genuine network/tunnel failures (no lookup-service error) -> failed/offline preserved!
  let caught4 = null
  try {
    await readPublicIpWithDeps(1080, undefined, {
      httpGetFn: async () => {
        throw new Error('socket hang up')
      },
      httpsDownloadFn: async () => {
        throw new Error('my.ippure.com timed out')
      },
    })
  } catch (err) {
    caught4 = err
  }
  assert.ok(caught4)
  assert.equal(isIpLookupServiceError(caught4), false)
  const obs4 = combinePatrolObservation(
    { name: 'Tokyo' },
    toPatrolProbeOutcome(caught4),
    toPatrolProbeOutcome(caught4),
  )
  assert.equal(obs4.state, 'failed')

  console.log('[PASS] IP1 mixed lookup-service + network fallback classification matrix verified.')
}

async function main() {
  await testN1OutOfRepoIsolatedBundle()
  await testN2RealSharedModulesAndProviders()
  await testN3TransactionalCommitRollbackAndProfileSwitch()
  await testN4OrderedBoundedShutdown()
  await testIP1MixedFallbackClassification()
  console.log('[ALL PASS] Native host N1-N4 and IP1 regression suite completed cleanly.')
}

main().catch((err) => {
  console.error('[FAIL]', err)
  process.exit(1)
})
