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
 * Simulated Rust parent applying the exact N3 single-commit-point contract:
 * - Reads `profiles.yaml` and verifies active UID (`PROFILE_CHANGED`) AND
 *   base YAML SHA-256 (`BASE_PROFILE_CHANGED`) AND `expectedPrevRevision`
 *   (`REVISION_CONFLICT`).
 * - Atomically renames `candidateFile` -> `${uid}.json` for BOTH normal
 *   overlays AND `removed: true` tombstones.
 * - `onReload` may return:
 *   - `'DROP'` (timeout before commit)
 *   - `'COMMIT_THEN_DROP'` (commit live file first, then drop reply!)
 *   - `{ ok: false, ... }` (explicit synchronous rejection)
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
  const readActiveProfileInfo = () => {
    const rawProfiles = fs.readFileSync(
      path.join(appHome, 'profiles.yaml'),
      'utf8',
    )
    const curMatch = /^current:\s*(\S+)/m.exec(rawProfiles)
    const activeUid = curMatch ? curMatch[1].trim() : ''
    const fileRe = new RegExp(
      `-\\s+uid:\\s*${activeUid.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&')}[\\s\\S]*?\\n\\s+file:\\s*(\\S+)`,
    )
    const fileMatch = activeUid ? fileRe.exec(rawProfiles) : null
    const fileName = fileMatch ? fileMatch[1].trim() : ''
    const baseYaml = fileName
      ? fs.readFileSync(path.join(appHome, 'profiles', fileName), 'utf8')
      : ''
    return { activeUid, baseFp: sha256(baseYaml) }
  }
  const cleanupCandidate = (msg) => {
    if (!msg.candidateFile) return
    const candAbs = path.join(overlayDir, msg.candidateFile)
    try {
      if (fs.existsSync(candAbs)) fs.rmSync(candAbs, { force: true })
    } catch {}
  }
  const commitCandidate = (msg) => {
    const livePath = path.join(overlayDir, `${msg.uid}.json`)
    if (msg.candidateFile) {
      const candAbs = path.join(overlayDir, msg.candidateFile)
      assert.ok(
        fs.existsSync(candAbs),
        'Candidate overlay must exist before commit',
      )
      fs.renameSync(candAbs, livePath)
    } else if (msg.removeOverlay) {
      if (fs.existsSync(livePath)) fs.rmSync(livePath, { force: true })
    }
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
        let decision = null
        if (typeof onReload === 'function') {
          decision = await onReload(msg)
          if (decision === 'DROP') return // simulate IPC timeout before commit
          if (decision && typeof decision === 'object' && decision.ok === false) {
            cleanupCandidate(msg)
            hostRef.handleParentReply({
              type: 'reload-response',
              id: msg.id,
              ...decision,
            })
            return
          }
        }
        const { activeUid, baseFp } = readActiveProfileInfo()
        if (activeUid !== msg.uid) {
          cleanupCandidate(msg)
          hostRef.handleParentReply({
            type: 'reload-response',
            id: msg.id,
            ok: false,
            code: 'PROFILE_CHANGED',
            error: `Profile changed: target=${msg.uid} active=${activeUid}`,
          })
          return
        }
        if (msg.baseFingerprint && baseFp !== msg.baseFingerprint) {
          cleanupCandidate(msg)
          hostRef.handleParentReply({
            type: 'reload-response',
            id: msg.id,
            ok: false,
            code: 'BASE_PROFILE_CHANGED',
            error: `Base profile mutated for ${msg.uid}`,
          })
          return
        }
        const livePath = path.join(overlayDir, `${msg.uid}.json`)
        if (
          typeof msg.expectedPrevRevision === 'number' &&
          fs.existsSync(livePath)
        ) {
          const prevLive = JSON.parse(fs.readFileSync(livePath, 'utf8'))
          if (Number(prevLive.revision) !== msg.expectedPrevRevision) {
            cleanupCandidate(msg)
            hostRef.handleParentReply({
              type: 'reload-response',
              id: msg.id,
              ok: false,
              code: 'REVISION_CONFLICT',
              error: `Expected prev rev ${msg.expectedPrevRevision}, got ${prevLive.revision}`,
            })
            return
          }
        }
        commitCandidate(msg)
        if (decision === 'COMMIT_THEN_DROP') {
          return // Rust committed live file, reply lost before reaching Node!
        }
        hostRef.handleParentReply({
          type: 'reload-response',
          id: msg.id,
          ok: true,
          committedOpId: msg.opId,
          committedRevision: msg.revision,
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

    // 5. Unfavorite last exit commits removed=true tombstone and clears manifest cleanly
    const remRes = await host2.lineEngine.toggleFavorite({
      key: fav.key,
      label: 'Tokyo',
      favorite: false,
    })
    assert.equal(remRes.ok, true)
    assert.equal(remRes.synced, true)
    assert.equal(host2.profilePublisher.getRefsForProfile('u1').length, 0)
    const tombstone = JSON.parse(
      fs.readFileSync(path.join(overlayDir, 'u1.json'), 'utf8'),
    )
    assert.equal(tombstone.removed, true)
    assert.equal(tombstone.revision, 2)
    assert.deepEqual(tombstone.proxies, [])
    assert.equal(
      host2.getActiveConfig('u1').proxies.some((p) => p.name === 'Tokyo'),
      false,
    )

    await host2.gracefulShutdown({ timeoutMs: 2000 })
    console.log('[PASS] N2a real shared module parity (fronts, file provider expansion, Alpha targetGroup, restart consistency, unfavorite tombstone) verified.')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
}

async function testN2FourSubscriptionShapesDeltaMatrix() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-n2-shapes-'))
  try {
    const appHome = path.join(tmp, 'appdata')
    const engineDir = path.join(appHome, 'line-engine')
    const overlayDir = path.join(engineDir, 'runtime-overlay')
    const shapes = [
      {
        uid: 's_alpha',
        name: 'AlphaSelect',
        file: 's_alpha.yaml',
        yaml: `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Alpha\n    type: select\n    proxies:\n      - HK-01\nrules:\n  - MATCH,Alpha\n`,
        expectTarget: 'Alpha',
        expectCreatedNames: [],
        expectAppends: [{ name: 'Alpha', add: ['Tokyo'] }],
        expectCatchAll: null,
      },
      {
        uid: 's_direct',
        name: 'NoGroupDirect',
        file: 's_direct.yaml',
        yaml: `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\nrules:\n  - MATCH,DIRECT\n`,
        expectTarget: 'Proxies',
        expectCreatedNames: ['Proxies'],
        expectFirstMember: 'DIRECT',
        expectAppends: [],
        expectCatchAll: 'MATCH,Proxies',
      },
      {
        uid: 's_auto',
        name: 'AutoUrlTestOnly',
        file: 's_auto.yaml',
        yaml: `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Auto\n    type: url-test\n    url: http://www.gstatic.com/generate_204\n    interval: 300\n    proxies:\n      - HK-01\nrules:\n  - MATCH,Auto\n`,
        expectTarget: 'Proxies',
        expectCreatedNames: ['Proxies'],
        expectFirstMember: 'Auto',
        expectAppends: [],
        expectCatchAll: 'MATCH,Proxies',
      },
      {
        uid: 's_japan',
        name: 'UnrelatedJapanDirect',
        file: 's_japan.yaml',
        yaml: `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Japan\n    type: select\n    proxies:\n      - HK-01\nrules:\n  - MATCH,DIRECT\n`,
        expectTarget: 'Proxies',
        expectCreatedNames: ['Proxies'],
        expectFirstMember: 'DIRECT',
        expectAppends: [],
        expectCatchAll: 'MATCH,Proxies',
      },
    ]

    writeSyntheticAppHome(appHome, {
      current: 's_alpha',
      profiles: shapes,
    })
    const fav = writeSyntheticCandidate(engineDir, {
      label: 'Tokyo',
      server: '192.0.2.10',
      port: 1194,
    })

    const parent = createSimulatedRustParent({ appHome, overlayDir })
    const host = await createNativeEngineHost({
      appHome,
      engineDir,
      mihomoBin: 'mihomo',
      sendParentMessage: parent.send,
      autoSchedule: false,
      bindHttp: false,
    })
    parent.setHost(host)

    for (const shape of shapes) {
      writeSyntheticAppHome(appHome, {
        current: shape.uid,
        profiles: shapes,
      })
      const add = await host.lineEngine.toggleFavorite({
        key: fav.key,
        label: 'Tokyo',
        favorite: true,
      })
      assert.equal(add.ok, true)
      assert.equal(add.synced, true)

      const live = JSON.parse(
        fs.readFileSync(path.join(overlayDir, `${shape.uid}.json`), 'utf8'),
      )
      assert.equal(live.removed, false)
      assert.equal(live.targetGroup, shape.expectTarget)
      // Minimal delta guarantee: NEVER copies base proxy HK-01 into overlay JSON!
      assert.deepEqual(
        live.proxies.map((p) => p.name),
        ['Tokyo'],
      )
      assert.deepEqual(
        live.createdGroups.map((g) => g.name),
        shape.expectCreatedNames,
      )
      if (shape.expectFirstMember) {
        assert.equal(live.createdGroups[0].proxies[0], shape.expectFirstMember)
        assert.ok(live.createdGroups[0].proxies.includes('Tokyo'))
      }
      assert.deepEqual(live.groupAppends, shape.expectAppends)
      assert.equal(live.catchAllRule, shape.expectCatchAll)
      // Base YAML untouched on disk
      assert.equal(
        fs.readFileSync(path.join(appHome, 'profiles', shape.file), 'utf8'),
        shape.yaml,
      )
    }

    // Revoking on UnrelatedJapanDirect leaves removed=true tombstone and original MATCH,DIRECT after restart
    const rem = await host.lineEngine.toggleFavorite({
      key: fav.key,
      label: 'Tokyo',
      favorite: false,
    })
    assert.equal(rem.ok, true)
    assert.equal(rem.synced, true)
    const revTombstone = JSON.parse(
      fs.readFileSync(path.join(overlayDir, 's_japan.json'), 'utf8'),
    )
    assert.equal(revTombstone.removed, true)
    assert.deepEqual(revTombstone.createdGroups, [])
    assert.equal(revTombstone.catchAllRule, null)
    await host.gracefulShutdown({ timeoutMs: 2000 })

    const host2 = await createNativeEngineHost({
      appHome,
      engineDir,
      mihomoBin: 'mihomo',
      sendParentMessage: parent.send,
      autoSchedule: false,
      bindHttp: false,
    })
    const cfgAfterRevoke = host2.getActiveConfig('s_japan')
    assert.deepEqual(
      cfgAfterRevoke['proxy-groups'].map((g) => g.name),
      ['Japan'],
    )
    assert.deepEqual(cfgAfterRevoke.rules, ['MATCH,DIRECT'])
    await host2.gracefulShutdown({ timeoutMs: 2000 })

    console.log('[PASS] N2b 4-subscription-shape minimal delta parity (Alpha, NoGroup DIRECT, Auto url-test, Unrelated Japan + revoke) verified.')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
}

async function testN2ContinuousBaselineRefreshAndProviderAliases() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-n2-r25-'))
  try {
    const appHome = path.join(tmp, 'appdata')
    const engineDir = path.join(appHome, 'line-engine')
    const overlayDir = path.join(engineDir, 'runtime-overlay')
    const directYaml = `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\nrules:\n  - MATCH,DIRECT\n`
    const alphaYaml = `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Alpha\n    type: select\n    proxies:\n      - HK-01\nrules:\n  - MATCH,Alpha\n`
    const provDirectYaml = `proxy-providers:\n  pool:\n    type: file\n    path: providers/pool.yaml\nproxy-groups:\n  - name: Alpha\n    type: select\n    use:\n      - pool\nrules:\n  - MATCH,DIRECT\n`
    const provAlphaYaml = `proxy-providers:\n  pool:\n    type: file\n    path: providers/pool.yaml\nproxy-groups:\n  - name: Alpha\n    type: select\n    use:\n      - pool\nrules:\n  - MATCH,Alpha\n`
    fs.mkdirSync(path.join(appHome, 'providers'), { recursive: true })
    fs.writeFileSync(
      path.join(appHome, 'providers', 'pool.yaml'),
      `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\n`,
      'utf8',
    )
    writeSyntheticAppHome(appHome, {
      current: 'U',
      profiles: [
        { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: directYaml },
        { uid: 'P1', name: 'ProvDirect', file: 'p1.yaml', yaml: provDirectYaml },
        { uid: 'P2', name: 'ProvAlpha', file: 'p2.yaml', yaml: provAlphaYaml },
      ],
    })
    const fav = writeSyntheticCandidate(engineDir, {
      label: 'Tokyo',
      server: '192.0.2.10',
      port: 1194,
    })

    // 1. U starts as MATCH,DIRECT -> commit Tokyo creates Proxies + MATCH,Proxies with fp1
    const parent1 = createSimulatedRustParent({ appHome, overlayDir })
    const host1 = await createNativeEngineHost({
      appHome,
      engineDir,
      mihomoBin: 'mihomo',
      sendParentMessage: parent1.send,
      autoSchedule: false,
      bindHttp: false,
    })
    parent1.setHost(host1)
    const add1 = await host1.lineEngine.toggleFavorite({
      key: fav.key,
      label: 'Tokyo',
      favorite: true,
    })
    assert.equal(add1.synced, true)
    const live1 = JSON.parse(fs.readFileSync(path.join(overlayDir, 'U.json'), 'utf8'))
    assert.equal(live1.baseFingerprint, sha256(directYaml))
    assert.equal(live1.expectedBaseCatchAll, 'MATCH,DIRECT')
    assert.equal(live1.catchAllRule, 'MATCH,Proxies')
    assert.deepEqual(live1.createdGroups.map((g) => g.name), ['Proxies'])
    await host1.gracefulShutdown({ timeoutMs: 2000 })

    // 2. Update U.yaml on disk (same UID!) to Alpha + MATCH,Alpha, then rebuild host ->
    //    startup detects baseline_drifted (NOT clean), and reconcileStaleBaseline recomposes!
    fs.writeFileSync(path.join(appHome, 'profiles', 'u.yaml'), alphaYaml, 'utf8')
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
    assert.equal(host2.startupReconciliation.action, 'baseline_drifted')
    assert.equal(host2.startupReconciliation.baselineDrifted, true)

    const recomposeRes = await host2.reconcileStaleBaseline('U')
    assert.equal(recomposeRes.ok, true)
    const live2 = JSON.parse(fs.readFileSync(path.join(overlayDir, 'U.json'), 'utf8'))
    assert.equal(live2.revision, 2)
    assert.equal(live2.baseFingerprint, sha256(alphaYaml))
    assert.equal(live2.expectedBaseCatchAll, 'MATCH,Alpha')
    assert.equal(live2.targetGroup, 'Alpha')
    assert.deepEqual(live2.createdGroups, [])
    assert.deepEqual(live2.groupAppends, [{ name: 'Alpha', add: ['Tokyo'] }])
    assert.equal(live2.catchAllRule, null)

    // 3. Uncomposable base YAML update (no fronts) -> reconcileStaleBaseline reports failure
    //    without overwriting base YAML or producing a stale MATCH override.
    const brokenYaml = `proxies: []\nrules:\n  - MATCH,DIRECT\n`
    fs.writeFileSync(path.join(appHome, 'profiles', 'u.yaml'), brokenYaml, 'utf8')
    const failRecomp = await host2.reconcileStaleBaseline('U')
    assert.equal(failRecomp.ok, false)
    assert.equal(
      fs.readFileSync(path.join(appHome, 'profiles', 'u.yaml'), 'utf8'),
      brokenYaml,
    )

    // 4. File Provider + MATCH,DIRECT (P1) -> created Proxies uses `use: [pool]`,
    //    NEVER emits undefined synthetic `A | pool | HK-01` alias!
    writeSyntheticAppHome(appHome, {
      current: 'P1',
      profiles: [
        { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: alphaYaml },
        { uid: 'P1', name: 'ProvDirect', file: 'p1.yaml', yaml: provDirectYaml },
        { uid: 'P2', name: 'ProvAlpha', file: 'p2.yaml', yaml: provAlphaYaml },
      ],
    })
    const addP1 = await host2.lineEngine.toggleFavorite({
      key: fav.key,
      label: 'Tokyo',
      favorite: true,
    })
    assert.equal(addP1.synced, true)
    const liveP1 = JSON.parse(fs.readFileSync(path.join(overlayDir, 'P1.json'), 'utf8'))
    assert.equal(liveP1.targetGroup, 'Proxies')
    assert.equal(liveP1.catchAllRule, 'MATCH,Proxies')
    assert.equal(liveP1.expectedBaseCatchAll, 'MATCH,DIRECT')
    assert.equal(liveP1.createdGroups.length, 1)
    assert.deepEqual(liveP1.createdGroups[0].proxies, ['DIRECT', 'Tokyo'])
    assert.deepEqual(liveP1.createdGroups[0].use, ['pool'])
    assert.equal(
      liveP1.createdGroups[0].proxies.some((m) => m.startsWith('A | ')),
      false,
      'Must never emit synthetic provider alias into native createdGroups',
    )
    assert.deepEqual(liveP1.groupAppends, [])

    // 5. File Provider + MATCH,Alpha (P2) -> appends ONLY Tokyo to Alpha (no synthetic alias!)
    writeSyntheticAppHome(appHome, {
      current: 'P2',
      profiles: [
        { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: alphaYaml },
        { uid: 'P1', name: 'ProvDirect', file: 'p1.yaml', yaml: provDirectYaml },
        { uid: 'P2', name: 'ProvAlpha', file: 'p2.yaml', yaml: provAlphaYaml },
      ],
    })
    const addP2 = await host2.lineEngine.toggleFavorite({
      key: fav.key,
      label: 'Tokyo',
      favorite: true,
    })
    assert.equal(addP2.synced, true)
    const liveP2 = JSON.parse(fs.readFileSync(path.join(overlayDir, 'P2.json'), 'utf8'))
    assert.equal(liveP2.targetGroup, 'Alpha')
    assert.deepEqual(liveP2.createdGroups, [])
    assert.deepEqual(liveP2.groupAppends, [{ name: 'Alpha', add: ['Tokyo'] }])
    assert.equal(liveP2.catchAllRule, null)

    await host2.gracefulShutdown({ timeoutMs: 2000 })
    console.log('[PASS] N2c same-UID DIRECT->Alpha baseline drift recomposition & File Provider alias-free native delta verified.')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
}

async function testN2Round26ProviderOmittedGroupsAndReactivateDrift() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-n2-r26-'))
  try {
    const appHome = path.join(tmp, 'appdata')
    const engineDir = path.join(appHome, 'line-engine')
    const overlayDir = path.join(engineDir, 'runtime-overlay')
    fs.mkdirSync(path.join(appHome, 'providers'), { recursive: true })
    fs.writeFileSync(
      path.join(appHome, 'providers', 'pool.yaml'),
      `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\n`,
      'utf8',
    )

    const providerShapes = [
      {
        uid: 'f_omit',
        name: 'FileOmitGroups',
        file: 'f_omit.yaml',
        yaml: `proxy-providers:\n  pool:\n    type: file\n    path: providers/pool.yaml\nrules:\n  - MATCH,DIRECT\n`,
        expectProxies: ['DIRECT', 'Tokyo'],
      },
      {
        uid: 'f_empty',
        name: 'FileEmptyGroups',
        file: 'f_empty.yaml',
        yaml: `proxy-providers:\n  pool:\n    type: file\n    path: providers/pool.yaml\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n`,
        expectProxies: ['DIRECT', 'Tokyo'],
      },
      {
        uid: 'i_omit',
        name: 'InlineOmitGroups',
        file: 'i_omit.yaml',
        yaml: `proxy-providers:\n  pool:\n    type: inline\n    payload:\n      - name: HK-01\n        type: http\n        server: 198.51.100.1\n        port: 443\nrules:\n  - MATCH,DIRECT\n`,
        expectProxies: ['DIRECT', 'Tokyo'],
      },
      {
        uid: 'i_empty_plus_static',
        name: 'InlineEmptyPlusStatic',
        file: 'i_empty_plus_static.yaml',
        yaml: `proxies:\n  - name: SG-01\n    type: http\n    server: 198.51.100.2\n    port: 443\nproxy-providers:\n  pool:\n    type: inline\n    payload:\n      - name: HK-01\n        type: http\n        server: 198.51.100.1\n        port: 443\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n`,
        expectProxies: ['DIRECT', 'SG-01', 'Tokyo'],
      },
    ]

    writeSyntheticAppHome(appHome, {
      current: 'f_omit',
      profiles: providerShapes,
    })
    const fav = writeSyntheticCandidate(engineDir, {
      label: 'Tokyo',
      server: '192.0.2.10',
      port: 1194,
    })
    const parent = createSimulatedRustParent({ appHome, overlayDir })
    const host = await createNativeEngineHost({
      appHome,
      engineDir,
      mihomoBin: 'mihomo',
      sendParentMessage: parent.send,
      autoSchedule: false,
      bindHttp: false,
    })
    parent.setHost(host)

    // 1. N2-1: Omitted proxy-groups AND proxy-groups: [] across File & Inline providers
    for (const shape of providerShapes) {
      writeSyntheticAppHome(appHome, {
        current: shape.uid,
        profiles: providerShapes,
      })
      const res = await host.lineEngine.toggleFavorite({
        key: fav.key,
        label: 'Tokyo',
        favorite: true,
      })
      assert.equal(res.synced, true, `Failed syncing ${shape.uid}: ${JSON.stringify(res)}`)
      const live = JSON.parse(fs.readFileSync(path.join(overlayDir, `${shape.uid}.json`), 'utf8'))
      assert.equal(live.createdGroups.length, 1)
      assert.equal(live.createdGroups[0].name, 'Proxies')
      assert.deepEqual(live.createdGroups[0].proxies, shape.expectProxies)
      assert.deepEqual(live.createdGroups[0].use, ['pool'])
      assert.equal(
        live.createdGroups[0].proxies.some((m) => m.startsWith('A | ')),
        false,
        `${shape.uid} must not emit synthetic provider alias`,
      )
      assert.equal(live.catchAllRule, 'MATCH,Proxies')
    }
    await host.gracefulShutdown({ timeoutMs: 2000 })

    // 2. N2-2a: Switch U -> V, update inactive U to Alpha, switch back to U -> recomposes U, 0 reloads for V
    const directYaml = `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\nrules:\n  - MATCH,DIRECT\n`
    const alphaYaml = `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Alpha\n    type: select\n    proxies:\n      - HK-01\nrules:\n  - MATCH,Alpha\n`
    const vYaml = `proxies:\n  - name: FrontV\n    type: http\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxies\n    type: select\n    proxies:\n      - FrontV\nrules:\n  - MATCH,Proxies\n`

    {
      const home2 = path.join(tmp, 'reactivate')
      const eng2 = path.join(home2, 'line-engine')
      const ov2 = path.join(eng2, 'runtime-overlay')
      writeSyntheticAppHome(home2, {
        current: 'U',
        profiles: [
          { uid: 'U', name: 'U', file: 'u.yaml', yaml: directYaml },
          { uid: 'V', name: 'V', file: 'v.yaml', yaml: vYaml },
        ],
      })
      const f2 = writeSyntheticCandidate(eng2, {
        label: 'Tokyo',
        server: '192.0.2.10',
        port: 1194,
      })
      const p2 = createSimulatedRustParent({ appHome: home2, overlayDir: ov2 })
      const h2 = await createNativeEngineHost({
        appHome: home2,
        engineDir: eng2,
        mihomoBin: 'mihomo',
        sendParentMessage: p2.send,
        autoSchedule: false,
        bindHttp: false,
      })
      p2.setHost(h2)
      assert.equal(
        (await h2.lineEngine.toggleFavorite({ key: f2.key, label: 'Tokyo', favorite: true })).synced,
        true,
      )

      // Switch to V, update inactive U.yaml to Alpha, then switch back to U and notify
      writeSyntheticAppHome(home2, {
        current: 'V',
        profiles: [
          { uid: 'U', name: 'U', file: 'u.yaml', yaml: alphaYaml },
          { uid: 'V', name: 'V', file: 'v.yaml', yaml: vYaml },
        ],
      })
      const vReloadsBefore = p2.events.filter((e) => e.type === 'reload-request' && e.uid === 'V').length
      writeSyntheticAppHome(home2, {
        current: 'U',
        profiles: [
          { uid: 'U', name: 'U', file: 'u.yaml', yaml: alphaYaml },
          { uid: 'V', name: 'V', file: 'v.yaml', yaml: vYaml },
        ],
      })
      const recRes = await h2.reconcileStaleBaseline('U')
      assert.equal(recRes.ok, true)
      const liveU = JSON.parse(fs.readFileSync(path.join(ov2, 'U.json'), 'utf8'))
      assert.equal(liveU.revision, 2)
      assert.equal(liveU.targetGroup, 'Alpha')
      assert.equal(liveU.catchAllRule, null)
      assert.deepEqual(liveU.groupAppends, [{ name: 'Alpha', add: ['Tokyo'] }])
      const vReloadsAfter = p2.events.filter((e) => e.type === 'reload-request' && e.uid === 'V').length
      assert.equal(vReloadsAfter, vReloadsBefore, 'V must not receive extra reload')
      await h2.gracefulShutdown({ timeoutMs: 2000 })
    }

    // 3. N2-2b: Startup with pending V AND drifted active U -> baselineDriftedUid === 'U' (NOT 'V'!)
    {
      const home3 = path.join(tmp, 'pending-v-drifted-u')
      const eng3 = path.join(home3, 'line-engine')
      const ov3 = path.join(eng3, 'runtime-overlay')
      writeSyntheticAppHome(home3, {
        current: 'U',
        profiles: [
          { uid: 'U', name: 'U', file: 'u.yaml', yaml: directYaml },
          { uid: 'V', name: 'V', file: 'v.yaml', yaml: vYaml },
        ],
      })
      const f3 = writeSyntheticCandidate(eng3, {
        label: 'Tokyo',
        server: '192.0.2.10',
        port: 1194,
      })
      let dropVOnce = true
      const p3 = createSimulatedRustParent({
        appHome: home3,
        overlayDir: ov3,
        onReload: async (msg) => {
          if (msg.uid === 'V' && dropVOnce) {
            dropVOnce = false
            return 'COMMIT_THEN_DROP'
          }
          return null
        },
      })
      const h3 = await createNativeEngineHost({
        appHome: home3,
        engineDir: eng3,
        mihomoBin: 'mihomo',
        sendParentMessage: p3.send,
        autoSchedule: false,
        bindHttp: false,
        reloadTimeoutMs: 180,
      })
      p3.setHost(h3)
      assert.equal(
        (await h3.lineEngine.toggleFavorite({ key: f3.key, label: 'Tokyo', favorite: true })).synced,
        true,
      )
      // Switch to V and create pending-commits/V.json via COMMIT_THEN_DROP
      writeSyntheticAppHome(home3, {
        current: 'V',
        profiles: [
          { uid: 'U', name: 'U', file: 'u.yaml', yaml: directYaml },
          { uid: 'V', name: 'V', file: 'v.yaml', yaml: vYaml },
        ],
      })
      assert.equal(
        (await h3.lineEngine.toggleFavorite({ key: f3.key, label: 'Tokyo', favorite: true })).synced,
        false,
      )
      await h3.gracefulShutdown({ timeoutMs: 2000 })

      // Now switch active back to U AND update U.yaml to Alpha before restart
      writeSyntheticAppHome(home3, {
        current: 'U',
        profiles: [
          { uid: 'U', name: 'U', file: 'u.yaml', yaml: alphaYaml },
          { uid: 'V', name: 'V', file: 'v.yaml', yaml: vYaml },
        ],
      })
      const p3b = createSimulatedRustParent({ appHome: home3, overlayDir: ov3 })
      const h3b = await createNativeEngineHost({
        appHome: home3,
        engineDir: eng3,
        mihomoBin: 'mihomo',
        sendParentMessage: p3b.send,
        autoSchedule: false,
        bindHttp: false,
      })
      p3b.setHost(h3b)
      assert.equal(h3b.startupReconciliation.action, 'adopted_committed')
      assert.equal(h3b.startupReconciliation.uid, 'V')
      assert.equal(h3b.startupReconciliation.baselineDrifted, true)
      assert.equal(h3b.startupReconciliation.baselineDriftedUid, 'U')

      const uRec = await h3b.reconcileStaleBaseline(h3b.startupReconciliation.baselineDriftedUid)
      assert.equal(uRec.ok, true)
      const liveU3 = JSON.parse(fs.readFileSync(path.join(ov3, 'U.json'), 'utf8'))
      assert.equal(liveU3.targetGroup, 'Alpha')
      assert.equal(liveU3.catchAllRule, null)
      assert.equal(
        p3b.events.some((e) => e.type === 'reload-request' && e.uid === 'V'),
        false,
        'V must not receive extra reload when recomposing drifted U',
      )
      await h3b.gracefulShutdown({ timeoutMs: 2000 })
    }

    // 4. N2-2c: First add Tokyo on U -> COMMIT_THEN_DROP (manifest still empty!), then update U to Alpha
    //    and invoke reconcileStaleBaseline('U') -> MUST adopt v1 first and recompose v2 Alpha!
    {
      const home4 = path.join(tmp, 'first-add-drop-then-update')
      const eng4 = path.join(home4, 'line-engine')
      const ov4 = path.join(eng4, 'runtime-overlay')
      writeSyntheticAppHome(home4, {
        current: 'U',
        profiles: [{ uid: 'U', name: 'U', file: 'u.yaml', yaml: directYaml }],
      })
      const f4 = writeSyntheticCandidate(eng4, {
        label: 'Tokyo',
        server: '192.0.2.10',
        port: 1194,
      })
      let dropFirst = true
      const p4 = createSimulatedRustParent({
        appHome: home4,
        overlayDir: ov4,
        onReload: async () => {
          if (dropFirst) {
            dropFirst = false
            return 'COMMIT_THEN_DROP'
          }
          return null
        },
      })
      const h4 = await createNativeEngineHost({
        appHome: home4,
        engineDir: eng4,
        mihomoBin: 'mihomo',
        sendParentMessage: p4.send,
        autoSchedule: false,
        bindHttp: false,
        reloadTimeoutMs: 180,
      })
      p4.setHost(h4)
      assert.equal(
        (await h4.lineEngine.toggleFavorite({ key: f4.key, label: 'Tokyo', favorite: true })).synced,
        false,
      )
      assert.equal(h4.profilePublisher.getRefsForProfile('U').length, 0)

      // Immediately update U.yaml to Alpha and trigger profile-updated / reconcileStaleBaseline
      fs.writeFileSync(path.join(home4, 'profiles', 'u.yaml'), alphaYaml, 'utf8')
      const rec4 = await h4.reconcileStaleBaseline('U')
      assert.equal(rec4.ok, true)
      assert.equal(rec4.skipped, null)
      assert.deepEqual(
        h4.profilePublisher.getRefsForProfile('U').map((r) => r.name),
        ['Tokyo'],
      )
      const liveU4 = JSON.parse(fs.readFileSync(path.join(ov4, 'U.json'), 'utf8'))
      assert.equal(liveU4.revision, 2)
      assert.equal(liveU4.targetGroup, 'Alpha')
      assert.equal(liveU4.baseFingerprint, sha256(alphaYaml))
      assert.equal(liveU4.catchAllRule, null)
      await h4.gracefulShutdown({ timeoutMs: 2000 })
    }

    console.log('[PASS] N2d (Round 26) omitted proxy-groups File/Inline providers, reactivate drift, pending-V/drifted-U split, and post-drop immediate update verified.')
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

    // Case 3c: Switch back to U, simulate lost parent confirmation BEFORE commit (timeout) ->
    // live U.json stays intact, candidate cleaned, publisher pauses auto-publish & persists journal.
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
    assert.equal(host.profilePublisher.isAutoPublishPaused('U').paused, true)
    assert.equal(fs.existsSync(host.pendingCommitPathFor('U')), true)
    assert.equal(fs.existsSync(host.uncertainStatePathFor('U')), true)
    await host.gracefulShutdown({ timeoutMs: 2000 })

    // Case 3d: Restart after pre-commit timeout -> reconciles to rev=1 (kept_previous) & unpauses
    {
      const parentRec = createSimulatedRustParent({ appHome, overlayDir })
      const hostRec = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parentRec.send,
        autoSchedule: false,
        bindHttp: false,
      })
      parentRec.setHost(hostRec)
      assert.equal(hostRec.startupReconciliation.action, 'kept_previous')
      assert.equal(hostRec.profilePublisher.isAutoPublishPaused('U').paused, false)
      assert.deepEqual(
        hostRec.profilePublisher.getRefsForProfile('U').map((r) => r.name),
        ['Osaka'],
      )
      assert.equal(fs.existsSync(hostRec.pendingCommitPathFor('U')), false)
      assert.equal(fs.existsSync(hostRec.uncertainStatePathFor('U')), false)

      // Case 3e: COMMIT_THEN_DROP (Rust committed Sapporo rev=2, reply lost) ->
      // restart deterministically adopts rev=2 so manifest & live overlay stay identical!
      let postCommitMode = 'COMMIT_THEN_DROP'
      const parent3e = createSimulatedRustParent({
        appHome,
        overlayDir,
        onReload: async () => postCommitMode,
      })
      await hostRec.gracefulShutdown({ timeoutMs: 2000 })
      const host3e = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent3e.send,
        autoSchedule: false,
        bindHttp: false,
        reloadTimeoutMs: 180,
      })
      parent3e.setHost(host3e)
      const lostAdd = await host3e.lineEngine.toggleFavorite({
        key: fav2.key,
        label: 'Sapporo',
        favorite: true,
      })
      assert.equal(lostAdd.synced, false)
      assert.equal(host3e.profilePublisher.isAutoPublishPaused().paused, true)
      assert.equal(
        JSON.parse(fs.readFileSync(liveUPath, 'utf8')).revision,
        2,
      )
      await host3e.gracefulShutdown({ timeoutMs: 2000 })

      const parent3eRec = createSimulatedRustParent({ appHome, overlayDir })
      const host3eRec = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent3eRec.send,
        autoSchedule: false,
        bindHttp: false,
      })
      parent3eRec.setHost(host3eRec)
      assert.equal(host3eRec.startupReconciliation.action, 'adopted_committed')
      assert.equal(host3eRec.startupReconciliation.revision, 2)
      assert.equal(host3eRec.profilePublisher.isAutoPublishPaused().paused, false)
      assert.deepEqual(
        host3eRec.profilePublisher.getRefsForProfile('U').map((r) => r.name),
        ['Osaka', 'Sapporo'],
      )

      // Case 3f: COMMIT_THEN_DROP on DELETE LAST FAVORITE (tombstone) ->
      // remove Osaka normally (rev=3), then remove last Sapporo with COMMIT_THEN_DROP (rev=4),
      // restart -> Sapporo stays deleted (NEVER resurrected)!
      const remOsaka = await host3eRec.lineEngine.toggleFavorite({
        key: fav.key,
        label: 'Osaka',
        favorite: false,
      })
      assert.equal(remOsaka.synced, true)
      assert.equal(
        JSON.parse(fs.readFileSync(liveUPath, 'utf8')).revision,
        3,
      )
      await host3eRec.gracefulShutdown({ timeoutMs: 2000 })

      const parent3f = createSimulatedRustParent({
        appHome,
        overlayDir,
        onReload: async () => 'COMMIT_THEN_DROP',
      })
      const host3f = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent3f.send,
        autoSchedule: false,
        bindHttp: false,
        reloadTimeoutMs: 180,
      })
      parent3f.setHost(host3f)
      const lostDel = await host3f.lineEngine.toggleFavorite({
        key: fav2.key,
        label: 'Sapporo',
        favorite: false,
      })
      assert.equal(lostDel.synced, false)
      const liveAfterDel = JSON.parse(fs.readFileSync(liveUPath, 'utf8'))
      assert.equal(liveAfterDel.removed, true)
      assert.equal(liveAfterDel.revision, 4)
      await host3f.gracefulShutdown({ timeoutMs: 2000 })

      const parent3fRec = createSimulatedRustParent({ appHome, overlayDir })
      const host3fRec = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent3fRec.send,
        autoSchedule: false,
        bindHttp: false,
      })
      parent3fRec.setHost(host3fRec)
      assert.equal(host3fRec.startupReconciliation.action, 'adopted_committed')
      assert.equal(host3fRec.startupReconciliation.revision, 4)
      assert.equal(host3fRec.profilePublisher.getRefsForProfile('U').length, 0)
      assert.equal(
        host3fRec.getActiveConfig('U').proxies.some((p) => p.name === 'Sapporo'),
        false,
        'Deleted last favorite must NEVER resurrect after restart',
      )
      await host3fRec.gracefulShutdown({ timeoutMs: 2000 })
    }

    // Case 3g: Corrupted per-UID pending commit -> autoPublishPaused('U') PERSISTS across restart
    {
      fs.writeFileSync(path.join(engineDir, 'pending-commits', 'U.json'), '{broken', 'utf8')
      const parent3g = createSimulatedRustParent({ appHome, overlayDir })
      const host3g = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent3g.send,
        autoSchedule: false,
        bindHttp: false,
      })
      parent3g.setHost(host3g)
      assert.equal(host3g.startupReconciliation.action, 'paused_corrupt_pending')
      assert.equal(host3g.profilePublisher.isAutoPublishPaused('U').paused, true)
      assert.equal(host3g.profilePublisher.isAutoPublishPaused('V').paused, false)
      await host3g.gracefulShutdown({ timeoutMs: 2000 })
      fs.rmSync(path.join(engineDir, 'pending-commits', 'U.json'), { force: true })
      fs.rmSync(path.join(engineDir, 'uncertain-states', 'U.json'), { force: true })
    }

    // Case 3h: Same-UID base YAML mutation (Proxies -> NewRoute) during live-proxies-request ->
    // rejected with BASE_PROFILE_CHANGED; old manifest & live overlay remain untouched!
    {
      let mutateBaseOnce = true
      const liveBytesBefore = fs.readFileSync(liveUPath, 'utf8')
      const fav3 = writeSyntheticCandidate(engineDir, {
        label: 'Nagoya',
        server: '192.0.2.22',
        port: 1194,
      })
      const parent3h = createSimulatedRustParent({
        appHome,
        overlayDir,
        onLiveProxies: async () => {
          if (mutateBaseOnce) {
            mutateBaseOnce = false
            const mutatedYaml = yamlU.replace(/Proxies/g, 'NewRoute')
            fs.writeFileSync(path.join(appHome, 'profiles', 'u.yaml'), mutatedYaml, 'utf8')
          }
          return { ok: true, activeNames: ['FrontU'] }
        },
      })
      const host3h = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent3h.send,
        autoSchedule: false,
        bindHttp: false,
      })
      parent3h.setHost(host3h)
      const mutRes = await host3h.lineEngine.toggleFavorite({
        key: fav3.key,
        label: 'Nagoya',
        favorite: true,
      })
      assert.equal(mutRes.synced, false)
      assert.match(mutRes.syncError || '', /基础订阅/)
      assert.equal(fs.readFileSync(liveUPath, 'utf8'), liveBytesBefore)
      assert.equal(host3h.profilePublisher.getRefsForProfile('U').length, 0)
      await host3h.gracefulShutdown({ timeoutMs: 2000 })
    }

    console.log('[PASS] N3a single-commit-point reconciliation (reject, U->V switch, pre-commit timeout, post-commit dropped add & tombstone delete, corrupt pause persistence, same-UID base mutation) verified.')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
}

/**
 * N3b (Round 25): Continuous mutations AFTER a lost confirmation BEFORE restart
 * via real loopback HTTP `/api/line-engine/favorite`:
 * 1. Add Tokyo -> COMMIT_THEN_DROP -> stay on U, favorite Kyoto -> adopts v1, commits v2!
 * 2. Add Tokyo -> pre-commit DROP -> stay on U, favorite Kyoto -> preserves pending-commits/U.json,
 *    keeps local Kyoto favorite, restarts cleanly!
 * 3. Add Tokyo -> COMMIT_THEN_DROP -> switch to V, favorite Kyoto (succeeds on V without
 *    clearing U's pending journal!) -> restart -> U adopts v1, next favorite on U succeeds!
 * 4. Delete last Tokyo -> COMMIT_THEN_DROP tombstone v2 -> BOTH stay-on-U favorite Kyoto AND
 *    switch-to-V favorite Kyoto + restart -> Tokyo NEVER resurrects, next favorite succeeds!
 */
async function testN3ContinuousPostTimeoutMutationsAndCrossProfileIsolation() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-n3-r25-'))
  try {
    const yamlU = `proxies:\n  - name: FrontU\n    type: http\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxies\n    type: select\n    proxies:\n      - FrontU\nrules:\n  - MATCH,Proxies\n`
    const yamlV = `proxies:\n  - name: FrontV\n    type: http\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxies\n    type: select\n    proxies:\n      - FrontV\nrules:\n  - MATCH,Proxies\n`
    const postFav = async (host, body) => {
      const res = await fetch(`http://127.0.0.1:${host.port}/api/line-engine/favorite`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${host.token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
      })
      assert.equal(res.status, 200)
      return res.json()
    }

    // Subcase 1: Add Tokyo -> COMMIT_THEN_DROP -> stay on U, favorite Kyoto via HTTP -> adopts v1 & commits v2
    {
      const appHome = path.join(tmp, 'c1-add-stay-u')
      const engineDir = path.join(appHome, 'line-engine')
      const overlayDir = path.join(engineDir, 'runtime-overlay')
      writeSyntheticAppHome(appHome, {
        current: 'U',
        profiles: [
          { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU },
          { uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV },
        ],
      })
      const tokyo = writeSyntheticCandidate(engineDir, {
        label: 'Tokyo',
        server: '192.0.2.10',
        port: 1194,
      })
      const kyoto = writeSyntheticCandidate(engineDir, {
        label: 'Kyoto',
        server: '192.0.2.11',
        port: 1194,
      })
      let dropNext = 'COMMIT_THEN_DROP'
      const parent = createSimulatedRustParent({
        appHome,
        overlayDir,
        onReload: async () => {
          const d = dropNext
          dropNext = null
          return d
        },
      })
      const host = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent.send,
        autoSchedule: false,
        bindHttp: true,
        reloadTimeoutMs: 180,
      })
      parent.setHost(host)

      const r1 = await postFav(host, { key: tokyo.key, label: 'Tokyo', favorite: true })
      assert.equal(r1.synced, false)
      assert.equal(fs.existsSync(host.pendingCommitPathFor('U')), true)

      // Stay on U and favorite Kyoto before restart -> pre-write guard adopts v1 and commits v2 cleanly!
      const r2 = await postFav(host, { key: kyoto.key, label: 'Kyoto', favorite: true })
      assert.equal(r2.synced, true)
      assert.deepEqual(
        host.profilePublisher.getRefsForProfile('U').map((r) => r.name),
        ['Tokyo', 'Kyoto'],
      )
      assert.equal(JSON.parse(fs.readFileSync(path.join(overlayDir, 'U.json'), 'utf8')).revision, 2)
      await host.gracefulShutdown({ timeoutMs: 2000 })

      const parentRec = createSimulatedRustParent({ appHome, overlayDir })
      const hostRec = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parentRec.send,
        autoSchedule: false,
        bindHttp: false,
      })
      parentRec.setHost(hostRec)
      assert.equal(hostRec.startupReconciliation.action, 'clean')
      assert.deepEqual(
        hostRec.profilePublisher.getRefsForProfile('U').map((r) => r.name),
        ['Tokyo', 'Kyoto'],
      )
      await hostRec.gracefulShutdown({ timeoutMs: 2000 })
    }

    // Subcase 2: Add Tokyo -> pre-commit DROP -> stay on U, favorite Kyoto -> does NOT overwrite pending-commits/U.json
    {
      const appHome = path.join(tmp, 'c2-precommit-drop-stay-u')
      const engineDir = path.join(appHome, 'line-engine')
      const overlayDir = path.join(engineDir, 'runtime-overlay')
      writeSyntheticAppHome(appHome, {
        current: 'U',
        profiles: [{ uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU }],
      })
      const tokyo = writeSyntheticCandidate(engineDir, {
        label: 'Tokyo',
        server: '192.0.2.10',
        port: 1194,
      })
      const kyoto = writeSyntheticCandidate(engineDir, {
        label: 'Kyoto',
        server: '192.0.2.11',
        port: 1194,
      })
      let dropNext = 'DROP'
      const parent = createSimulatedRustParent({
        appHome,
        overlayDir,
        onReload: async () => {
          const d = dropNext
          dropNext = null
          return d
        },
      })
      const host = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent.send,
        autoSchedule: false,
        bindHttp: true,
        reloadTimeoutMs: 180,
      })
      parent.setHost(host)

      const r1 = await postFav(host, { key: tokyo.key, label: 'Tokyo', favorite: true })
      assert.equal(r1.synced, false)
      const origPendingRaw = fs.readFileSync(host.pendingCommitPathFor('U'), 'utf8')

      const r2 = await postFav(host, { key: kyoto.key, label: 'Kyoto', favorite: true })
      assert.equal(r2.ok, true)
      assert.equal(r2.synced, false)
      assert.equal(
        fs.existsSync(path.join(engineDir, 'favorites', `${kyoto.key}.json`)),
        true,
        'Local Kyoto favorite must be preserved on disk',
      )
      assert.equal(
        fs.readFileSync(host.pendingCommitPathFor('U'), 'utf8'),
        origPendingRaw,
        'Unresolved pending-commits/U.json must NOT be overwritten or deleted',
      )
      await host.gracefulShutdown({ timeoutMs: 2000 })

      const parentRec = createSimulatedRustParent({ appHome, overlayDir })
      const hostRec = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parentRec.send,
        autoSchedule: false,
        bindHttp: false,
      })
      parentRec.setHost(hostRec)
      assert.equal(hostRec.startupReconciliation.action, 'kept_previous')
      assert.equal(hostRec.profilePublisher.isAutoPublishPaused('U').paused, false)
      const r3 = await hostRec.lineEngine.toggleFavorite({
        key: kyoto.key,
        label: 'Kyoto',
        favorite: true,
      })
      assert.equal(r3.synced, true)
      await hostRec.gracefulShutdown({ timeoutMs: 2000 })
    }

    // Subcase 3: Add Tokyo on U -> COMMIT_THEN_DROP -> switch to V, favorite Kyoto (succeeds on V) ->
    // V MUST NOT delete U's pending journal -> restart -> U adopts v1 and next favorite on U succeeds!
    {
      const appHome = path.join(tmp, 'c3-add-switch-v')
      const engineDir = path.join(appHome, 'line-engine')
      const overlayDir = path.join(engineDir, 'runtime-overlay')
      writeSyntheticAppHome(appHome, {
        current: 'U',
        profiles: [
          { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU },
          { uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV },
        ],
      })
      const tokyo = writeSyntheticCandidate(engineDir, {
        label: 'Tokyo',
        server: '192.0.2.10',
        port: 1194,
      })
      const kyoto = writeSyntheticCandidate(engineDir, {
        label: 'Kyoto',
        server: '192.0.2.11',
        port: 1194,
      })
      let dropU = true
      const parent = createSimulatedRustParent({
        appHome,
        overlayDir,
        onReload: async (msg) => {
          if (msg.uid === 'U' && dropU) {
            dropU = false
            return 'COMMIT_THEN_DROP'
          }
          return null
        },
      })
      const host = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent.send,
        autoSchedule: false,
        bindHttp: true,
        reloadTimeoutMs: 180,
      })
      parent.setHost(host)

      const rU = await postFav(host, { key: tokyo.key, label: 'Tokyo', favorite: true })
      assert.equal(rU.synced, false)
      assert.equal(fs.existsSync(host.pendingCommitPathFor('U')), true)

      // Switch to V and succeed on V
      writeSyntheticAppHome(appHome, {
        current: 'V',
        profiles: [
          { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU },
          { uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV },
        ],
      })
      const rV = await postFav(host, { key: kyoto.key, label: 'Kyoto', favorite: true })
      assert.equal(rV.synced, true)
      assert.equal(
        fs.existsSync(host.pendingCommitPathFor('U')),
        true,
        'V commit must NEVER clear pending-commits/U.json',
      )
      assert.equal(
        fs.existsSync(host.uncertainStatePathFor('U')),
        true,
        'V commit must NEVER clear uncertain-states/U.json',
      )
      await host.gracefulShutdown({ timeoutMs: 2000 })

      // Switch back to U and restart -> U adopts v1 cleanly, next favorite on U commits v2!
      writeSyntheticAppHome(appHome, {
        current: 'U',
        profiles: [
          { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU },
          { uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV },
        ],
      })
      const parentRec = createSimulatedRustParent({ appHome, overlayDir })
      const hostRec = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parentRec.send,
        autoSchedule: false,
        bindHttp: false,
      })
      parentRec.setHost(hostRec)
      assert.equal(hostRec.startupReconciliation.action, 'adopted_committed')
      assert.deepEqual(
        hostRec.profilePublisher.getRefsForProfile('U').map((r) => r.name),
        ['Tokyo'],
      )
      assert.deepEqual(
        hostRec.profilePublisher.getRefsForProfile('V').map((r) => r.name),
        ['Kyoto'],
      )
      const nextOnU = await hostRec.lineEngine.toggleFavorite({
        key: kyoto.key,
        label: 'Kyoto',
        favorite: true,
      })
      assert.equal(nextOnU.synced, true)
      assert.equal(JSON.parse(fs.readFileSync(path.join(overlayDir, 'U.json'), 'utf8')).revision, 2)
      await hostRec.gracefulShutdown({ timeoutMs: 2000 })
    }

    // Subcase 4: Delete last favorite Tokyo -> COMMIT_THEN_DROP tombstone v2 ->
    // Test BOTH (a) stay on U & favorite Kyoto, and (b) switch to V & favorite Kyoto + restart!
    for (const mode of ['stay_u', 'switch_v']) {
      const appHome = path.join(tmp, `c4-del-${mode}`)
      const engineDir = path.join(appHome, 'line-engine')
      const overlayDir = path.join(engineDir, 'runtime-overlay')
      writeSyntheticAppHome(appHome, {
        current: 'U',
        profiles: [
          { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU },
          { uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV },
        ],
      })
      const tokyo = writeSyntheticCandidate(engineDir, {
        label: 'Tokyo',
        server: '192.0.2.10',
        port: 1194,
      })
      const kyoto = writeSyntheticCandidate(engineDir, {
        label: 'Kyoto',
        server: '192.0.2.11',
        port: 1194,
      })
      let dropNextRemove = false
      const parent = createSimulatedRustParent({
        appHome,
        overlayDir,
        onReload: async (msg) => {
          if (msg.uid === 'U' && msg.removeOverlay && dropNextRemove) {
            dropNextRemove = false
            return 'COMMIT_THEN_DROP'
          }
          return null
        },
      })
      const host = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent.send,
        autoSchedule: false,
        bindHttp: true,
        reloadTimeoutMs: 180,
      })
      parent.setHost(host)

      assert.equal(
        (await postFav(host, { key: tokyo.key, label: 'Tokyo', favorite: true })).synced,
        true,
      )
      dropNextRemove = true
      const delLost = await postFav(host, { key: tokyo.key, label: 'Tokyo', favorite: false })
      assert.equal(delLost.synced, false)
      const tomb = JSON.parse(fs.readFileSync(path.join(overlayDir, 'U.json'), 'utf8'))
      assert.equal(tomb.removed, true)
      assert.equal(tomb.revision, 2)

      if (mode === 'stay_u') {
        const afterDel = await postFav(host, { key: kyoto.key, label: 'Kyoto', favorite: true })
        assert.equal(afterDel.synced, true)
        assert.deepEqual(
          host.profilePublisher.getRefsForProfile('U').map((r) => r.name),
          ['Kyoto'],
        )
        assert.equal(
          JSON.parse(fs.readFileSync(path.join(overlayDir, 'U.json'), 'utf8')).revision,
          3,
        )
        await host.gracefulShutdown({ timeoutMs: 2000 })
      } else {
        writeSyntheticAppHome(appHome, {
          current: 'V',
          profiles: [
            { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU },
            { uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV },
          ],
        })
        assert.equal(
          (await postFav(host, { key: kyoto.key, label: 'Kyoto', favorite: true })).synced,
          true,
        )
        assert.equal(fs.existsSync(host.pendingCommitPathFor('U')), true)
        await host.gracefulShutdown({ timeoutMs: 2000 })

        writeSyntheticAppHome(appHome, {
          current: 'U',
          profiles: [
            { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU },
            { uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV },
          ],
        })
        const parentRec = createSimulatedRustParent({ appHome, overlayDir })
        const hostRec = await createNativeEngineHost({
          appHome,
          engineDir,
          mihomoBin: 'mihomo',
          sendParentMessage: parentRec.send,
          autoSchedule: false,
          bindHttp: false,
        })
        parentRec.setHost(hostRec)
        assert.equal(hostRec.startupReconciliation.action, 'adopted_committed')
        assert.equal(hostRec.profilePublisher.getRefsForProfile('U').length, 0)
        assert.equal(
          hostRec.getActiveConfig('U').proxies.some((p) => p.name === 'Tokyo'),
          false,
          'Deleted Tokyo must NEVER resurrect after V commit + restart',
        )
        const nextU = await hostRec.lineEngine.toggleFavorite({
          key: kyoto.key,
          label: 'Kyoto',
          favorite: true,
        })
        assert.equal(nextU.synced, true)
        assert.equal(
          JSON.parse(fs.readFileSync(path.join(overlayDir, 'U.json'), 'utf8')).revision,
          3,
        )
        await hostRec.gracefulShutdown({ timeoutMs: 2000 })
      }
    }

    console.log('[PASS] N3b post-timeout continuous HTTP mutations (stay-on-U add/del, pre-commit drop protection, cross-profile V isolation + restart) verified.')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
}

/**
 * N3c (Round 26): Shared favorite GC protection across profiles when U has an
 * unacknowledged COMMIT_THEN_DROP pending commit and V unfavorites the SAME global favorite.
 * Verifies BOTH normal-ack control and dropped-ack treatment via real loopback HTTP,
 * plus fail-closed GC deferral on corrupt pending log and cleanup after final release.
 */
async function testN3Round26SharedFavoriteGcProtection() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-n3-r26-gc-'))
  try {
    const yamlU = `proxies:\n  - name: FrontU\n    type: http\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxies\n    type: select\n    proxies:\n      - FrontU\nrules:\n  - MATCH,Proxies\n`
    const yamlV = `proxies:\n  - name: FrontV\n    type: http\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxies\n    type: select\n    proxies:\n      - FrontV\nrules:\n  - MATCH,Proxies\n`
    const postFav = async (host, body) => {
      const res = await fetch(`http://127.0.0.1:${host.port}/api/line-engine/favorite`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${host.token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
      })
      assert.equal(res.status, 200)
      return res.json()
    }

    for (const dropAck of [false, true]) {
      const appHome = path.join(tmp, dropAck ? 'dropped-ack' : 'normal-ack')
      const engineDir = path.join(appHome, 'line-engine')
      const overlayDir = path.join(engineDir, 'runtime-overlay')
      writeSyntheticAppHome(appHome, {
        current: 'U',
        profiles: [
          { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU },
          { uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV },
        ],
      })
      const tokyo = writeSyntheticCandidate(engineDir, {
        label: 'Tokyo',
        server: '192.0.2.10',
        port: 1194,
      })
      const kyoto = writeSyntheticCandidate(engineDir, {
        label: 'Kyoto',
        server: '192.0.2.11',
        port: 1194,
      })
      let dropOnce = dropAck
      const parent = createSimulatedRustParent({
        appHome,
        overlayDir,
        onReload: async (msg) => {
          if (msg.uid === 'U' && dropOnce) {
            dropOnce = false
            return 'COMMIT_THEN_DROP'
          }
          return null
        },
      })
      const host = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent.send,
        autoSchedule: false,
        bindHttp: true,
        reloadTimeoutMs: 180,
      })
      parent.setHost(host)

      // 1. Add Tokyo on U
      const rU = await postFav(host, { key: tokyo.key, label: 'Tokyo', favorite: true })
      assert.equal(rU.synced, !dropAck)

      // 2. Switch to V and unfavorite the SAME global Tokyo
      writeSyntheticAppHome(appHome, {
        current: 'V',
        profiles: [
          { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU },
          { uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV },
        ],
      })
      const rV = await postFav(host, { key: tokyo.key, label: 'Tokyo', favorite: false })
      assert.equal(rV.ok, true)
      assert.equal(
        fs.existsSync(path.join(engineDir, 'favorites', `${tokyo.key}.json`)),
        false,
        'Global favorite flag must be removed on user unfavorite',
      )
      const retiredPath = path.join(engineDir, 'retired-favorites', `${tokyo.key}.json`)
      assert.equal(
        fs.existsSync(retiredPath),
        true,
        `retired-favorites backing file must survive V unfavorite (dropAck=${dropAck})`,
      )
      await host.gracefulShutdown({ timeoutMs: 2000 })

      // 3. Switch back to U and restart, reporting Tokyo as active in Mihomo!
      writeSyntheticAppHome(appHome, {
        current: 'U',
        profiles: [
          { uid: 'U', name: 'ProfileU', file: 'u.yaml', yaml: yamlU },
          { uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV },
        ],
      })
      const parentRec = createSimulatedRustParent({ appHome, overlayDir })
      parentRec.setActiveNames(['FrontU', 'Tokyo'])
      const hostRec = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parentRec.send,
        autoSchedule: false,
        bindHttp: true,
      })
      parentRec.setHost(hostRec)
      assert.equal(
        hostRec.startupReconciliation.action,
        dropAck ? 'adopted_committed' : 'clean',
      )
      assert.deepEqual(
        hostRec.profilePublisher.getRefsForProfile('U').map((r) => r.name),
        ['Tokyo'],
      )
      assert.equal(
        hostRec.profilePublisher.getOverlayExitsForProfile('U').some((n) => n.name === 'Tokyo'),
        true,
        'Tokyo backing node must remain resolvable after restart',
      )

      // 4. Adding Kyoto while Tokyo is protected active must succeed (v2 with both Tokyo & Kyoto)
      const rKyoto = await postFav(hostRec, { key: kyoto.key, label: 'Kyoto', favorite: true })
      assert.equal(rKyoto.synced, true)
      assert.deepEqual(
        hostRec.profilePublisher.getRefsForProfile('U').map((r) => r.name),
        ['Tokyo', 'Kyoto'],
      )
      assert.equal(
        JSON.parse(fs.readFileSync(path.join(overlayDir, 'U.json'), 'utf8')).revision,
        2,
      )

      // 5. Once Tokyo is no longer active and retired cleanup runs, retired backing file IS freed!
      parentRec.setActiveNames(['FrontU'])
      const cleaned = await hostRec.profilePublisher.cleanupRetiredUnlocked('U')
      assert.equal(cleaned.cleaned, 1)
      assert.equal(
        fs.existsSync(retiredPath),
        false,
        'retired-favorites file should be GCd once all manifest & pending refs are released',
      )
      await hostRec.gracefulShutdown({ timeoutMs: 2000 })
    }

    // 6. Corrupt pending commit -> GC fails closed (defers deletion instead of deleting retired files)
    {
      const appHome = path.join(tmp, 'corrupt-pending-defer-gc')
      const engineDir = path.join(appHome, 'line-engine')
      const overlayDir = path.join(engineDir, 'runtime-overlay')
      writeSyntheticAppHome(appHome, {
        current: 'V',
        profiles: [{ uid: 'V', name: 'ProfileV', file: 'v.yaml', yaml: yamlV }],
      })
      const tokyo = writeSyntheticCandidate(engineDir, {
        label: 'Tokyo',
        server: '192.0.2.10',
        port: 1194,
      })
      fs.mkdirSync(path.join(engineDir, 'retired-favorites'), { recursive: true })
      const retiredPath = path.join(engineDir, 'retired-favorites', `${tokyo.key}.json`)
      fs.writeFileSync(retiredPath, JSON.stringify(tokyo.node), 'utf8')
      fs.mkdirSync(path.join(engineDir, 'pending-commits'), { recursive: true })
      fs.writeFileSync(path.join(engineDir, 'pending-commits', 'U.json'), '{broken', 'utf8')

      const parent = createSimulatedRustParent({ appHome, overlayDir })
      const host = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent.send,
        autoSchedule: false,
        bindHttp: false,
      })
      parent.setHost(host)
      host.profilePublisher.gcRetiredFavorites()
      assert.equal(
        fs.existsSync(retiredPath),
        true,
        'GC must defer deletion fail-closed when any pending commit is unreadable',
      )
      // N3 memo: valid JSON missing uid/opId (e.g. `{}`) must ALSO defer GC fail-closed!
      fs.writeFileSync(path.join(engineDir, 'pending-commits', 'U.json'), '{}', 'utf8')
      host.profilePublisher.gcRetiredFavorites()
      assert.equal(
        fs.existsSync(retiredPath),
        true,
        'GC must defer deletion fail-closed when pending commit is an empty/invalid JSON object',
      )
      await host.gracefulShutdown({ timeoutMs: 2000 })
    }

    console.log('[PASS] N3c (Round 26) shared-favorite GC protection across pending U / unfavorite V, active restart publish, final release GC, and corrupt/empty-object pending deferral verified.')
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
}

/**
 * Batch D (D1 + D3) native host verification:
 * - `getStatus().overlay` exposes confirmed `(uid, revision, paused)` for shared frontend sync.
 * - After a passed screening round followed by a failed/cancelled round and restart,
 *   `getStatus().screen` keeps `passed: 0, published: 0, lastOutcome: 'failed'`
 *   while preserving `lastPassedRound` and `lastPassedCount` (C2 + D3 alignment).
 */
async function testBatchDEngineStatusOverlayAndScreenRestart() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-batchd-host-'))
  try {
    const appHome = path.join(tmp, 'appdata')
    const engineDir = path.join(appHome, 'line-engine')
    const overlayDir = path.join(engineDir, 'runtime-overlay')
    const baseYaml = `proxies:\n  - name: HK-01\n    type: http\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxies\n    type: select\n    proxies:\n      - HK-01\nrules:\n  - MATCH,Proxies\n`
    writeSyntheticAppHome(appHome, {
      current: 'u1',
      profiles: [{ uid: 'u1', name: 'U1', file: 'u1.yaml', yaml: baseYaml }],
    })
    const yoko = writeSyntheticCandidate(engineDir, {
      label: 'Yokohama',
      server: '192.0.2.88',
      port: 1194,
    })

    let probeMode = 'pass'
    const parent = createSimulatedRustParent({ appHome, overlayDir })
    const host = await createNativeEngineHost({
      appHome,
      engineDir,
      mihomoBin: 'mihomo',
      sendParentMessage: parent.send,
      autoSchedule: false,
      bindHttp: false,
      _screenProbe: async () => {
        if (probeMode === 'fail') {
          throw new Error('Simulated screening bench failure')
        }
        const fullPath = path.join(engineDir, 'profiles', yoko.ovpnFile)
        return {
          total: 1,
          byProfileId: new Map([
            [yoko.profileId, { node: yoko.node, fullPath }],
          ]),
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
          downloadFailed: true,
          downloadError: 'VPN Gate HTTP 503',
          bench: { dispose: async () => {} },
          entry: { dispose: async () => {} },
        }
      },
    })
    parent.setHost(host)

    // 1. Overlay status starts at revision 0
    assert.deepEqual(host.lineEngine.getStatus().overlay, {
      uid: 'u1',
      revision: 0,
      updatedAt: null,
      paused: false,
      pauseReason: '',
    })

    // 2. Round 1 passes (with downloadFailed=true reusing cache) -> revision bumps to 1, lastPassedRound recorded
    host.lineEngine.updateConditions({ favoriteMode: 'auto', publishMode: 'combined' })
    await host.lineEngine.startScreen({ skipDownload: true })
    while (host.lineEngine.getStatus().screen.running) {
      await new Promise((r) => setTimeout(r, 20))
    }
    const st1 = host.lineEngine.getStatus()
    assert.equal(st1.overlay.uid, 'u1')
    assert.equal(st1.overlay.revision, 1)
    assert.equal(st1.screen.passed, 1)
    assert.equal(st1.screen.published, 1)
    assert.equal(st1.screen.downloadFailed, true)
    assert.ok(st1.screen.lastPassedRound)
    assert.equal(st1.screen.lastPassedCount, 1)
    const savedPassedRound = st1.screen.lastPassedRound

    // 3. Round 2 fails -> passed/published drop to 0, lastOutcome='failed', lastPassedRound preserved!
    probeMode = 'fail'
    await host.lineEngine.startScreen({ skipDownload: true })
    while (host.lineEngine.getStatus().screen.running) {
      await new Promise((r) => setTimeout(r, 20))
    }
    const st2 = host.lineEngine.getStatus()
    assert.equal(st2.screen.passed, 0)
    assert.equal(st2.screen.published, 0)
    assert.equal(st2.screen.lastOutcome, 'failed')
    assert.equal(st2.screen.lastPassedRound, savedPassedRound)
    assert.equal(st2.screen.lastPassedCount, 1)
    await host.gracefulShutdown({ timeoutMs: 2000 })

    // 4. Restart fresh host -> counts MUST stay 0/0 with lastOutcome='failed' while lastPassedRound stays intact!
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
    const stRestart = host2.lineEngine.getStatus()
    assert.equal(stRestart.overlay.revision, 1)
    assert.equal(stRestart.screen.passed, 0)
    assert.equal(stRestart.screen.published, 0)
    assert.equal(stRestart.screen.lastOutcome, 'failed')
    assert.equal(stRestart.screen.lastPassedRound, savedPassedRound)
    assert.equal(stRestart.screen.lastPassedCount, 1)
    await host2.gracefulShutdown({ timeoutMs: 2000 })

    console.log('[PASS] Batch D (D1 + D3) overlay revision status, downloadFailed fallback flag, and failed-round restart count preservation verified.')

    // 5. D3 (Round 29) v2 -> v3 upgrade compatibility:
    // Simulate a real v2 (`620a1bb`) archive after 8 passed (R1) -> 0 passed (R2),
    // then upgrade to the new v3 engine and run `no_candidates` -> `failed` -> `cancelled`
    // across restarts: recovered 8-line R1 history MUST stay intact while current round stays 0!
    {
      const upgAppHome = path.join(tmp, 'v2-upgrade-appdata')
      const upgEngineDir = path.join(upgAppHome, 'line-engine')
      const upgOverlayDir = path.join(upgEngineDir, 'runtime-overlay')
      writeSyntheticAppHome(upgAppHome, {
        current: 'u1',
        profiles: [{ uid: 'u1', name: 'U1', file: 'u1.yaml', yaml: baseYaml }],
      })
      const r1 = '2026-12-28_08-00-00_a10001'
      const r2 = '2026-12-28_09-00-00_b20002'
      fs.mkdirSync(path.join(upgEngineDir, 'reports', r1), { recursive: true })
      fs.mkdirSync(path.join(upgEngineDir, 'reports', r2), { recursive: true })
      const csvHeader =
        '"Status","Profile","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt"'
      const labels = {}
      const r1Rows = []
      const r1Ids = []
      for (let i = 1; i <= 8; i++) {
        const id = `OVPN UDP 192.0.2.${i}:1194 AA00000${i}`
        r1Ids.push(id)
        labels[id] = `OVPN UDP | Tokyo${i} AA00000${i}`
        r1Rows.push(
          `"Passed","${id}","198.51.100.${i}","2","True","24.0","110","JP","Tokyo","Ward${i}","2026-12-28T08:00:00Z"`,
        )
      }
      const r2FailRow =
        '"Filtered","OVPN UDP 192.0.2.50:1194 FF000050","198.51.100.50","88","False","2.0","500","JP","Tokyo","Bad","2026-12-28T09:00:00Z"'
      fs.writeFileSync(
        path.join(upgEngineDir, 'stable-labels.json'),
        JSON.stringify(labels),
        'utf8',
      )
      // Write real UTF-8 BOM-prefixed CSVs matching `line-engine.cjs` report writer!
      fs.writeFileSync(
        path.join(upgEngineDir, 'reports', r1, 'results.csv'),
        `\uFEFF${csvHeader}\r\n${r1Rows.join('\r\n')}\r\n`,
        'utf8',
      )
      fs.writeFileSync(
        path.join(upgEngineDir, 'reports', r2, 'results.csv'),
        `\uFEFF${csvHeader}\r\n${r2FailRow}\r\n`,
        'utf8',
      )
      // Legacy v2 last-screen.json produced after 8 -> 0 (NO `lastPassedRound` field!)
      fs.writeFileSync(
        path.join(upgEngineDir, 'last-screen.json'),
        JSON.stringify({
          version: 2,
          taskId: r2,
          reportRound: r2,
          lastAt: Date.parse('2026-12-28T09:00:05Z'),
          status: 'completed',
          total: 1,
          passed: 0,
          pruned: 0,
          published: 0,
          publishSkipped: null,
          passedIds: [],
          passedKeys: [],
        }),
        'utf8',
      )

      let upgMode = 'no_candidates'
      const upgParent = createSimulatedRustParent({
        appHome: upgAppHome,
        overlayDir: upgOverlayDir,
      })
      const upgHost = await createNativeEngineHost({
        appHome: upgAppHome,
        engineDir: upgEngineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: upgParent.send,
        autoSchedule: false,
        bindHttp: false,
        _screenProbe: async ({ signal }) => {
          if (upgMode === 'no_candidates') {
            return { total: 0, rows: [], byProfileId: new Map(), downloadFailed: false }
          }
          if (upgMode === 'fail') {
            throw new Error('Simulated upgraded failure')
          }
          // cancel
          await new Promise((resolve) => setTimeout(resolve, 60))
          signal?.throwIfAborted?.()
          return { total: 0, rows: [], byProfileId: new Map(), downloadFailed: false }
        },
      })
      upgParent.setHost(upgHost)

      // Startup migration immediately recovered R1 (8 lines) while keeping current round 0/0!
      const stInit = upgHost.lineEngine.getStatus()
      assert.equal(stInit.screen.passed, 0)
      assert.equal(stInit.screen.published, 0)
      assert.equal(stInit.screen.lastPassedRound, r1)
      assert.equal(stInit.screen.lastPassedCount, 8)

      // Step A: Upgraded engine runs `no_candidates` -> writes v3 with `lastPassedHistoryState: 'known'` and R1!
      await upgHost.lineEngine.startScreen({ skipDownload: true })
      while (upgHost.lineEngine.getStatus().screen.running) {
        await new Promise((r) => setTimeout(r, 15))
      }
      const savedAfterNoCand = JSON.parse(
        fs.readFileSync(path.join(upgEngineDir, 'last-screen.json'), 'utf8'),
      )
      assert.equal(savedAfterNoCand.version, 3)
      assert.equal(savedAfterNoCand.status, 'no_candidates')
      assert.equal(savedAfterNoCand.passed, 0)
      assert.equal(savedAfterNoCand.lastPassedHistoryState, 'known')
      assert.equal(savedAfterNoCand.lastPassedRound, r1)
      assert.equal(savedAfterNoCand.lastPassedCount, 8)
      assert.equal(savedAfterNoCand.lastPassedIds.length, 8)

      // Step B: Upgraded engine fails -> R1 (8 lines) STILL preserved!
      upgMode = 'fail'
      await upgHost.lineEngine.startScreen({ skipDownload: true })
      while (upgHost.lineEngine.getStatus().screen.running) {
        await new Promise((r) => setTimeout(r, 15))
      }
      const savedAfterFail = JSON.parse(
        fs.readFileSync(path.join(upgEngineDir, 'last-screen.json'), 'utf8'),
      )
      assert.equal(savedAfterFail.status, 'failed')
      assert.equal(savedAfterFail.passed, 0)
      assert.equal(savedAfterFail.lastPassedHistoryState, 'known')
      assert.equal(savedAfterFail.lastPassedRound, r1)
      assert.equal(savedAfterFail.lastPassedCount, 8)
      assert.equal(savedAfterFail.lastPassedIds.length, 8)

      // Step C: Upgraded engine cancelled -> R1 (8 lines) STILL preserved!
      upgMode = 'cancel'
      const pCancel = upgHost.lineEngine.startScreen({ skipDownload: true })
      await new Promise((r) => setTimeout(r, 10))
      await upgHost.lineEngine.stopScreen()
      await pCancel
      while (upgHost.lineEngine.getStatus().screen.running) {
        await new Promise((r) => setTimeout(r, 15))
      }
      const savedAfterCancel = JSON.parse(
        fs.readFileSync(path.join(upgEngineDir, 'last-screen.json'), 'utf8'),
      )
      assert.equal(savedAfterCancel.status, 'cancelled')
      assert.equal(savedAfterCancel.passed, 0)
      assert.equal(savedAfterCancel.lastPassedHistoryState, 'known')
      assert.equal(savedAfterCancel.lastPassedRound, r1)
      assert.equal(savedAfterCancel.lastPassedCount, 8)
      assert.equal(savedAfterCancel.lastPassedIds.length, 8)
      await upgHost.gracefulShutdown({ timeoutMs: 2000 })

      // Restart after cancelled -> still 8/8/8 and 0/0 current round
      const upgParentRestart = createSimulatedRustParent({
        appHome: upgAppHome,
        overlayDir: upgOverlayDir,
      })
      const upgHostRestart = await createNativeEngineHost({
        appHome: upgAppHome,
        engineDir: upgEngineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: upgParentRestart.send,
        autoSchedule: false,
        bindHttp: false,
      })
      upgParentRestart.setHost(upgHostRestart)
      const stAfterRestart = upgHostRestart.lineEngine.getStatus()
      assert.equal(stAfterRestart.screen.passed, 0)
      assert.equal(stAfterRestart.screen.published, 0)
      assert.equal(stAfterRestart.screen.lastPassedRound, r1)
      assert.equal(stAfterRestart.screen.lastPassedCount, 8)
      assert.equal(stAfterRestart.screen.lastPassedKeys.length, 8)
      await upgHostRestart.gracefulShutdown({ timeoutMs: 2000 })

      // Step D (Round 30): Old v3 (`c0a3031` shape: `lastPassedKeys` only, NO `lastPassedIds`)
      // + BOM CSV containing 8 settled rows PLUS 1 stale raw Passed row -> upgrade recovers
      // ONLY the 8 settled IDs across `no_candidates`, `failed`, `cancelled`, and restart!
      const cryptoMod = require('crypto')
      const r1Keys = r1Ids.map((id) =>
        cryptoMod.createHash('sha256').update(labels[id], 'utf8').digest('hex'),
      )
      const staleId = 'OVPN UDP 192.0.2.88:1194 STALE088'
      const staleRow = `"Passed","${staleId}","198.51.100.88","1","True","30.0","90","JP","Osaka","StaleWard","2026-12-28T06:00:00Z"`
      for (const firstRunKind of ['no_candidates', 'fail', 'cancel']) {
        const oldV3Home = path.join(tmp, `old-v3-${firstRunKind}`)
        const oldV3EngineDir = path.join(oldV3Home, 'line-engine')
        const oldV3OverlayDir = path.join(oldV3EngineDir, 'runtime-overlay')
        writeSyntheticAppHome(oldV3Home, {
          current: 'u1',
          profiles: [{ uid: 'u1', name: 'U1', file: 'u1.yaml', yaml: baseYaml }],
        })
        fs.mkdirSync(path.join(oldV3EngineDir, 'reports', r1), { recursive: true })
        fs.mkdirSync(path.join(oldV3EngineDir, 'reports', r2), { recursive: true })
        fs.writeFileSync(
          path.join(oldV3EngineDir, 'stable-labels.json'),
          JSON.stringify({ ...labels, [staleId]: 'OVPN UDP | OsakaStale STALE088' }),
          'utf8',
        )
        fs.writeFileSync(
          path.join(oldV3EngineDir, 'reports', r1, 'results.csv'),
          `\uFEFF${csvHeader}\r\n${r1Rows.join('\r\n')}\r\n${staleRow}\r\n`,
          'utf8',
        )
        fs.writeFileSync(
          path.join(oldV3EngineDir, 'reports', r2, 'results.csv'),
          `\uFEFF${csvHeader}\r\n${r2FailRow}\r\n`,
          'utf8',
        )
        // Old v3 (`c0a3031`) last-screen.json: has `lastPassedKeys` (8), NO `lastPassedIds`!
        fs.writeFileSync(
          path.join(oldV3EngineDir, 'last-screen.json'),
          JSON.stringify({
            version: 3,
            taskId: r2,
            reportRound: r2,
            lastAt: Date.parse('2026-12-28T09:00:05Z'),
            status: 'completed',
            total: 1,
            passed: 0,
            pruned: 0,
            published: 0,
            publishSkipped: null,
            passedIds: [],
            passedKeys: [],
            lastPassedRound: r1,
            lastPassedAt: Date.parse('2026-12-28T08:00:05Z'),
            lastPassedCount: 8,
            lastPassedKeys: r1Keys,
          }),
          'utf8',
        )
        const v3Parent = createSimulatedRustParent({
          appHome: oldV3Home,
          overlayDir: oldV3OverlayDir,
        })
        const v3Host = await createNativeEngineHost({
          appHome: oldV3Home,
          engineDir: oldV3EngineDir,
          mihomoBin: 'mihomo',
          sendParentMessage: v3Parent.send,
          autoSchedule: false,
          bindHttp: false,
          _screenProbe: async ({ signal }) => {
            if (firstRunKind === 'no_candidates') {
              return { total: 0, rows: [], byProfileId: new Map(), downloadFailed: false }
            }
            if (firstRunKind === 'fail') {
              throw new Error('Simulated old-v3 fail')
            }
            await new Promise((resolve) => setTimeout(resolve, 60))
            signal?.throwIfAborted?.()
            return { total: 0, rows: [], byProfileId: new Map(), downloadFailed: false }
          },
        })
        v3Parent.setHost(v3Host)
        if (firstRunKind === 'cancel') {
          const p = v3Host.lineEngine.startScreen({ skipDownload: true })
          await new Promise((r) => setTimeout(r, 10))
          await v3Host.lineEngine.stopScreen()
          await p
        } else {
          await v3Host.lineEngine.startScreen({ skipDownload: true })
        }
        while (v3Host.lineEngine.getStatus().screen.running) {
          await new Promise((r) => setTimeout(r, 15))
        }
        const savedV3 = JSON.parse(
          fs.readFileSync(path.join(oldV3EngineDir, 'last-screen.json'), 'utf8'),
        )
        assert.equal(savedV3.passed, 0)
        assert.equal(savedV3.published, 0)
        assert.equal(savedV3.lastPassedHistoryState, 'known')
        assert.equal(savedV3.lastPassedRound, r1)
        assert.equal(savedV3.lastPassedCount, 8)
        assert.equal(savedV3.lastPassedKeys.length, 8)
        assert.equal(savedV3.lastPassedIds.length, 8)
        assert.equal(
          savedV3.lastPassedIds.includes(staleId),
          false,
          `Old v3 (${firstRunKind}) key intersection must NOT include stale row`,
        )
        await v3Host.gracefulShutdown({ timeoutMs: 2000 })
      }

      // Fresh empty directory control: truly never passed -> `lastPassedHistoryState === 'none'`
      const freshAppHome = path.join(tmp, 'fresh-none-appdata')
      const freshEngineDir = path.join(freshAppHome, 'line-engine')
      const freshOverlayDir = path.join(freshEngineDir, 'runtime-overlay')
      writeSyntheticAppHome(freshAppHome, {
        current: 'u1',
        profiles: [{ uid: 'u1', name: 'U1', file: 'u1.yaml', yaml: baseYaml }],
      })
      const freshParent = createSimulatedRustParent({
        appHome: freshAppHome,
        overlayDir: freshOverlayDir,
      })
      const freshHost = await createNativeEngineHost({
        appHome: freshAppHome,
        engineDir: freshEngineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: freshParent.send,
        autoSchedule: false,
        bindHttp: false,
        _screenProbe: async () => ({
          total: 0,
          rows: [],
          byProfileId: new Map(),
          downloadFailed: false,
        }),
      })
      freshParent.setHost(freshHost)
      await freshHost.lineEngine.startScreen({ skipDownload: true })
      while (freshHost.lineEngine.getStatus().screen.running) {
        await new Promise((r) => setTimeout(r, 15))
      }
      const savedFresh = JSON.parse(
        fs.readFileSync(path.join(freshEngineDir, 'last-screen.json'), 'utf8'),
      )
      assert.equal(savedFresh.lastPassedHistoryState, 'none')
      assert.equal(savedFresh.lastPassedRound, null)
      assert.equal(savedFresh.lastPassedCount, 0)
      await freshHost.gracefulShutdown({ timeoutMs: 2000 })

      console.log('[PASS] Batch D3 (Round 29) v2 (8->0) to v3 upgrade migration (no_candidates/failed/cancelled preserving 8-line R1 history) and fresh-install none state verified.')
    }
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

    // 4d: Real loopback HTTP POST /api/line-engine/favorite with slow reload exceeding
    // shutdown budget -> 503 for new requests, shutdown-ack emitted strictly BEFORE
    // timeoutMs + 400ms (never waiting 8.5s!), and deterministic restart recovery for
    // both uncommitted and late-committed outcomes.
    for (const lateCommit of [false, true]) {
      const appHome = path.join(tmp, `http-slow-${lateCommit ? 'committed' : 'dropped'}`)
      const engineDir = path.join(appHome, 'line-engine')
      const overlayDir = path.join(engineDir, 'runtime-overlay')
      writeSyntheticAppHome(appHome, {
        current: 'u1',
        profiles: [{ uid: 'u1', name: 'U1', file: 'u1.yaml', yaml: baseYaml }],
      })
      const favSlow = writeSyntheticCandidate(engineDir, {
        label: 'Fukuoka',
        server: '192.0.2.91',
        port: 1194,
      })
      let slowReloadEnteredResolve
      const slowReloadEntered = new Promise((r) => {
        slowReloadEnteredResolve = r
      })
      let slowMsgCaptured = null
      const parent = createSimulatedRustParent({
        appHome,
        overlayDir,
        onReload: async (msg) => {
          slowMsgCaptured = msg
          slowReloadEnteredResolve()
          await new Promise((r) => {
            const t = setTimeout(r, 8500)
            if (typeof t.unref === 'function') t.unref()
          })
          return 'DROP'
        },
      })
      const host = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parent.send,
        autoSchedule: false,
        bindHttp: true,
        reloadTimeoutMs: 15000,
      })
      parent.setHost(host)

      const headers = {
        Authorization: `Bearer ${host.token}`,
        'Content-Type': 'application/json',
      }
      // Fire real loopback HTTP mutation that blocks on slow reload-request
      const inFlightHttp = fetch(
        `http://127.0.0.1:${host.port}/api/line-engine/favorite`,
        {
          method: 'POST',
          headers,
          body: JSON.stringify({ key: favSlow.key, label: 'Fukuoka', favorite: true }),
        },
      ).catch(() => null)

      await slowReloadEntered

      // If simulating late Rust commit right before shutdown finishes, commit live overlay first
      if (lateCommit && slowMsgCaptured?.candidateFile) {
        fs.renameSync(
          path.join(overlayDir, slowMsgCaptured.candidateFile),
          path.join(overlayDir, `${slowMsgCaptured.uid}.json`),
        )
      }

      const t0 = Date.now()
      const shutdownPromise = host.gracefulShutdown({ timeoutMs: 1200 })
      const probe503 = await fetch(
        `http://127.0.0.1:${host.port}/api/line-engine/status`,
        { headers: { Authorization: `Bearer ${host.token}` } },
      ).catch(() => ({ status: 503 }))
      assert.equal(probe503.status, 503)

      const summary = await shutdownPromise
      const elapsedMs = Date.now() - t0
      await inFlightHttp

      assert.equal(summary.settled, false)
      assert.equal(summary.timedOut, true)
      assert.ok(
        elapsedMs < 1700,
        `Bounded shutdown exceeded budget: ${elapsedMs}ms (must NOT wait 8500ms)`,
      )
      const ackEvent = parent.events.find((e) => e.type === 'shutdown-ack')
      assert.ok(ackEvent, 'shutdown-ack must be emitted before exit')
      assert.equal(ackEvent.timedOut, true)
      assert.equal(fs.existsSync(host.pendingCommitPathFor('u1')), true)
      assert.equal(fs.existsSync(host.uncertainStatePathFor('u1')), true)

      // Restart fresh host -> deterministic reconciliation matches Rust's live file!
      const parentRec = createSimulatedRustParent({ appHome, overlayDir })
      const hostRec = await createNativeEngineHost({
        appHome,
        engineDir,
        mihomoBin: 'mihomo',
        sendParentMessage: parentRec.send,
        autoSchedule: false,
        bindHttp: false,
      })
      parentRec.setHost(hostRec)
      if (lateCommit) {
        assert.equal(hostRec.startupReconciliation.action, 'adopted_committed')
        assert.deepEqual(
          hostRec.profilePublisher.getRefsForProfile('u1').map((r) => r.name),
          ['Fukuoka'],
        )
      } else {
        assert.equal(hostRec.startupReconciliation.action, 'kept_previous')
        assert.deepEqual(hostRec.profilePublisher.getRefsForProfile('u1'), [])
      }
      assert.equal(hostRec.profilePublisher.isAutoPublishPaused().paused, false)
      await hostRec.gracefulShutdown({ timeoutMs: 1000 })
    }

    console.log('[PASS] N4 ordered bounded shutdown across patrol, pre-commit screen, committing reload, and over-budget real HTTP reload + restart recovery verified.')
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

  // 5. Primary unparseable non-JSON HTML body + Fallback timeout ->
  // classified as INVALID_IP_REPLY lookup-service error (unknown, not false offline)
  let caught5 = null
  try {
    await readPublicIpWithDeps(1080, undefined, {
      httpGetFn: async () => '<html><body>502 Bad Gateway</body></html>',
      httpsDownloadFn: async () => {
        throw new Error('my.ippure.com timed out')
      },
    })
  } catch (err) {
    caught5 = err
  }
  assert.ok(caught5)
  assert.equal(isIpLookupServiceError(caught5), true)
  const obs5 = combinePatrolObservation(
    { name: 'Tokyo' },
    toPatrolProbeOutcome(caught5),
    toPatrolProbeOutcome(caught5),
  )
  assert.equal(obs5.state, 'unknown')

  console.log('[PASS] IP1 mixed lookup-service + network fallback classification matrix (incl. non-JSON body) verified.')
}

async function testBatchE3StatusCountCachingAndToggleOverlay() {
  const { pathToFileURL } = require('node:url')
  const { createLineEngine } = require('./runtime/line-engine.cjs')
  const qualityLib = await import(
    pathToFileURL(path.join(REPO_ROOT, 'src', 'services', 'quality-library.ts')).href
  )
  const composerLib = await import(
    pathToFileURL(path.join(REPO_ROOT, 'src', 'services', 'profile-composer.ts')).href
  )
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-e3-status-cache-'))
  try {
    const engDir = path.join(tmp, 'line-engine')
    fs.mkdirSync(path.join(engDir, 'profiles'), { recursive: true })
    fs.mkdirSync(path.join(engDir, 'favorites'), { recursive: true })
    fs.mkdirSync(path.join(engDir, 'retest-cooldown'), { recursive: true })

    // Seed 1 cached .ovpn candidate, 1 active cooldown, and patrol-history.json
    const cand = writeSyntheticCandidate(engDir, {
      label: 'JP-Cache-Test',
      server: '198.51.100.41',
      port: 1194,
    })
    let fakeNow = 1_770_000_000_000
    const cdHash = sha256(cand.profileId.toUpperCase())
    fs.writeFileSync(
      path.join(engDir, 'retest-cooldown', `${cdHash}.json`),
      JSON.stringify({
        profile: cand.profileId.toUpperCase(),
        until: fakeNow + 60_000,
        label: 'JP-Cache-Test',
      }),
      'utf8',
    )
    fs.writeFileSync(
      path.join(engDir, 'patrol-history.json'),
      JSON.stringify({
        history: [{ at: '2026-12-29T01:00:00Z', key: cand.key, state: 'ok' }],
      }),
      'utf8',
    )

    let overlayRev = 1
    const engine = createLineEngine({
      engineDir: engDir,
      mihomoBin: 'mihomo',
      qualityLib,
      composerLib,
      getActiveConfig: () => ({ proxies: [] }),
      getCurrentUid: () => 'u-cache',
      getPublishStatus: () => ({
        uid: 'u-cache',
        revision: overlayRev,
        updatedAt: fakeNow,
        paused: false,
      }),
      onAddFavoriteAtomic: async ({ refKey, node }) => {
        fs.writeFileSync(
          path.join(engDir, 'favorites', `${refKey}.json`),
          JSON.stringify(node, null, 2),
          'utf8',
        )
        overlayRev += 1
        return { synced: true }
      },
      onRetireFavorite: async ({ refKey }) => {
        fs.rmSync(path.join(engDir, 'favorites', `${refKey}.json`), {
          force: true,
        })
        overlayRev += 1
        return { keptForActiveChain: false }
      },
      autoSchedule: false,
      nowFn: () => fakeNow,
    })

    // 1. First getStatus populates cache (1 parse each)
    const s1 = engine.getStatus()
    assert.equal(s1.counts.favorites, 0)
    assert.equal(s1.counts.cachedProfiles, 1)
    assert.equal(s1.counts.frozenCooldowns, 1)
    assert.equal(s1.patrol.lastAt, '2026-12-29T01:00:00Z')
    const stats1 = engine.getStatusCacheStats()
    assert.deepEqual(stats1, {
      favoritesParses: 1,
      profilesParses: 1,
      cooldownsParses: 1,
      historyParses: 1,
    })

    // 2. Five repeated status polls with unchanged disk state perform ZERO re-parses
    for (let i = 0; i < 5; i++) {
      const sn = engine.getStatus()
      assert.equal(sn.counts.cachedProfiles, 1)
      assert.equal(sn.counts.frozenCooldowns, 1)
    }
    assert.deepEqual(engine.getStatusCacheStats(), stats1)

    // 3. toggleFavorite returns committed overlay AND immediately updates counts
    const addRes = await engine.toggleFavorite({
      key: cand.key,
      label: 'JP-Cache-Test',
      favorite: true,
    })
    assert.equal(addRes.ok, true)
    assert.equal(addRes.overlay?.uid, 'u-cache')
    assert.equal(addRes.overlay?.revision, 2)
    const s2 = engine.getStatus()
    assert.equal(s2.counts.favorites, 1)
    assert.equal(s2.counts.frozenCooldowns, 0) // favorite clears pass cooldown!

    // 4. Removing favorite returns updated overlay (rev 3) and updates count to 0
    const rmRes = await engine.toggleFavorite({
      key: cand.key,
      label: 'JP-Cache-Test',
      favorite: false,
    })
    assert.equal(rmRes.ok, true)
    assert.equal(rmRes.overlay?.uid, 'u-cache')
    assert.equal(rmRes.overlay?.revision, 3)
    assert.equal(engine.getStatus().counts.favorites, 0)

    // 5. External .ovpn addition is detected automatically via stat signature
    writeSyntheticCandidate(engDir, {
      label: 'JP-Cache-Test-2',
      server: '198.51.100.42',
      port: 1194,
    })
    assert.equal(engine.getStatus().counts.cachedProfiles, 2)

    // 6. Cooldown expiration is detected automatically when clock crosses `until`
    const cd2Hash = sha256('OVPN TCP DEADBEEF')
    fs.writeFileSync(
      path.join(engDir, 'retest-cooldown', `${cd2Hash}.json`),
      JSON.stringify({
        profile: 'OVPN TCP DEADBEEF',
        until: fakeNow + 10_000,
        label: 'Expiring',
      }),
      'utf8',
    )
    assert.equal(engine.getStatus().counts.frozenCooldowns, 1)
    const parsesBeforeExpiry = engine.getStatusCacheStats().cooldownsParses
    fakeNow += 5_000
    assert.equal(engine.getStatus().counts.frozenCooldowns, 1)
    assert.equal(
      engine.getStatusCacheStats().cooldownsParses,
      parsesBeforeExpiry,
      'must stay cached before expiry',
    )
    fakeNow += 6_000
    assert.equal(engine.getStatus().counts.frozenCooldowns, 0)
    assert.equal(
      fs.existsSync(path.join(engDir, 'retest-cooldown', `${cd2Hash}.json`)),
      false,
      'expired cooldown file must be pruned on expiry scan',
    )

    engine.dispose()
    console.log(
      '[PASS] Batch E3 status count stat-signature cache + toggleFavorite overlay payload verified.',
    )
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
}

async function testBatchE3DesktopSequentialWsPolling() {
  const vm = require('node:vm')
  const { buildDesktopClientScript } = require('./runtime/desktop-client.cjs')
  const scriptSrc = buildDesktopClientScript('tok-e3', 'X-VFC-Test')

  let nextTimerId = 1
  const scheduledTimers = new Map()
  const beforeUnloadHandlers = []
  let inFlightCount = 0
  let maxConcurrentInFlight = 0
  const pendingFetches = []

  const sandbox = {
    window: {
      addEventListener(evt, fn) {
        if (evt === 'beforeunload') beforeUnloadHandlers.push(fn)
      },
    },
    document: { title: '' },
    EventSource: class {
      close() {}
    },
    setTimeout(fn, ms) {
      const id = nextTimerId++
      scheduledTimers.set(id, { fn, ms })
      return id
    },
    clearTimeout(id) {
      scheduledTimers.delete(id)
    },
    setInterval() {
      throw new Error('ws polling must NOT use overlapping setInterval')
    },
    clearInterval() {},
    fetch(url, opts) {
      assert.equal(url, '/__ipc')
      const body = JSON.parse(opts.body)
      assert.equal(body.cmd, '__live_metrics')
      inFlightCount += 1
      maxConcurrentInFlight = Math.max(maxConcurrentInFlight, inFlightCount)
      return new Promise((resolve) => {
        pendingFetches.push({
          args: body.args,
          reply(result) {
            inFlightCount -= 1
            resolve({
              ok: true,
              async json() {
                return { result }
              },
            })
          },
        })
      })
    },
    Object,
    Array,
    Map,
    Set,
    String,
    Number,
    Boolean,
    JSON,
    Promise,
    Error,
  }
  sandbox.globalThis = sandbox

  vm.runInNewContext(scriptSrc, sandbox)
  const internals = sandbox.window.__TAURI_INTERNALS__

  // 1. Subscribe to ws_logs: first poll starts immediately with cursor=null
  const delivered = []
  const subId = await internals.invoke('plugin:mihomo|ws_logs', {
    onMessage: {
      onmessage(entry) {
        delivered.push(entry)
      },
    },
  })
  assert.equal(pendingFetches.length, 1)
  assert.equal(pendingFetches[0].args.cursor, null)
  // Even while slow (>1200ms), ZERO timer is armed until in-flight poll settles
  assert.equal(scheduledTimers.size, 0)

  // Resolve poll #1 with cursor=3 and entries [2, 3]
  pendingFetches.shift().reply({ cursor: 3, entries: [2, 3] })
  await new Promise((r) => setImmediate(r))
  assert.deepEqual(delivered, [2, 3])
  assert.equal(scheduledTimers.size, 1, 'exactly one next timer armed after settle')

  // Fire timer -> poll #2 MUST carry cursor=3
  const [t1Id, t1] = [...scheduledTimers.entries()][0]
  scheduledTimers.delete(t1Id)
  t1.fn()
  assert.equal(pendingFetches.length, 1)
  assert.equal(pendingFetches[0].args.cursor, 3)
  assert.equal(scheduledTimers.size, 0, 'no overlap while poll #2 is in flight')

  // Resolve poll #2 with cursor=4 and entry [4]
  pendingFetches.shift().reply({ cursor: 4, entries: [4] })
  await new Promise((r) => setImmediate(r))
  assert.deepEqual(delivered, [2, 3, 4])
  assert.equal(maxConcurrentInFlight, 1)

  // 2. Start poll #3, then disconnect WHILE poll #3 is in flight -> late reply dropped & 0 timers!
  const [t2Id, t2] = [...scheduledTimers.entries()][0]
  scheduledTimers.delete(t2Id)
  t2.fn()
  assert.equal(pendingFetches.length, 1)
  await internals.invoke('plugin:mihomo|ws_disconnect', { id: subId })
  pendingFetches.shift().reply({ cursor: 5, entries: [5, 6] })
  await new Promise((r) => setImmediate(r))
  assert.deepEqual(delivered, [2, 3, 4], 'late response after disconnect must be dropped')
  assert.equal(scheduledTimers.size, 0, 'disconnect must leave 0 timers')

  // 3. beforeunload cleans up any active subscription timers cleanly
  await internals.invoke('plugin:mihomo|ws_traffic', {
    onMessage: { onmessage() {} },
  })
  pendingFetches.shift().reply({ up: 10, down: 20 })
  await new Promise((r) => setImmediate(r))
  assert.equal(scheduledTimers.size, 1)
  for (const fn of beforeUnloadHandlers) fn()
  assert.equal(scheduledTimers.size, 0, 'beforeunload must clear all ws timers')

  console.log(
    '[PASS] Batch E3 (Round 33) desktop-client non-overlapping sequential ws polling & disconnect drop verified.',
  )
}

async function testBatchE2ToolHistoryCompiledCssIsolation() {
  const sass = require('sass')
  const scssPath = path.join(
    REPO_ROOT,
    'src',
    'components',
    'layout',
    'client-frame.scss',
  )
  const compiled = sass.compile(scssPath).css
  const match =
    /\.client-frame\s+\.client-toolbox\s+\.tool-history\s*\{[^}]*\}/.exec(
      compiled,
    )
  assert.ok(match, 'compiled CSS must include .client-frame .client-toolbox .tool-history rule')
  assert.match(match[0], /--card-alpha:\s*var\(--sub-alpha/)
  assert.match(match[0], /--card-blur:\s*var\(--sub-blur/)
  console.log(
    '[PASS] Batch E2 (Round 33) compiled client-frame.scss .tool-history local sub-alpha/sub-blur isolation verified.',
  )
}

async function testBatchF1GeoCacheRateLimitAndStableIdentity() {
  const { pathToFileURL } = require('node:url')
  const {
    createIpGeoCache,
    screenCandidateWithDeps,
    settleScreeningRound,
  } = require('./runtime/line-engine.cjs')
  const qualityLib = await import(
    pathToFileURL(path.join(REPO_ROOT, 'src', 'services', 'quality-library.ts')).href
  )
  const composerLib = await import(
    pathToFileURL(path.join(REPO_ROOT, 'src', 'services', 'profile-composer.ts')).href
  )

  // 1. Bounded LRU eviction (maxEntries=2), TTL expiry, and in-flight coalescing
  let fakeNow = 1_770_000_000_000
  let fetchCalls = 0
  let releaseConcurrent = null
  const responses = new Map([
    ['198.51.100.1', { body: JSON.stringify({ status: 'success', countryCode: 'JP', regionName: '东京都', city: '港区' }), rateLimitRemaining: 40, retryAfterSec: 60 }],
    ['198.51.100.2', { body: JSON.stringify({ status: 'success', countryCode: 'JP', regionName: '神奈川县', city: '横滨市' }), rateLimitRemaining: 39, retryAfterSec: 60 }],
    ['198.51.100.3', { body: JSON.stringify({ status: 'success', countryCode: 'JP', regionName: '大阪府', city: '大阪市' }), rateLimitRemaining: 38, retryAfterSec: 60 }],
  ])

  const geoCache = createIpGeoCache({
    maxEntries: 2,
    ttlMs: 10_000,
    nowFn: () => fakeNow,
    fetchGeoFn: async (ip) => {
      fetchCalls += 1
      if (releaseConcurrent) {
        const waiter = releaseConcurrent
        releaseConcurrent = null
        await waiter
      }
      return responses.get(ip)
    },
  })

  // Concurrent deduplication: 5 parallel lookups for same IP -> ONLY 1 upstream call
  let unlockCoalesced
  releaseConcurrent = new Promise((r) => (unlockCoalesced = r))
  const parallelPromises = Array.from({ length: 5 }, () =>
    geoCache.lookup('198.51.100.1', 1080),
  )
  unlockCoalesced()
  const parallelResults = await Promise.all(parallelPromises)
  assert.equal(fetchCalls, 1, '5 concurrent lookups for same IP must coalesce into 1 call')
  assert.equal(parallelResults.every((r) => r.geo?.city === '港区'), true)

  // Cache hit promotes IP1; insert IP2; read IP1 (promotes); insert IP3 -> evicts IP2, keeps IP1!
  assert.equal((await geoCache.lookup('198.51.100.2', 1080)).source, 'ip-api')
  assert.equal(geoCache.size(), 2)
  assert.equal((await geoCache.lookup('198.51.100.1', 1080)).source, 'cache')
  assert.equal((await geoCache.lookup('198.51.100.3', 1080)).source, 'ip-api')
  assert.equal(geoCache.size(), 2)
  assert.equal((await geoCache.lookup('198.51.100.1', 1080)).source, 'cache', 'IP1 must stay in LRU')
  assert.equal(fetchCalls, 3)

  // TTL expiration: advance past 10s -> re-fetches IP1
  fakeNow += 11_000
  assert.equal((await geoCache.lookup('198.51.100.1', 1080)).source, 'ip-api')
  assert.equal(fetchCalls, 4)

  // 2. HTTP 429, X-Rl=0 (with and without X-Ttl), Retry-After=600, and real-time exit IP scoped backoff
  const { createServiceRateLimiter } = require('./runtime/line-engine.cjs')
  let rlCalls = 0
  let rlMode = '429'
  const sharedLimiter = createServiceRateLimiter({
    defaultRetryAfterSec: 60,
    maxRetryAfterSec: 3600,
    nowFn: () => fakeNow,
  })
  const rlCache = createIpGeoCache({
    maxEntries: 10,
    ttlMs: 60_000,
    nowFn: () => fakeNow,
    rateLimiter: sharedLimiter,
    fetchGeoFn: async () => {
      rlCalls += 1
      if (rlMode === '429') {
        const err = new Error('ip-api.com HTTP 429')
        err.statusCode = 429
        err.retryAfterSec = 25
        throw err
      }
      if (rlMode === 'xrl0_ttl') {
        return {
          body: JSON.stringify({ status: 'success', countryCode: 'JP', regionName: '东京都', city: '新宿区' }),
          rateLimitRemaining: 0,
          retryAfterSec: 25,
        }
      }
      if (rlMode === 'xrl0_no_ttl') {
        return {
          body: JSON.stringify({ status: 'success', countryCode: 'JP', regionName: '东京都', city: '品川区' }),
          rateLimitRemaining: 0,
          retryAfterSec: null,
        }
      }
      if (rlMode === 'retry600') {
        const err = new Error('ip-api.com HTTP 429')
        err.statusCode = 429
        err.retryAfterSec = 600
        throw err
      }
      if (rlMode === 'invalid_json') return { body: '<html>502</html>' }
      if (rlMode === 'missing_fields') return { body: JSON.stringify({ status: 'success' }) }
      return {
        body: JSON.stringify({ status: 'success', countryCode: 'JP', regionName: '东京都', city: '涩谷区' }),
        rateLimitRemaining: 44,
        retryAfterSec: 60,
      }
    },
  })

  // 2a. Geo 429 + X-Ttl=25 -> 1 upstream call across 6 lookups in same scope
  const r429 = await rlCache.lookup('198.51.100.10', 1080, undefined, { scopeKey: 'front:a' })
  assert.equal(r429.rateLimited, true)
  assert.equal(r429.geo, null)
  for (let i = 0; i < 5; i++) {
    const blocked = await rlCache.lookup(`198.51.100.${20 + i}`, 1080, undefined, { scopeKey: 'front:a' })
    assert.equal(blocked.source, 'rate_limited')
  }
  assert.equal(rlCalls, 1, 'geo 429 must make 1 upstream call across 6 lookups')

  // 2b. Geo 200 + X-Rl=0 + X-Ttl=25 -> 1 upstream call across 6 lookups
  fakeNow += 26_000
  rlMode = 'xrl0_ttl'
  const rx0 = await rlCache.lookup('198.51.100.11', 1080, undefined, { scopeKey: 'front:a' })
  assert.equal(rx0.geo?.city, '新宿区')
  for (let i = 0; i < 5; i++) {
    assert.equal(
      (await rlCache.lookup(`198.51.100.${30 + i}`, 1080, undefined, { scopeKey: 'front:a' })).source,
      'rate_limited',
    )
  }
  assert.equal(rlCalls, 2)

  // 2c. Geo 200 + X-Rl=0 WITHOUT retryAfterSec -> conservative 60s default backoff (1 call across 6 lookups!)
  fakeNow += 26_000
  rlMode = 'xrl0_no_ttl'
  const rx0NoTtl = await rlCache.lookup('198.51.100.12', 1080, undefined, { scopeKey: 'front:a' })
  assert.equal(rx0NoTtl.geo?.city, '品川区')
  for (let i = 0; i < 5; i++) {
    assert.equal(
      (await rlCache.lookup(`198.51.100.${40 + i}`, 1080, undefined, { scopeKey: 'front:a' })).source,
      'rate_limited',
    )
  }
  assert.equal(rlCalls, 3, 'X-Rl=0 without X-Ttl must apply conservative default backoff')

  // 2d. Retry-After=600 must wait full 600s (NOT truncated to 300s!)
  fakeNow += 61_000
  rlMode = 'retry600'
  assert.equal((await rlCache.lookup('198.51.100.14', 1080, undefined, { scopeKey: 'front:a' })).source, 'rate_limited')
  fakeNow += 301_000 // > 300s, still < 600s
  assert.equal((await rlCache.lookup('198.51.100.15', 1080, undefined, { scopeKey: 'front:a' })).source, 'rate_limited')
  fakeNow += 298_000 // 599s total
  assert.equal((await rlCache.lookup('198.51.100.16', 1080, undefined, { scopeKey: 'front:a' })).source, 'rate_limited')
  assert.equal(rlCalls, 4)
  fakeNow += 2_000 // 601s total -> resumes!

  // 2e. Invalid JSON / missing fields are NOT cached and recover once upstream recovers
  rlMode = 'invalid_json'
  assert.equal((await rlCache.lookup('198.51.100.13', 1080, undefined, { scopeKey: 'front:a' })).geo, null)
  rlMode = 'missing_fields'
  assert.equal((await rlCache.lookup('198.51.100.13', 1080, undefined, { scopeKey: 'front:a' })).geo, null)
  rlMode = 'ok'
  const recovered = await rlCache.lookup('198.51.100.13', 1080, undefined, { scopeKey: 'front:a' })
  assert.equal(recovered.geo?.city, '涩谷区')

  // 2f. Real-time exit IP query (`readPublicIpWithDeps`) scoped backoff:
  //     6 calls on same scope (`exit:A`) with 429 X-Ttl=25 -> 1 ip-api call, 6 live IPPure calls returning 6 distinct IPs;
  //     independent scope (`exit:B`) is NOT suppressed; fallback failure during backoff stays `unknown` (NOT offline);
  //     after window expires, ip-api resumes cleanly!
  const liveLimiter = createServiceRateLimiter({ nowFn: () => fakeNow })
  let ipApiLiveCallsA = 0
  let ipPureLiveCallsA = 0
  const freshIpsA = []
  for (let i = 1; i <= 6; i++) {
    const res = await readPublicIpWithDeps(1080, undefined, {
      rateLimiter: liveLimiter,
      scopeKey: 'exit:A',
      returnMeta: true,
      httpGetWithMetaFn: async () => {
        ipApiLiveCallsA += 1
        const err = new Error('ip-api.com HTTP 429')
        err.statusCode = 429
        err.retryAfterSec = 25
        throw err
      },
      httpsDownloadFn: async () => {
        ipPureLiveCallsA += 1
        return JSON.stringify({ ip: `203.0.113.${10 + ipPureLiveCallsA}` })
      },
    })
    assert.equal(res.source, 'ippure')
    assert.equal(res.primaryRateLimited, true)
    freshIpsA.push(res.ip)
  }
  assert.equal(ipApiLiveCallsA, 1, 'real-time exit query must call rate-limited ip-api only 1 time in window')
  assert.equal(ipPureLiveCallsA, 6, 'live IPPure fallback must run every time (no stale IP reuse)')
  assert.equal(new Set(freshIpsA).size, 6, 'must observe 6 distinct live IPs')

  // Independent exit:B is NOT suppressed during exit:A's backoff
  let ipApiCallsB = 0
  const resB = await readPublicIpWithDeps(1080, undefined, {
    rateLimiter: liveLimiter,
    scopeKey: 'exit:B',
    returnMeta: true,
    httpGetWithMetaFn: async () => {
      ipApiCallsB += 1
      return { body: JSON.stringify({ status: 'success', query: '198.51.100.99' }), rateLimitRemaining: 40, retryAfterSec: 60 }
    },
    httpsDownloadFn: async () => {
      throw new Error('should not need fallback for independent exit:B')
    },
  })
  assert.equal(ipApiCallsB, 1)
  assert.equal(resB.ip, '198.51.100.99')
  assert.equal(resB.source, 'ip-api')

  // During exit:A backoff, if fallback IPPure ALSO times out -> hadLookupServiceError=true -> patrol state='unknown' (NOT failed!)
  let bothFailedErr = null
  try {
    await readPublicIpWithDeps(1080, undefined, {
      rateLimiter: liveLimiter,
      scopeKey: 'exit:A',
      httpGetWithMetaFn: async () => {
        throw new Error('must be skipped during backoff')
      },
      httpsDownloadFn: async () => {
        throw new Error('my.ippure.com timed out')
      },
    })
  } catch (err) {
    bothFailedErr = err
  }
  assert.ok(bothFailedErr)
  assert.equal(bothFailedErr.primarySkippedRateLimit, true)
  assert.equal(isIpLookupServiceError(bothFailedErr), true)

  // Window expires -> exit:A resumes ip-api cleanly
  fakeNow += 26_000
  let resumedCallsA = 0
  const resumedA = await readPublicIpWithDeps(1080, undefined, {
    rateLimiter: liveLimiter,
    scopeKey: 'exit:A',
    returnMeta: true,
    httpGetWithMetaFn: async () => {
      resumedCallsA += 1
      return { body: JSON.stringify({ status: 'success', query: '198.51.100.88' }), rateLimitRemaining: 44, retryAfterSec: 60 }
    },
    httpsDownloadFn: async () => {
      throw new Error('should not need fallback after backoff expires')
    },
  })
  assert.equal(resumedCallsA, 1)
  assert.equal(resumedA.ip, '198.51.100.88')
  assert.equal(resumedA.source, 'ip-api')

  // 3. Geo failure preserves IPPure geo & passes node without false rejection/pruning
  const cond = qualityLib.createDefaultScreeningConditions()
  const row = await screenCandidateWithDeps({
    bench: { endpoint: { port: 1 }, benchNameOf: (n) => n.name },
    slot: { name: 'S1', port: 1081 },
    node: { name: 'OVPN TCP 198.51.100.55:1194 AABBCCDD', type: 'openvpn', proto: 'tcp', server: '198.51.100.55', port: 1194 },
    frontName: 'HK-01',
    entryPort: 1080,
    cond,
    mihomoApiFn: async (_ep, route) => (route.includes('/delay') ? { delay: 85 } : {}),
    httpsDownloadFn: async ({ host }) => {
      if (host === 'my.ippure.com') {
        return JSON.stringify({
          ip: '198.51.100.55',
          fraudScore: 2,
          isResidential: true,
          countryCode: 'JP',
          region: 'Tokyo',
          city: 'Minato',
        })
      }
      return JSON.stringify({ mbps: 42.5 })
    },
    lookupGeoFn: async () => null, // simulated ip-api failure/429
    qualityLib,
  })
  assert.equal(row.Status, 'Passed')
  assert.equal(row.Region, 'Tokyo')
  assert.equal(row.City, 'Minato')

  // 4. Updating city in newer round preserves existing stable-labels & favorite key!
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-f1-stable-id-'))
  try {
    const engDir = path.join(tmp, 'line-engine')
    const cand = writeSyntheticCandidate(engDir, {
      label: 'OVPN TCP | 30.0 Mbps | 住宅·风险2 | JP Tokyo | 198.51.100.55 | AABBCCDD',
      server: '198.51.100.55',
      port: 1194,
      alsoFavorite: true,
    })
    const origLabels = JSON.parse(
      fs.readFileSync(path.join(engDir, 'stable-labels.json'), 'utf8'),
    )
    const origLabel = origLabels[cand.profileId]
    const origKey = sha256(origLabel)

    let publishedRefs = []
    await settleScreeningRound({
      engineDir: engDir,
      rows: [
        {
          Profile: cand.profileId,
          Status: 'Passed',
          ExitIP: '198.51.100.55',
          FraudScore: 2,
          Residential: true,
          Mbps: 42.5,
          DelayMs: 85,
          Country: 'JP',
          Region: '东京都',
          City: '港区',
          CheckedAt: new Date(fakeNow).toISOString(),
        },
      ],
      byProfileId: new Map([
        [
          cand.profileId,
          {
            node: cand.node,
            fullPath: path.join(engDir, 'profiles', cand.ovpnFile),
          },
        ],
      ]),
      conditions: cond,
      onPublishExits: async (payload) => {
        publishedRefs = payload?.refs || []
        return { published: publishedRefs.length }
      },
      now: fakeNow,
      qualityLib,
      composerLib,
    })
    const afterLabels = JSON.parse(
      fs.readFileSync(path.join(engDir, 'stable-labels.json'), 'utf8'),
    )
    assert.equal(afterLabels[cand.profileId], origLabel, 'city update must NOT overwrite existing stable-labels mapping')
    assert.equal(
      fs.existsSync(path.join(engDir, 'favorites', `${origKey}.json`)),
      true,
      'original favorite key file must remain intact',
    )
    assert.equal(publishedRefs[0]?.name, origLabel)
    assert.equal(publishedRefs[0]?.refKey, origKey)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }

  // 6. Independent desktop-client dual-hop probe cross-call rate-limit scope (Round 37):
  //    Verify through ACTUAL runDualHopProbeProcess + queryPublicIpThroughProbeDetailed
  //    that rotating ephemeral local listener ports on the same real path shares ONE
  //    backoff window (1 ip-api call / 6 live IPPure distinct IPs), while front vs exit
  //    and distinct paths remain isolated, window expiry recovers, and fallback failure
  //    preserves service-error evidence.
  {
    const net = require('node:net')
    const {
      runDualHopProbeProcess,
      buildProbeScopeKeys,
      queryPublicIpThroughProbeDetailed,
    } = require('./runtime/desktop-client.cjs')

    const reservePort = () =>
      new Promise((res, rej) => {
        const s = net.createServer()
        s.listen(0, '127.0.0.1', () => {
          const p = s.address().port
          s.close(() => res(p))
        })
        s.on('error', rej)
      })

    const mockChildScript = [
      'const net = require("node:net");',
      'let raw = "";',
      'process.stdin.on("data", (c) => { raw += c.toString("utf8"); });',
      'process.stdin.on("end", () => {',
      '  const cfg = JSON.parse(raw);',
      '  const srvs = (cfg.listeners || []).map((l) => {',
      '    const s = net.createServer((sock) => { sock.on("error", () => {}); });',
      '    s.listen(l.port, "127.0.0.1");',
      '    return s;',
      '  });',
      '  process.on("SIGTERM", () => { for (const s of srvs) try { s.close(); } catch {} process.exit(0); });',
      '});',
    ].join('\n')

    const makeProbeCfg = (ports, frontHost, exitHost, secretPwd) => ({
      'allow-lan': false,
      mode: 'rule',
      authentication: [`probe:${secretPwd}`],
      listeners: [
        { name: 'input-0', type: 'mixed', listen: '127.0.0.1', port: ports[0], proxy: 'hop-0' },
        { name: 'input-1', type: 'mixed', listen: '127.0.0.1', port: ports[1], proxy: 'hop-1' },
      ],
      proxies: [
        { name: 'hop-0', type: 'trojan', server: frontHost, port: 443, password: secretPwd },
        { name: 'hop-1', type: 'openvpn', server: exitHost, port: 1194, 'dialer-proxy': 'hop-0', ca: 'SECRET_CA' },
      ],
      rules: ['MATCH,REJECT'],
    })

    // Scope keys must be deterministic across ephemeral port changes, separate front vs exit,
    // separate distinct paths, and contain zero secrets or port numbers.
    const keysA1 = buildProbeScopeKeys(
      makeProbeCfg([41001, 41002], 'front-a.example', '198.51.100.11', 'SUPER_SECRET_PWD'),
      [41001, 41002],
      ['Front-A', 'Exit-A'],
    )
    const keysA2 = buildProbeScopeKeys(
      makeProbeCfg([49001, 49002], 'front-a.example', '198.51.100.11', 'ANOTHER_SECRET_PWD'),
      [49001, 49002],
      ['Front-A', 'Exit-A'],
    )
    const keysB = buildProbeScopeKeys(
      makeProbeCfg([49003, 49004], 'front-b.example', '198.51.100.22', 'SUPER_SECRET_PWD'),
      [49003, 49004],
      ['Front-B', 'Exit-B'],
    )
    assert.deepEqual(keysA1, keysA2, 'same path with different ephemeral ports & passwords must keep identical scope keys')
    assert.notEqual(keysA1[0], keysA1[1], 'front hop and full dual-hop exit must have distinct scopes')
    assert.notEqual(keysA1[0], keysB[0], 'distinct front paths must have distinct scopes')
    assert.notEqual(keysA1[1], keysB[1], 'distinct exit paths must have distinct scopes')
    for (const k of [...keysA1, ...keysB]) {
      assert.ok(!k.includes('SUPER_SECRET_PWD') && !k.includes('41001') && !k.includes('49001'))
    }

    let probeNow = 900_000_000
    const probeLimiter = createServiceRateLimiter({ nowFn: () => probeNow })
    const primaryHitsByScope = new Map()
    const fallbackHitsByScope = new Map()
    let ipSeq = 1
    let forceFallbackTimeout = false
    const lastDetailedErrors = []

    const probeQueryFn = async (proxyPort, authHeader, scopeKey) => {
      const detailed = await queryPublicIpThroughProbeDetailed(
        proxyPort,
        authHeader,
        scopeKey,
        {
          rateLimiter: probeLimiter,
          httpGetWithMetaFn: async () => {
            primaryHitsByScope.set(scopeKey, (primaryHitsByScope.get(scopeKey) || 0) + 1)
            const err = new Error('HTTP 429')
            err.statusCode = 429
            err.retryAfterSec = 25
            throw err
          },
          httpsDownloadFn: async () => {
            fallbackHitsByScope.set(scopeKey, (fallbackHitsByScope.get(scopeKey) || 0) + 1)
            if (forceFallbackTimeout) {
              throw new Error('Request timeout')
            }
            const nextIp = `203.0.113.${ipSeq++}`
            return Buffer.from(JSON.stringify({ ip: nextIp }))
          },
        },
      )
      if (detailed.error) lastDetailedErrors.push({ scopeKey, error: detailed.error })
      return detailed.ip
    }

    const probeTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-f1-probe-'))
    try {
      // Case 1: Same path A, 6 consecutive calls with 6 DIFFERENT pairs of ephemeral ports
      const frontIps = []
      const exitIps = []
      const seenPorts = new Set()
      for (let i = 0; i < 6; i++) {
        const p0 = await reservePort()
        const p1 = await reservePort()
        seenPorts.add(`${p0}:${p1}`)
        const runDir = fs.mkdtempSync(path.join(probeTmp, `run-${i}-`))
        const cfg = makeProbeCfg([p0, p1], 'front-a.example', '198.51.100.11', `pwd-${i}`)
        const runRes = await runDualHopProbeProcess({
          binary: process.execPath,
          args: ['-e', mockChildScript],
          probeDir: runDir,
          probeCfg: cfg,
          ports: [p0, p1],
          authHeader: 'Basic dGVzdDp0ZXN0',
          queryIpFn: probeQueryFn,
          timeoutMs: 8000,
          portWaitMs: 4000,
        })
        assert.equal(runRes.ok, true)
        assert.equal(runRes.results.length, 2)
        frontIps.push(runRes.results[0])
        exitIps.push(runRes.results[1])
      }
      const keyFrontA = keysA1[0]
      const keyExitA = keysA1[1]
      // Note: buildProbeScopeKeys inside runDualHopProbeProcess uses cfg without selectedNodes,
      // so verify directly from actual map keys recorded by probeQueryFn!
      assert.equal(primaryHitsByScope.size, 2, 'exactly 2 distinct scopes (front A + exit A)')
      for (const [sk, hits] of primaryHitsByScope.entries()) {
        assert.equal(hits, 1, `same path across 6 fresh ephemeral ports must call ip-api only once (${sk})`)
        assert.equal(fallbackHitsByScope.get(sk), 6, `must call live IPPure 6 times (${sk})`)
      }
      assert.equal(new Set(frontIps).size, 6, 'front hop must get 6 distinct fresh IPs')
      assert.equal(new Set(exitIps).size, 6, 'exit hop must get 6 distinct fresh IPs')
      assert.ok(seenPorts.size >= 2, 'ephemeral local ports must vary across calls')
      assert.ok(keyFrontA.startsWith('probe:front:') && keyExitA.startsWith('probe:exit:'))

      // Case 2: Distinct path B during path A backoff window must NOT be suppressed
      {
        const p0 = await reservePort()
        const p1 = await reservePort()
        const runDir = fs.mkdtempSync(path.join(probeTmp, 'run-b-'))
        const cfgB = makeProbeCfg([p0, p1], 'front-b.example', '198.51.100.22', 'pwd-b')
        const resB = await runDualHopProbeProcess({
          binary: process.execPath,
          args: ['-e', mockChildScript],
          probeDir: runDir,
          probeCfg: cfgB,
          ports: [p0, p1],
          authHeader: 'Basic dGVzdDp0ZXN0',
          queryIpFn: probeQueryFn,
          timeoutMs: 8000,
          portWaitMs: 4000,
        })
        assert.equal(resB.ok, true)
        assert.equal(primaryHitsByScope.size, 4, 'path B front + exit must independently hit ip-api')
      }

      // Case 3: Fallback also fails during path A backoff window -> 0 ip-api calls & retains service-error evidence
      {
        forceFallbackTimeout = true
        lastDetailedErrors.length = 0
        const beforePrimaryTotal = [...primaryHitsByScope.values()].reduce((a, b) => a + b, 0)
        const p0 = await reservePort()
        const p1 = await reservePort()
        const runDir = fs.mkdtempSync(path.join(probeTmp, 'run-fb-fail-'))
        const cfgA = makeProbeCfg([p0, p1], 'front-a.example', '198.51.100.11', 'pwd-fail')
        const resFail = await runDualHopProbeProcess({
          binary: process.execPath,
          args: ['-e', mockChildScript],
          probeDir: runDir,
          probeCfg: cfgA,
          ports: [p0, p1],
          authHeader: 'Basic dGVzdDp0ZXN0',
          queryIpFn: probeQueryFn,
          timeoutMs: 8000,
          portWaitMs: 4000,
        })
        assert.equal(resFail.ok, true)
        assert.deepEqual(resFail.results, ['', ''])
        const afterPrimaryTotal = [...primaryHitsByScope.values()].reduce((a, b) => a + b, 0)
        assert.equal(afterPrimaryTotal, beforePrimaryTotal, 'must NOT call ip-api while in backoff')
        assert.equal(lastDetailedErrors.length, 2)
        for (const item of lastDetailedErrors) {
          assert.equal(item.error.primarySkippedRateLimit, true)
          assert.equal(item.error.hadLookupServiceError, true)
        }
        forceFallbackTimeout = false
      }

      // Case 4: Window expiry (+25,001ms) recovers primary lookup on path A with a fresh port pair
      {
        probeNow += 25_001
        const beforePrimaryTotal = [...primaryHitsByScope.values()].reduce((a, b) => a + b, 0)
        const p0 = await reservePort()
        const p1 = await reservePort()
        const runDir = fs.mkdtempSync(path.join(probeTmp, 'run-recover-'))
        const cfgA = makeProbeCfg([p0, p1], 'front-a.example', '198.51.100.11', 'pwd-recover')
        const resRec = await runDualHopProbeProcess({
          binary: process.execPath,
          args: ['-e', mockChildScript],
          probeDir: runDir,
          probeCfg: cfgA,
          ports: [p0, p1],
          authHeader: 'Basic dGVzdDp0ZXN0',
          queryIpFn: probeQueryFn,
          timeoutMs: 8000,
          portWaitMs: 4000,
        })
        assert.equal(resRec.ok, true)
        const afterPrimaryTotal = [...primaryHitsByScope.values()].reduce((a, b) => a + b, 0)
        assert.equal(afterPrimaryTotal, beforePrimaryTotal + 2, 'after window expiry both front A and exit A must resume ip-api lookup')
      }
    } finally {
      fs.rmSync(probeTmp, { recursive: true, force: true })
    }
  }

  console.log(
    '[PASS] Batch F1 (P2-06) bounded LRU/TTL geo cache, coalescing, 429/X-Rl backoff, probe cross-call scope, fallback, and stable identity verified.',
  )
}

function resolveVerifyMihomoBin({
  env = process.env,
  repoRoot = REPO_ROOT,
  includePortableFallback = true,
  existsSync = fs.existsSync,
} = {}) {
  const envVal = env && typeof env.VERIFY_MIHOMO_BIN === 'string' ? env.VERIFY_MIHOMO_BIN.trim() : ''
  if (envVal) {
    const resolved = path.resolve(envVal)
    assert.ok(
      existsSync(resolved),
      `VERIFY_MIHOMO_BIN points to missing binary: ${resolved}`,
    )
    return { path: resolved, source: 'env:VERIFY_MIHOMO_BIN' }
  }

  const candidates = [
    {
      path: path.join(repoRoot, 'src-tauri', 'sidecar', 'verge-mihomo-x86_64-pc-windows-msvc.exe'),
      source: 'prebuild:sidecar-msvc',
    },
    {
      path: path.join(repoRoot, 'src-tauri', 'sidecar', 'verge-mihomo.exe'),
      source: 'prebuild:sidecar',
    },
    {
      path: path.join(repoRoot, 'standalone-client', 'core', 'mihomo.exe'),
      source: 'standalone:core',
    },
    {
      path: path.join(repoRoot, 'standalone-client', 'core', 'verge-mihomo.exe'),
      source: 'standalone:core-verge',
    },
  ]
  if (includePortableFallback) {
    candidates.push({
      path: path.join(
        repoRoot,
        'standalone-client',
        'native-test-build',
        'ProxyManager-portable',
        'verge-mihomo.exe',
      ),
      source: 'dev:portable-fallback',
    })
  }
  for (const c of candidates) {
    if (existsSync(c.path)) return c
  }
  assert.fail(
    `Real Mihomo binary required for Stage 0 & F2 verification (set VERIFY_MIHOMO_BIN or run pnpm run prebuild). Checked: ${candidates.map((c) => c.path).join(' ; ')}`,
  )
}

async function testStage0TcpPreProbeAndFrontGuard() {
  const http = require('node:http')
  const net = require('node:net')
  const { probeEndpointViaProxy } = require('./runtime/ovpn-feed.cjs')
  const { preProbeScreeningCandidates, createLineEngine } = require('./runtime/line-engine.cjs')

  // 0. Clean-checkout CI binary lookup contract:
  //    When local ProxyManager-portable is absent and ONLY prebuilt sidecar exists,
  //    Stage 0 & F2 must resolve and use the prebuilt sidecar; missing binary must fail fast.
  const resolvedCore = resolveVerifyMihomoBin()
  const cleanRepoTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-clean-ci-repo-'))
  try {
    const fakeSidecar = path.join(
      cleanRepoTmp,
      'src-tauri',
      'sidecar',
      'verge-mihomo-x86_64-pc-windows-msvc.exe',
    )
    fs.mkdirSync(path.dirname(fakeSidecar), { recursive: true })
    fs.copyFileSync(resolvedCore.path, fakeSidecar)
    const ciResolved = resolveVerifyMihomoBin({
      env: {},
      repoRoot: cleanRepoTmp,
      includePortableFallback: false,
    })
    assert.equal(ciResolved.path, fakeSidecar)
    assert.equal(ciResolved.source, 'prebuild:sidecar-msvc')

    const emptyRepoTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-empty-ci-repo-'))
    try {
      assert.throws(() =>
        resolveVerifyMihomoBin({
          env: {},
          repoRoot: emptyRepoTmp,
          includePortableFallback: false,
        }),
      )
    } finally {
      fs.rmSync(emptyRepoTmp, { recursive: true, force: true })
    }
  } finally {
    fs.rmSync(cleanRepoTmp, { recursive: true, force: true })
  }

  // 1. End-to-end test THROUGH REAL Mihomo mixed-port + controllable local HTTP Entry-Front
  //    covering: full frame, 3x502 reject, 0B hang, fragmented full frame, truncated prefix+close,
  //    and partial prefix+timeout (never false reachable!).
  const realMihomoBin = resolvedCore.path

  const reservePort = () =>
    new Promise((res, rej) => {
      const s = net.createServer()
      s.listen(0, '127.0.0.1', () => {
        const p = s.address().port
        s.close(() => res(p))
      })
      s.on('error', rej)
    })

  const makeValidOvpnReply = () => {
    const reply = Buffer.alloc(16)
    reply.writeUInt16BE(14, 0)
    reply[2] = 0x40 // P_CONTROL_HARD_RESET_SERVER_V2
    crypto.randomBytes(8).copy(reply, 3)
    reply[11] = 0
    reply.writeUInt32BE(0, 12)
    return reply
  }

  // Mock OpenVPN TCP servers for full, fragmented, truncated+close, and partial+hang frames
  const makeOvpnMockServer = (mode) =>
    net.createServer((sock) => {
      sock.on('error', () => {})
      sock.once('data', (d) => {
        if (d.length < 3 || (d[2] >> 3) !== 7) return
        const full = makeValidOvpnReply()
        if (mode === 'full') {
          sock.write(full)
        } else if (mode === 'fragmented') {
          // Send 3-byte prefix, wait 140ms, send 6 bytes, wait 140ms, send final 7 bytes
          sock.write(full.subarray(0, 3))
          setTimeout(() => {
            if (!sock.destroyed) sock.write(full.subarray(3, 9))
          }, 140)
          setTimeout(() => {
            if (!sock.destroyed) sock.write(full.subarray(9, 16))
          }, 280)
        } else if (mode === 'truncated-close') {
          // Only 3-byte prefix claiming 14-byte payload, then immediate close
          sock.end(full.subarray(0, 3))
        } else if (mode === 'partial-hang') {
          // Only 3-byte prefix, keep socket open until client timeout
          sock.write(full.subarray(0, 3))
        }
      })
    })

  const ovpnFullSrv = makeOvpnMockServer('full')
  const ovpnFragSrv = makeOvpnMockServer('fragmented')
  const ovpnTruncSrv = makeOvpnMockServer('truncated-close')
  const ovpnPartialHangSrv = makeOvpnMockServer('partial-hang')
  await Promise.all([
    new Promise((r) => ovpnFullSrv.listen(0, '127.0.0.1', r)),
    new Promise((r) => ovpnFragSrv.listen(0, '127.0.0.1', r)),
    new Promise((r) => ovpnTruncSrv.listen(0, '127.0.0.1', r)),
    new Promise((r) => ovpnPartialHangSrv.listen(0, '127.0.0.1', r)),
  ])
  const ovpnPorts = {
    full: ovpnFullSrv.address().port,
    frag: ovpnFragSrv.address().port,
    trunc: ovpnTruncSrv.address().port,
    partialHang: ovpnPartialHangSrv.address().port,
  }

  // Controllable upstream HTTP front proxy
  const frontSrv = http.createServer((_req, res) => {
    res.writeHead(405)
    res.end()
  })
  const pipeTarget = (clientSock, targetPort) => {
    const up = net.connect(targetPort, '127.0.0.1', () => {
      clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      up.pipe(clientSock)
      clientSock.pipe(up)
    })
    up.on('error', () => {
      try { clientSock.destroy() } catch {}
    })
  }
  frontSrv.on('connect', (req, clientSock) => {
    clientSock.on('error', () => {})
    const p = Number(req.url.split(':')[1])
    if (p === 19101) {
      pipeTarget(clientSock, ovpnPorts.full)
    } else if (p >= 19102 && p <= 19104) {
      // Explicit 502 reject (3 separate candidates)
      clientSock.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n')
    } else if (p === 19105) {
      // Hang: accept TCP, never reply to CONNECT
    } else if (p === 19106) {
      pipeTarget(clientSock, ovpnPorts.frag)
    } else if (p === 19107) {
      pipeTarget(clientSock, ovpnPorts.trunc)
    } else if (p === 19108) {
      pipeTarget(clientSock, ovpnPorts.partialHang)
    }
  })
  await new Promise((r) => frontSrv.listen(0, '127.0.0.1', r))
  const frontPort = frontSrv.address().port

  const mixedPort = await reservePort()
  const ctrlPort = await reservePort()
  const mihomoTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-stage0-mihomo-'))
  const cfgPath = path.join(mihomoTmp, 'entry.yaml')
  fs.writeFileSync(
    cfgPath,
    [
      `mixed-port: ${mixedPort}`,
      'allow-lan: false',
      'mode: rule',
      'log-level: silent',
      `external-controller: 127.0.0.1:${ctrlPort}`,
      'proxies:',
      `  - { name: Entry-Front, type: http, server: 127.0.0.1, port: ${frontPort} }`,
      'proxy-groups:',
      '  - { name: ENTRY, type: select, proxies: [Entry-Front] }',
      'rules:',
      '  - IP-CIDR,198.51.100.0/24,ENTRY,no-resolve',
      '  - MATCH,REJECT',
    ].join('\n'),
    'utf8',
  )
  const mihomoProc = spawn(realMihomoBin, ['-d', mihomoTmp, '-f', cfgPath], {
    stdio: 'ignore',
    windowsHide: true,
  })
  try {
    let ready = false
    for (let i = 0; i < 40; i++) {
      try {
        await new Promise((res, rej) => {
          const r = http.get(`http://127.0.0.1:${ctrlPort}/version`, (resp) => {
            resp.resume()
            if (resp.statusCode === 200) res()
            else rej(new Error(String(resp.statusCode)))
          })
          r.on('error', rej)
        })
        ready = true
        break
      } catch {
        await new Promise((r) => setTimeout(r, 150))
      }
    }
    assert.ok(ready, 'Real Mihomo mixed-port entry failed to start')

    // Direct frame-completeness controls through real Mihomo mixed-port
    const fragRes = await probeEndpointViaProxy({
      host: '198.51.100.1',
      port: 19106,
      protocol: 'openvpn-tcp',
      proxyPort: mixedPort,
      timeout: 3000,
    })
    assert.equal(fragRes.status, 'reachable', 'fragmented full frame must succeed once all 16 bytes arrive')
    assert.equal(fragRes.frameLen, 16)
    assert.ok(fragRes.ms >= 220, `must wait for final fragment before declaring reachable (got ${fragRes.ms}ms)`)

    const truncRes = await probeEndpointViaProxy({
      host: '198.51.100.1',
      port: 19107,
      protocol: 'openvpn-tcp',
      proxyPort: mixedPort,
      timeout: 3000,
    })
    assert.equal(truncRes.status, 'rejected', '3-byte prefix followed by close must be rejected, NEVER reachable')
    assert.equal(truncRes.reachable, false)
    assert.equal(truncRes.reason, 'ovpn_truncated_frame')

    const partialHangRes = await probeEndpointViaProxy({
      host: '198.51.100.1',
      port: 19108,
      protocol: 'openvpn-tcp',
      proxyPort: mixedPort,
      timeout: 900,
    })
    assert.equal(partialHangRes.status, 'unknown', '3-byte prefix held open until timeout must be unknown, NEVER reachable')
    assert.equal(partialHangRes.reachable, false)
    assert.equal(partialHangRes.reason, 'ovpn_incomplete_timeout')

    const realNodes = [
      { name: 'OVPN TCP FAV', type: 'openvpn', proto: 'tcp', server: '198.51.100.1', port: 19102 },
      { name: 'OVPN TCP ALLOW', type: 'openvpn', proto: 'tcp', server: '198.51.100.1', port: 19101 },
      { name: 'OVPN TCP REJ1', type: 'openvpn', proto: 'tcp', server: '198.51.100.1', port: 19102 },
      { name: 'OVPN UDP PASS', type: 'openvpn', proto: 'udp', server: '198.51.100.1', port: 1194 },
      { name: 'OVPN TCP REJ2', type: 'openvpn', proto: 'tcp', server: '198.51.100.1', port: 19103 },
      { name: 'OVPN TCP HANG', type: 'openvpn', proto: 'tcp', server: '198.51.100.1', port: 19105 },
      { name: 'OVPN TCP REJ3', type: 'openvpn', proto: 'tcp', server: '198.51.100.1', port: 19104 },
      { name: 'OVPN TCP TRUNC', type: 'openvpn', proto: 'tcp', server: '198.51.100.1', port: 19107 },
      { name: 'OVPN TCP PARTIAL', type: 'openvpn', proto: 'tcp', server: '198.51.100.1', port: 19108 },
    ]
    const realRes = await preProbeScreeningCandidates({
      nodes: realNodes,
      favoriteIds: new Set(['OVPN TCP FAV']),
      proxyPort: mixedPort,
      concurrency: 6,
      timeoutMs: 4200,
    })
    assert.equal(realRes.probedCount, 7)
    assert.equal(realRes.reachableCount, 1, 'ONLY allow target with complete 16-byte OVPN reply may count as reachable')
    assert.equal(realRes.unknownCount, 2, '0B hang + partial-prefix hang must be unknown (NOT reachable and NOT dropped)')
    assert.equal(realRes.dropped.length, 4, 'all 3 explicit 502 rejects + truncated frame must be dropped')
    assert.deepEqual(
      realRes.dropped.map((n) => n.name),
      ['OVPN TCP REJ1', 'OVPN TCP REJ2', 'OVPN TCP REJ3', 'OVPN TCP TRUNC'],
    )
    assert.deepEqual(
      realRes.survivors.map((n) => n.name),
      ['OVPN TCP FAV', 'OVPN TCP ALLOW', 'OVPN UDP PASS', 'OVPN TCP HANG', 'OVPN TCP PARTIAL'],
    )

    // Abort mid-flight on hanging target resolves promptly as aborted
    const ac = new AbortController()
    setTimeout(() => ac.abort(new Error('cancelled')), 150)
    const abortOutcome = await probeEndpointViaProxy({
      host: '198.51.100.1',
      port: 19105,
      protocol: 'openvpn-tcp',
      proxyPort: mixedPort,
      timeout: 5000,
      signal: ac.signal,
    })
    assert.equal(abortOutcome.status, 'aborted')
  } finally {
    try { mihomoProc.kill() } catch {}
    await new Promise((r) => setTimeout(r, 250))
    frontSrv.close()
    ovpnFullSrv.close()
    ovpnFragSrv.close()
    ovpnTruncSrv.close()
    ovpnPartialHangSrv.close()
    fs.rmSync(mihomoTmp, { recursive: true, force: true })
  }

  // 2. Front-degraded safety guard preserves EXACT original input order (no passthrough reordering!)
  const mixedInput = [
    { name: 'OVPN TCP DEAD1', type: 'openvpn', proto: 'tcp', server: '198.51.100.3', port: 1194 },
    { name: 'OVPN TCP FAV', type: 'openvpn', proto: 'tcp', server: '198.51.100.1', port: 1194 },
    { name: 'OVPN UDP PASS', type: 'openvpn', proto: 'udp', server: '198.51.100.4', port: 1194 },
    { name: 'OVPN TCP DEAD2', type: 'openvpn', proto: 'tcp', server: '198.51.100.5', port: 1194 },
  ]
  const degraded = await preProbeScreeningCandidates({
    nodes: mixedInput,
    favoriteIds: new Set(['OVPN TCP FAV']),
    proxyPort: 1080,
    concurrency: 2,
    probeFn: async () => ({ status: 'rejected', reachable: false, reason: 'eof' }),
    verifyFrontFn: async () => {
      throw new Error('front proxy unreachable')
    },
  })
  assert.equal(degraded.frontDegraded, true)
  assert.equal(degraded.dropped.length, 0)
  assert.deepEqual(
    degraded.survivors.map((n) => n.name),
    mixedInput.map((n) => n.name),
    'frontDegraded fallback must preserve exact original input order',
  )

  // 3. Restart restoration of preProbe* counts in line-engine screenState
  const { pathToFileURL } = require('node:url')
  const qualityLib = await import(
    pathToFileURL(path.join(REPO_ROOT, 'src', 'services', 'quality-library.ts')).href
  )
  const composerLib = await import(
    pathToFileURL(path.join(REPO_ROOT, 'src', 'services', 'profile-composer.ts')).href
  )
  const restartTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-stage0-restart-'))
  try {
    fs.writeFileSync(
      path.join(restartTmp, 'last-screen.json'),
      JSON.stringify({
        version: 3,
        status: 'no_candidates',
        lastAt: Date.now() - 5000,
        total: 0,
        preProbeTotal: 8,
        preProbeDropped: 8,
        preProbeUnknown: 0,
        preProbeFrontDegraded: false,
        passed: 0,
        pruned: 0,
        published: 0,
        lastPassedHistoryState: 'none',
      }),
      'utf8',
    )
    const eng = createLineEngine({
      engineDir: restartTmp,
      mihomoBin: realMihomoBin,
      qualityLib,
      composerLib,
      getActiveConfig: () => ({ proxies: [], 'proxy-groups': [], rules: [] }),
      onPublishExits: async () => ({ published: 0 }),
    })
    try {
      const st = eng.getStatus()
      assert.equal(st.screen.lastStatus, 'no_candidates')
      assert.equal(st.screen.preProbeTotal, 8)
      assert.equal(st.screen.preProbeDropped, 8)
      assert.equal(st.screen.preProbeUnknown, 0)
      assert.equal(st.screen.preProbeFrontDegraded, false)
    } finally {
      await eng.dispose()
    }
  } finally {
    fs.rmSync(restartTmp, { recursive: true, force: true })
  }

  console.log(
    `[PASS] Stage 0 protocol-verified full-frame probe through REAL Mihomo (${resolvedCore.source}) + CI clean-checkout + restart preProbe restore verified.`,
  )
}

async function testBatchF2CoreDiscoveryAndOpenVpnCapability() {
  const {
    parseArgs,
    resolveMihomoBinary,
    verifyMihomoOpenVpnCapability,
    startDesktopClient,
  } = require('./runtime/desktop-client.cjs')

  // 0. parseArgs MUST NOT create placeholder own property `mihomo` (Round 36 regression guard!)
  const parsedDefault = parseArgs([], {})
  assert.equal(
    Object.prototype.hasOwnProperty.call(parsedDefault, 'mihomo'),
    false,
    'parseArgs must not emit placeholder own property mihomo',
  )
  assert.equal(parsedDefault.mihomoCliProvided, false)
  assert.equal(parsedDefault.mihomoEnvProvided, false)

  // 1. CLI parsing supports `--mihomo <path>` and `--mihomo=<path>` including spaces,
  //    AND marks explicit presence even when value is missing/empty/whitespace!
  const parsedSpace = parseArgs(['--mihomo', 'C:\\Program Files\\My Core\\mihomo.exe'], {})
  assert.equal(parsedSpace.mihomoCliProvided, true)
  assert.equal(parsedSpace.mihomoCli, 'C:\\Program Files\\My Core\\mihomo.exe')
  const parsedEq = parseArgs(['--mihomo=D:\\Tools With Space\\verge-mihomo.exe'], {})
  assert.equal(parsedEq.mihomoCliProvided, true)
  assert.equal(parsedEq.mihomoCli, 'D:\\Tools With Space\\verge-mihomo.exe')

  const existingSet = new Set([
    path.resolve('C:\\My Cores\\cli core.exe'),
    path.resolve('C:\\My Cores\\env core.exe'),
    path.resolve('C:\\Standalone\\core\\mihomo.exe'),
    path.resolve('C:\\Legacy\\openvpn-subscription-mihomo.exe'),
  ])
  const exists = (p) => existingSet.has(path.resolve(p))

  // 1b. Bare `--mihomo`, `--mihomo=`, `--mihomo ""`, `--mihomo "   "`, `--mihomo --reimport`
  //     MUST fail fast even when MIHOMO_BIN AND bundled core exist (ZERO silent fallback)!
  for (const badArgv of [
    ['--mihomo'],
    ['--mihomo='],
    ['--mihomo', ''],
    ['--mihomo', '   '],
    ['--mihomo', '--reimport'],
  ]) {
    const p = parseArgs(badArgv, { MIHOMO_BIN: 'C:\\My Cores\\env core.exe' })
    assert.equal(p.mihomoCliProvided, true)
    assert.throws(
      () =>
        resolveMihomoBinary({
          cliPath: p.mihomoCli,
          cliProvided: p.mihomoCliProvided,
          envPath: p.mihomoEnv,
          envProvided: p.mihomoEnvProvided,
          standaloneRoot: 'C:\\Standalone',
          legacyPaths: ['C:\\Legacy\\openvpn-subscription-mihomo.exe'],
          existsSync: exists,
        }),
      (err) => err.code === 'MIHOMO_EXPLICIT_INVALID',
    )
  }

  // 1c. Empty or whitespace-only MIHOMO_BIN MUST fail fast even when bundled core exists!
  for (const badEnv of ['', '   ']) {
    const p = parseArgs([], { MIHOMO_BIN: badEnv })
    assert.equal(p.mihomoEnvProvided, true)
    assert.throws(
      () =>
        resolveMihomoBinary({
          cliPath: p.mihomoCli,
          cliProvided: p.mihomoCliProvided,
          envPath: p.mihomoEnv,
          envProvided: p.mihomoEnvProvided,
          standaloneRoot: 'C:\\Standalone',
          legacyPaths: ['C:\\Legacy\\openvpn-subscription-mihomo.exe'],
          existsSync: exists,
        }),
      (err) => err.code === 'MIHOMO_ENV_INVALID',
    )
  }

  // 2. Explicit CLI override succeeds when present & FAILS FAST when missing (never falls back)
  assert.deepEqual(
    resolveMihomoBinary({
      cliPath: 'C:\\My Cores\\cli core.exe',
      cliProvided: true,
      envPath: 'C:\\My Cores\\env core.exe',
      envProvided: true,
      standaloneRoot: 'C:\\Standalone',
      legacyPaths: ['C:\\Legacy\\openvpn-subscription-mihomo.exe'],
      existsSync: exists,
    }),
    { path: path.resolve('C:\\My Cores\\cli core.exe'), source: 'cli' },
  )
  assert.throws(
    () =>
      resolveMihomoBinary({
        cliPath: 'C:\\My Cores\\missing.exe',
        cliProvided: true,
        envPath: 'C:\\My Cores\\env core.exe',
        envProvided: true,
        standaloneRoot: 'C:\\Standalone',
        legacyPaths: ['C:\\Legacy\\openvpn-subscription-mihomo.exe'],
        existsSync: exists,
      }),
    (err) => err.code === 'MIHOMO_EXPLICIT_NOT_FOUND',
  )

  // 3. MIHOMO_BIN env override succeeds & FAILS FAST when missing
  assert.deepEqual(
    resolveMihomoBinary({
      envPath: 'C:\\My Cores\\env core.exe',
      envProvided: true,
      standaloneRoot: 'C:\\Standalone',
      legacyPaths: ['C:\\Legacy\\openvpn-subscription-mihomo.exe'],
      existsSync: exists,
    }),
    { path: path.resolve('C:\\My Cores\\env core.exe'), source: 'env' },
  )
  assert.throws(
    () =>
      resolveMihomoBinary({
        envPath: 'C:\\My Cores\\missing-env.exe',
        envProvided: true,
        standaloneRoot: 'C:\\Standalone',
        legacyPaths: ['C:\\Legacy\\openvpn-subscription-mihomo.exe'],
        existsSync: exists,
      }),
    (err) => err.code === 'MIHOMO_ENV_NOT_FOUND',
  )

  // 4. Bundled core/mihomo.exe takes precedence over legacy; legacy-only succeeds cleanly
  assert.deepEqual(
    resolveMihomoBinary({
      standaloneRoot: 'C:\\Standalone',
      legacyPaths: ['C:\\Legacy\\openvpn-subscription-mihomo.exe'],
      existsSync: exists,
    }),
    { path: path.resolve('C:\\Standalone\\core\\mihomo.exe'), source: 'bundled' },
  )
  assert.deepEqual(
    resolveMihomoBinary({
      standaloneRoot: 'C:\\EmptyStandalone',
      legacyPaths: ['C:\\Legacy\\openvpn-subscription-mihomo.exe'],
      existsSync: exists,
    }),
    { path: path.resolve('C:\\Legacy\\openvpn-subscription-mihomo.exe'), source: 'legacy' },
  )

  // 5. All missing throws actionable MIHOMO_NOT_FOUND
  assert.throws(
    () =>
      resolveMihomoBinary({
        standaloneRoot: 'C:\\EmptyStandalone',
        legacyPaths: ['C:\\MissingLegacy\\mihomo.exe'],
        existsSync: () => false,
      }),
    (err) => err.code === 'MIHOMO_NOT_FOUND' && err.message.includes('--mihomo'),
  )

  // 6. OpenVPN capability check: ONLY exit code 0 is accepted — identical rejection across
  //    plain path AND path containing `OpenVPN` / `ca` for BOTH unsupported protocol & workdir errors!
  const testPaths = [
    'C:\\Space Path\\plain-clash.exe',
    'C:\\Legacy\\OpenVPN-Portable\\ca\\openvpn-subscription-mihomo.exe',
  ]
  const failureCases = [
    'proxy 0: unsupported proxy type: openvpn',
    'proxy 0: unsupported protocol openvpn (ca check)',
    'failed to access working directory: permission denied',
  ]
  for (const binPath of testPaths) {
    for (const stderrMsg of failureCases) {
      assert.throws(
        () =>
          verifyMihomoOpenVpnCapability(binPath, {
            execFileSyncFn: (_bin, args) => {
              if (args[0] === '-v') return 'Clash v1.18.0'
              const err = new Error(`Command failed: ${binPath}`)
              err.stderr = stderrMsg
              throw err
            },
          }),
        (err) => err.code === 'MIHOMO_OPENVPN_UNSUPPORTED',
      )
    }
  }

  // 7. End-to-end REAL main-entry test via startDesktopClient(parseArgs(argv, env))!
  //    Uses the shared CI/dev Mihomo binary (works on clean CI checkout with zero portable dir!)
  const resolvedCore = resolveVerifyMihomoBin()
  const cap = verifyMihomoOpenVpnCapability(resolvedCore.path)
  assert.equal(cap.ok, true)
  assert.ok(cap.version.length > 0)

  const entryTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-f2-main-entry-'))
  try {
    const tmpStandaloneRoot = path.join(entryTmp, 'standalone-with-core')
    const bundledCore = path.join(tmpStandaloneRoot, 'core', 'mihomo.exe')
    fs.mkdirSync(path.dirname(bundledCore), { recursive: true })
    fs.copyFileSync(resolvedCore.path, bundledCore)

    const emptyStandaloneRoot = path.join(entryTmp, 'standalone-empty')
    fs.mkdirSync(emptyStandaloneRoot, { recursive: true })

    const tmpDistDir = path.join(entryTmp, 'dist')
    fs.mkdirSync(tmpDistDir, { recursive: true })
    fs.writeFileSync(path.join(tmpDistDir, 'index.html'), '<!doctype html><html></html>', 'utf8')

    const tmpClashDir = path.join(entryTmp, 'clash-verge')
    const tmpClashProfilesDir = path.join(tmpClashDir, 'profiles')
    fs.mkdirSync(tmpClashProfilesDir, { recursive: true })
    fs.writeFileSync(
      path.join(tmpClashProfilesDir, 'p1.yaml'),
      [
        'proxies:',
        '  - { name: JP-01, type: http, server: 127.0.0.1, port: 18080 }',
        'proxy-groups:',
        '  - { name: Proxy, type: select, proxies: [JP-01, DIRECT] }',
        'rules:',
        '  - MATCH,Proxy',
      ].join('\n'),
      'utf8',
    )
    fs.writeFileSync(
      path.join(tmpClashDir, 'profiles.yaml'),
      [
        'current: p1',
        'items:',
        '  - uid: p1',
        '    type: local',
        '    name: TestSub',
        '    file: p1.yaml',
      ].join('\n'),
      'utf8',
    )

    const tmpArchiveDir = path.join(entryTmp, 'archive')
    fs.mkdirSync(tmpArchiveDir, { recursive: true })

    // Positive matrix (6 real main-entry invocations: default, --reimport, --mihomo space,
    // --mihomo=eq, MIHOMO_BIN env, programmatic options.mihomo)
    const positiveCases = [
      {
        label: 'default',
        argv: [],
        env: { UI_DIST_DIR: tmpDistDir },
        extra: { standaloneRoot: tmpStandaloneRoot, legacyPaths: [] },
        expectedSource: 'bundled',
        expectedPath: path.resolve(bundledCore),
      },
      {
        label: 'reimport',
        argv: ['--reimport'],
        env: { UI_DIST_DIR: tmpDistDir },
        extra: { standaloneRoot: tmpStandaloneRoot, legacyPaths: [] },
        expectedSource: 'bundled',
        expectedPath: path.resolve(bundledCore),
      },
      {
        label: 'cli-space',
        argv: ['--mihomo', resolvedCore.path],
        env: { UI_DIST_DIR: tmpDistDir },
        extra: { standaloneRoot: emptyStandaloneRoot, legacyPaths: [] },
        expectedSource: 'cli',
        expectedPath: path.resolve(resolvedCore.path),
      },
      {
        label: 'cli-equals',
        argv: [`--mihomo=${resolvedCore.path}`],
        env: { UI_DIST_DIR: tmpDistDir },
        extra: { standaloneRoot: emptyStandaloneRoot, legacyPaths: [] },
        expectedSource: 'cli',
        expectedPath: path.resolve(resolvedCore.path),
      },
      {
        label: 'env-only',
        argv: [],
        env: { UI_DIST_DIR: tmpDistDir, MIHOMO_BIN: resolvedCore.path },
        extra: { standaloneRoot: emptyStandaloneRoot, legacyPaths: [] },
        expectedSource: 'env',
        expectedPath: path.resolve(resolvedCore.path),
      },
      {
        label: 'programmatic-mihomo',
        argv: [],
        env: { UI_DIST_DIR: tmpDistDir },
        extra: {
          mihomo: resolvedCore.path,
          standaloneRoot: emptyStandaloneRoot,
          legacyPaths: [],
        },
        expectedSource: 'cli',
        expectedPath: path.resolve(resolvedCore.path),
      },
    ]

    for (const tc of positiveCases) {
      const stateDir = path.join(entryTmp, `state-pos-${tc.label}`)
      const parsed = parseArgs(
        [
          ...tc.argv,
          '--no-window',
          '--no-sysproxy',
          '--state',
          stateDir,
          '--clash-dir',
          tmpClashDir,
          '--archive-dir',
          tmpArchiveDir,
        ],
        tc.env,
      )
      const app = await startDesktopClient({ ...parsed, ...tc.extra })
      try {
        assert.equal(app.mihomoSource, tc.expectedSource, `positive case ${tc.label} source`)
        assert.equal(app.mihomoPath, tc.expectedPath, `positive case ${tc.label} path`)
        assert.ok(app.mihomoVersion && app.mihomoVersion !== 'unknown', `positive case ${tc.label} version`)
      } finally {
        await app.shutdown()
      }
    }

    // Negative matrix through the SAME startDesktopClient(parseArgs(argv, env)) entry:
    // Every failure MUST happen BEFORE stateDir creation, subscription import, or proxy setup!
    // Use process.execPath (real Windows .exe): `-v` exits 0, `-t` exits non-zero -> MIHOMO_OPENVPN_UNSUPPORTED.
    const realNonOpenVpnExe = process.execPath

    const negativeCases = [
      {
        label: 'cli-bare',
        argv: ['--mihomo'],
        env: { UI_DIST_DIR: tmpDistDir, MIHOMO_BIN: resolvedCore.path },
        extra: { standaloneRoot: tmpStandaloneRoot, legacyPaths: [] },
        expectedCode: 'MIHOMO_EXPLICIT_INVALID',
      },
      {
        label: 'cli-empty-eq',
        argv: ['--mihomo='],
        env: { UI_DIST_DIR: tmpDistDir, MIHOMO_BIN: resolvedCore.path },
        extra: { standaloneRoot: tmpStandaloneRoot, legacyPaths: [] },
        expectedCode: 'MIHOMO_EXPLICIT_INVALID',
      },
      {
        label: 'cli-whitespace',
        argv: ['--mihomo', '   '],
        env: { UI_DIST_DIR: tmpDistDir, MIHOMO_BIN: resolvedCore.path },
        extra: { standaloneRoot: tmpStandaloneRoot, legacyPaths: [] },
        expectedCode: 'MIHOMO_EXPLICIT_INVALID',
      },
      {
        label: 'env-empty',
        argv: [],
        env: { UI_DIST_DIR: tmpDistDir, MIHOMO_BIN: '' },
        extra: { standaloneRoot: tmpStandaloneRoot, legacyPaths: [] },
        expectedCode: 'MIHOMO_ENV_INVALID',
      },
      {
        label: 'cli-missing-file',
        argv: ['--mihomo', path.join(entryTmp, 'no-such-core.exe')],
        env: { UI_DIST_DIR: tmpDistDir, MIHOMO_BIN: resolvedCore.path },
        extra: { standaloneRoot: tmpStandaloneRoot, legacyPaths: [] },
        expectedCode: 'MIHOMO_EXPLICIT_NOT_FOUND',
      },
      {
        label: 'cli-nonzero-capability',
        argv: ['--mihomo', realNonOpenVpnExe],
        env: { UI_DIST_DIR: tmpDistDir },
        extra: { standaloneRoot: tmpStandaloneRoot, legacyPaths: [] },
        expectedCode: 'MIHOMO_OPENVPN_UNSUPPORTED',
      },
      {
        label: 'programmatic-empty',
        argv: [],
        env: { UI_DIST_DIR: tmpDistDir, MIHOMO_BIN: resolvedCore.path },
        extra: { mihomo: '', standaloneRoot: tmpStandaloneRoot, legacyPaths: [] },
        expectedCode: 'MIHOMO_EXPLICIT_INVALID',
      },
    ]

    for (const nc of negativeCases) {
      const negStateDir = path.join(entryTmp, `state-neg-${nc.label}`)
      const parsed = parseArgs(
        [
          ...nc.argv,
          '--no-window',
          '--no-sysproxy',
          '--state',
          negStateDir,
          '--clash-dir',
          tmpClashDir,
          '--archive-dir',
          tmpArchiveDir,
        ],
        nc.env,
      )
      await assert.rejects(
        () => startDesktopClient({ ...parsed, ...nc.extra }),
        (err) => err && err.code === nc.expectedCode,
        `negative case ${nc.label} must fail with ${nc.expectedCode}`,
      )
      assert.equal(
        fs.existsSync(negStateDir),
        false,
        `negative case ${nc.label} must abort BEFORE creating stateDir / importing subscriptions / touching proxy`,
      )
    }
  } finally {
    fs.rmSync(entryTmp, { recursive: true, force: true })
  }

  console.log(
    `[PASS] Batch F2 (P2-09) real startDesktopClient(parseArgs) 6-positive/7-negative matrix, path-independent exit-0 OpenVPN check, and real Mihomo (${resolvedCore.source}) verified.`,
  )
}

async function testR2702SourceQualificationRevocationAndManualPrimary() {
  const { pathToFileURL } = require('node:url')
  const {
    parseStrictNonNegativeInt,
    parseVpnGateCsv,
    readSourceMetaStore,
    writeSourceMetaStore,
    mergeSourceMetaObservations,
    evaluateSourceQualification,
    loadCachedOvpnCandidates,
    computeProxyConfigFingerprint,
    atomicWrite,
    SOURCE_META_MAX_AGE_MS,
  } = require('./runtime/ovpn-feed.cjs')
  const {
    createLineEngine,
    planScreeningCandidates,
    buildEnginePublishPlan,
    syncPatrolQualityState,
    readQualityState,
    writeQualityState,
    readPrimaryKeys,
    selectEngineAutoFailoverCandidates,
    screenCandidateWithDeps,
  } = require('./runtime/line-engine.cjs')
  const { readArchiveSnapshot } = require('./runtime/desktop-client.cjs')
  const qualityLib = await import(
    pathToFileURL(path.join(REPO_ROOT, 'src', 'services', 'quality-library.ts')).href
  )
  const composerLib = await import(
    pathToFileURL(path.join(REPO_ROOT, 'src', 'services', 'profile-composer.ts')).href
  )

  const makeOvpnB64 = (ip, port, extraLine = 'cipher AES-256-GCM') => {
    const text = [
      'client',
      'dev tun',
      'proto tcp',
      `remote ${ip} ${port}`,
      extraLine,
      '<ca>',
      '-----BEGIN CERTIFICATE-----',
      'MIIBTESTCA',
      '-----END CERTIFICATE-----',
      '</ca>',
      '<cert>',
      '-----BEGIN CERTIFICATE-----',
      'MIIBTESTCERT',
      '-----END CERTIFICATE-----',
      '</cert>',
      '<key>',
      '-----BEGIN PRIVATE KEY-----',
      'MIIBTESTKEY',
      '-----END PRIVATE KEY-----',
      '</key>',
    ].join('\n')
    return Buffer.from(text, 'utf8').toString('base64')
  }

  const makeCsv = (rows, headers = 'HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64') =>
    ['*vpn_servers', `#${headers}`, ...rows, '*'].join('\n')

  const makeRow = ({
    host = 'vpn-test',
    ip = '198.51.100.10',
    speed = '700000001',
    country = 'JP',
    sessions = '12',
    totalUsers = '99999',
    b64,
  }) =>
    [
      host,
      ip,
      '100',
      '20',
      speed,
      country === 'JP' ? 'Japan' : 'Other',
      country,
      sessions,
      '10000',
      totalUsers,
      '1000',
      '2weeks',
      'op',
      '',
      b64 ?? makeOvpnB64(ip, 1194),
    ].join(',')

  // 1. Strict decimal safe-integer checks & boundary matrix
  assert.equal(parseStrictNonNegativeInt('0'), 0)
  assert.equal(parseStrictNonNegativeInt('99999'), 99999)
  assert.equal(parseStrictNonNegativeInt('700000001'), 700000001)
  for (const bad of ['', '   ', '-1', '+1', '1.5', '1e2', '1E2', '10,000', 'NaN', '700Mbps', null, undefined]) {
    assert.equal(parseStrictNonNegativeInt(bad), null, `invalid integer must fail: ${String(bad)}`)
  }

  const t1 = 1_800_000_000_000
  const b64GoodZero = makeOvpnB64('198.51.100.11', 1194)
  const b64Good99999 = makeOvpnB64('198.51.100.12', 1194)
  const boundaryCsv = makeCsv([
    makeRow({ ip: '198.51.100.11', speed: '700000001', totalUsers: '0', b64: b64GoodZero }),
    makeRow({ ip: '198.51.100.12', speed: '700000001', totalUsers: '99999', b64: b64Good99999 }),
    makeRow({ ip: '198.51.100.13', speed: '700000000', totalUsers: '50000' }), // exact 700 Mbps -> disqualified
    makeRow({ ip: '198.51.100.14', speed: '900000000', totalUsers: '100000' }), // exact 100000 -> disqualified
    makeRow({ ip: '198.51.100.15', speed: '900000000', totalUsers: '-1' }),
    makeRow({ ip: '198.51.100.16', speed: '900000000', totalUsers: '' }),
    makeRow({ ip: '198.51.100.17', speed: '900000000', totalUsers: '   ' }),
    makeRow({ ip: '198.51.100.18', speed: '900000000', totalUsers: '1.5' }),
    makeRow({ ip: '198.51.100.19', speed: '900000000', totalUsers: '1e2' }),
    makeRow({ ip: '198.51.100.20', speed: '900000000', totalUsers: 'NaN' }),
    makeRow({ ip: '198.51.100.21', speed: '900000000', totalUsers: '100', country: 'US' }),
    makeRow({ ip: '198.51.100.22', speed: '700000001.5', totalUsers: '100' }),
    makeRow({ ip: '198.51.100.23', speed: '1e9', totalUsers: '100' }),
  ])
  const parsedBoundary = parseVpnGateCsv(boundaryCsv, { now: t1 })
  assert.equal(parsedBoundary.eligible, 2, 'only literal 0 and 99999 with 700000001 bps in JP pass')
  assert.equal(parsedBoundary.disqualified, 3, '700M, 100000 users, and US are disqualified')
  assert.equal(parsedBoundary.invalidMeta, 8, 'empty/space/-1/1.5/1e2/NaN/bad-speed are invalid_meta')
  assert.equal(parsedBoundary.observations.length, 13, 'all parseable rows emit observations for cross-round revocation')

  // CSV missing TotalUsers column MUST NOT substitute NumVpnSessions
  const noTotalUsersCsv = makeCsv(
    [
      [
        'vpn-no-col',
        '198.51.100.25',
        '100',
        '20',
        '900000000',
        'Japan',
        'JP',
        '5',
        '10000',
        '1000',
        '2weeks',
        'op',
        '',
        makeOvpnB64('198.51.100.25', 1194),
      ].join(','),
    ],
    'HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64',
  )
  const parsedNoCol = parseVpnGateCsv(noTotalUsersCsv, { now: t1 })
  assert.equal(parsedNoCol.eligible, 0)
  assert.equal(parsedNoCol.invalidMeta, 1)

  // 2. End-to-end cross-round revocation (99999 -> 100000 -> stale out-of-order -> restart -> re-qualify),
  //    fingerprint tamper, legacy no-meta file, expiry, partial feed, download failure, and manual primary!
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-r2702-'))
  try {
    const engDir = path.join(tmp, 'engine')
    const profilesDir = path.join(engDir, 'profiles')
    const metaFile = path.join(engDir, 'source-meta.json')
    fs.mkdirSync(profilesDir, { recursive: true })

    // Seed two eligible profiles from Round 1 (t1) + one legacy profile with NO source-meta
    const pPrimary = parsedBoundary.profiles[0] // 198.51.100.11 (TotalUsers=0)
    const pRevoke = parsedBoundary.profiles[1] // 198.51.100.12 (TotalUsers=99999)
    atomicWrite(path.join(profilesDir, pPrimary.filename), pPrimary.text)
    atomicWrite(path.join(profilesDir, pRevoke.filename), pRevoke.text)
    const legacyParsed = parseVpnGateCsv(
      makeCsv([makeRow({ ip: '198.51.100.30', speed: '900000000', totalUsers: '100' })]),
      { now: t1 },
    ).profiles[0]
    atomicWrite(path.join(profilesDir, legacyParsed.filename), legacyParsed.text)

    // Write Round 1 source-meta ONLY for pPrimary & pRevoke (legacyParsed has NO source-meta!)
    const m1 = mergeSourceMetaObservations(
      readSourceMetaStore(metaFile),
      [pPrimary.sourceMeta, pRevoke.sourceMeta],
      { markFeedSuccess: true, now: t1 },
    )
    writeSourceMetaStore(metaFile, m1.store)

    const cached1 = loadCachedOvpnCandidates(profilesDir)
    const plan1 = planScreeningCandidates({
      cached: cached1,
      favoriteIds: new Set([legacyParsed.profileId]),
      sourceMeta: readSourceMetaStore(metaFile),
      enforceSourceGate: true,
      now: t1 + 1000,
      qualityLib,
    })
    assert.deepEqual(
      plan1.toTest.map((n) => n.name.toUpperCase()).sort(),
      [pPrimary.profileId, pRevoke.profileId].sort(),
      'eligible profiles enter screening while no-meta legacy favorite is excluded',
    )
    assert.equal(
      plan1.skippedBySourceGate.some(
        (x) => x.id === legacyParsed.profileId && x.status === 'missing_meta',
      ),
      true,
    )

    // Create engine instance, favorite all three, designate pPrimary & pRevoke as manual primaries,
    // and populate fresh passed quality-state for all three.
    const cond = {
      ...qualityLib.createDefaultScreeningConditions(),
      maxFraudScore: 7,
      requireResidential: true,
      minMbps: 0,
      maxDelayMs: 0,
      targetCountries: ['JP'],
    }
    const labelPrimary = `OVPN TCP | 60.0 Mbps / 70 ms | 住宅·风险1 | JP 东京 | 203.0.113.11 | ${pPrimary.hash.slice(0, 8)}`
    const labelRevoke = `OVPN TCP | 55.0 Mbps / 75 ms | 住宅·风险2 | JP 大阪 | 203.0.113.12 | ${pRevoke.hash.slice(0, 8)}`
    const labelLegacy = `OVPN TCP | 50.0 Mbps / 80 ms | 住宅·风险2 | JP 东京 | 203.0.113.30 | ${legacyParsed.hash.slice(0, 8)}`

    const eng1 = createLineEngine({
      engineDir: engDir,
      mihomoBin: resolveVerifyMihomoBin().path,
      qualityLib,
      composerLib,
      getActiveConfig: () => ({ proxies: [], 'proxy-groups': [], rules: [] }),
      onPublishExits: async () => ({ published: 0 }),
      nowFn: () => t1 + 5000,
      autoSchedule: false,
    })
    try {
      // Non-favorite primary designation MUST fail with PRIMARY_REQUIRES_FAVORITE (never auto-favorites!)
      assert.throws(
        () => eng1.togglePrimary({ label: labelPrimary, primary: true }),
        (err) => err && err.code === 'PRIMARY_REQUIRES_FAVORITE',
      )

      // Seed stable-labels.json so toggleFavorite resolves cached .ovpn candidates by display label
      const labelsMap = {
        [pPrimary.profileId]: labelPrimary,
        [pRevoke.profileId]: labelRevoke,
        [legacyParsed.profileId]: labelLegacy,
      }
      atomicWrite(path.join(engDir, 'stable-labels.json'), JSON.stringify(labelsMap, null, 2))

      const f1 = await eng1.toggleFavorite({ label: labelPrimary, favorite: true })
      const f2 = await eng1.toggleFavorite({ label: labelRevoke, favorite: true })
      const f3 = await eng1.toggleFavorite({ label: labelLegacy, favorite: true })

      // Designate multiple manual primaries without changing node names or YAML
      const pr1 = eng1.togglePrimary({ key: f1.key, label: labelPrimary, primary: true })
      const pr2 = eng1.togglePrimary({ key: f2.key, label: labelRevoke, primary: true })
      const pr3 = eng1.togglePrimary({ key: f3.key, label: labelLegacy, primary: true })
      assert.equal(pr1.primary, true)
      assert.equal(pr2.primary, true)
      assert.equal(pr3.primary, true)
      assert.deepEqual(readPrimaryKeys(engDir), [f1.key, f2.key, f3.key])

      // Seed fresh online passed quality entries for all three
      const qState = readQualityState(engDir)
      for (const [prof, lbl, ip] of [
        [pPrimary, labelPrimary, '203.0.113.11'],
        [pRevoke, labelRevoke, '203.0.113.12'],
        [legacyParsed, labelLegacy, '203.0.113.30'],
      ]) {
        const created = qualityLib.createQualityEntry({
          identity: prof.profileId,
          protocol: 'openvpn',
          displayName: lbl,
          source: 'vpngate',
          favorite: true,
        })
        qState.entries[prof.profileId] = {
          ...qualityLib.applyScreeningResult(
            created,
            { exitIp: ip, countryCode: 'JP', fraudScore: 2, residential: true, speedMbps: 55, delayMs: 75 },
            cond,
            t1 + 4000,
          ).entry,
          primary: true,
        }
      }
      writeQualityState(engDir, qState)

      // Before revocation: pPrimary & pRevoke are eligible Tier 1 primaries; legacyParsed is excluded (missing_meta)
      const foBefore = eng1.getAutoFailoverCandidates({ now: t1 + 10_000 })
      assert.deepEqual(
        foBefore.primaries.map((e) => e.identity).sort(),
        [pPrimary.profileId, pRevoke.profileId].sort(),
      )
      assert.equal(
        foBefore.excluded.some((x) => x.identity === legacyParsed.profileId && x.reason === 'source_missing_meta'),
        true,
      )

      // Round 2 (t2): EXACT SAME pRevoke config now has TotalUsers=100000 -> cross-round REVOCATION!
      const t2 = t1 + 60_000
      const round2Parsed = parseVpnGateCsv(
        makeCsv([
          makeRow({ ip: '198.51.100.12', speed: '700000001', totalUsers: '100000', b64: b64Good99999 }),
        ]),
        { now: t2 },
      )
      assert.equal(round2Parsed.eligible, 0)
      assert.equal(round2Parsed.disqualified, 1)
      assert.equal(round2Parsed.observations[0].configHash, pRevoke.hash, 'identical full configHash')
      const m2 = mergeSourceMetaObservations(
        readSourceMetaStore(metaFile),
        round2Parsed.observations,
        { markFeedSuccess: true, now: t2 },
      )
      assert.equal(m2.revoked, 1)
      // Partial feed omitted pPrimary -> pPrimary MUST retain original t1 observedAt untouched!
      assert.equal(m2.store.entries[pPrimary.profileId].observedAt, t1)
      assert.equal(m2.store.entries[pRevoke.profileId].qualification, 'disqualified')

      // Stale out-of-order response (t1 + 30s < t2) with TotalUsers=99999 MUST NOT overwrite revocation!
      const staleObs = parseVpnGateCsv(
        makeCsv([
          makeRow({ ip: '198.51.100.12', speed: '700000001', totalUsers: '99999', b64: b64Good99999 }),
        ]),
        { now: t1 + 30_000 },
      ).observations
      const mStale = mergeSourceMetaObservations(m2.store, staleObs, { now: t1 + 30_000 })
      assert.equal(mStale.ignoredStale, 1)
      assert.equal(mStale.store.entries[pRevoke.profileId].qualification, 'disqualified')
      writeSourceMetaStore(metaFile, mStale.store)

      // Patrol ok on revoked node MUST NOT rehabilitate source eligibility
      syncPatrolQualityState({
        engineDir: engDir,
        patrolResults: [{ key: f2.key, name: labelRevoke, state: 'ok', ip: '203.0.113.12', ms: 70 }],
        labels: labelsMap,
        favoriteIds: new Set([pPrimary.profileId, pRevoke.profileId, legacyParsed.profileId]),
        now: t2 + 5000,
        qualityLib,
      })

      // Mark pRevoke as recheck_needed too -> even forced-recheck + favorite + primary MUST NOT bypass source gate!
      const qRev = readQualityState(engDir)
      qRev.entries[pRevoke.profileId].liveStatus = 'recheck_needed'
      qRev.entries[pRevoke.profileId].recheckReason = 'ip_changed'
      writeQualityState(engDir, qRev)
    } finally {
      await eng1.dispose()
    }

    // Restart engine from disk: verify primaries preserved, revoked excluded across ALL paths,
    // manual favorite files untouched, and readArchiveSnapshot exposes primary-lines.json + source-meta.json!
    const tAfterRestart = t1 + 120_000
    const eng2 = createLineEngine({
      engineDir: engDir,
      mihomoBin: resolveVerifyMihomoBin().path,
      qualityLib,
      composerLib,
      getActiveConfig: () => ({ proxies: [], 'proxy-groups': [], rules: [] }),
      onPublishExits: async () => ({ published: 0 }),
      nowFn: () => tAfterRestart,
      autoSchedule: false,
    })
    try {
      const st2 = eng2.getStatus()
      assert.equal(st2.counts.primaries, 3, 'primaries survive restart')
      assert.equal(st2.counts.favorites, 3, 'old/revoked favorites are NOT deleted')

      const snap = readArchiveSnapshot(engDir)
      assert.ok(snap['primary-lines.json'], 'archive snapshot includes primary-lines.json')
      assert.ok(snap['source-meta.json'], 'archive snapshot includes source-meta.json')
      assert.ok(!snap['source-meta.json'].includes('BEGIN PRIVATE KEY'), 'source-meta contains zero credentials')

      // Screening plan after restart excludes revoked pRevoke (even as favorite + primary + forced-recheck!)
      const cachedAfter = loadCachedOvpnCandidates(profilesDir)
      const planAfter = planScreeningCandidates({
        cached: cachedAfter,
        favoriteIds: new Set([pPrimary.profileId, pRevoke.profileId, legacyParsed.profileId]),
        qualityState: readQualityState(engDir),
        sourceMeta: readSourceMetaStore(metaFile),
        enforceSourceGate: true,
        now: tAfterRestart,
        qualityLib,
      })
      assert.deepEqual(
        planAfter.toTest.map((n) => n.name.toUpperCase()),
        [pPrimary.profileId],
      )
      assert.equal(
        planAfter.skippedBySourceGate.some(
          (x) => x.id === pRevoke.profileId && x.status === 'disqualified',
        ),
        true,
      )

      // Automatic candidate publish plan excludes revoked non-favorite candidate
      const byId = new Map(cachedAfter.map((c) => [c.node.name.toUpperCase(), c]))
      const pubRevoked = buildEnginePublishPlan({
        latestFavorites: [],
        passedRows: [
          {
            Profile: pRevoke.profileId,
            Status: 'Passed',
            ExitIP: '203.0.113.12',
            Country: 'JP',
            FraudScore: 2,
            Residential: true,
            Mbps: 55,
            DelayMs: 75,
            CheckedAt: new Date(tAfterRestart).toISOString(),
          },
        ],
        byProfileId: byId,
        labels: {},
        qualityState: readQualityState(engDir),
        conditions: { ...cond, publishMode: 'tested' },
        sourceMeta: readSourceMetaStore(metaFile),
        enforceSourceGate: true,
        now: tAfterRestart,
        qualityLib,
      })
      assert.equal(pubRevoked.publishExits.length, 0, 'revoked non-favorite candidate must not auto-publish')

      // Auto-failover after restart excludes pRevoke (disqualified) & legacyParsed (missing_meta), keeps pPrimary
      const foAfter = eng2.getAutoFailoverCandidates({ now: tAfterRestart })
      assert.deepEqual(foAfter.primaries.map((e) => e.identity), [pPrimary.profileId])
      assert.equal(
        foAfter.excluded.some((x) => x.identity === pRevoke.profileId && x.reason === 'source_disqualified'),
        true,
      )

      // Expiry check: advancing past SOURCE_META_MAX_AGE_MS expires pPrimary without deleting files
      const foExpired = eng2.getAutoFailoverCandidates({
        now: t1 + SOURCE_META_MAX_AGE_MS + 1000,
        maxQualityAgeMs: SOURCE_META_MAX_AGE_MS * 2,
      })
      assert.equal(foExpired.primaries.length, 0)
      assert.equal(
        foExpired.excluded.some((x) => x.identity === pPrimary.profileId && x.reason === 'source_expired'),
        true,
      )

      // Round 3: Fresh valid observation (TotalUsers=99998) re-qualifies pRevoke for screening,
      // while auto-failover STILL stays blocked until full re-screening clears recheck_needed!
      const t3 = tAfterRestart + 10_000
      const round3Obs = parseVpnGateCsv(
        makeCsv([
          makeRow({ ip: '198.51.100.12', speed: '700000001', totalUsers: '99998', b64: b64Good99999 }),
        ]),
        { now: t3 },
      ).observations
      const m3 = mergeSourceMetaObservations(readSourceMetaStore(metaFile), round3Obs, {
        markFeedSuccess: true,
        now: t3,
      })
      writeSourceMetaStore(metaFile, m3.store)
      const planRequal = planScreeningCandidates({
        cached: cachedAfter,
        favoriteIds: new Set([pPrimary.profileId, pRevoke.profileId]),
        qualityState: readQualityState(engDir),
        sourceMeta: readSourceMetaStore(metaFile),
        enforceSourceGate: true,
        now: t3 + 1000,
        qualityLib,
      })
      assert.equal(
        planRequal.toTest.some((n) => n.name.toUpperCase() === pRevoke.profileId),
        true,
        're-qualified node enters screening first',
      )
      const foBeforeRescreen = eng2.getAutoFailoverCandidates({ now: t3 + 1000 })
      assert.equal(
        foBeforeRescreen.excluded.some((x) => x.identity === pRevoke.profileId && x.reason === 'live_recheck_needed'),
        true,
        're-qualified node cannot auto-takeover before completing full re-screening',
      )

      // In-place `.ovpn` tamper keeping identical filename MUST fail fingerprint verification!
      const origOvpnPath = path.join(profilesDir, pPrimary.filename)
      const origOvpnText = fs.readFileSync(origOvpnPath, 'utf8')
      fs.writeFileSync(origOvpnPath, origOvpnText.replace('AES-256-GCM', 'AES-128-CBC'), 'utf8')
      const tamperedCached = loadCachedOvpnCandidates(profilesDir)
      const tamperedItem = tamperedCached.find((c) => c.filename === pPrimary.filename)
      assert.equal(tamperedItem.hashMatchesFilename, false)
      const tamperedPlan = planScreeningCandidates({
        cached: tamperedCached,
        favoriteIds: new Set([pPrimary.profileId]),
        sourceMeta: readSourceMetaStore(metaFile),
        enforceSourceGate: true,
        now: t3 + 2000,
        qualityLib,
      })
      assert.equal(
        tamperedPlan.skippedBySourceGate.some(
          (x) => x.id === pPrimary.profileId && x.status === 'fingerprint_mismatch',
        ),
        true,
        'in-place modified .ovpn under same filename must never inherit old source-meta',
      )
      // Restore original .ovpn
      fs.writeFileSync(origOvpnPath, origOvpnText, 'utf8')

      // Tampering a favorite JSON proxy field must also break proxyFingerprint check
      const favKey1 = crypto.createHash('sha256').update(labelPrimary, 'utf8').digest('hex')
      const favPath1 = path.join(engDir, 'favorites', `${favKey1}.json`)
      const favObj1 = JSON.parse(fs.readFileSync(favPath1, 'utf8'))
      const tamperedFavObj = { ...favObj1, cipher: 'AES-128-CBC' }
      assert.notEqual(
        computeProxyConfigFingerprint(tamperedFavObj),
        computeProxyConfigFingerprint(favObj1),
      )
      const foTamperedFav = selectEngineAutoFailoverCandidates({
        engineDir: engDir,
        favorites: [tamperedFavObj],
        conditions: cond,
        now: t3 + 2000,
        qualityLib,
        composerLib,
      })
      assert.equal(foTamperedFav.primaries.length, 0)
      assert.equal(
        foTamperedFav.excluded.some((x) => x.identity === pPrimary.profileId && x.reason === 'source_fingerprint_mismatch'),
        true,
      )

      // Unfavoriting a primary MUST automatically revoke its primary designation!
      const unfav = await eng2.toggleFavorite({ key: favKey1, label: labelPrimary, favorite: false })
      assert.equal(unfav.favorite, false)
      assert.equal(readPrimaryKeys(engDir).includes(favKey1), false, 'unfavoriting revokes primary key')
      assert.equal(readQualityState(engDir).entries[pPrimary.profileId].primary, false)

      // Real exit check in screenCandidateWithDeps: US rejected, JP+risk7 passes even with null geo, JP+risk8 rejected
      const rowUs = await screenCandidateWithDeps({
        bench: { endpoint: { port: 1 }, benchNameOf: (n) => n.name },
        slot: { name: 'S1', port: 1081 },
        node: { name: pPrimary.profileId, type: 'openvpn', proto: 'tcp', server: '198.51.100.11', port: 1194 },
        frontName: 'HK-01',
        entryPort: 1080,
        cond,
        mihomoApiFn: async (_ep, route) => (route.includes('/delay') ? { delay: 80 } : {}),
        httpsDownloadFn: async ({ host }) =>
          host === 'my.ippure.com'
            ? JSON.stringify({ ip: '203.0.113.88', fraudScore: 1, isResidential: true, countryCode: 'US', region: 'CA', city: 'LA' })
            : JSON.stringify({ mbps: 90 }),
        lookupGeoFn: async () => null,
        qualityLib,
      })
      assert.equal(rowUs.Status, 'Filtered')
      assert.match(rowUs.Detail, /exit_country_mismatch/)

      const rowRisk7 = await screenCandidateWithDeps({
        bench: { endpoint: { port: 1 }, benchNameOf: (n) => n.name },
        slot: { name: 'S1', port: 1081 },
        node: { name: pPrimary.profileId, type: 'openvpn', proto: 'tcp', server: '198.51.100.11', port: 1194 },
        frontName: 'HK-01',
        entryPort: 1080,
        cond,
        mihomoApiFn: async (_ep, route) => (route.includes('/delay') ? { delay: 95 } : {}),
        httpsDownloadFn: async ({ host }) =>
          host === 'my.ippure.com'
            ? JSON.stringify({ ip: '203.0.113.89', fraudScore: 7, isResidential: true, countryCode: 'JP', region: '', city: '' })
            : JSON.stringify({ mbps: 12 }),
        lookupGeoFn: async () => null,
        qualityLib,
      })
      assert.equal(rowRisk7.Status, 'Passed', 'risk=7 in JP with empty display location passes when minMbps=0/maxDelayMs=0')

      const rowRisk8 = await screenCandidateWithDeps({
        bench: { endpoint: { port: 1 }, benchNameOf: (n) => n.name },
        slot: { name: 'S1', port: 1081 },
        node: { name: pPrimary.profileId, type: 'openvpn', proto: 'tcp', server: '198.51.100.11', port: 1194 },
        frontName: 'HK-01',
        entryPort: 1080,
        cond,
        mihomoApiFn: async (_ep, route) => (route.includes('/delay') ? { delay: 95 } : {}),
        httpsDownloadFn: async ({ host }) =>
          host === 'my.ippure.com'
            ? JSON.stringify({ ip: '203.0.113.90', fraudScore: 8, isResidential: true, countryCode: 'JP', region: 'Tokyo', city: 'Minato' })
            : JSON.stringify({ mbps: 90 }),
        lookupGeoFn: async () => null,
        qualityLib,
      })
      assert.equal(rowRisk8.Status, 'Filtered')
      assert.match(rowRisk8.Detail, /fraud_score_exceeded/)
    } finally {
      await eng2.dispose()
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }

  // 3. R27-02a / 02b / 02c Round 2 closure regressions (WITHOUT manually writing recheck_needed!)
  {
    const { createProfilePublisher } = require('./runtime/profile-publisher.cjs')
    const { settleScreeningRound } = require('./runtime/line-engine.cjs')
    const r2Tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-r2702-r2-'))
    try {
      // --- R27-02a: Qualification epoch across Primary, Backup, Non-Favorite + Continuous Refresh ---
      const dirA = path.join(r2Tmp, 'case-a')
      const profDirA = path.join(dirA, 'profiles')
      const metaFileA = path.join(dirA, 'source-meta.json')
      fs.mkdirSync(profDirA, { recursive: true })

      const b64Prim = makeOvpnB64('198.51.100.61', 1194)
      const b64Back = makeOvpnB64('198.51.100.62', 1194)
      const b64NonFav = makeOvpnB64('198.51.100.63', 1194)
      const b64Cont = makeOvpnB64('198.51.100.64', 1194)
      const tA1 = 1_810_000_000_000

      const pA1 = parseVpnGateCsv(
        makeCsv([
          makeRow({ ip: '198.51.100.61', speed: '800000000', totalUsers: '99999', b64: b64Prim }),
          makeRow({ ip: '198.51.100.62', speed: '800000000', totalUsers: '1000', b64: b64Back }),
          makeRow({ ip: '198.51.100.63', speed: '800000000', totalUsers: '2000', b64: b64NonFav }),
          makeRow({ ip: '198.51.100.64', speed: '800000000', totalUsers: '3000', b64: b64Cont }),
        ]),
        { now: tA1 },
      )
      for (const p of pA1.profiles) atomicWrite(path.join(profDirA, p.filename), p.text)
      writeSourceMetaStore(
        metaFileA,
        mergeSourceMetaObservations(readSourceMetaStore(metaFileA), pA1.observations, {
          markFeedSuccess: true,
          now: tA1,
        }).store,
      )

      const [profPrim, profBack, profNonFav, profCont] = pA1.profiles
      const lblPrim = `OVPN TCP | 60.0 Mbps / 70 ms | 住宅·风险1 | JP 东京 | 203.0.113.61 | ${profPrim.hash.slice(0, 8)}`
      const lblBack = `OVPN TCP | 55.0 Mbps / 75 ms | 住宅·风险2 | JP 大阪 | 203.0.113.62 | ${profBack.hash.slice(0, 8)}`
      const lblNonFav = `OVPN TCP | 50.0 Mbps / 80 ms | 住宅·风险2 | JP 东京 | 203.0.113.63 | ${profNonFav.hash.slice(0, 8)}`
      const lblCont = `OVPN TCP | 65.0 Mbps / 65 ms | 住宅·风险1 | JP 东京 | 203.0.113.64 | ${profCont.hash.slice(0, 8)}`
      atomicWrite(
        path.join(dirA, 'stable-labels.json'),
        JSON.stringify(
          {
            [profPrim.profileId]: lblPrim,
            [profBack.profileId]: lblBack,
            [profNonFav.profileId]: lblNonFav,
            [profCont.profileId]: lblCont,
          },
          null,
          2,
        ),
      )

      const engA1 = createLineEngine({
        engineDir: dirA,
        mihomoBin: resolveVerifyMihomoBin().path,
        qualityLib,
        composerLib,
        getActiveConfig: () => ({ proxies: [], 'proxy-groups': [], rules: [] }),
        onPublishExits: async () => ({ published: 0 }),
        nowFn: () => tA1 + 5000,
        autoSchedule: false,
      })
      try {
        const favPrim = await engA1.toggleFavorite({ label: lblPrim, favorite: true })
        await engA1.toggleFavorite({ label: lblBack, favorite: true })
        const favCont = await engA1.toggleFavorite({ label: lblCont, favorite: true })
        engA1.togglePrimary({ key: favPrim.key, label: lblPrim, primary: true })
        engA1.togglePrimary({ key: favCont.key, label: lblCont, primary: true })

        // Real T1 screening settlement for all 4 (NO manual recheck_needed mutation!)
        const cachedA1 = loadCachedOvpnCandidates(profDirA)
        const byIdA1 = new Map(cachedA1.map((c) => [c.node.name.toUpperCase(), c]))
        const defaultEngineCond = {
          ...qualityLib.createDefaultScreeningConditions(),
          countries: ['JP'],
          favoriteMode: 'manual',
          minMbps: 0,
          maxDelayMs: 0,
        }
        await settleScreeningRound({
          engineDir: dirA,
          rows: [
            { Profile: profPrim.profileId, Status: 'Passed', ExitIP: '203.0.113.61', Country: 'JP', FraudScore: 1, Residential: true, Mbps: 60, DelayMs: 70, CheckedAt: new Date(tA1 + 4000).toISOString() },
            { Profile: profBack.profileId, Status: 'Passed', ExitIP: '203.0.113.62', Country: 'JP', FraudScore: 2, Residential: true, Mbps: 55, DelayMs: 75, CheckedAt: new Date(tA1 + 4000).toISOString() },
            { Profile: profNonFav.profileId, Status: 'Passed', ExitIP: '203.0.113.63', Country: 'JP', FraudScore: 2, Residential: true, Mbps: 50, DelayMs: 80, CheckedAt: new Date(tA1 + 4000).toISOString() },
            { Profile: profCont.profileId, Status: 'Passed', ExitIP: '203.0.113.64', Country: 'JP', FraudScore: 1, Residential: true, Mbps: 65, DelayMs: 65, CheckedAt: new Date(tA1 + 4000).toISOString() },
          ],
          byProfileId: byIdA1,
          conditions: defaultEngineCond,
          sourceMeta: readSourceMetaStore(metaFileA),
          enforceSourceGate: true,
          now: tA1 + 4000,
          qualityLib,
          composerLib,
        })
        const foT1 = engA1.getAutoFailoverCandidates({ now: tA1 + 10_000 })
        assert.deepEqual(foT1.primaries.map((e) => e.identity).sort(), [profPrim.profileId, profCont.profileId].sort())
        assert.deepEqual(foT1.backups.map((e) => e.identity), [profBack.profileId])
      } finally {
        await engA1.dispose()
      }

      // T2: Primary -> TotalUsers=100000 (disqualified), Backup -> Speed=600Mbps (disqualified),
      //     NonFav -> TotalUsers="" (invalid_meta), Cont -> continuous valid refresh!
      const tA2 = tA1 + 60_000
      const pA2 = parseVpnGateCsv(
        makeCsv([
          makeRow({ ip: '198.51.100.61', speed: '800000000', totalUsers: '100000', b64: b64Prim }),
          makeRow({ ip: '198.51.100.62', speed: '600000000', totalUsers: '1000', b64: b64Back }),
          makeRow({ ip: '198.51.100.63', speed: '800000000', totalUsers: '', b64: b64NonFav }),
          makeRow({ ip: '198.51.100.64', speed: '850000000', totalUsers: '3100', b64: b64Cont }),
        ]),
        { now: tA2 },
      )
      writeSourceMetaStore(
        metaFileA,
        mergeSourceMetaObservations(readSourceMetaStore(metaFileA), pA2.observations, {
          markFeedSuccess: true,
          now: tA2,
        }).store,
      )

      // T3: Primary -> 99998, Backup -> 850Mbps, NonFav -> 2100 (all re-qualify!), Cont unlisted in partial feed!
      const tA3 = tA2 + 60_000
      const pA3 = parseVpnGateCsv(
        makeCsv([
          makeRow({ ip: '198.51.100.61', speed: '800000000', totalUsers: '99998', b64: b64Prim }),
          makeRow({ ip: '198.51.100.62', speed: '850000000', totalUsers: '1000', b64: b64Back }),
          makeRow({ ip: '198.51.100.63', speed: '800000000', totalUsers: '2100', b64: b64NonFav }),
        ]),
        { now: tA3 },
      )
      writeSourceMetaStore(
        metaFileA,
        mergeSourceMetaObservations(readSourceMetaStore(metaFileA), pA3.observations, {
          markFeedSuccess: true,
          now: tA3,
        }).store,
      )

      // Rebuild engine at T3 (WITHOUT touching quality-state.json!):
      // - Cont (continuous valid, never revoked) STILL eligible Tier 1 primary!
      // - Primary & Backup MUST BE 0 (old T1 quality CANNOT resurrect after T2 revocation + T3 re-qual)!
      // - NonFav MUST enter planScreeningCandidates (old T1 30d pass cooldown bypassed after revocation)!
      const engA2 = createLineEngine({
        engineDir: dirA,
        mihomoBin: resolveVerifyMihomoBin().path,
        qualityLib,
        composerLib,
        getActiveConfig: () => ({ proxies: [], 'proxy-groups': [], rules: [] }),
        onPublishExits: async () => ({ published: 0 }),
        nowFn: () => tA3 + 5000,
        autoSchedule: false,
      })
      try {
        const foT3 = engA2.getAutoFailoverCandidates({ now: tA3 + 5000 })
        assert.deepEqual(
          foT3.primaries.map((e) => e.identity),
          [profCont.profileId],
          'ONLY continuously qualified Cont may remain primary; revoked->requalified Prim must NOT resurrect old T1 quality!',
        )
        assert.deepEqual(foT3.backups, [], 'revoked->requalified Backup must NOT resurrect old T1 quality!')
        const exT3 = Object.fromEntries(foT3.excluded.map((x) => [x.identity, x.reason]))
        assert.equal(exT3[profPrim.profileId], 'quality_predates_source_requalification')
        assert.equal(exT3[profBack.profileId], 'quality_predates_source_requalification')

        const planT3 = planScreeningCandidates({
          cached: loadCachedOvpnCandidates(profDirA),
          favoriteIds: new Set([profPrim.profileId, profBack.profileId, profCont.profileId]),
          cooldowns: new Set([profNonFav.profileId]),
          qualityState: readQualityState(dirA),
          sourceMeta: readSourceMetaStore(metaFileA),
          enforceSourceGate: true,
          now: tA3 + 5000,
          qualityLib,
        })
        assert.equal(
          planT3.toTest.some((n) => n.name.toUpperCase() === profNonFav.profileId),
          true,
          're-qualified non-favorite MUST bypass old T1 pass cooldown to re-screen',
        )
        assert.equal(planT3.recheckForced.includes(profNonFav.profileId), true)

        // Fresh T4 screening restores Primary & Backup to their exact original tiers!
        const tA4 = tA3 + 15_000
        const byIdA4 = new Map(loadCachedOvpnCandidates(profDirA).map((c) => [c.node.name.toUpperCase(), c]))
        await settleScreeningRound({
          engineDir: dirA,
          rows: [
            { Profile: profPrim.profileId, Status: 'Passed', ExitIP: '203.0.113.61', Country: 'JP', FraudScore: 1, Residential: true, Mbps: 60, DelayMs: 70, CheckedAt: new Date(tA4).toISOString() },
            { Profile: profBack.profileId, Status: 'Passed', ExitIP: '203.0.113.62', Country: 'JP', FraudScore: 2, Residential: true, Mbps: 55, DelayMs: 75, CheckedAt: new Date(tA4).toISOString() },
          ],
          byProfileId: byIdA4,
          conditions: { ...qualityLib.createDefaultScreeningConditions(), countries: ['JP'], favoriteMode: 'manual' },
          sourceMeta: readSourceMetaStore(metaFileA),
          enforceSourceGate: true,
          now: tA4,
          qualityLib,
          composerLib,
        })
        const foT4 = engA2.getAutoFailoverCandidates({ now: tA4 + 1000 })
        assert.deepEqual(foT4.primaries.map((e) => e.identity).sort(), [profPrim.profileId, profCont.profileId].sort())
        assert.deepEqual(foT4.backups.map((e) => e.identity), [profBack.profileId])
      } finally {
        await engA2.dispose()
      }

      // --- R27-02b: Pre-commit expiration, mid-screening tamper + restore, and in-lock missing source-meta ---
      const runCaseB = async ({
        label,
        favoriteMode,
        settleOffsetMs,
        mutateBeforeCommit = false,
        deleteSourceMetaInLock = false,
        revokeSourceMetaInLock = false,
        restoreAndReplan = false,
        seedManualFavorite = false,
        seedPriorQuality = null,
      }) => {
        const dirB = path.join(r2Tmp, `case-b-${label}`)
        const profDirB = path.join(dirB, 'profiles')
        const metaFileB = path.join(dirB, 'source-meta.json')
        const baseYaml = [
          'proxies:',
          '  - { name: HK-01, type: ss, server: 198.51.100.2, port: 443, cipher: aes-128-gcm, password: p }',
          'proxy-groups:',
          '  - { name: Proxy, type: select, proxies: [HK-01] }',
          'rules:',
          '  - MATCH,Proxy',
        ].join('\n')
        fs.mkdirSync(profDirB, { recursive: true })
        const tB0 = 1_820_000_000_000
        const b64B = makeOvpnB64('198.51.100.71', 1194)
        const pB = parseVpnGateCsv(
          makeCsv([makeRow({ ip: '198.51.100.71', speed: '800000000', totalUsers: '100', b64: b64B })]),
          { now: tB0 },
        )
        const cand = pB.profiles[0]
        const candPath = path.join(profDirB, cand.filename)
        atomicWrite(candPath, cand.text)
        writeSourceMetaStore(
          metaFileB,
          mergeSourceMetaObservations(readSourceMetaStore(metaFileB), pB.observations, {
            markFeedSuccess: true,
            now: tB0,
          }).store,
        )

        if (seedManualFavorite) {
          const favDirB = path.join(dirB, 'favorites')
          fs.mkdirSync(favDirB, { recursive: true })
          const keptNode = {
            name: 'kept-manual',
            type: 'http',
            server: '198.51.100.250',
            port: 8443,
            tls: true,
          }
          const keptKey = crypto.createHash('sha256').update(keptNode.name).digest('hex')
          atomicWrite(path.join(favDirB, `${keptKey}.json`), JSON.stringify(keptNode, null, 2))
        }

        if (seedPriorQuality) {
          const priorState = readQualityState(dirB)
          const baseEntry = qualityLib.createQualityEntry({
            identity: cand.profileId,
            protocol: 'openvpn',
            displayName: cand.profileId,
            source: 'vpngate',
            favorite: Boolean(seedPriorQuality.favorite),
          })
          priorState.entries[cand.profileId] = {
            ...baseEntry,
            ...seedPriorQuality,
            identity: cand.profileId,
          }
          writeQualityState(dirB, priorState)
        }

        // Queue 1ms before 7d expiry: eligible at queue time!
        const tQueue = tB0 + SOURCE_META_MAX_AGE_MS - 1
        const cachedB = loadCachedOvpnCandidates(profDirB)
        const planB = planScreeningCandidates({
          cached: cachedB,
          sourceMeta: readSourceMetaStore(metaFileB),
          enforceSourceGate: true,
          now: tQueue,
          qualityLib,
        })
        assert.equal(planB.toTest.length, 1, `${label}: eligible 1ms before expiry`)

        if (mutateBeforeCommit) {
          // Mutate cipher on disk AFTER queueing/sampling, BEFORE settle/commit, keeping filename identical!
          fs.writeFileSync(candPath, cand.text.replace('AES-256-GCM', 'AES-128-CBC'), 'utf8')
        }

        const publisher = createProfilePublisher({
          engineDir: dirB,
          composerLib,
          getCurrentUid: () => 'u1',
          readBaseProfileYaml: () => baseYaml,
          getProtectedActiveNodeNames: async () =>
            seedManualFavorite ? new Set(['kept-manual']) : new Set(),
          beforeProfileWrite: async () => {
            // Mutate disk source-meta AFTER initial settleScreeningRound staging
            // and RIGHT BEFORE `onBeforeCommit` executes inside the serialized lock!
            if (deleteSourceMetaInLock) {
              fs.rmSync(metaFileB, { force: true })
            }
            if (revokeSourceMetaInLock) {
              const revObs = parseVpnGateCsv(
                makeCsv([makeRow({ ip: '198.51.100.71', speed: '800000000', totalUsers: '100000', b64: b64B })]),
                { now: tB0 + settleOffsetMs - 100 },
              ).observations
              writeSourceMetaStore(
                metaFileB,
                mergeSourceMetaObservations(readSourceMetaStore(metaFileB), revObs, {
                  markFeedSuccess: true,
                  now: tB0 + settleOffsetMs - 100,
                }).store,
              )
            }
          },
          reloadCoreConfig: async () => ({ ok: true }),
        })
        if (seedManualFavorite) {
          const keptKey = crypto.createHash('sha256').update('kept-manual').digest('hex')
          // Pre-publish existing active manual favorite ref before the screening round
          // (without firing deleteSourceMetaInLock / revokeSourceMetaInLock yet!)
          const prePub = createProfilePublisher({
            engineDir: dirB,
            composerLib,
            getCurrentUid: () => 'u1',
            readBaseProfileYaml: () => baseYaml,
            reloadCoreConfig: async () => ({ ok: true }),
          })
          await prePub.publishOverlay({
            targetUid: 'u1',
            baseline: prePub.captureBaseline('u1'),
            refs: [{ sourceKind: 'favorite', refKey: keptKey, name: 'kept-manual' }],
            isAutoPublish: false,
            allowEmptyReplace: false,
          })
        }
        // Recreate publisher after pre-publish so manifest reflects pre-existing active ref
        const activePublisher = seedManualFavorite
          ? createProfilePublisher({
              engineDir: dirB,
              composerLib,
              getCurrentUid: () => 'u1',
              readBaseProfileYaml: () => baseYaml,
              getProtectedActiveNodeNames: async () => new Set(['kept-manual']),
              beforeProfileWrite: async () => {
                if (deleteSourceMetaInLock) {
                  fs.rmSync(metaFileB, { force: true })
                }
                if (revokeSourceMetaInLock) {
                  const revObs = parseVpnGateCsv(
                    makeCsv([makeRow({ ip: '198.51.100.71', speed: '800000000', totalUsers: '100000', b64: b64B })]),
                    { now: tB0 + settleOffsetMs - 100 },
                  ).observations
                  writeSourceMetaStore(
                    metaFileB,
                    mergeSourceMetaObservations(readSourceMetaStore(metaFileB), revObs, {
                      markFeedSuccess: true,
                      now: tB0 + settleOffsetMs - 100,
                    }).store,
                  )
                }
              },
              reloadCoreConfig: async () => ({ ok: true }),
            })
          : publisher
        const baseline = activePublisher.captureBaseline('u1')
        const tSettle = tB0 + settleOffsetMs
        const byIdB = new Map(cachedB.map((c) => [c.node.name.toUpperCase(), c]))
        const acB = new AbortController()
        const resB = await settleScreeningRound({
          engineDir: dirB,
          rows: [
            {
              Profile: cand.profileId,
              Status: 'Passed',
              ExitIP: '203.0.113.71',
              Country: 'JP',
              FraudScore: 1,
              Residential: true,
              Mbps: 60,
              DelayMs: 70,
              CheckedAt: new Date(tSettle).toISOString(),
            },
          ],
          byProfileId: byIdB,
          conditions: {
            ...qualityLib.createDefaultScreeningConditions(),
            countries: ['JP'],
            favoriteMode,
            publishMode: 'combined',
          },
          // Pass pre-lock snapshot too to prove lock-time missing file NEVER falls back to it!
          sourceMeta: readSourceMetaStore(metaFileB),
          enforceSourceGate: true,
          publishBaseline: baseline,
          onPublishExits: (payload) => activePublisher.publishOverlay(payload),
          signal: acB.signal,
          now: tSettle,
          nowFn: () => tSettle,
          qualityLib,
          composerLib,
        })

        // Rebuild fresh publisher from disk manifest to inspect persisted resolved exits!
        const rebuiltPub = createProfilePublisher({
          engineDir: dirB,
          composerLib,
          getCurrentUid: () => 'u1',
          readBaseProfileYaml: () => baseYaml,
          getProtectedActiveNodeNames: async () =>
            seedManualFavorite ? new Set(['kept-manual']) : new Set(),
          reloadCoreConfig: async () => ({ ok: true }),
        })
        const persistedRefs = rebuiltPub.getOverlayExitsForProfile('u1')
        const composedBase = rebuiltPub.applyOverlayToParsedBase(
          {
            proxies: [
              {
                name: 'HK-01',
                type: 'ss',
                server: '198.51.100.2',
                port: 443,
                cipher: 'aes-128-gcm',
                password: 'p',
              },
            ],
            'proxy-groups': [
              { name: 'Proxy', type: 'select', proxies: ['HK-01'] },
            ],
            rules: ['MATCH,Proxy'],
          },
          'u1',
        )
        const composedProxyNames = Array.isArray(composedBase?.proxies)
          ? composedBase.proxies.map((p) => p?.name)
          : []
        const favCount = fs.existsSync(path.join(dirB, 'favorites'))
          ? fs.readdirSync(path.join(dirB, 'favorites')).filter((f) => f.endsWith('.json')).length
          : 0
        const cooldownCount = fs.existsSync(path.join(dirB, 'retest-cooldown'))
          ? fs.readdirSync(path.join(dirB, 'retest-cooldown')).filter((f) => f.endsWith('.json')).length
          : 0
        const qAfterDisk = readQualityState(dirB)
        const qEntry = qAfterDisk.entries[cand.profileId]
        const qCooldownUntil = qEntry?.cooldownUntil

        let replanAfterRestore = null
        let failoverAfterRestore = null
        if (restoreAndReplan) {
          // Restore original valid `.ovpn`, rebuild fresh engine view from disk,
          // and run planScreeningCandidates with EMPTY file-cooldown set!
          atomicWrite(candPath, cand.text)
          replanAfterRestore = planScreeningCandidates({
            cached: loadCachedOvpnCandidates(profDirB),
            cooldowns: new Set(),
            qualityState: readQualityState(dirB),
            sourceMeta: readSourceMetaStore(metaFileB),
            enforceSourceGate: true,
            now: tSettle + 5000,
            qualityLib,
          })
          failoverAfterRestore = selectEngineAutoFailoverCandidates({
            engineDir: dirB,
            conditions: {
              ...qualityLib.createDefaultScreeningConditions(),
              countries: ['JP'],
            },
            now: tSettle + 5000,
            qualityLib,
            composerLib,
          })
        }

        return {
          resB,
          favCount,
          cooldownCount,
          qEntry,
          qCooldownUntil,
          persistedRefs,
          composedProxyNames,
          replanAfterRestore,
          failoverAfterRestore,
        }
      }

      const bValidManual = await runCaseB({
        label: 'valid-manual',
        favoriteMode: 'manual',
        settleOffsetMs: 10_000,
      })
      assert.equal(bValidManual.favCount, 0)
      assert.equal(bValidManual.persistedRefs.length, 1)
      assert.equal(bValidManual.cooldownCount, 1)
      assert.ok(Number.isFinite(bValidManual.qCooldownUntil), 'valid manual pass gets 30d cooldown in quality-state')

      const bValidAuto = await runCaseB({
        label: 'valid-auto',
        favoriteMode: 'auto',
        settleOffsetMs: 10_000,
      })
      assert.equal(bValidAuto.favCount, 1)
      assert.equal(bValidAuto.persistedRefs.length, 1)
      assert.equal(bValidAuto.cooldownCount, 0)
      assert.equal(bValidAuto.qCooldownUntil, undefined)

      const bExpiredManual = await runCaseB({
        label: 'expired-manual',
        favoriteMode: 'manual',
        settleOffsetMs: SOURCE_META_MAX_AGE_MS + 5000,
      })
      assert.equal(bExpiredManual.favCount, 0)
      assert.equal(bExpiredManual.persistedRefs.length, 0)
      assert.equal(bExpiredManual.cooldownCount, 0)
      assert.equal(bExpiredManual.qCooldownUntil, undefined, 'expired at commit must NOT write quality-state cooldownUntil')
      assert.equal(bExpiredManual.resB.sourceBlockedAtCommit[0]?.status, 'expired')

      const bExpiredAuto = await runCaseB({
        label: 'expired-auto',
        favoriteMode: 'auto',
        settleOffsetMs: SOURCE_META_MAX_AGE_MS + 5000,
      })
      assert.equal(bExpiredAuto.favCount, 0)
      assert.equal(bExpiredAuto.persistedRefs.length, 0)
      assert.equal(bExpiredAuto.cooldownCount, 0)
      assert.equal(bExpiredAuto.qCooldownUntil, undefined)

      const bTamperedManual = await runCaseB({
        label: 'tampered-manual-restore',
        favoriteMode: 'manual',
        settleOffsetMs: 10_000,
        mutateBeforeCommit: true,
        restoreAndReplan: true,
      })
      assert.equal(bTamperedManual.favCount, 0)
      assert.equal(bTamperedManual.persistedRefs.length, 0)
      assert.equal(bTamperedManual.cooldownCount, 0)
      assert.equal(bTamperedManual.qEntry, undefined, 'tampered at commit must NOT smuggle passed/cooldown into quality-state')
      assert.equal(bTamperedManual.qCooldownUntil, undefined, 'tampered at commit must NOT write quality-state cooldownUntil')
      assert.equal(bTamperedManual.resB.sourceBlockedAtCommit[0]?.reason, 'file_changed_during_screening')
      assert.equal(bTamperedManual.replanAfterRestore.toTest.length, 1, 'after restoring original .ovpn, next plan MUST queue candidate (0 skippedByCooldown!)')
      assert.equal(bTamperedManual.replanAfterRestore.skippedByCooldown.length, 0)
      assert.equal(bTamperedManual.failoverAfterRestore.ordered.length, 0, 'blocked tamper round must NOT qualify node for auto-failover before re-screening')

      // Prior valid quality entry & prior cooldownUntil MUST be preserved untouched on commit block!
      const priorCooldownTs = 1_820_000_000_000 + 7 * 24 * 60 * 60 * 1000
      const bPriorPreserved = await runCaseB({
        label: 'prior-preserved-on-block',
        favoriteMode: 'manual',
        settleOffsetMs: 10_000,
        mutateBeforeCommit: true,
        seedPriorQuality: {
          favorite: false,
          liveStatus: 'online',
          quality: {
            status: 'rejected',
            exitIp: '203.0.113.1',
            country: 'JP',
            fraudScore: 15,
            residential: false,
            speedMbps: 50,
            delayMs: 80,
            measuredAt: 1_820_000_000_000 - 10_000,
          },
          cooldownUntil: priorCooldownTs,
        },
      })
      assert.equal(bPriorPreserved.qEntry?.quality?.status, 'rejected', 'prior quality status preserved on commit block')
      assert.equal(bPriorPreserved.qCooldownUntil, priorCooldownTs, 'prior cooldownUntil preserved verbatim (neither cleared nor extended to 30d)')

      const bTamperedAuto = await runCaseB({
        label: 'tampered-auto',
        favoriteMode: 'auto',
        settleOffsetMs: 10_000,
        mutateBeforeCommit: true,
      })
      assert.equal(bTamperedAuto.favCount, 0)
      assert.equal(bTamperedAuto.persistedRefs.length, 0)
      assert.equal(bTamperedAuto.cooldownCount, 0)
      assert.equal(bTamperedAuto.qCooldownUntil, undefined)

      const bRevokedInLock = await runCaseB({
        label: 'revoked-in-lock',
        favoriteMode: 'manual',
        settleOffsetMs: 10_000,
        revokeSourceMetaInLock: true,
      })
      assert.equal(bRevokedInLock.favCount, 0)
      assert.equal(bRevokedInLock.persistedRefs.length, 0)
      assert.equal(bRevokedInLock.cooldownCount, 0)
      assert.equal(bRevokedInLock.qCooldownUntil, undefined)
      assert.equal(bRevokedInLock.resB.sourceBlockedAtCommit[0]?.status, 'disqualified')

      // In-lock missing source-meta.json (existed before lock, deleted right before onBeforeCommit):
      // BOTH manual and auto modes MUST produce 0 NEW published refs, 0 NEW favorites,
      // 0 cooldowns, while preserving pre-existing manual favorite, active runtime ref, and base config!
      const bMissingMetaManual = await runCaseB({
        label: 'missing-meta-in-lock-manual',
        favoriteMode: 'manual',
        settleOffsetMs: 10_000,
        deleteSourceMetaInLock: true,
        seedManualFavorite: true,
      })
      assert.equal(bMissingMetaManual.favCount, 1, 'pre-existing manual favorite preserved, 0 new favorites added')
      assert.deepEqual(
        bMissingMetaManual.persistedRefs.map((r) => r.name),
        ['kept-manual'],
        'in-lock missing source-meta.json must publish ONLY preserved manual/active ref and 0 new refs (manual)',
      )
      assert.deepEqual(
        bMissingMetaManual.composedProxyNames,
        ['HK-01', 'kept-manual'],
        'base profile front proxy HK-01 and kept-manual preserved with 0 new exits',
      )
      assert.equal(bMissingMetaManual.cooldownCount, 0)
      assert.equal(bMissingMetaManual.qEntry, undefined)
      assert.equal(bMissingMetaManual.qCooldownUntil, undefined)
      assert.equal(bMissingMetaManual.resB.sourceBlockedAtCommit[0]?.status, 'missing_meta')

      const bMissingMetaAuto = await runCaseB({
        label: 'missing-meta-in-lock-auto',
        favoriteMode: 'auto',
        settleOffsetMs: 10_000,
        deleteSourceMetaInLock: true,
        seedManualFavorite: true,
      })
      assert.equal(bMissingMetaAuto.favCount, 1, 'in-lock missing source-meta.json must NOT auto-favorite (only pre-existing manual kept)')
      assert.deepEqual(
        bMissingMetaAuto.persistedRefs.map((r) => r.name),
        ['kept-manual'],
        'in-lock missing source-meta.json must publish ONLY preserved manual/active ref and 0 new refs (auto)',
      )
      assert.deepEqual(
        bMissingMetaAuto.composedProxyNames,
        ['HK-01', 'kept-manual'],
        'base profile front proxy HK-01 and kept-manual preserved with 0 new exits (auto)',
      )
      assert.equal(bMissingMetaAuto.cooldownCount, 0)
      assert.equal(bMissingMetaAuto.qEntry, undefined)
      assert.equal(bMissingMetaAuto.qCooldownUntil, undefined)
      assert.equal(bMissingMetaAuto.resB.sourceBlockedAtCommit[0]?.status, 'missing_meta')

      // --- R27-02c: Real default conditions `{ countries: ['JP'] }` (NO targetCountries injected!) ---
      const dirC = path.join(r2Tmp, 'case-c')
      const profDirC = path.join(dirC, 'profiles')
      const metaFileC = path.join(dirC, 'source-meta.json')
      fs.mkdirSync(profDirC, { recursive: true })
      const tC = 1_830_000_000_000
      const pC = parseVpnGateCsv(
        makeCsv([
          makeRow({ ip: '198.51.100.81', speed: '800000000', totalUsers: '100', b64: makeOvpnB64('198.51.100.81', 1194) }),
          makeRow({ ip: '198.51.100.82', speed: '800000000', totalUsers: '100', b64: makeOvpnB64('198.51.100.82', 1194) }),
          makeRow({ ip: '198.51.100.83', speed: '800000000', totalUsers: '100', b64: makeOvpnB64('198.51.100.83', 1194) }),
        ]),
        { now: tC },
      )
      for (const p of pC.profiles) atomicWrite(path.join(profDirC, p.filename), p.text)
      writeSourceMetaStore(
        metaFileC,
        mergeSourceMetaObservations(readSourceMetaStore(metaFileC), pC.observations, {
          markFeedSuccess: true,
          now: tC,
        }).store,
      )
      const [cJpConflict, cUs, cNoCountry] = pC.profiles
      const rawDefaultCond = {
        ...qualityLib.createDefaultScreeningConditions(),
        countries: ['JP'], // NOTE: NO `targetCountries` field!
        favoriteMode: 'manual',
        minMbps: 0,
        maxDelayMs: 0,
      }

      const rowJpWithUsDisplay = await screenCandidateWithDeps({
        bench: { endpoint: { port: 1 }, benchNameOf: (n) => n.name },
        slot: { name: 'S1', port: 1081 },
        node: { name: cJpConflict.profileId, type: 'openvpn', proto: 'tcp', server: '198.51.100.81', port: 1194 },
        frontName: 'HK-01',
        entryPort: 1080,
        cond: rawDefaultCond,
        mihomoApiFn: async (_ep, route) => (route.includes('/delay') ? { delay: 75 } : {}),
        httpsDownloadFn: async ({ host }) =>
          host === 'my.ippure.com'
            ? JSON.stringify({ ip: '203.0.113.81', fraudScore: 2, isResidential: true, countryCode: 'JP', region: 'Tokyo', city: 'Minato' })
            : JSON.stringify({ mbps: 40 }),
        // Conflicting ip-api display country 'US' MUST NOT overwrite authoritative IPPure 'JP'!
        lookupGeoFn: async () => ({ countryCode: 'US', regionName: '东京都', city: '港区' }),
        nowFn: () => tC + 1000,
        qualityLib,
      })
      assert.equal(rowJpWithUsDisplay.Status, 'Passed', 'display geo country US must NOT veto authoritative IPPure JP')
      assert.equal(rowJpWithUsDisplay.Country, 'JP')

      const rowUsActual = await screenCandidateWithDeps({
        bench: { endpoint: { port: 1 }, benchNameOf: (n) => n.name },
        slot: { name: 'S1', port: 1081 },
        node: { name: cUs.profileId, type: 'openvpn', proto: 'tcp', server: '198.51.100.82', port: 1194 },
        frontName: 'HK-01',
        entryPort: 1080,
        cond: rawDefaultCond,
        mihomoApiFn: async (_ep, route) => (route.includes('/delay') ? { delay: 75 } : {}),
        httpsDownloadFn: async ({ host }) =>
          host === 'my.ippure.com'
            ? JSON.stringify({ ip: '203.0.113.82', fraudScore: 2, isResidential: true, countryCode: 'US' })
            : JSON.stringify({ mbps: 40 }),
        lookupGeoFn: async () => null,
        nowFn: () => tC + 1000,
        qualityLib,
      })
      assert.equal(rowUsActual.Status, 'Filtered')

      const rowMissingCountry = await screenCandidateWithDeps({
        bench: { endpoint: { port: 1 }, benchNameOf: (n) => n.name },
        slot: { name: 'S1', port: 1081 },
        node: { name: cNoCountry.profileId, type: 'openvpn', proto: 'tcp', server: '198.51.100.83', port: 1194 },
        frontName: 'HK-01',
        entryPort: 1080,
        cond: rawDefaultCond,
        mihomoApiFn: async (_ep, route) => (route.includes('/delay') ? { delay: 75 } : {}),
        httpsDownloadFn: async ({ host }) =>
          host === 'my.ippure.com'
            ? JSON.stringify({ ip: '203.0.113.83', fraudScore: 2, isResidential: true })
            : JSON.stringify({ mbps: 40 }),
        lookupGeoFn: async () => null,
        nowFn: () => tC + 1000,
        qualityLib,
      })
      assert.equal(rowMissingCountry.Status, 'Filtered')

      const cachedC = loadCachedOvpnCandidates(profDirC)
      const byIdC = new Map(cachedC.map((c) => [c.node.name.toUpperCase(), c]))
      const settledC = await settleScreeningRound({
        engineDir: dirC,
        rows: [rowJpWithUsDisplay, rowUsActual, rowMissingCountry],
        byProfileId: byIdC,
        conditions: rawDefaultCond,
        sourceMeta: readSourceMetaStore(metaFileC),
        enforceSourceGate: true,
        onPublishExits: async ({ refs }) => ({ published: refs.length }),
        now: tC + 2000,
        qualityLib,
        composerLib,
      })
      assert.deepEqual(
        settledC.freshPassedRows.map((r) => r.Profile.toUpperCase()),
        [cJpConflict.profileId],
      )
      assert.equal(settledC.qualityState.entries[cJpConflict.profileId].quality.status, 'passed')
      assert.equal(settledC.qualityState.entries[cUs.profileId].quality.status, 'rejected', 'US row under default countries=[JP] must settle as rejected, NEVER passed!')
      assert.equal(settledC.qualityState.entries[cNoCountry.profileId].quality.status, 'unverified', 'missing country must settle as incomplete/unverified, NEVER passed!')
      assert.equal(settledC.qualityState.entries[cNoCountry.profileId].liveStatus, 'recheck_needed')
      assert.equal(fs.existsSync(path.join(profDirC, cNoCountry.filename)), true, 'missing country must NOT be permanently pruned')
      const cdDirC = path.join(dirC, 'retest-cooldown')
      const cdFilesC = fs.existsSync(cdDirC) ? fs.readdirSync(cdDirC) : []
      assert.equal(cdFilesC.length, 1, 'ONLY the JP passed row gets pass cooldown (US & missing-country get 0)')
    } finally {
      fs.rmSync(r2Tmp, { recursive: true, force: true })
    }
  }

  console.log(
    '[PASS] R27-02 strict source gate (700/701, 99999/100000, safe-int), cross-round epoch revocation (02a), commit-lock re-verify (02b), unified country evidence (02c), and manual primary verified.',
  )
}

async function testR2701ModeAFailClosedScopedCutAndRuntimeMutex() {
  const net = require('node:net')
  const http = require('node:http')
  const {
    parseArgs,
    startDesktopClient,
  } = require('./runtime/desktop-client.cjs')
  const {
    applyProxyChainsToConfig,
    formatChainName,
  } = require('./runtime/proxy-chain.cjs')
  const {
    isConnectionInProtectedScope,
    cutProtectedConnections,
  } = require('./runtime/protection-guard.cjs')
  const {
    parseWindowsInspectionOutput,
    classifyOriginalClashVergeConflict,
    createRuntimeMutexGuard,
  } = require('./runtime/runtime-mutex.cjs')

  // Helper: local TCP echo server tracking active sockets & total connections
  const startEchoServer = async () => {
    const sockets = new Set()
    let totalAccepted = 0
    const srv = net.createServer((sock) => {
      totalAccepted++
      sockets.add(sock)
      sock.on('close', () => sockets.delete(sock))
      sock.on('error', () => {})
      sock.on('data', (chunk) => {
        if (!sock.destroyed) sock.write(chunk)
      })
    })
    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve))
    const port = srv.address().port
    return {
      port,
      getTotalAccepted: () => totalAccepted,
      getActiveCount: () => sockets.size,
      close: async () => {
        for (const s of sockets) s.destroy()
        await new Promise((resolve) => srv.close(resolve))
      },
    }
  }

  // Helper: minimal local HTTP CONNECT proxy recording every requested host:port
  const startConnectProxy = async () => {
    const targets = []
    const sockets = new Set()
    const srv = http.createServer((_req, res) => {
      res.writeHead(405)
      res.end()
    })
    srv.on('connect', (req, clientSock, head) => {
      sockets.add(clientSock)
      clientSock.on('close', () => sockets.delete(clientSock))
      clientSock.on('error', () => {})
      targets.push(String(req.url || ''))
      const idx = String(req.url || '').lastIndexOf(':')
      const host = String(req.url || '').slice(0, idx)
      const port = Number(String(req.url || '').slice(idx + 1))
      const upstream = net.connect(port, host, () => {
        sockets.add(upstream)
        upstream.on('close', () => sockets.delete(upstream))
        clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        if (head && head.length) upstream.write(head)
        upstream.pipe(clientSock)
        clientSock.pipe(upstream)
      })
      upstream.on('error', () => {
        try {
          clientSock.end('HTTP/1.1 502 Bad Gateway\r\n\r\n')
        } catch {}
      })
    })
    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve))
    const port = srv.address().port
    return {
      port,
      targets,
      close: async () => {
        for (const s of sockets) s.destroy()
        await new Promise((resolve) => srv.close(resolve))
      },
    }
  }

  // Helper: open persistent TCP stream through Mihomo HTTP CONNECT mixed-port
  const openThroughMixedPort = (mixedPort, targetPort, timeoutMs = 4000) =>
    new Promise((resolve, reject) => {
      const sock = net.connect(mixedPort, '127.0.0.1')
      let settled = false
      let headerBuf = Buffer.alloc(0)
      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        sock.destroy()
        reject(new Error(`CONNECT timeout to 127.0.0.1:${targetPort}`))
      }, timeoutMs)
      const fail = (err) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        sock.destroy()
        reject(err)
      }
      sock.on('error', fail)
      sock.on('close', () => {
        if (!settled) fail(new Error('CONNECT closed before 200'))
      })
      sock.on('connect', () => {
        sock.write(
          `CONNECT 127.0.0.1:${targetPort} HTTP/1.1\r\nHost: 127.0.0.1:${targetPort}\r\n\r\n`,
        )
      })
      const onData = (chunk) => {
        headerBuf = Buffer.concat([headerBuf, chunk])
        const sep = headerBuf.indexOf('\r\n\r\n')
        if (sep === -1) return
        const headText = headerBuf.slice(0, sep).toString('utf8')
        const rest = headerBuf.slice(sep + 4)
        sock.off('data', onData)
        clearTimeout(timer)
        settled = true
        if (!/^HTTP\/1\.[01]\s+200\b/.test(headText)) {
          sock.destroy()
          reject(new Error(`CONNECT rejected: ${headText.split('\r\n')[0]}`))
          return
        }
        resolve({ sock, rest })
      }
      sock.on('data', onData)
    })

  const sendAndExpectEcho = (sock, payload, timeoutMs = 3000) =>
    new Promise((resolve, reject) => {
      let buf = ''
      const timer = setTimeout(() => {
        sock.off('data', onData)
        reject(new Error(`Echo timeout waiting for ${payload}`))
      }, timeoutMs)
      const onData = (chunk) => {
        buf += chunk.toString('utf8')
        if (buf.includes(payload)) {
          clearTimeout(timer)
          sock.off('data', onData)
          resolve(buf)
        }
      }
      const onEnd = () => {
        clearTimeout(timer)
        sock.off('data', onData)
        reject(new Error(`Socket closed before echo (${payload})`))
      }
      sock.on('data', onData)
      sock.once('close', onEnd)
      sock.once('error', onEnd)
      sock.write(payload)
    })

  const waitForSocketClose = (sock, timeoutMs = 3000) =>
    new Promise((resolve) => {
      if (sock.destroyed || sock.closed) {
        resolve(true)
        return
      }
      const timer = setTimeout(() => resolve(false), timeoutMs)
      const done = () => {
        clearTimeout(timer)
        resolve(true)
      }
      sock.once('close', done)
      sock.once('end', done)
      sock.once('error', done)
    })

  // --- 1. Static protected-group sealing (strips use/include-all/DIRECT/bare/nested) ---
  {
    const chainName = formatChainName('ProtectedGroup', ['Front-A', 'Exit-B'])
    const baseCfg = {
      proxies: [
        { name: 'Front-A', type: 'http', server: '127.0.0.1', port: 10001 },
        { name: 'Exit-B', type: 'http', server: '127.0.0.1', port: 10002 },
      ],
      'proxy-groups': [
        {
          name: 'ProtectedGroup',
          type: 'url-test',
          use: ['dyn-provider'],
          'include-all': true,
          proxies: ['DIRECT', 'Front-A', 'Exit-B', 'NestedFallback'],
        },
        {
          name: 'NestedFallback',
          type: 'select',
          proxies: ['DIRECT', 'Front-A'],
        },
      ],
    }
    const profileItem = {
      uid: 'p-seal',
      selected: [{ name: 'ProtectedGroup', now: chainName }],
      proxy_chains: {
        ProtectedGroup: { name: chainName, nodes: ['Front-A', 'Exit-B'] },
      },
    }
    // Unverified / verifying -> MUST seal to ['REJECT'] only and strip use/include-all
    const blockedRes = applyProxyChainsToConfig(structuredClone(baseCfg), profileItem, {
      protectedGroups: ['ProtectedGroup'],
      protectionState: {
        protectedGroups: ['ProtectedGroup'],
        byGroup: {
          ProtectedGroup: { state: 'verifying', chainName, uid: 'p-seal' },
        },
      },
    })
    const pBlocked = blockedRes.cfg['proxy-groups'].find((g) => g.name === 'ProtectedGroup')
    assert.equal(pBlocked.type, 'select')
    assert.deepEqual(pBlocked.proxies, ['REJECT'])
    assert.equal('use' in pBlocked, false)
    assert.equal('include-all' in pBlocked, false)

    // Verified -> ONLY [chainName, 'REJECT'] (no DIRECT, no bare front, no NestedFallback)
    const verifiedRes = applyProxyChainsToConfig(structuredClone(baseCfg), profileItem, {
      protectedGroups: ['ProtectedGroup'],
      protectionState: {
        protectedGroups: ['ProtectedGroup'],
        byGroup: {
          ProtectedGroup: { state: 'verified', chainName, uid: 'p-seal' },
        },
      },
    })
    const pVerified = verifiedRes.cfg['proxy-groups'].find((g) => g.name === 'ProtectedGroup')
    assert.equal(pVerified.type, 'select')
    assert.deepEqual(pVerified.proxies, [chainName, 'REJECT'])
  }

  // --- 2. Scoped connection cut: UDP + concurrent arrival re-scan + NEVER global DELETE /connections ---
  {
    const chainName = formatChainName('ProtectedGroup', ['Front-Proxy', 'Exit-Proxy'])
    assert.equal(
      isConnectionInProtectedScope(
        { id: 'c-direct', chains: ['DIRECT'] },
        { protectedGroups: ['ProtectedGroup'], protectedChainNames: [chainName] },
      ),
      false,
    )
    assert.equal(
      isConnectionInProtectedScope(
        { id: 'c-ord', chains: ['Front-Proxy', 'OrdinaryGroup'] },
        { protectedGroups: ['ProtectedGroup'], protectedChainNames: [chainName] },
      ),
      false,
      'ordinary group sharing bare front name MUST NOT be matched',
    )
    assert.equal(
      isConnectionInProtectedScope(
        { id: 'c-udp', metadata: { network: 'udp' }, chains: [chainName, 'ProtectedGroup'] },
        { protectedGroups: ['ProtectedGroup'], protectedChainNames: [chainName] },
      ),
      true,
    )

    let globalDeleteCalled = 0
    let getConnsCalls = 0
    const activeMap = new Map([
      ['tcp-prot-1', { id: 'tcp-prot-1', metadata: { network: 'tcp' }, chains: [chainName, 'ProtectedGroup'] }],
      ['udp-prot-1', { id: 'udp-prot-1', metadata: { network: 'udp' }, chains: [chainName, 'ProtectedGroup'] }],
      ['tcp-direct-1', { id: 'tcp-direct-1', metadata: { network: 'tcp' }, chains: ['DIRECT'] }],
      ['udp-direct-1', { id: 'udp-direct-1', metadata: { network: 'udp' }, chains: ['DIRECT'] }],
      ['tcp-ord-1', { id: 'tcp-ord-1', metadata: { network: 'tcp' }, chains: ['Front-Proxy', 'OrdinaryGroup'] }],
    ])
    let groupNow = chainName
    const cutRes = await cutProtectedConnections({
      protectedGroups: ['ProtectedGroup'],
      protectedChainNames: [chainName],
      rescanPasses: 2,
      rescanDelayMs: 0,
      waitFn: async () => {},
      mihomoRequest: async (method, reqPath, body) => {
        if (method === 'DELETE' && reqPath === '/connections') {
          globalDeleteCalled++
          throw new Error('FORBIDDEN_GLOBAL_DELETE_CONNECTIONS')
        }
        if (method === 'PUT' && reqPath === '/proxies/ProtectedGroup') {
          groupNow = body.name
          return null
        }
        if (method === 'GET' && reqPath === '/proxies/ProtectedGroup') {
          return { name: 'ProtectedGroup', now: groupNow }
        }
        if (method === 'GET' && reqPath === '/connections') {
          getConnsCalls++
          // Inject a concurrent protected arrival between pass 0 and pass 1!
          if (getConnsCalls === 2) {
            activeMap.set('tcp-prot-race', {
              id: 'tcp-prot-race',
              metadata: { network: 'tcp' },
              chains: [chainName, 'ProtectedGroup'],
            })
          }
          return { connections: [...activeMap.values()] }
        }
        if (method === 'DELETE' && reqPath.startsWith('/connections/')) {
          const id = decodeURIComponent(reqPath.slice('/connections/'.length))
          activeMap.delete(id)
          return null
        }
        return null
      },
    })
    assert.equal(globalDeleteCalled, 0, 'MUST NEVER call global DELETE /connections')
    assert.equal(cutRes.ok, true)
    assert.deepEqual(cutRes.closedIds.sort(), ['tcp-prot-1', 'tcp-prot-race', 'udp-prot-1'])
    assert.deepEqual([...activeMap.keys()].sort(), ['tcp-direct-1', 'tcp-ord-1', 'udp-direct-1'])
  }

  // --- 3. Identity rules & bidirectional runtime mutual exclusion (PID/path/service/permission) ---
  {
    const ownDir = 'D:\\apps\\ProxyManager-portable'
    const ownSnap = classifyOriginalClashVergeConflict({
      selfPid: 1000,
      managedPids: [1001],
      ownAppDirs: [ownDir],
      processes: [
        { pid: 1000, ppid: 500, name: 'ProxyManager.exe', exePath: `${ownDir}\\ProxyManager.exe` },
        { pid: 1001, ppid: 1000, name: 'verge-mihomo.exe', exePath: `${ownDir}\\verge-mihomo.exe` },
        // Grandchild temporary probe core spawned by our own helper
        { pid: 1002, ppid: 1001, name: 'verge-mihomo.exe', exePath: 'C:\\Temp\\probe\\verge-mihomo.exe' },
        // Even a copy named clash-verge.exe inside our own app dir must NOT self-flag
        { pid: 1003, ppid: 500, name: 'clash-verge.exe', exePath: `${ownDir}\\clash-verge.exe` },
      ],
      services: [
        {
          name: 'clash_verge_service',
          displayName: 'Clash Verge Service',
          state: 'Stopped',
          startMode: 'Manual',
          binaryPath: 'D:\\snow\\Clash Verge\\clash-verge-service.exe',
        },
      ],
    })
    assert.equal(ownSnap.conflict, false, 'own PIDs, descendants, ownAppDirs, and stopped service must NOT conflict')
    assert.equal(ownSnap.status, 'service_installed_stopped')
    assert.equal(ownSnap.serviceInstalledOnly, true)

    const runningSvc = classifyOriginalClashVergeConflict({
      selfPid: 1000,
      ownAppDirs: [ownDir],
      processes: [],
      services: [
        {
          name: 'clash_verge_service',
          displayName: 'Clash Verge Service',
          state: 'Running',
          binaryPath: 'D:\\snow\\Clash Verge\\clash-verge-service.exe',
        },
      ],
    })
    assert.equal(runningSvc.conflict, true)
    assert.equal(runningSvc.status, 'original_running')

    const permErr = classifyOriginalClashVergeConflict({
      inspectionError: new Error('Access is denied'),
    })
    assert.equal(permErr.conflict, true)
    assert.equal(permErr.failClosed, true)
    assert.equal(permErr.status, 'permission_denied')

    // Reverse conflict via createRuntimeMutexGuard (sleep/resume or later launch)
    let reverseTriggered = 0
    let clearedTriggered = 0
    let extRunning = false
    const guard = createRuntimeMutexGuard({
      selfPid: 2000,
      getOwnAppDirs: () => [ownDir],
      pollIntervalMs: 0,
      inspectOs: () => ({
        processes: extRunning
          ? [{ pid: 9999, ppid: 1, name: 'clash-verge.exe', exePath: 'D:\\snow\\Clash Verge\\clash-verge.exe' }]
          : [],
        services: [],
      }),
      onReverseConflict: () => {
        reverseTriggered++
      },
      onConflictCleared: () => {
        clearedTriggered++
      },
    })
    assert.equal(guard.checkBeforeTakeover('startup').conflict, false)
    extRunning = true
    const rev = guard.evaluateNow({ reason: 'sleep_resume' })
    assert.equal(rev.conflict, true)
    assert.equal(rev.reverseConflictDetected, true)
    assert.equal(reverseTriggered, 1)
    assert.throws(() => guard.checkBeforeTakeover('retry'), (e) => e.code === 'ORIGINAL_CLASH_VERGE_CONFLICT')
    extRunning = false
    const clr = guard.evaluateNow({ reason: 'after_original_exit' })
    assert.equal(clr.conflict, false)
    assert.equal(clearedTriggered, 1)
    guard.dispose()
  }

  // --- 4. Data independence (no default auto-import) + default-direct cannot enter protected state ---
  {
    const defaultParsed = parseArgs([], {})
    assert.equal(defaultParsed.clashDir, '', 'parseArgs default clashDir must be empty (no auto-read of original Clash Verge)')
    assert.equal(defaultParsed.reimport, false)
  }

  const r1Tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-r27-01-'))
  const directEcho = await startEchoServer()
  const ordinaryEcho = await startEchoServer()
  const protectedEcho = await startEchoServer()
  const frontProxy = await startConnectProxy()
  const exitProxy = await startConnectProxy()

  try {
    // 4a. Fresh start WITHOUT --reimport / --clash-dir lands on default-direct and refuses protection!
    const freshStateDir = path.join(r1Tmp, 'fresh-no-auto-import')
    const freshApp = await startDesktopClient({
      stateDir: freshStateDir,
      archiveDir: path.join(r1Tmp, 'empty-archive'),
      noWindow: true,
      noSysProxy: true,
      _inspectOs: () => ({ processes: [], services: [] }),
    })
    try {
      assert.equal(freshApp.importedInfo, null, 'default startup must NOT auto-import Clash Verge')
      assert.equal(freshApp.profileCount, 1)
      assert.equal(freshApp.currentProfile, 'default-direct')
      const reg = JSON.parse(fs.readFileSync(path.join(freshStateDir, 'profiles.json'), 'utf8'))
      assert.equal(reg.items[0].protectedEligible, false)
      await assert.rejects(
        () =>
          freshApp.verifyAndOpenProtectedGroup({
            groupName: 'Proxies',
            chainName: formatChainName('Proxies', ['A', 'B']),
            nodes: ['A', 'B'],
            verifyFn: async () => ({ ok: true, exitIp: '203.0.113.9' }),
          }),
        (err) => err.code === 'PROTECTED_PROFILE_INELIGIBLE',
        'default-direct MUST NEVER enter protected state',
      )
    } finally {
      await freshApp.shutdown()
    }

    // 4b. Original-first & reverse-conflict with mocked OS system proxy (0 host registry writes!)
    const mockOsProxy = {
      enable: true,
      server: '127.0.0.1:7890',
      bypass: 'localhost;<local>',
      hasServer: true,
      hasBypass: true,
      writes: 0,
    }
    const mockSysproxyApi = {
      getSystemProxy: () => ({
        enable: mockOsProxy.enable,
        server: mockOsProxy.server,
        bypass: mockOsProxy.bypass,
        hasServer: mockOsProxy.hasServer,
        hasBypass: mockOsProxy.hasBypass,
      }),
      setSystemProxy: (enable, server, bypass) => {
        mockOsProxy.writes++
        mockOsProxy.enable = Boolean(enable)
        if (enable && server) mockOsProxy.server = server
        if (enable && bypass) mockOsProxy.bypass = bypass
      },
      restoreSystemProxy: (snapshot, { expectedServer } = {}) => {
        if (expectedServer && mockOsProxy.server !== expectedServer) {
          return { ok: true, restored: false, skippedReason: 'external_takeover' }
        }
        mockOsProxy.writes++
        mockOsProxy.enable = Boolean(snapshot.enable)
        mockOsProxy.server = snapshot.server
        mockOsProxy.bypass = snapshot.bypass
        return { ok: true, restored: true }
      },
    }

    // Original Clash Verge running FIRST -> startup with autoEnableSysProxy MUST reject with 0 OS proxy writes!
    await assert.rejects(
      () =>
        startDesktopClient({
          stateDir: path.join(r1Tmp, 'orig-first-state'),
          archiveDir: path.join(r1Tmp, 'empty-archive'),
          noWindow: true,
          noSysProxy: false,
          autoEnableSysProxy: true,
          _sysproxy: mockSysproxyApi,
          _inspectOs: () => ({
            processes: [
              {
                pid: 88888,
                ppid: 1,
                name: 'clash-verge.exe',
                exePath: 'D:\\snow\\Clash Verge\\clash-verge.exe',
              },
            ],
            services: [],
          }),
        }),
      (err) => err.code === 'ORIGINAL_CLASH_VERGE_CONFLICT',
      'original-first conflict MUST abort system proxy takeover cleanly',
    )
    assert.equal(mockOsProxy.writes, 0, '0 OS proxy writes when original Clash Verge is already running')
    assert.equal(mockOsProxy.server, '127.0.0.1:7890')

    // Reverse conflict: we start FIRST cleanly (original exited), take over OS proxy,
    // then original launches AND takes over 127.0.0.1:7890 -> we yield & NEVER overwrite 127.0.0.1:7890!
    let externalOriginalRunning = false
    const revStateDir = path.join(r1Tmp, 'reverse-conflict-state')
    const revApp = await startDesktopClient({
      stateDir: revStateDir,
      archiveDir: path.join(r1Tmp, 'empty-archive'),
      noWindow: true,
      noSysProxy: false,
      autoEnableSysProxy: true,
      _sysproxy: mockSysproxyApi,
      _inspectOs: () => ({
        processes: externalOriginalRunning
          ? [
              {
                pid: 88889,
                ppid: 1,
                name: 'clash-verge.exe',
                exePath: 'D:\\snow\\Clash Verge\\clash-verge.exe',
              },
            ]
          : [],
        services: [],
      }),
    })
    try {
      const ourServer = `127.0.0.1:${revApp.mixedPort}`
      assert.equal(mockOsProxy.server, ourServer, 'took over OS proxy cleanly when original absent')
      const writesAfterTakeover = mockOsProxy.writes
      // Original Clash Verge starts later AND takes over OS proxy to 127.0.0.1:7890
      mockOsProxy.server = '127.0.0.1:7890'
      externalOriginalRunning = true
      const checkRes = revApp.runtimeMutex.evaluateNow({ reason: 'reverse_launch' })
      assert.equal(checkRes.conflict, true)
      assert.equal(checkRes.reverseConflictDetected, true)
      assert.equal(mockOsProxy.server, '127.0.0.1:7890', 'MUST NOT overwrite original takeover on reverse conflict')
      assert.equal(mockOsProxy.writes, writesAfterTakeover, '0 destructive OS proxy writes on external takeover')
    } finally {
      await revApp.shutdown()
    }
    assert.equal(mockOsProxy.server, '127.0.0.1:7890', 'MUST NOT overwrite external proxy on shutdown either')

    // Clean lifecycle (no external takeover): take over -> clean shutdown restores prior snapshot!
    mockOsProxy.enable = false
    mockOsProxy.server = ''
    mockOsProxy.writes = 0
    const cleanApp = await startDesktopClient({
      stateDir: path.join(r1Tmp, 'clean-restore-state'),
      archiveDir: path.join(r1Tmp, 'empty-archive'),
      noWindow: true,
      noSysProxy: false,
      autoEnableSysProxy: true,
      _sysproxy: mockSysproxyApi,
      _inspectOs: () => ({ processes: [], services: [] }),
    })
    assert.equal(mockOsProxy.enable, true)
    assert.equal(mockOsProxy.server, `127.0.0.1:${cleanApp.mixedPort}`)
    await cleanApp.shutdown()
    assert.equal(mockOsProxy.enable, false, 'clean shutdown restores pre-takeover OS proxy state')
    assert.equal(mockOsProxy.server, '')

    // --- 4c. R27-01c: Shared Mihomo directory conflict + reverse-conflict restore failure & retry + strict CIM parser ---
    {
      // Strict CIM parser: empty stdout and missing ok=true sentinel MUST throw (fail-closed!)
      assert.throws(() => parseWindowsInspectionOutput(''), /empty output/i)
      assert.throws(() => parseWindowsInspectionOutput('{"processes":[]}'), /ok=true/i)
      const emptyOk = parseWindowsInspectionOutput('{"ok":true,"processes":[],"services":[]}')
      assert.deepEqual(emptyOk, { processes: [], services: [] })

      // Shared Mihomo directory: our own Mihomo binary lives inside a shared original Clash Verge dir,
      // yet an EXTERNAL clash-verge.exe / verge-mihomo.exe in that SAME dir MUST still trigger conflict!
      const sharedDir = path.join(r1Tmp, 'shared-clash-verge-dir')
      fs.mkdirSync(sharedDir, { recursive: true })
      const realCorePath = freshApp.mihomoPath
      const sharedMihomoCopy = path.join(sharedDir, 'verge-mihomo.exe')
      fs.copyFileSync(realCorePath, sharedMihomoCopy)

      await assert.rejects(
        () =>
          startDesktopClient({
            stateDir: path.join(r1Tmp, 'shared-dir-conflict-state'),
            archiveDir: path.join(r1Tmp, 'empty-archive'),
            mihomo: sharedMihomoCopy,
            noWindow: true,
            noSysProxy: false,
            autoEnableSysProxy: true,
            _sysproxy: mockSysproxyApi,
            _inspectOs: () => ({
              processes: [
                {
                  pid: 99101,
                  ppid: 1,
                  name: 'clash-verge.exe',
                  exePath: path.join(sharedDir, 'clash-verge.exe'),
                },
                {
                  pid: 99102,
                  ppid: 99101,
                  name: 'verge-mihomo.exe',
                  exePath: sharedMihomoCopy,
                },
              ],
              services: [],
            }),
          }),
        (err) => err.code === 'ORIGINAL_CLASH_VERGE_CONFLICT',
        'shared Mihomo directory MUST NOT whitelist external Clash Verge processes in that dir',
      )

      // Reverse-conflict restore failure MUST keep restore_failed_pending and retry on subsequent checks!
      let restoreAttempts = 0
      let extOrigOn = false
      const flakyOs = {
        enable: false,
        server: '',
        bypass: '',
        hasServer: false,
        hasBypass: false,
      }
      const flakySysproxy = {
        getSystemProxy: () => ({ ...flakyOs }),
        setSystemProxy: (enable, server, bypass) => {
          flakyOs.enable = Boolean(enable)
          if (enable && server) {
            flakyOs.server = server
            flakyOs.hasServer = true
          }
          if (enable && bypass) {
            flakyOs.bypass = bypass
            flakyOs.hasBypass = true
          }
        },
        restoreSystemProxy: (snapshot, { expectedServer } = {}) => {
          restoreAttempts++
          if (restoreAttempts <= 2) {
            return { ok: false, restored: false, error: `SIMULATED_REG_EACCES_${restoreAttempts}` }
          }
          if (expectedServer && flakyOs.server !== expectedServer) {
            return { ok: true, restored: false, skippedReason: 'external_takeover' }
          }
          flakyOs.enable = Boolean(snapshot.enable)
          flakyOs.server = snapshot.server
          return { ok: true, restored: true }
        },
      }
      const retryApp = await startDesktopClient({
        stateDir: path.join(r1Tmp, 'retry-yield-state'),
        archiveDir: path.join(r1Tmp, 'empty-archive'),
        noWindow: true,
        noSysProxy: false,
        autoEnableSysProxy: true,
        _sysproxy: flakySysproxy,
        _inspectOs: () => ({
          processes: extOrigOn
            ? [{ pid: 99201, ppid: 1, name: 'clash-verge.exe', exePath: 'D:\\snow\\Clash Verge\\clash-verge.exe' }]
            : [],
          services: [],
        }),
      })
      try {
        extOrigOn = true
        const r1 = retryApp.runtimeMutex.evaluateNow({ reason: 'rev_1' })
        assert.equal(r1.conflict, true)
        assert.equal(r1.yieldStatus, 'restore_failed_pending', 'failed restore MUST NOT falsely report yielded')
        assert.equal(restoreAttempts, 1)
        assert.equal(retryApp.getProtectionStatus().sysProxyRestorePending, true)

        // Second check while conflict persists MUST retry restore (not stop after 1 failure!)
        const r2 = retryApp.runtimeMutex.evaluateNow({ reason: 'rev_2' })
        assert.equal(r2.yieldStatus, 'restore_failed_pending')
        assert.equal(restoreAttempts, 2)

        // Third check succeeds -> transitions to restored!
        const r3 = retryApp.runtimeMutex.retryReverseConflictYield('manual_retry')
        assert.equal(r3.yieldStatus, 'restored')
        assert.equal(restoreAttempts, 3)
        assert.equal(retryApp.getProtectionStatus().sysProxyRestorePending, false)
        assert.equal(flakyOs.enable, false)
      } finally {
        await retryApp.shutdown()
      }
    }

    // --- 5. REAL LIVE MIHOMO v1.19.36: R27-01a/b end-to-end from REAL startup & authenticated /__ipc ---
    // Profile U (`mode-a`) persists `protected_groups: ['ProtectedGroup']`.
    // Profile V (`profile-v`) has a SAME-NAME group `ProtectedGroup` that is NOT protected!
    const liveStateDir = path.join(r1Tmp, 'live-mihomo-mode-a')
    const liveProfDir = path.join(liveStateDir, 'profiles')
    fs.mkdirSync(liveProfDir, { recursive: true })
    const liveChainName = formatChainName('ProtectedGroup', ['Front-Proxy', 'Exit-Proxy'])
    const liveYaml = [
      'mode: rule',
      'log-level: info',
      'proxies:',
      `  - { name: Front-Proxy, type: http, server: 127.0.0.1, port: ${frontProxy.port} }`,
      `  - { name: Exit-Proxy, type: http, server: 127.0.0.1, port: ${exitProxy.port} }`,
      'proxy-groups:',
      '  - { name: ProtectedGroup, type: select, proxies: [DIRECT, Front-Proxy, Exit-Proxy] }',
      '  - { name: OrdinaryGroup, type: select, proxies: [Front-Proxy, DIRECT] }',
      'rules:',
      `  - DST-PORT,${protectedEcho.port},ProtectedGroup`,
      `  - DST-PORT,${ordinaryEcho.port},OrdinaryGroup`,
      `  - DST-PORT,${directEcho.port},DIRECT`,
      '  - MATCH,DIRECT',
      '',
    ].join('\n')
    const profileVYaml = [
      'mode: rule',
      'log-level: info',
      'proxies:',
      `  - { name: Front-Proxy, type: http, server: 127.0.0.1, port: ${frontProxy.port} }`,
      'proxy-groups:',
      '  - { name: ProtectedGroup, type: select, proxies: [Front-Proxy, DIRECT] }',
      'rules:',
      `  - DST-PORT,${ordinaryEcho.port},ProtectedGroup`,
      '  - MATCH,DIRECT',
      '',
    ].join('\n')
    fs.writeFileSync(path.join(liveProfDir, 'mode-a.yaml'), liveYaml, 'utf8')
    fs.writeFileSync(path.join(liveProfDir, 'profile-v.yaml'), profileVYaml, 'utf8')
    fs.writeFileSync(
      path.join(liveStateDir, 'profiles.json'),
      JSON.stringify(
        {
          current: 'mode-a',
          items: [
            {
              uid: 'mode-a',
              type: 'local',
              name: 'Mode-A-Live',
              file: 'mode-a.yaml',
              updated: Math.floor(Date.now() / 1000),
              protected_groups: ['ProtectedGroup'],
              selected: [
                { name: 'ProtectedGroup', now: liveChainName },
                { name: 'OrdinaryGroup', now: 'Front-Proxy' },
              ],
              proxy_chains: {
                ProtectedGroup: {
                  name: liveChainName,
                  nodes: ['Front-Proxy', 'Exit-Proxy'],
                },
              },
            },
            {
              uid: 'profile-v',
              type: 'local',
              name: 'Profile-V-SameName-Unprotected',
              file: 'profile-v.yaml',
              updated: Math.floor(Date.now() / 1000),
              selected: [{ name: 'ProtectedGroup', now: 'Front-Proxy' }],
              proxy_chains: {},
            },
          ],
        },
        null,
        2,
      ),
      'utf8',
    )

    let injectedVerifier = async () => ({ ok: false, exitIp: '', reason: 'probe_not_enabled' })
    let injectedMihomoFault = null

    const liveApp = await startDesktopClient({
      stateDir: liveStateDir,
      archiveDir: path.join(r1Tmp, 'empty-archive'),
      noWindow: true,
      noSysProxy: true,
      _inspectOs: () => ({ processes: [], services: [] }),
      _verifyProtectedChain: (ctx) => injectedVerifier(ctx),
      _mihomoRequest: async (port, secret, method, reqPath, body, realReq) => {
        if (typeof injectedMihomoFault === 'function') {
          const handled = await injectedMihomoFault(method, reqPath, body, () =>
            realReq(port, secret, method, reqPath, body),
          )
          if (handled !== undefined) return handled
        }
        return realReq(port, secret, method, reqPath, body)
      },
    })

    // Authenticate against REAL /__bootstrap + /__desktop_bridge.js to call REAL /__ipc!
    const bootRes = await fetch(liveApp.bootstrapUrl, { redirect: 'manual' })
    const sessionCookie = (bootRes.headers.get('set-cookie') || '').split(';')[0]
    const bridgeJs = await (
      await fetch(`${liveApp.url}/__desktop_bridge.js`, {
        headers: { Cookie: sessionCookie },
      })
    ).text()
    const sessionCsrf = bridgeJs.match(/const SESSION_CSRF = "([0-9a-f]+)"/)[1]
    const callIpc = async (cmd, args = {}) => {
      const r = await fetch(`${liveApp.url}/__ipc`, {
        method: 'POST',
        headers: {
          Cookie: sessionCookie,
          'Content-Type': 'application/json',
          'X-Vfc-Session': sessionCsrf,
        },
        body: JSON.stringify({ cmd, args }),
      })
      const json = await r.json()
      if (!r.ok) {
        const err = new Error(json?.error || `IPC ${cmd} failed (${r.status})`)
        err.status = r.status
        throw err
      }
      return json.result
    }

    const openSockets = []
    const mihomoGet = async (urlPath) => {
      const r = await fetch(`http://127.0.0.1:${liveApp.apiPort}${urlPath}`, {
        headers: { Authorization: `Bearer ${liveApp.apiSecret}` },
      })
      assert.equal(r.status, 200, `Mihomo GET ${urlPath} failed`)
      return r.json()
    }

    try {
      const assertBlockedStream = async (label) => {
        const protBeforeCount = protectedEcho.getTotalAccepted()
        const frontBeforeLen = frontProxy.targets.length
        let sock = null
        let echoed = false
        try {
          const opened = await openThroughMixedPort(
            liveApp.mixedPort,
            protectedEcho.port,
            2000,
          )
          sock = opened.sock
          await sendAndExpectEcho(sock, `BLOCKED-${label}`, 1500)
          echoed = true
        } catch {
          // Expected: Mihomo REJECT closes the tunnel immediately
        } finally {
          if (sock) sock.destroy()
        }
        assert.equal(echoed, false, `${label}: blocked protected group must NOT transmit data`)
        assert.equal(
          protectedEcho.getTotalAccepted(),
          protBeforeCount,
          `${label}: 0 connections reached protectedEcho while blocked`,
        )
        assert.equal(
          frontProxy.targets.length,
          frontBeforeLen,
          `${label}: 0 connections leaked through Front-Proxy while blocked`,
        )
      }

      // 5a (R27-01a): WITHOUT calling tripProtectedFailClosed first, startup MUST
      // ALREADY have hydrated `protected_groups` and sealed ProtectedGroup to ['REJECT']!
      const startupStatus = await callIpc('get_protection_status')
      assert.deepEqual(
        startupStatus.protectedGroups,
        ['ProtectedGroup'],
        'startup MUST hydrate protected_groups from profiles.json automatically',
      )
      assert.equal(startupStatus.byGroup.ProtectedGroup.state, 'blocked')
      const gAtBoot = await mihomoGet('/proxies/ProtectedGroup')
      assert.deepEqual(
        gAtBoot.all,
        ['REJECT'],
        'startup MUST seal ProtectedGroup to [REJECT] BEFORE any business traffic!',
      )
      assert.equal(gAtBoot.now, 'REJECT')
      await assertBlockedStream('boot-before-any-manual-trip')

      // 5b (R27-01b): Fault-injection matrix — cut failures MUST abort opening and mark block_unconfirmed!
      let verifierCallsOnCutFail = 0
      injectedVerifier = async () => {
        verifierCallsOnCutFail++
        return { ok: true, exitIp: '203.0.113.55' }
      }
      // Fault 1: REJECT readback mismatch
      injectedMihomoFault = async (method, reqPath, _body, proceed) => {
        if (method === 'GET' && reqPath === '/proxies/ProtectedGroup') {
          return { name: 'ProtectedGroup', now: 'DIRECT', all: ['DIRECT', 'REJECT'] }
        }
        return undefined
      }
      const cutFail1 = await liveApp.verifyAndOpenProtectedGroup({
        groupName: 'ProtectedGroup',
        chainName: liveChainName,
        nodes: ['Front-Proxy', 'Exit-Proxy'],
      })
      assert.equal(cutFail1.opened, false)
      assert.equal(cutFail1.blockConfirmed, false)
      assert.equal(cutFail1.reason, 'block_unconfirmed')
      assert.equal(cutFail1.protection.byGroup.ProtectedGroup.state, 'block_unconfirmed')
      assert.equal(verifierCallsOnCutFail, 0, 'verifier MUST NOT run when cut failed!')

      // Fault 2: GET /connections throws
      injectedMihomoFault = async (method, reqPath) => {
        if (method === 'GET' && reqPath === '/connections') {
          throw new Error('SIMULATED_GET_CONNS_ERR')
        }
        return undefined
      }
      const cutFail2 = await liveApp.verifyAndOpenProtectedGroup({
        groupName: 'ProtectedGroup',
        chainName: liveChainName,
        nodes: ['Front-Proxy', 'Exit-Proxy'],
      })
      assert.equal(cutFail2.opened, false)
      assert.equal(cutFail2.blockConfirmed, false)
      assert.equal(verifierCallsOnCutFail, 0)

      // Fault 3: DELETE /connections/:id throws leaving residual protected connection
      injectedMihomoFault = async (method, reqPath) => {
        if (method === 'GET' && reqPath === '/connections') {
          return {
            connections: [
              { id: 'stuck-prot', chains: [liveChainName, 'ProtectedGroup'] },
            ],
          }
        }
        if (method === 'DELETE' && reqPath === '/connections/stuck-prot') {
          throw new Error('SIMULATED_DELETE_CONN_ERR')
        }
        return undefined
      }
      const cutFail3 = await liveApp.verifyAndOpenProtectedGroup({
        groupName: 'ProtectedGroup',
        chainName: liveChainName,
        nodes: ['Front-Proxy', 'Exit-Proxy'],
      })
      assert.equal(cutFail3.opened, false)
      assert.equal(cutFail3.blockConfirmed, false)
      assert.equal(verifierCallsOnCutFail, 0)
      injectedMihomoFault = null

      // Fault 4: Empty exitIp MUST NOT open or mark verified!
      injectedVerifier = async () => ({ ok: true, exitIp: '   ' })
      const emptyIpRes = await liveApp.verifyAndOpenProtectedGroup({
        groupName: 'ProtectedGroup',
        chainName: liveChainName,
        nodes: ['Front-Proxy', 'Exit-Proxy'],
      })
      assert.equal(emptyIpRes.opened, false)
      assert.equal(emptyIpRes.reason, 'missing_verified_exit_ip')
      assert.equal(emptyIpRes.protection.byGroup.ProtectedGroup.state, 'blocked')
      assert.deepEqual((await mihomoGet('/proxies/ProtectedGroup')).all, ['REJECT'])

      // Fault 5: Reload / select error during open MUST NOT leave controller verified and MUST roll back to [REJECT]!
      injectedVerifier = async () => ({ ok: true, exitIp: '203.0.113.55' })
      let failOpenPutOnce = true
      injectedMihomoFault = async (method, reqPath, body) => {
        if (
          failOpenPutOnce &&
          method === 'PUT' &&
          reqPath === '/proxies/ProtectedGroup' &&
          body?.name === liveChainName
        ) {
          failOpenPutOnce = false
          throw new Error('SIMULATED_OPEN_SELECT_FAIL')
        }
        return undefined
      }
      const openFailRes = await liveApp.verifyAndOpenProtectedGroup({
        groupName: 'ProtectedGroup',
        chainName: liveChainName,
        nodes: ['Front-Proxy', 'Exit-Proxy'],
      })
      injectedMihomoFault = null
      assert.equal(openFailRes.opened, false)
      assert.equal(openFailRes.reason, 'open_reload_or_readback_failed')
      assert.equal(openFailRes.protection.byGroup.ProtectedGroup.state, 'blocked', 'failed open MUST NOT leave controller verified!')
      assert.deepEqual((await mihomoGet('/proxies/ProtectedGroup')).all, ['REJECT'])

      // 5c (R27-01a): Connect via REAL /__ipc `set_proxy_chain` EVEN WHILE live group is sealed to ['REJECT']!
      // First with failing verifier -> rejected, stays ['REJECT']
      injectedVerifier = async () => ({ ok: false, exitIp: '', reason: 'probe_rejected' })
      await assert.rejects(
        () =>
          callIpc('set_proxy_chain', {
            profileUid: 'mode-a',
            groupNames: ['ProtectedGroup'],
            action: { connect: ['Front-Proxy', 'Exit-Proxy'] },
            protect: true,
          }),
        /未通过核验/,
      )
      assert.deepEqual((await mihomoGet('/proxies/ProtectedGroup')).all, ['REJECT'])

      // Now with passing verifier returning real observed exitIp -> opens strictly to [liveChainName, 'REJECT']!
      injectedVerifier = async () => ({ ok: true, exitIp: '203.0.113.55' })
      await callIpc('set_proxy_chain', {
        profileUid: 'mode-a',
        groupNames: ['ProtectedGroup'],
        action: { connect: ['Front-Proxy', 'Exit-Proxy'] },
        protect: true,
      })
      const gOpen = await mihomoGet('/proxies/ProtectedGroup')
      assert.deepEqual(gOpen.all, [liveChainName, 'REJECT'], 'verified ProtectedGroup allows ONLY [chain, REJECT]')
      assert.equal(gOpen.now, liveChainName)

      // 5d. Open THREE simultaneous persistent TCP streams through the SAME live Mihomo core!
      const sProt = await openThroughMixedPort(liveApp.mixedPort, protectedEcho.port)
      openSockets.push(sProt.sock)
      const sDirect = await openThroughMixedPort(liveApp.mixedPort, directEcho.port)
      openSockets.push(sDirect.sock)
      const sOrd = await openThroughMixedPort(liveApp.mixedPort, ordinaryEcho.port)
      openSockets.push(sOrd.sock)

      await sendAndExpectEcho(sProt.sock, 'PROT-BEFORE-1')
      await sendAndExpectEcho(sDirect.sock, 'DIRECT-BEFORE-1')
      await sendAndExpectEcho(sOrd.sock, 'ORD-BEFORE-1')

      // Confirm Protected stream actually went 2-hop: Front-Proxy -> Exit-Proxy -> protectedEcho!
      assert.ok(
        exitProxy.targets.some((t) => t.endsWith(`:${protectedEcho.port}`)),
        'protected traffic MUST traverse Exit-Proxy',
      )
      assert.ok(
        frontProxy.targets.some((t) => t.endsWith(`:${exitProxy.port}`)),
        'Front-Proxy MUST dial Exit-Proxy for the 2-hop chain',
      )
      assert.equal(
        frontProxy.targets.some((t) => t.endsWith(`:${protectedEcho.port}`)),
        false,
        'protected traffic MUST NEVER leak via bare Front-Proxy',
      )

      const connsBefore = (await mihomoGet('/connections')).connections || []
      const cProt = connsBefore.find((c) => Number(c?.metadata?.destinationPort) === protectedEcho.port)
      const cDirect = connsBefore.find((c) => Number(c?.metadata?.destinationPort) === directEcho.port)
      const cOrd = connsBefore.find((c) => Number(c?.metadata?.destinationPort) === ordinaryEcho.port)
      assert.ok(cProt?.id, 'protected connection visible in live Mihomo /connections')
      assert.ok(cDirect?.id, 'DIRECT connection visible in live Mihomo /connections')
      assert.ok(cOrd?.id, 'OrdinaryGroup connection visible in live Mihomo /connections')

      // 5e. TRIP FAIL-CLOSED via REAL /__ipc (live scoped cut!)
      const protClosedPromise = waitForSocketClose(sProt.sock, 3000)
      const tripRes = await callIpc('trip_protected_fail_closed', {
        groups: ['ProtectedGroup'],
        reason: 'live_chain_break',
        reloadSealed: false,
      })
      assert.equal(tripRes.ok, true)
      assert.equal(tripRes.blockConfirmed, true)
      assert.ok(tripRes.cutResult.closedIds.includes(cProt.id), 'protected connection ID closed')
      assert.equal(tripRes.cutResult.closedIds.includes(cDirect.id), false, 'DIRECT connection ID MUST NOT be closed')
      assert.equal(tripRes.cutResult.closedIds.includes(cOrd.id), false, 'OrdinaryGroup connection ID MUST NOT be closed')
      assert.equal(await protClosedPromise, true, 'protected TCP stream closed immediately')

      // New protected request is REJECTED with 0 direct/front/exit hits
      await assertBlockedStream('after-trip')

      // CRITICAL: BOTH DIRECT and OrdinaryGroup keep EXACT SAME connection IDs and continuous live streams!
      await sendAndExpectEcho(sDirect.sock, 'DIRECT-AFTER-TRIP-STILL-ALIVE')
      await sendAndExpectEcho(sOrd.sock, 'ORD-AFTER-TRIP-STILL-ALIVE')
      const connsAfter = (await mihomoGet('/connections')).connections || []
      assert.equal(connsAfter.some((c) => c.id === cProt.id), false)
      assert.equal(connsAfter.some((c) => c.id === cDirect.id), true, 'DIRECT kept EXACT SAME connection ID!')
      assert.equal(connsAfter.some((c) => c.id === cOrd.id), true, 'OrdinaryGroup kept EXACT SAME connection ID!')

      // 5f (R27-01a): Switch to Profile V (`profile-v`) which has SAME-NAME `ProtectedGroup`
      // that is NOT protected -> V's `ProtectedGroup` MUST NOT be sealed to ['REJECT']!
      await callIpc('patch_profiles_config', { profiles: { current: 'profile-v' } })
      const vStatus = await callIpc('get_protection_status')
      assert.deepEqual(vStatus.protectedGroups, [], 'switching to unprotected Profile V clears U protection scope')
      const gV = await mihomoGet('/proxies/ProtectedGroup')
      assert.deepEqual(gV.all, ['Front-Proxy', 'DIRECT'], 'Profile V same-name group MUST NOT be sealed by Profile U!')
      assert.equal(gV.now, 'Front-Proxy')

      // Switch back to Profile U (`mode-a`) -> U's `ProtectedGroup` automatically re-seals to ['REJECT']!
      await callIpc('patch_profiles_config', { profiles: { current: 'mode-a' } })
      const uBackStatus = await callIpc('get_protection_status')
      assert.deepEqual(uBackStatus.protectedGroups, ['ProtectedGroup'])
      assert.deepEqual((await mihomoGet('/proxies/ProtectedGroup')).all, ['REJECT'])

      // Explicit disconnect exits protection cleanly and restores normal selectable members!
      await callIpc('set_proxy_chain', {
        profileUid: 'mode-a',
        groupNames: ['ProtectedGroup'],
        action: 'disconnect',
      })
      const afterDiscStatus = await callIpc('get_protection_status')
      assert.deepEqual(afterDiscStatus.protectedGroups, [])
      const gAfterDisc = await mihomoGet('/proxies/ProtectedGroup')
      assert.ok(gAfterDisc.all.includes('Front-Proxy'), 'disconnecting protected chain restores normal members')

      // 5g. Protection status exposes honest capability boundaries (no whole-machine claim!)
      assert.equal(afterDiscStatus.capabilities.systemProxy.coversBypassApps, false)
      assert.equal(afterDiscStatus.capabilities.systemProxy.coversNativeUdp, false)
      assert.equal(afterDiscStatus.capabilities.tun.wholeMachineClaimed, false)
    } finally {
      for (const s of openSockets) s.destroy()
      await liveApp.shutdown()
    }
  } finally {
    await Promise.all([
      directEcho.close(),
      ordinaryEcho.close(),
      protectedEcho.close(),
      frontProxy.close(),
      exitProxy.close(),
    ])
    fs.rmSync(r1Tmp, { recursive: true, force: true })
  }

  console.log(
    '[PASS] R27-01 Mode A fail-closed sealing, verify-before-open, live Mihomo scoped TCP cut (DIRECT + OrdinaryGroup same-ID continuity), UDP/concurrent-arrival rescan, bidirectional Clash Verge mutex, and no default auto-import verified.',
  )
}

async function main() {
  await testN1OutOfRepoIsolatedBundle()
  await testN2RealSharedModulesAndProviders()
  await testN2FourSubscriptionShapesDeltaMatrix()
  await testN2ContinuousBaselineRefreshAndProviderAliases()
  await testN2Round26ProviderOmittedGroupsAndReactivateDrift()
  await testN3TransactionalCommitRollbackAndProfileSwitch()
  await testN3ContinuousPostTimeoutMutationsAndCrossProfileIsolation()
  await testN3Round26SharedFavoriteGcProtection()
  await testBatchDEngineStatusOverlayAndScreenRestart()
  await testN4OrderedBoundedShutdown()
  await testIP1MixedFallbackClassification()
  await testBatchE3StatusCountCachingAndToggleOverlay()
  await testBatchE3DesktopSequentialWsPolling()
  await testBatchE2ToolHistoryCompiledCssIsolation()
  await testBatchF1GeoCacheRateLimitAndStableIdentity()
  await testStage0TcpPreProbeAndFrontGuard()
  await testBatchF2CoreDiscoveryAndOpenVpnCapability()
  await testR2702SourceQualificationRevocationAndManualPrimary()
  await testR2701ModeAFailClosedScopedCutAndRuntimeMutex()
  console.log('[ALL PASS] Native host N1-N4, IP1, Batch E2/E3, Stage 0, Batch F1/F2, R27-02, and R27-01 regression suite completed cleanly.')
}

main().catch((err) => {
  console.error('[FAIL]', err)
  process.exit(1)
})
