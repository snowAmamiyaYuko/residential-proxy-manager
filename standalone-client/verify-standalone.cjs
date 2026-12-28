'use strict'

const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')

const { getSystemProxy } = require('./runtime/sysproxy.cjs')
const {
  cleanupCandidateFileWithRetry,
  collectProbeSecrets,
  createProbeManager,
  readArchiveSnapshot,
  runDualHopProbeProcess,
  sanitizeProbeDiagnostic,
  startDesktopClient,
  sweepOwnedStaleCandidateFiles,
} = require('./runtime/desktop-client.cjs')
const { loadTrustedFileProviders } = require('./runtime/provider-loader.cjs')
const { sanitizeRuntimeConfigForClient } = require('./runtime/session-auth.cjs')
const {
  parseOvpnToMihomoNode,
  parseVpnGateCsv,
} = require('./runtime/ovpn-feed.cjs')
const { pathToFileURL } = require('node:url')
const {
  buildEnginePublishPlan,
  combinePatrolObservation,
  createLineEngine,
  createTaskScheduler,
  hostOf,
  orderFrontCandidatesByHost,
  patrolResultKey,
  planScreeningCandidates,
  readExcludedFavoriteKeysForEngine,
  readExcludedIdentitiesForEngine,
  readQualityState,
  resolveNodeIdentity,
  screenCandidateWithDeps,
  selectLiveEntryWithDeps,
  settleScreeningRound,
  syncPatrolQualityState,
  syncScreeningQualityState,
} = require('./runtime/line-engine.cjs')
const {
  applyProxyChainsToConfig,
  detectLegacyUnselectedChains,
  formatChainName,
} = require('./runtime/proxy-chain.cjs')
const {
  createProfilePublisher,
  resolveExitRefs,
  resolveVerifiedRoleSets,
  sha256Text,
} = require('./runtime/profile-publisher.cjs')
const { importClashVergeProfiles } = require('./runtime/import-clash.cjs')
const yaml = require('js-yaml')

;(async () => {
  // 0. Unit checks for pure Node VPN Gate CSV + .ovpn parser and dual-front patrol matrix
  const fakeOvpn = [
    'client',
    'dev tun',
    'proto tcp',
    'remote 198.51.100.42 1194',
    'cipher AES-128-CBC',
    'remote-cert-tls server',
    '<ca>',
    'SYNTHETICCA',
    '</ca>',
    '<cert>',
    'SYNTHETICCERT',
    '</cert>',
    '<key>',
    'SYNTHETICKEY',
    '</key>',
  ].join('\n')
  const csv = [
    '*vpn_servers',
    '#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64',
    `vpn-jp,198.51.100.42,1000,12,950000000,Japan,JP,10,9999,500,1000,2weeks,op,,${Buffer.from(fakeOvpn, 'utf8').toString('base64')}`,
    `vpn-us,198.51.100.43,1000,12,950000000,United States,US,10,9999,500,1000,2weeks,op,,${Buffer.from(fakeOvpn, 'utf8').toString('base64')}`,
    '*',
  ].join('\r\n')
  const parsedFeed = parseVpnGateCsv(csv, { countries: ['JP'] })
  assert.equal(parsedFeed.eligible, 1)
  assert.equal(parsedFeed.profiles.length, 1)
  const mihomoOvpn = parseOvpnToMihomoNode(
    parsedFeed.profiles[0].filename,
    parsedFeed.profiles[0].text,
  )
  assert.equal(mihomoOvpn.type, 'openvpn')
  assert.equal(mihomoOvpn.proto, 'tcp')
  assert.equal(mihomoOvpn.server, '198.51.100.42')
  assert.equal(mihomoOvpn['dialer-proxy'], undefined)

  const dummyNode = { name: 'OVPN TCP | JP Tokyo | 203.0.113.20 | 00000000' }
  assert.equal(
    combinePatrolObservation(dummyNode, { ip: '203.0.113.20', ms: 80 }, null)
      .state,
    'ok',
  )
  assert.equal(
    combinePatrolObservation(
      dummyNode,
      { missed: true },
      { ip: '203.0.113.20', ms: 95 },
    ).state,
    'recovered',
  )
  assert.equal(
    combinePatrolObservation(dummyNode, { missed: true }, { missed: true })
      .state,
    'failed',
  )
  assert.equal(
    combinePatrolObservation(dummyNode, { missed: true }, null).state,
    'pending',
  )
  assert.equal(
    combinePatrolObservation(dummyNode, { reachable: true }, { missed: true })
      .state,
    'noIp',
  )
  console.log(
    '[PASS] VPN Gate parser and dual-front patrol decision matrix verified.',
  )
  // 1. Read-only sysproxy check (does NOT mutate Windows proxy)
  const sp = getSystemProxy()
  assert.equal(typeof sp.enable, 'boolean')
  console.log('[PASS] sysproxy.cjs read-only Windows proxy query succeeded.')

  // 2. End-to-end synthetic Clash Verge dir import + real Mihomo startup
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vfc-desktop-test-'))
  const fakeClash = path.join(tmpRoot, 'clash-src')
  const fakeState = path.join(tmpRoot, 'client-state')
  const fakeArchive = path.join(tmpRoot, 'legacy-state')
  fs.mkdirSync(path.join(fakeClash, 'profiles'), { recursive: true })
  fs.mkdirSync(path.join(fakeArchive, 'favorites'), { recursive: true })
  fs.writeFileSync(
    path.join(fakeArchive, 'stable-labels.json'),
    JSON.stringify({
      'OVPN TCP 198.51.100.20:1194 00000000':
        'OVPN TCP | JP Tokyo | 203.0.113.20 | 00000000',
    }),
    'utf8',
  )
  // Secret canary inside favorites/*.json and settings.json must NEVER be exposed!
  const favHash = 'a'.repeat(64)
  fs.writeFileSync(
    path.join(fakeArchive, 'favorites', `${favHash}.json`),
    '{"secret":"MUST_NOT_LEAK"}',
    'utf8',
  )
  fs.writeFileSync(
    path.join(fakeArchive, 'settings.json'),
    '{"token":"MUST_NOT_LEAK"}',
    'utf8',
  )

  const sampleProfile = [
    'base: &b',
    '  type: http',
    '  server: 127.0.0.1',
    "external-controller-pipe: '\\\\.\\pipe\\verge-mihomo'",
    'tun:',
    '  enable: true',
    '  stack: gvisor',
    'proxies:',
    '  - <<: *b',
    '    name: HK-01',
    '    port: 18080',
    '    password: SYNTHETIC_NODE_SECRET',
    '  - <<: *b',
    '    name: Relay-01',
    '    port: 18082',
    '  - <<: *b',
    '    name: JP-Exit',
    '    port: 18081',
    '  - <<: *b',
    '    name: User-Manual-Exit',
    '    port: 18089',
    '    tls: true',
    'proxy-groups:',
    '  - name: Proxies',
    '    type: select',
    '    proxies:',
    '      - HK-01',
    '      - Relay-01',
    '      - JP-Exit',
    '      - User-Manual-Exit',
    '  - name: Backup',
    '    type: select',
    '    proxies:',
    '      - HK-01',
    '      - JP-Exit',
    'rules:',
    '  - MATCH,Proxies',
    '',
  ].join('\n')

  fs.writeFileSync(
    path.join(fakeClash, 'clash-verge.yaml'),
    sampleProfile,
    'utf8',
  )
  fs.writeFileSync(
    path.join(fakeClash, 'profiles', 'p1.yaml'),
    sampleProfile,
    'utf8',
  )
  fs.writeFileSync(
    path.join(fakeClash, 'profiles.yaml'),
    [
      'current: p1',
      'items:',
      '  - uid: p1',
      '    type: remote',
      '    name: Synthetic-Sub',
      '    file: p1.yaml',
      '    selected:',
      '      - name: Proxies',
      '        now: "🔗\u2009HK-01 → JP-Exit 〔Proxies〕"',
      '    proxy_chains:',
      '      Proxies:',
      '        name: "🔗\u2009HK-01 → JP-Exit 〔Proxies〕"',
      '        nodes:',
      '          - HK-01',
      '          - JP-Exit',
      '      Backup:',
      '        name: "🔗\u2009HK-01 → JP-Exit 〔Backup〕"',
      '        nodes:',
      '          - HK-01',
      '          - JP-Exit',
      '',
    ].join('\n'),
    'utf8',
  )

  const app = await startDesktopClient({
    clashDir: fakeClash,
    stateDir: fakeState,
    archiveDir: fakeArchive,
    reimport: true,
    noWindow: true,
    noSysProxy: true,
  })
  try {
    console.log(
      '[PASS] Desktop client started real Mihomo',
      app.mihomoVersion,
      'port',
      app.mixedPort,
      'profiles',
      app.profileCount,
    )
    assert.equal(app.profileCount, 2)
    assert.equal(app.currentProfile, 'p1')
    assert.ok(app.bootstrapUrl, 'bootstrapUrl should be exposed in noWindow mode')

    // P0-02: Unauthenticated requests must be rejected across every endpoint
    assert.equal((await fetch(app.url + '/')).status, 401)
    assert.equal((await fetch(app.url + '/__desktop_bridge.js')).status, 401)
    assert.equal((await fetch(app.url + '/__health')).status, 401)
    assert.equal((await fetch(app.url + '/__engine/status')).status, 401)
    assert.equal((await fetch(app.url + '/__archive_snapshot')).status, 401)
    assert.equal(
      (
        await fetch(app.url + '/__ipc', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ cmd: 'get_proxy_view', args: {} }),
        })
      ).status,
      401,
    )

    // Redeem single-use bootstrap token -> sets HttpOnly session cookie + 302 to '/'
    const bootRes = await fetch(app.bootstrapUrl, { redirect: 'manual' })
    assert.equal(bootRes.status, 302)
    assert.equal(bootRes.headers.get('location'), '/')
    const rawCookie = bootRes.headers.get('set-cookie') || ''
    assert.ok(rawCookie.includes('vfc_session='))
    assert.ok(rawCookie.includes('HttpOnly'))
    assert.ok(rawCookie.includes('SameSite=Strict'))
    const sessionCookie = rawCookie.split(';')[0]

    // Replaying single-use bootstrap URL must fail
    const replayRes = await fetch(app.bootstrapUrl, { redirect: 'manual' })
    assert.equal(replayRes.status, 403)

    // Authenticated HTML + desktop bridge script
    const htmlRes = await fetch(app.url + '/', {
      headers: { Cookie: sessionCookie },
    })
    assert.equal(htmlRes.status, 200)
    const html = await htmlRes.text()
    assert.ok(html.includes('/__desktop_bridge.js'))

    const bridgeJsRes = await fetch(app.url + '/__desktop_bridge.js', {
      headers: { Cookie: sessionCookie },
    })
    assert.equal(bridgeJsRes.status, 200)
    const bridgeJs = await bridgeJsRes.text()
    assert.ok(bridgeJs.includes('__VFC_ARCHIVE_MOUNT__'))
    assert.ok(bridgeJs.includes('__VFC_LINE_ENGINE__'))
    const csrfMatch = bridgeJs.match(/const SESSION_CSRF = "([0-9a-f]+)"/)
    assert.ok(csrfMatch, 'bridge script must carry per-session CSRF token')
    const csrfToken = csrfMatch[1]

    const authedHeaders = (extra = {}) => ({
      Cookie: sessionCookie,
      'X-Vfc-Session': csrfToken,
      ...extra,
    })

    // Missing CSRF header or forged Origin must be rejected even with valid cookie
    assert.equal(
      (
        await fetch(app.url + '/__ipc', {
          method: 'POST',
          headers: { Cookie: sessionCookie, 'Content-Type': 'application/json' },
          body: JSON.stringify({ cmd: 'get_proxy_view', args: {} }),
        })
      ).status,
      403,
    )
    assert.equal(
      (
        await fetch(app.url + '/__ipc', {
          method: 'POST',
          headers: authedHeaders({
            'Content-Type': 'application/json',
            Origin: 'https://evil.example',
          }),
          body: JSON.stringify({ cmd: 'get_proxy_view', args: {} }),
        })
      ).status,
      403,
    )

    // Oversized body on engine endpoint must be rejected with 413
    assert.equal(
      (
        await fetch(app.url + '/__engine/conditions', {
          method: 'POST',
          headers: authedHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ pad: 'x'.repeat(600 * 1024) }),
        })
      ).status,
      413,
    )

    // P1-03: Unsupported IPC command must return 501 error instead of fake null success
    const unsupportedRes = await fetch(app.url + '/__ipc', {
      method: 'POST',
      headers: authedHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ cmd: 'import_profile', args: { url: 'https://example.invalid' } }),
    })
    assert.equal(unsupportedRes.status, 501)
    const unsupportedJson = await unsupportedRes.json()
    assert.ok(String(unsupportedJson.error || '').includes('Unsupported command'))

    // P0-02 D: get_runtime_config must strip proxy credentials and controller secrets
    const runtimeCfgRes = await (
      await fetch(app.url + '/__ipc', {
        method: 'POST',
        headers: authedHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ cmd: 'get_runtime_config', args: {} }),
      })
    ).json()
    assert.ok(!JSON.stringify(runtimeCfgRes).includes('SYNTHETIC_NODE_SECRET'))
    assert.equal(runtimeCfgRes.result.secret, undefined)
    console.log(
      '[PASS] P0-02 session auth, single-use bootstrap, CSRF/Origin checks, body limit, IPC allowlist, and runtime sanitization verified.',
    )

    const viewRes = await (
      await fetch(app.url + '/__ipc', {
        method: 'POST',
        headers: authedHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ cmd: 'get_proxy_view', args: {} }),
      })
    ).json()
    const proxiesGroup = viewRes.result.groups.find((g) => g.name === 'Proxies')
    const activeChainName = '🔗\u2009HK-01 → JP-Exit 〔Proxies〕'
    assert.equal(proxiesGroup.now, activeChainName)
    // P0-04: dialerProxy metadata must be exposed on chain records
    const exitRec = viewRes.result.records[`rec:${activeChainName}`]
    assert.equal(exitRec.dialerProxy, 'HK-01')
    // P0-04: Saved-but-inactive chain in Backup group must NOT be auto-activated on startup
    const backupGroup = viewRes.result.groups.find((g) => g.name === 'Backup')
    assert.notEqual(backupGroup.now, '🔗\u2009HK-01 → JP-Exit 〔Backup〕')
    const idleBackupChain =
      viewRes.result.records['rec:🔗\u2009HK-01 → JP-Exit 〔Backup〕']
    assert.equal(idleBackupChain.type, 'Chain')

    // P0-04: 3-hop chain A -> B -> C must render intermediate hop and full dialer-proxy chain
    const ipc = async (cmd, args = {}) => {
      const r = await fetch(app.url + '/__ipc', {
        method: 'POST',
        headers: authedHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ cmd, args }),
      })
      const json = await r.json()
      if (!r.ok || json.error) throw new Error(json.error || `IPC ${cmd} failed`)
      return json.result
    }
    await ipc('set_proxy_chain', {
      profileUid: 'p1',
      groupNames: ['Proxies'],
      action: { connect: ['HK-01', 'Relay-01', 'JP-Exit'] },
    })
    const view3 = await ipc('get_proxy_view')
    const hop3Name = formatChainName('Proxies', ['HK-01', 'Relay-01', 'JP-Exit'])
    const hop3Mid = `${hop3Name} · 1`
    assert.equal(
      view3.groups.find((g) => g.name === 'Proxies').now,
      hop3Name,
    )
    assert.equal(view3.records[`rec:${hop3Mid}`].dialerProxy, 'HK-01')
    assert.equal(view3.records[`rec:${hop3Name}`].dialerProxy, hop3Mid)

    // P0-04: clearUnused removes idle Backup chain while keeping active Proxies chain
    const cleared = await ipc('set_proxy_chain', {
      profileUid: 'p1',
      groupNames: ['Proxies', 'Backup'],
      action: 'clearUnused',
    })
    assert.deepEqual(cleared, ['Backup'])

    // P0-04: Switching back to single-hop HK-01 + reload must NOT reactivate saved chain
    await ipc('switch_proxy_node', {
      groupName: 'Proxies',
      proxyName: 'HK-01',
      unfix: false,
    })
    await ipc('enhance_profiles')
    const viewSingle = await ipc('get_proxy_view')
    assert.equal(
      viewSingle.groups.find((g) => g.name === 'Proxies').now,
      'HK-01',
    )
    // Saved chain remains selectable as type 'Chain'
    assert.equal(viewSingle.records[`rec:${hop3Name}`].type, 'Chain')

    // P0-04 + R-P1-04: Broken active chain with missing hop must emit reject adapter even if
    // base YAML already contained a stale HTTP proxy with the exact colliding chain name.
    const collidingName = formatChainName('Proxies', ['HK-01', 'MISSING-EXIT'])
    const brokenTest = applyProxyChainsToConfig(
      {
        proxies: [
          { name: 'HK-01', type: 'http', server: '127.0.0.1', port: 18080 },
          { name: collidingName, type: 'http', server: '127.0.0.1', port: 19999 },
        ],
        'proxy-groups': [{ name: 'Proxies', type: 'url-test', proxies: ['HK-01', collidingName] }],
      },
      {
        selected: [{ name: 'Proxies', now: collidingName }],
        proxy_chains: {
          Proxies: {
            name: collidingName,
            nodes: ['HK-01', 'MISSING-EXIT'],
          },
        },
      },
    )
    assert.equal(brokenTest.brokenChains.length, 1)
    const matchingNodes = brokenTest.cfg.proxies.filter(
      (p) => p.name === collidingName,
    )
    assert.equal(matchingNodes.length, 1)
    assert.equal(matchingNodes[0].type, 'reject')
    assert.equal(brokenTest.cfg['proxy-groups'][0].type, 'select')
    // R-P1-03: Legacy profile with saved chain on Backup while Proxies HAS explicit selection
    // must still detect Backup as ambiguous per-group!
    assert.equal(
      detectLegacyUnselectedChains({
        selected: [{ name: 'Proxies', now: 'HK-01' }],
        proxy_chains: {
          Backup: { name: collidingName, nodes: ['HK-01', 'JP-Exit'] },
        },
      }).length,
      1,
    )
    console.log(
      '[PASS] P0-04 & R-P1-03/04 3-hop chain rendering, dialerProxy metadata, saved-vs-active separation, clearUnused, single-hop persistence, legacy chain detection, and colliding broken-chain reject guard verified.',
    )

    // R-P1-02: get_runtime_yaml must redact proxy credentials & controller secret
    const runtimeYamlText = await ipc('get_runtime_yaml')
    assert.ok(!runtimeYamlText.includes('SYNTHETIC_NODE_SECRET'))
    assert.ok(!runtimeYamlText.includes('secret:'))

    // R-P0-05: Mihomo rejecting an invalid selection must throw and NOT mutate persisted selection
    let rejectedSwitch = false
    try {
      await ipc('switch_proxy_node', {
        groupName: 'Proxies',
        proxyName: 'NON_EXISTENT_NODE',
        unfix: false,
      })
    } catch {
      rejectedSwitch = true
    }
    assert.equal(rejectedSwitch, true, 'Invalid switch_proxy_node must throw')
    const profAfterRejectedSwitch = await ipc('get_profiles')
    const p1AfterReject = profAfterRejectedSwitch.items.find((i) => i.uid === 'p1')
    assert.equal(
      p1AfterReject.selected.find((s) => s.name === 'Proxies')?.now,
      'HK-01',
    )
    const engineStatus = await (
      await fetch(app.url + '/__engine/status', { headers: authedHeaders() })
    ).json()
    assert.equal(engineStatus.patrol.running, false)
    assert.equal(engineStatus.screen.running, false)
    assert.equal(engineStatus.conditions.maxFraudScore, 7)
    assert.equal(engineStatus.conditions.favoriteMode, 'manual')
    const updatedStatus = await (
      await fetch(app.url + '/__engine/conditions', {
        method: 'POST',
        headers: authedHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          maxFraudScore: 5,
          patrolIntervalMinutes: 30,
          favoriteMode: 'auto',
        }),
      })
    ).json()
    assert.equal(updatedStatus.conditions.maxFraudScore, 5)
    assert.equal(updatedStatus.conditions.patrolIntervalMinutes, 30)
    assert.equal(updatedStatus.conditions.favoriteMode, 'auto')
    const snap = await (
      await fetch(app.url + '/__archive_snapshot', { headers: authedHeaders() })
    ).json()
    assert.ok(snap.files['stable-labels.json'])
    assert.equal(snap.files[`favorites/${favHash}.json`], '')
    assert.equal(snap.files['settings.json'], undefined)
    assert.ok(!JSON.stringify(snap).includes('MUST_NOT_LEAK'))
    const stampBefore = (
      await (
        await fetch(app.url + '/__archive_stamp', { headers: authedHeaders() })
      ).json()
    ).stamp
    assert.ok(typeof stampBefore === 'string' && stampBefore.length > 0)
    const rmFav = await (
      await fetch(app.url + '/__engine/favorite', {
        method: 'POST',
        headers: authedHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          key: favHash,
          label: 'OVPN TCP | JP Tokyo | 203.0.113.20 | 00000000',
          favorite: false,
        }),
      })
    ).json()
    assert.equal(rmFav.ok, true)
    assert.equal(rmFav.favorite, false)
    const snapAfter = await (
      await fetch(app.url + '/__archive_snapshot', { headers: authedHeaders() })
    ).json()
    assert.equal(snapAfter.files[`favorites/${favHash}.json`], undefined)
    const stampAfter = (
      await (
        await fetch(app.url + '/__archive_stamp', { headers: authedHeaders() })
      ).json()
    ).stamp
    assert.notEqual(stampAfter, stampBefore)

    // P0-03 & R-P1-06: Layered runtime exit publishing using real persisted disk files
    // (no in-memory fallback), verifying base YAML immutability & restart restoration
    const baseProfilePath = path.join(fakeState, 'profiles', 'p1.yaml')
    const baseShaBefore = sha256Text(fs.readFileSync(baseProfilePath, 'utf8'))
    const engineFavDir = path.join(fakeState, 'line-engine', 'favorites')
    fs.mkdirSync(engineFavDir, { recursive: true })
    const engineNode1 = {
      name: 'OVPN TCP | JP Tokyo | 203.0.113.99 | 11111111',
      type: 'http',
      server: '127.0.0.1',
      port: 18091,
      tls: true,
      password: 'ENGINE_EPHEMERAL_SECRET',
    }
    const key1 = sha256Text(engineNode1.name)
    fs.writeFileSync(
      path.join(engineFavDir, `${key1}.json`),
      JSON.stringify(engineNode1, null, 2),
      'utf8',
    )
    const baseline1 = app.profilePublisher.captureBaseline()
    assert.equal(baseline1.uid, 'p1')
    const pub1 = await app.profilePublisher.publishOverlay({
      baseline: baseline1,
      refs: [
        {
          name: engineNode1.name,
          sourceKind: 'favorite',
          refKey: key1,
        },
      ],
      mergeLatestFavorites: false,
    })
    assert.equal(pub1.ok, true)
    assert.equal(pub1.published, 1)
    assert.equal(
      sha256Text(fs.readFileSync(baseProfilePath, 'utf8')),
      baseShaBefore,
      'Base profile YAML must remain byte-for-byte untouched after auto-publish',
    )
    const manifestPath = path.join(
      fakeState,
      'line-engine',
      'published-overlay.json',
    )
    const manifestText = fs.readFileSync(manifestPath, 'utf8')
    assert.ok(
      !manifestText.includes('ENGINE_EPHEMERAL_SECRET'),
      'published-overlay.json must store lightweight non-secret refs only',
    )
    // R-P1-06: Independent disk reload of manifest resolves the exact same count
    const manifestObj = JSON.parse(manifestText)
    const restartedResolved = resolveExitRefs(
      path.join(fakeState, 'line-engine'),
      manifestObj.byProfile.p1.refs,
    )
    assert.equal(restartedResolved.length, 1)
    assert.equal(restartedResolved[0].name, engineNode1.name)

    const viewAfterPub1 = await ipc('get_proxy_view')
    assert.ok(
      viewAfterPub1.records['rec:User-Manual-Exit'],
      'User manual exit must survive auto-publish',
    )
    assert.ok(
      viewAfterPub1.records[`rec:${engineNode1.name}`],
      'Engine-published exit must appear in live Mihomo view',
    )
    // Also verify in-memory layered overlay preserves manual type:openvpn nodes verbatim
    const layeredWithManualOvpn = app.profilePublisher.applyOverlayToParsedBase(
      {
        proxies: [
          { name: 'HK-01', type: 'http', server: '127.0.0.1', port: 18080 },
          {
            name: 'User-Manual-OVPN',
            type: 'openvpn',
            server: '198.51.100.77',
            port: 1194,
            proto: 'tcp',
          },
        ],
        'proxy-groups': [
          {
            name: 'Proxies',
            type: 'select',
            proxies: ['HK-01', 'User-Manual-OVPN'],
          },
        ],
        rules: ['MATCH,Proxies'],
      },
      'p1',
    )
    assert.ok(
      layeredWithManualOvpn.proxies.some((p) => p.name === 'User-Manual-OVPN'),
      'Layered overlay must NEVER strip user manual openvpn nodes from base profile',
    )
    assert.ok(
      layeredWithManualOvpn.proxies.some((p) => p.name === engineNode1.name),
      'Layered overlay must compose engine exits alongside manual openvpn nodes',
    )

    // R-P0-04: Concurrent auto-publish (node2) + manual favorite (node3) must preserve BOTH!
    const engineNode2 = {
      name: 'OVPN TCP | JP Osaka | 203.0.113.88 | 22222222',
      type: 'http',
      server: '127.0.0.1',
      port: 18092,
      tls: true,
    }
    const key2 = sha256Text(engineNode2.name)
    fs.writeFileSync(
      path.join(engineFavDir, `${key2}.json`),
      JSON.stringify(engineNode2, null, 2),
      'utf8',
    )
    const engineNode3 = {
      name: 'OVPN TCP | JP Kyoto | 203.0.113.77 | 33333333',
      type: 'http',
      server: '127.0.0.1',
      port: 18093,
      tls: true,
    }
    const key3 = sha256Text(engineNode3.name)
    fs.writeFileSync(
      path.join(engineFavDir, `${key3}.json`),
      JSON.stringify(engineNode3, null, 2),
      'utf8',
    )
    const concurrentBaseline = app.profilePublisher.captureBaseline()
    const [concPub, concFav] = await Promise.all([
      app.profilePublisher.publishOverlay({
        baseline: concurrentBaseline,
        refs: [{ name: engineNode2.name, sourceKind: 'favorite', refKey: key2 }],
        mergeLatestFavorites: true,
      }),
      app.profilePublisher.ensureFavoriteInOverlay({
        ref: { name: engineNode3.name, sourceKind: 'favorite', refKey: key3 },
      }),
    ])
    assert.equal(concPub.ok, true)
    assert.equal(concFav.ok, true)
    const viewAfterConc = await ipc('get_proxy_view')
    assert.ok(viewAfterConc.records['rec:User-Manual-Exit'])
    assert.ok(viewAfterConc.records[`rec:${engineNode2.name}`])
    assert.ok(viewAfterConc.records[`rec:${engineNode3.name}`])

    // R-P0-04 #2: Rapid concurrent unfavorite(D) -> addFavoriteAtomic(D) must run inside ONE
    // serialized lock and leave D present on disk and in overlay!
    const [rapidUnfav, rapidRefav] = await Promise.all([
      app.profilePublisher.retireFavoriteFromOverlay({ refKey: key3 }),
      app.profilePublisher.addFavoriteAtomic({
        refKey: key3,
        node: engineNode3,
        ref: { name: engineNode3.name, sourceKind: 'favorite', refKey: key3 },
      }),
    ])
    assert.equal(rapidUnfav.ok, true)
    assert.equal(rapidRefav.ok, true)
    assert.equal(rapidRefav.synced, true)
    assert.equal(
      fs.existsSync(path.join(engineFavDir, `${key3}.json`)),
      true,
      'Rapid unfavorite -> re-favorite must keep favorites/<key3>.json intact',
    )
    assert.equal(
      app.profilePublisher
        .getRefsForProfile('p1')
        .some((r) => r.name === engineNode3.name),
      true,
    )

    // R-P0-05 + R-P1-05: Unfavoriting a SINGLE-HOP selected exit D must keep D active
    // in Mihomo (never silently switch to A!), and switching away to HK-01 must
    // AUTOMATICALLY clean up the retired overlay ref & file without a 2nd manual retire!
    await ipc('switch_proxy_node', {
      groupName: 'Proxies',
      proxyName: engineNode3.name,
      unfix: false,
    })
    const singleRetireRes = await app.profilePublisher.retireFavoriteFromOverlay({
      refKey: key3,
    })
    assert.equal(singleRetireRes.keptForActiveSelection, true)
    const viewDuringSingleRetire = await ipc('get_proxy_view')
    assert.equal(
      viewDuringSingleRetire.groups.find((g) => g.name === 'Proxies').now,
      engineNode3.name,
      'Unfavoriting active single-hop exit must NOT silently switch traffic away',
    )
    assert.equal(
      fs.existsSync(path.join(engineFavDir, `${key3}.json`)),
      false,
    )
    await ipc('switch_proxy_node', {
      groupName: 'Proxies',
      proxyName: 'HK-01',
      unfix: false,
    })
    assert.equal(
      app.profilePublisher
        .getRefsForProfile('p1')
        .some((r) => r.name === engineNode3.name),
      false,
      'Switching off retired single-hop exit must auto-clean overlay ref',
    )
    assert.equal(
      fs.existsSync(
        path.join(fakeState, 'line-engine', 'retired-favorites', `${key3}.json`),
      ),
      false,
      'Switching off retired single-hop exit must auto-GC retired-favorites/<key3>.json',
    )

    // Re-add key3 and test active multi-hop chain retire + automatic cleanup on leave-chain!
    await app.profilePublisher.addFavoriteAtomic({
      refKey: key3,
      node: engineNode3,
      ref: { name: engineNode3.name, sourceKind: 'favorite', refKey: key3 },
    })
    await ipc('set_proxy_chain', {
      profileUid: 'p1',
      groupNames: ['Proxies'],
      action: { connect: ['HK-01', engineNode3.name] },
    })
    const retireRes = await app.profilePublisher.retireFavoriteFromOverlay({
      refKey: key3,
    })
    assert.equal(retireRes.keptForActiveChain, true)
    assert.equal(
      fs.existsSync(path.join(engineFavDir, `${key3}.json`)),
      false,
      'favorites/ entry must be removed immediately upon unfavorite',
    )
    assert.equal(
      resolveExitRefs(
        path.join(fakeState, 'line-engine'),
        app.profilePublisher.getRefsForProfile('p1'),
      ).some((n) => n.name === engineNode3.name),
      true,
      'Active chain exit must still resolve from disk via retired-favorites/',
    )
    // Switch back to HK-01 -> auto-cleans retired overlay ref & file without manual 2nd retire!
    await ipc('switch_proxy_node', {
      groupName: 'Proxies',
      proxyName: 'HK-01',
      unfix: false,
    })
    assert.equal(
      app.profilePublisher
        .getRefsForProfile('p1')
        .some((r) => r.name === engineNode3.name),
      false,
      'Leaving chain must auto-remove retired favorite from overlay',
    )
    assert.equal(
      fs.existsSync(
        path.join(fakeState, 'line-engine', 'retired-favorites', `${key3}.json`),
      ),
      false,
      'Leaving chain must auto-GC retired-favorites/<key3>.json',
    )

    // R-P0-04 #3: publishMode='tested' must NOT merge unpassed favorites from disk
    const testedOnlyRes = await app.profilePublisher.publishOverlay({
      baseline: app.profilePublisher.captureBaseline(),
      refs: [{ name: engineNode2.name, sourceKind: 'favorite', refKey: key2 }],
      publishMode: 'tested',
    })
    assert.equal(testedOnlyRes.ok, true)
    assert.deepEqual(
      app.profilePublisher.getRefsForProfile('p1').map((r) => r.name),
      [engineNode2.name],
      'publishMode=tested must not merge unpassed favorites from disk',
    )

    // R-P0-04 #1: Stale switch_proxy_node carrying old profileUid must be rejected
    let staleUidRejected = false
    try {
      await ipc('switch_proxy_node', {
        profileUid: 'imported-clash-runtime',
        groupName: 'Proxies',
        proxyName: 'Relay-01',
        unfix: false,
      })
    } catch (err) {
      staleUidRejected = String(err.message).includes('active profile changed')
    }
    assert.equal(staleUidRejected, true)

    // R-P0-03 & R-P1-06: Manifest write failure rollback + inner rollback failure pause + missing ref error!
    let fakeReloadCount = 0
    let lastLoadedRefsCount = 0
    const rollbackTestDir = path.join(tmpRoot, 'rollback-pub-test')
    fs.mkdirSync(path.join(rollbackTestDir, 'favorites'), { recursive: true })
    fs.writeFileSync(
      path.join(rollbackTestDir, 'favorites', `${key1}.json`),
      JSON.stringify(engineNode1),
      'utf8',
    )
    fs.writeFileSync(
      path.join(rollbackTestDir, 'favorites', `${key2}.json`),
      JSON.stringify(engineNode2),
      'utf8',
    )
    let failManifestWrite = false
    let failInnerRollback = false
    const rbPub = createProfilePublisher({
      engineDir: rollbackTestDir,
      composerLib: {
        composeChainProfile: (b) => ({ yaml: yaml.dump(b) }),
        parseProfileYaml: (t) => yaml.load(t),
      },
      getCurrentUid: () => 'p1',
      readBaseProfileYaml: () => 'proxies: []\n',
      getProtectedActiveNodeNames: async () => [],
      reloadCoreConfig: async () => {
        fakeReloadCount++
        if (failInnerRollback) {
          const err = new Error('RESPONSE_LOST_AFTER_RELOAD')
          err.rollbackFailed = true
          err.rollbackError = 'ROLLBACK_PUT_FAILED'
          throw err
        }
        lastLoadedRefsCount = rbPub.getRefsForProfile('p1').length
      },
      writeManifestJson: (filePath, data) => {
        if (failManifestWrite) throw new Error('INJECTED_DISK_FULL')
        fs.writeFileSync(filePath, JSON.stringify(data), 'utf8')
      },
    })
    await rbPub.publishOverlay({
      baseline: rbPub.captureBaseline(),
      refs: [{ name: engineNode1.name, sourceKind: 'favorite', refKey: key1 }],
      mergeLatestFavorites: false,
    })
    assert.equal(lastLoadedRefsCount, 1)
    // R-P1-06: Missing-file ref list must throw instead of silently replacing manifest with 0
    let missingRefThrown = false
    try {
      await rbPub.publishOverlay({
        baseline: rbPub.captureBaseline(),
        refs: [{ name: 'MISSING_NODE', sourceKind: 'favorite', refKey: 'f'.repeat(64) }],
        mergeLatestFavorites: false,
      })
    } catch {
      missingRefThrown = true
    }
    assert.equal(missingRefThrown, true, 'All-missing refs must throw instead of wiping manifest')
    assert.equal(rbPub.getRefsForProfile('p1').length, 1)

    failManifestWrite = true
    let writeFailed = false
    try {
      await rbPub.publishOverlay({
        baseline: rbPub.captureBaseline(),
        refs: [
          { name: engineNode1.name, sourceKind: 'favorite', refKey: key1 },
          { name: engineNode2.name, sourceKind: 'favorite', refKey: key2 },
        ],
        mergeLatestFavorites: false,
      })
    } catch (err) {
      writeFailed = String(err.message).includes('INJECTED_DISK_FULL')
    }
    assert.equal(writeFailed, true)
    assert.equal(rbPub.getRefsForProfile('p1').length, 1, 'In-memory manifest must roll back to 1 ref')
    assert.equal(lastLoadedRefsCount, 1, 'Mihomo must reload back to previous 1 ref')
    assert.ok(fakeReloadCount >= 3, 'Rollback reload must have executed')

    // R-P0-03: Inner reload rollback failure (response lost + rollback PUT failed) must pause auto-publish!
    failManifestWrite = false
    failInnerRollback = true
    let innerRbThrown = false
    try {
      await rbPub.publishOverlay({
        baseline: rbPub.captureBaseline(),
        refs: [{ name: engineNode2.name, sourceKind: 'favorite', refKey: key2 }],
        mergeLatestFavorites: false,
      })
    } catch (err) {
      innerRbThrown = Boolean(err.rollbackFailed)
    }
    assert.equal(innerRbThrown, true)
    assert.equal(
      rbPub.isAutoPublishPaused().paused,
      true,
      'Inner rollback failure must immediately set autoPublishPaused=true',
    )

    // P0-03: Mid-screen profile switch must abort publish without touching new profile
    const staleBaseline = app.profilePublisher.captureBaseline()
    await ipc('patch_profiles_config', {
      profiles: { current: 'imported-clash-runtime' },
    })
    const switchedRes = await app.profilePublisher.publishOverlay({
      baseline: staleBaseline,
      refs: [{ name: engineNode1.name, sourceKind: 'favorite', refKey: key1 }],
    })
    assert.equal(switchedRes.ok, false)
    assert.equal(switchedRes.skipped, 'profile_switched')
    await ipc('patch_profiles_config', { profiles: { current: 'p1' } })

    // P0-03: Mid-screen base YAML edit must abort stale publish
    const preEditBaseline = app.profilePublisher.captureBaseline()
    const editedBase =
      fs.readFileSync(baseProfilePath, 'utf8') + '\n# user local comment\n'
    fs.writeFileSync(baseProfilePath, editedBase, 'utf8')
    const editedRes = await app.profilePublisher.publishOverlay({
      baseline: preEditBaseline,
      refs: [{ name: engineNode1.name, sourceKind: 'favorite', refKey: key1 }],
    })
    assert.equal(editedRes.ok, false)
    assert.equal(editedRes.skipped, 'base_profile_modified')

    // R-P0-02 & P1-02: Re-importing original Clash must preserve:
    // (a) standalone local profiles, (b) locally modified copies,
    // (c) legacy 0a86e67 entries without source/importedSha256, (d) standalone selected node,
    // (e) abort on corrupted profiles.json!
    await ipc('create_profile', {
      item: { name: 'My-Local-Profile', desc: 'custom standalone' },
      fileData: sampleProfile,
    })
    const reimp = importClashVergeProfiles({
      sourceDir: fakeClash,
      stateDir: fakeState,
      yamlLib: yaml,
      validateYaml: () => {},
    })
    assert.ok(
      reimp.registry.items.some((i) => i.name === 'My-Local-Profile'),
      'Incremental Clash re-import must preserve standalone local profiles',
    )
    assert.ok(
      reimp.preservedModifiedCount >= 1,
      'Locally edited imported profile must not be silently overwritten',
    )
    assert.ok(
      fs.readFileSync(baseProfilePath, 'utf8').includes('# user local comment'),
    )

    // Test legacy 0a86e67 registry (no `source`, no `importedSha256`) + standalone selection preservation
    const legacyStateDir = path.join(tmpRoot, 'legacy-0a86e67-state')
    fs.mkdirSync(path.join(legacyStateDir, 'profiles'), { recursive: true })
    fs.writeFileSync(
      path.join(legacyStateDir, 'profiles', 'p1.yaml'),
      sampleProfile + '\n# legacy local edit\n',
      'utf8',
    )
    fs.writeFileSync(
      path.join(legacyStateDir, 'profiles.json'),
      JSON.stringify({
        current: 'p1',
        items: [
          {
            uid: 'p1',
            type: 'local',
            name: 'Synthetic-Sub',
            file: 'p1.yaml',
            selected: [{ name: 'Proxies', now: 'Relay-01' }],
            proxy_chains: {},
          },
        ],
      }),
      'utf8',
    )
    const legacyReimp = importClashVergeProfiles({
      sourceDir: fakeClash,
      stateDir: legacyStateDir,
      yamlLib: yaml,
      validateYaml: () => {},
    })
    assert.ok(legacyReimp.preservedModifiedCount >= 1)
    assert.ok(
      fs
        .readFileSync(path.join(legacyStateDir, 'profiles', 'p1.yaml'), 'utf8')
        .includes('# legacy local edit'),
      'Legacy untagged entry without importedSha256 must NOT be overwritten',
    )
    assert.equal(
      legacyReimp.registry.items
        .find((i) => i.uid === 'p1')
        .selected.find((s) => s.name === 'Proxies')?.now,
      'Relay-01',
      'Standalone selection must NOT be overwritten by upstream Clash selection',
    )

    // Corrupted profiles.json must abort import instead of wiping registry
    fs.writeFileSync(
      path.join(legacyStateDir, 'profiles.json'),
      '{BROKEN_JSON',
      'utf8',
    )
    let corruptAborted = false
    try {
      importClashVergeProfiles({
        sourceDir: fakeClash,
        stateDir: legacyStateDir,
        yamlLib: yaml,
        validateYaml: () => {},
      })
    } catch {
      corruptAborted = true
    }
    assert.equal(corruptAborted, true, 'Corrupted profiles.json must abort re-import')

    // R-P0-02 Round 2:
    // (1) Unregistered existing p1.yaml when profiles.json is missing must be preserved, NOT overwritten
    const unregDir = path.join(tmpRoot, 'unregistered-yaml-state')
    fs.mkdirSync(path.join(unregDir, 'profiles'), { recursive: true })
    fs.writeFileSync(
      path.join(unregDir, 'profiles', 'p1.yaml'),
      sampleProfile + '\n# unregistered local yaml\n',
      'utf8',
    )
    const unregReimp = importClashVergeProfiles({
      sourceDir: fakeClash,
      stateDir: unregDir,
      yamlLib: yaml,
      validateYaml: () => {},
    })
    assert.ok(unregReimp.preservedUnregisteredCount >= 1)
    assert.ok(
      fs
        .readFileSync(path.join(unregDir, 'profiles', 'p1.yaml'), 'utf8')
        .includes('# unregistered local yaml'),
      'Unregistered existing YAML must never be overwritten on import',
    )

    // (2) Explicitly emptied selected:[] & proxy_chains:{} must NOT be resurrected from upstream
    const clearedDir = path.join(tmpRoot, 'cleared-sel-state')
    fs.mkdirSync(path.join(clearedDir, 'profiles'), { recursive: true })
    fs.writeFileSync(
      path.join(clearedDir, 'profiles', 'p1.yaml'),
      sampleProfile,
      'utf8',
    )
    fs.writeFileSync(
      path.join(clearedDir, 'profiles.json'),
      JSON.stringify({
        current: 'p1',
        items: [
          {
            uid: 'p1',
            type: 'local',
            source: 'clash-verge-import',
            importedSha256: sha256Text(sampleProfile),
            name: 'Synthetic-Sub',
            file: 'p1.yaml',
            selected: [],
            proxy_chains: {},
          },
        ],
      }),
      'utf8',
    )
    const clearedReimp = importClashVergeProfiles({
      sourceDir: fakeClash,
      stateDir: clearedDir,
      yamlLib: yaml,
      validateYaml: () => {},
    })
    const clearedP1 = clearedReimp.registry.items.find((i) => i.uid === 'p1')
    assert.deepEqual(
      clearedP1.selected,
      [],
      'Explicitly emptied selected:[] must not be resurrected from upstream',
    )
    assert.deepEqual(
      clearedP1.proxy_chains,
      {},
      'Explicitly emptied proxy_chains:{} must not be resurrected from upstream',
    )

    // (3) Registry commit failure must roll back YAML files written during this import round
    const origYamlV1 = sampleProfile
    const modifiedUpstreamV2 = sampleProfile + '\n# upstream v2\n'
    fs.writeFileSync(
      path.join(fakeClash, 'profiles', 'p1.yaml'),
      modifiedUpstreamV2,
      'utf8',
    )
    let regCommitFailed = false
    try {
      importClashVergeProfiles({
        sourceDir: fakeClash,
        stateDir: clearedDir,
        yamlLib: yaml,
        validateYaml: () => {},
        writeRegistryFile: () => {
          throw new Error('INJECTED_REGISTRY_WRITE_FAIL')
        },
      })
    } catch {
      regCommitFailed = true
    }
    assert.equal(regCommitFailed, true)
    assert.equal(
      fs.readFileSync(path.join(clearedDir, 'profiles', 'p1.yaml'), 'utf8'),
      origYamlV1,
      'Failed registry write must roll back written YAML files to v1',
    )

    // R-P0-02 Round 4: Double failure (registry write + rollback restore) must surface rollbackErrors
    let doubleRollbackErr = null
    try {
      importClashVergeProfiles({
        sourceDir: fakeClash,
        stateDir: clearedDir,
        yamlLib: yaml,
        validateYaml: () => {},
        writeRegistryFile: () => {
          throw new Error('INJECTED_REGISTRY_WRITE_FAIL')
        },
        rollbackWriter: () => {
          throw new Error('INJECTED_ROLLBACK_IO_FAIL')
        },
      })
    } catch (err) {
      doubleRollbackErr = err
    }
    assert.ok(doubleRollbackErr, 'Double failure must throw')
    assert.equal(doubleRollbackErr.rollbackFailed, true)
    assert.ok(
      Array.isArray(doubleRollbackErr.rollbackErrors) &&
        doubleRollbackErr.rollbackErrors.length >= 1,
      'rollbackErrors must list failed restore paths',
    )
    assert.ok(String(doubleRollbackErr.message).includes('rollback failed'))

    // R-P0-04 Round 4: targetUid mismatch on addFavoriteAtomic & retireFavoriteFromOverlay
    // persists/retires shared favorite on disk without mutating newly switched profile overlay
    const key4 = sha256Text('Synthetic-Overlay-Exit-StaleUid')
    const engineNode4 = {
      name: 'Synthetic-Overlay-Exit-StaleUid',
      type: 'http',
      server: '198.51.100.44',
      port: 8443,
      tls: true,
    }
    const prevRefsP1 = app.profilePublisher.getRefsForProfile('p1').map((r) => r.name)
    const staleAddRes = await app.profilePublisher.addFavoriteAtomic({
      refKey: key4,
      node: engineNode4,
      ref: { name: engineNode4.name, sourceKind: 'favorite', refKey: key4 },
      targetUid: 'old-profile-uid',
    })
    assert.equal(staleAddRes.ok, true)
    assert.equal(staleAddRes.synced, false)
    assert.equal(staleAddRes.skipped, 'profile_switched')
    assert.equal(
      fs.existsSync(path.join(engineFavDir, `${key4}.json`)),
      true,
      'Shared favorite file must still be written on disk',
    )
    assert.deepEqual(
      app.profilePublisher.getRefsForProfile('p1').map((r) => r.name),
      prevRefsP1,
      'Stale targetUid addFavoriteAtomic must NOT mutate newly switched profile overlay',
    )
    const staleRetireRes = await app.profilePublisher.retireFavoriteFromOverlay({
      refKey: key4,
      targetUid: 'old-profile-uid',
    })
    assert.equal(staleRetireRes.ok, true)
    assert.equal(staleRetireRes.removedFromOverlay, false)
    assert.equal(staleRetireRes.skipped, 'profile_switched')
    assert.equal(
      fs.existsSync(path.join(engineFavDir, `${key4}.json`)),
      false,
      'Stale targetUid retire must still retire shared favorite on disk',
    )
    assert.deepEqual(
      app.profilePublisher.getRefsForProfile('p1').map((r) => r.name),
      prevRefsP1,
      'Stale targetUid retire must NOT mutate newly switched profile overlay',
    )

    // R-P1-06 + R-P0-05 Round 4: Active protected exit missing disk file must reject manual addFavoriteAtomic
    const protTestDir = path.join(tmpRoot, 'protected-missing-test')
    fs.mkdirSync(path.join(protTestDir, 'favorites'), { recursive: true })
    fs.writeFileSync(
      path.join(protTestDir, 'favorites', `${key1}.json`),
      JSON.stringify(engineNode1),
      'utf8',
    )
    const protPub = createProfilePublisher({
      engineDir: protTestDir,
      composerLib: {
        composeChainProfile: (b) => ({ yaml: yaml.dump(b) }),
        parseProfileYaml: (t) => yaml.load(t),
      },
      getCurrentUid: () => 'p1',
      readBaseProfileYaml: () => 'proxies: []\n',
      getProtectedActiveNodeNames: async () => [engineNode1.name],
      reloadCoreConfig: async () => {},
    })
    await protPub.publishOverlay({
      baseline: protPub.captureBaseline(),
      refs: [{ name: engineNode1.name, sourceKind: 'favorite', refKey: key1 }],
      mergeLatestFavorites: false,
    })
    // Simulate backing file of active exit disappearing on disk
    fs.rmSync(path.join(protTestDir, 'favorites', `${key1}.json`), { force: true })
    const addWhileActiveMissing = await protPub.addFavoriteAtomic({
      refKey: key2,
      node: engineNode2,
      ref: { name: engineNode2.name, sourceKind: 'favorite', refKey: key2 },
      targetUid: 'p1',
    })
    assert.equal(addWhileActiveMissing.ok, true)
    assert.equal(addWhileActiveMissing.synced, false)
    assert.ok(
      String(addWhileActiveMissing.syncError || '').includes(engineNode1.name),
      'Manual addFavoriteAtomic must reject instead of silently dropping missing active exit',
    )
    assert.deepEqual(
      protPub.getRefsForProfile('p1').map((r) => r.name),
      [engineNode1.name],
      'Previous overlay manifest must remain intact when active exit source file is missing',
    )

    // R-P0-03 + R-P0-05 Round 4: markStateUncertain pauses auto-publish immediately
    protPub.markStateUncertain('injected_compensation_failure')
    assert.equal(protPub.isAutoPublishPaused().paused, true)
    let pausedRejected = false
    try {
      await protPub.publishOverlay({
        baseline: protPub.captureBaseline(),
        refs: [{ name: engineNode2.name, sourceKind: 'favorite', refKey: key2 }],
        isAutoPublish: true,
      })
    } catch (err) {
      pausedRejected = String(err.message).includes('自动发布已暂停')
    }
    assert.equal(pausedRejected, true, 'Auto-publish must reject after markStateUncertain')

    // R-P0-05 Round 4: save_profile_file & enhance_profiles preserve selections; delete_profile rejects last profile
    await ipc('switch_proxy_node', {
      groupName: 'Proxies',
      proxyName: 'Relay-01',
      unfix: false,
    })
    const saveRes = await ipc('save_profile_file', {
      index: 'p1',
      fileData: fs.readFileSync(baseProfilePath, 'utf8') + '\n# round4 save check\n',
    })
    assert.equal(saveRes.status, 'valid')
    const enhRes = await ipc('enhance_profiles', {})
    assert.equal(enhRes.status, 'valid')
    const viewAfterEnh = await ipc('get_proxy_view', {})
    assert.equal(
      viewAfterEnh.groups.find((g) => g.name === 'Proxies')?.now,
      'Relay-01',
      'save_profile_file and enhance_profiles must preserve active selection',
    )

    const allProfiles = await ipc('get_profiles', {})
    for (const item of allProfiles.items) {
      if (item.uid !== allProfiles.current) {
        await ipc('delete_profile', { index: item.uid })
      }
    }
    let lastDeleteRejected = false
    try {
      await ipc('delete_profile', { index: allProfiles.current })
    } catch (err) {
      lastDeleteRejected = String(err.message).includes('最后一份')
    }
    assert.equal(lastDeleteRejected, true, 'delete_profile must forbid deleting the last profile')

    // R-P0-03 + R-P1-02 Round 4: Candidate cleanup failure inside finally must NOT fail reload
    const lockStateDir = path.join(tmpRoot, 'candidate-lock-state')
    let lockCleanupInvoked = 0
    const lockApp = await startDesktopClient({
      clashDir: fakeClash,
      stateDir: lockStateDir,
      archiveDir: path.join(tmpRoot, 'empty-archive-lock'),
      reimport: true,
      noWindow: true,
      noSysProxy: true,
      _removeCandidateFile: () => {
        lockCleanupInvoked++
        throw new Error('EACCES_SIMULATED_CANDIDATE_LOCK')
      },
    })
    try {
      const lockBoot = await fetch(lockApp.bootstrapUrl, { redirect: 'manual' })
      const lockCookie = (lockBoot.headers.get('set-cookie') || '').split(';')[0]
      const lockBridge = await (
        await fetch(lockApp.url + '/__desktop_bridge.js', {
          headers: { Cookie: lockCookie },
        })
      ).text()
      const lockCsrf = lockBridge.match(/const SESSION_CSRF = "([0-9a-f]+)"/)[1]
      const lockEnh = await fetch(`${lockApp.url}/__ipc`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: lockCookie,
          'X-Vfc-Session': lockCsrf,
        },
        body: JSON.stringify({ cmd: 'enhance_profiles', args: {} }),
      })
      assert.equal(
        lockEnh.status,
        200,
        'Candidate cleanup error in finally must NOT turn succeeded reload into failure',
      )
      assert.ok(
        lockCleanupInvoked >= 1,
        'Injected cleanup error must have been exercised',
      )
    } finally {
      await lockApp.shutdown()
    }

    // Round 5 regression matrix against REAL Mihomo + REAL desktop-client.cjs:
    // (1) R-P0-05 ① URLTest auto -> fixed PUT reply-lost restores AUTO (fixed empty, not locked)
    // (2) R-P0-05 ① URLTest fixed -> unfix DELETE reply-lost restores FIXED (even when auto now === A)
    // (3) R-P0-05 ② Implicit GLOBAL (undeclared in YAML) PUT rejection AND silent mismatch both fail
    // (4) R-P0-03 Atomic runtime-config.yaml write failure keeps v1 intact so next reload rolls back cleanly
    const r5ClashDir = path.join(tmpRoot, 'r5-clash')
    const r5StateDir = path.join(tmpRoot, 'r5-state')
    fs.mkdirSync(path.join(r5ClashDir, 'profiles'), { recursive: true })
    const r5ProfileYaml = [
      'mixed-port: 7897',
      'mode: rule',
      'proxies:',
      '  - name: HK-01',
      '    type: http',
      '    server: 198.51.100.11',
      '    port: 8080',
      '  - name: Relay-01',
      '    type: http',
      '    server: 198.51.100.12',
      '    port: 8080',
      'proxy-groups:',
      '  - name: Auto-Group',
      '    type: url-test',
      '    url: http://www.gstatic.com/generate_204',
      '    interval: 300',
      '    proxies:',
      '      - HK-01',
      '      - Relay-01',
      'rules:',
      '  - MATCH,Auto-Group',
      '',
    ].join('\n')
    fs.writeFileSync(
      path.join(r5ClashDir, 'profiles', 'r5.yaml'),
      r5ProfileYaml,
      'utf8',
    )
    fs.writeFileSync(
      path.join(r5ClashDir, 'profiles.yaml'),
      [
        'current: r5',
        'items:',
        '  - uid: r5',
        '    type: local',
        '    name: Round5-URLTest-Global',
        '    file: r5.yaml',
        '',
      ].join('\n'),
      'utf8',
    )

    let mihomoFault = null
    let runtimeWriteFault = false
    const r5App = await startDesktopClient({
      clashDir: r5ClashDir,
      stateDir: r5StateDir,
      archiveDir: path.join(tmpRoot, 'r5-empty-archive'),
      reimport: true,
      noWindow: true,
      noSysProxy: true,
      _writeRuntimeConfig: (filePath, content, realAtomicWrite) => {
        if (runtimeWriteFault) {
          runtimeWriteFault = false
          // Simulate atomic temp write failure midway without truncating target
          const tmp = `${filePath}.tmp-sim-fail`
          fs.writeFileSync(tmp, content.slice(0, 12), 'utf8')
          fs.rmSync(tmp, { force: true })
          throw new Error('INJECTED_ENOSPC_RUNTIME_WRITE')
        }
        return realAtomicWrite(filePath, content)
      },
      _mihomoRequest: async (port, secret, method, reqPath, body, realReq) => {
        if (typeof mihomoFault === 'function') {
          const handled = await mihomoFault(
            port,
            secret,
            method,
            reqPath,
            body,
            realReq,
          )
          if (handled !== undefined) return handled
        }
        return realReq(port, secret, method, reqPath, body)
      },
    })
    try {
      const r5Boot = await fetch(r5App.bootstrapUrl, { redirect: 'manual' })
      const r5Cookie = (r5Boot.headers.get('set-cookie') || '').split(';')[0]
      const r5Bridge = await (
        await fetch(r5App.url + '/__desktop_bridge.js', {
          headers: { Cookie: r5Cookie },
        })
      ).text()
      const r5Csrf = r5Bridge.match(/const SESSION_CSRF = "([0-9a-f]+)"/)[1]
      const r5Post = async (cmd, args = {}) => {
        const res = await fetch(`${r5App.url}/__ipc`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Cookie: r5Cookie,
            'X-Vfc-Session': r5Csrf,
          },
          body: JSON.stringify({ cmd, args }),
        })
        const json = await res.json()
        return { status: res.status, json }
      }
      const getLiveGroup = async (groupName) => {
        const { status, json } = await r5Post('get_proxy_view', {})
        assert.equal(status, 200)
        if (groupName === 'GLOBAL') return json.result.global
        return json.result.groups.find((g) => g.name === groupName)
      }

      // (1) URLTest initially AUTO (fixed empty): PUT Relay-01 applies to real Mihomo then drops reply
      const autoBefore = await getLiveGroup('Auto-Group')
      assert.equal(autoBefore.type, 'URLTest')
      assert.ok(!autoBefore.fixed, 'URLTest must start unfixed (auto mode)')

      let droppedPut = false
      mihomoFault = async (port, secret, method, reqPath, body, realReq) => {
        if (
          !droppedPut &&
          method === 'PUT' &&
          reqPath === '/proxies/Auto-Group' &&
          body?.name === 'Relay-01'
        ) {
          droppedPut = true
          // Let PUT actually take effect on live Mihomo, then lose the reply!
          await realReq(port, secret, method, reqPath, body)
          throw new Error('INJECTED_PUT_REPLY_LOST')
        }
        return undefined
      }
      const autoSwitchFail = await r5Post('switch_proxy_node', {
        groupName: 'Auto-Group',
        proxyName: 'Relay-01',
        unfix: false,
      })
      mihomoFault = null
      assert.equal(autoSwitchFail.status, 500)
      assert.equal(droppedPut, true)
      const autoAfterComp = await getLiveGroup('Auto-Group')
      assert.ok(
        !autoAfterComp.fixed,
        'URLTest auto->fixed reply loss must compensate back to AUTO (fixed empty), never lock fixed=A',
      )
      const profAfterAutoComp = (await r5Post('get_profiles', {})).json.result
      const r5Item1 = profAfterAutoComp.items.find((i) => i.uid === 'r5')
      assert.equal(
        (r5Item1.selected || []).some((s) => s.name === 'Auto-Group'),
        false,
        'Registry must remain without fixed selection for Auto-Group',
      )
      assert.equal(r5App.profilePublisher.isAutoPublishPaused().paused, false)

      // (2) URLTest FIXED to HK-01: unfix DELETE applies to real Mihomo (now stays HK-01!) then drops reply
      const fixOk = await r5Post('switch_proxy_node', {
        groupName: 'Auto-Group',
        proxyName: 'HK-01',
        unfix: false,
      })
      assert.equal(fixOk.status, 200)
      const fixedBefore = await getLiveGroup('Auto-Group')
      assert.equal(fixedBefore.fixed, 'HK-01')

      let droppedDelete = false
      mihomoFault = async (port, secret, method, reqPath, body, realReq) => {
        if (
          !droppedDelete &&
          method === 'DELETE' &&
          reqPath === '/proxies/Auto-Group'
        ) {
          droppedDelete = true
          // Let DELETE clear fixed in live Mihomo (while auto now still points to HK-01), then lose reply!
          await realReq(port, secret, method, reqPath, body)
          throw new Error('INJECTED_DELETE_REPLY_LOST')
        }
        return undefined
      }
      const unfixFail = await r5Post('switch_proxy_node', {
        groupName: 'Auto-Group',
        proxyName: '',
        unfix: true,
      })
      mihomoFault = null
      assert.equal(unfixFail.status, 500)
      assert.equal(droppedDelete, true)
      const fixedAfterComp = await getLiveGroup('Auto-Group')
      assert.equal(
        fixedAfterComp.fixed,
        'HK-01',
        'URLTest fixed->unfix reply loss must restore FIXED mode (fixed=HK-01), even if auto now===HK-01',
      )
      const profAfterFixedComp = (await r5Post('get_profiles', {})).json.result
      assert.equal(
        profAfterFixedComp.items
          .find((i) => i.uid === 'r5')
          .selected.find((s) => s.name === 'Auto-Group')?.now,
        'HK-01',
      )
      assert.equal(r5App.profilePublisher.isAutoPublishPaused().paused, false)

      // (3) Implicit GLOBAL (NOT declared in YAML proxy-groups) strictly verified on reload!
      const globalSetOk = await r5Post('switch_proxy_node', {
        groupName: 'GLOBAL',
        proxyName: 'Relay-01',
        unfix: false,
      })
      assert.equal(globalSetOk.status, 200)
      assert.equal((await getLiveGroup('GLOBAL')).now, 'Relay-01')

      // (3a) Reject PUT /proxies/GLOBAL during enhance_profiles -> must fail (never fake valid)
      let rejectedGlobalOnce = false
      mihomoFault = async (_port, _secret, method, reqPath, body) => {
        if (
          !rejectedGlobalOnce &&
          method === 'PUT' &&
          reqPath === '/proxies/GLOBAL' &&
          body?.name === 'Relay-01'
        ) {
          rejectedGlobalOnce = true
          throw new Error('INJECTED_GLOBAL_PUT_REJECTED')
        }
        return undefined
      }
      const globalRejectEnh = await r5Post('enhance_profiles', {})
      mihomoFault = null
      assert.equal(
        globalRejectEnh.status,
        500,
        'Implicit GLOBAL restore rejection must NOT report fake valid',
      )
      assert.equal(rejectedGlobalOnce, true)
      assert.equal((await getLiveGroup('GLOBAL')).now, 'Relay-01')

      // (3b) Silent post-PUT mismatch on implicit GLOBAL during save_profile_file -> must fail & preserve file
      const r5BasePath = path.join(r5StateDir, 'profiles', 'r5.yaml')
      const r5BaseBefore = fs.readFileSync(r5BasePath, 'utf8')
      let swallowedGlobalOnce = false
      mihomoFault = async (port, secret, method, reqPath, body, realReq) => {
        if (
          !swallowedGlobalOnce &&
          method === 'PUT' &&
          reqPath === '/proxies/GLOBAL' &&
          body?.name === 'Relay-01'
        ) {
          swallowedGlobalOnce = true
          // Simulate Mihomo returning 200 OK while actually leaving GLOBAL on a different node (HK-01)
          await realReq(port, secret, 'PUT', '/proxies/GLOBAL', {
            name: 'HK-01',
          })
          return {}
        }
        return undefined
      }
      const globalMismatchSave = await r5Post('save_profile_file', {
        index: 'r5',
        fileData: r5BaseBefore + '\n# should-not-commit-on-global-mismatch\n',
      })
      mihomoFault = null
      assert.equal(
        globalMismatchSave.status,
        500,
        'Implicit GLOBAL post-PUT selection mismatch must fail instead of returning valid',
      )
      assert.equal(swallowedGlobalOnce, true)
      assert.equal(fs.readFileSync(r5BasePath, 'utf8'), r5BaseBefore)
      assert.equal((await getLiveGroup('GLOBAL')).now, 'Relay-01')

      // (4) R-P0-03: Formal runtime-config.yaml atomic write failure leaves v1 intact on disk,
      // and the NEXT reload failing after PUT /configs still rolls back cleanly to v1!
      const r5RuntimePath = path.join(r5StateDir, 'core-home', 'runtime-config.yaml')
      const runtimeV1 = fs.readFileSync(r5RuntimePath, 'utf8')
      assert.ok(runtimeV1.length > 50)
      runtimeWriteFault = true
      const writeFailEnh = await r5Post('enhance_profiles', {})
      assert.equal(writeFailEnh.status, 500)
      assert.equal(
        fs.readFileSync(r5RuntimePath, 'utf8'),
        runtimeV1,
        'Interrupted runtime-config.yaml write must NEVER truncate or corrupt v1 on disk',
      )

      // Now trigger next reload with reply-lost after PUT /configs -> must roll back cleanly to v1!
      let droppedConfigOnce = false
      mihomoFault = async (port, secret, method, reqPath, body, realReq) => {
        if (!droppedConfigOnce && method === 'PUT' && reqPath === '/configs?force=true') {
          droppedConfigOnce = true
          await realReq(port, secret, method, reqPath, body)
          throw new Error('INJECTED_CONFIG_REPLY_LOST')
        }
        return undefined
      }
      const nextReloadSave = await r5Post('save_profile_file', {
        index: 'r5',
        fileData: r5BaseBefore + '\n# v2-should-rollback-to-v1\n',
      })
      mihomoFault = null
      assert.equal(nextReloadSave.status, 500)
      assert.equal(droppedConfigOnce, true)
      assert.equal(
        fs.readFileSync(r5RuntimePath, 'utf8'),
        runtimeV1,
        'Next reload rollback after earlier write failure must cleanly restore v1',
      )
      assert.equal((await getLiveGroup('GLOBAL')).now, 'Relay-01')
      assert.equal((await getLiveGroup('Auto-Group')).fixed, 'HK-01')
      assert.equal(r5App.profilePublisher.isAutoPublishPaused().paused, false)

      // (5) R-P0-05 Round 6 ①: Baseline GET /proxies failure must abort BEFORE any PUT/DELETE (0 writes!)
      let writeCallsDuringFailedBaseline = 0
      mihomoFault = async (_port, _secret, method, reqPath) => {
        if (method === 'GET' && reqPath === '/proxies') {
          throw new Error('INJECTED_BASELINE_GET_FAIL')
        }
        if (method === 'PUT' || method === 'DELETE') {
          writeCallsDuringFailedBaseline++
        }
        return undefined
      }
      const baselineFailPut = await r5Post('switch_proxy_node', {
        groupName: 'Auto-Group',
        proxyName: 'Relay-01',
        unfix: false,
      })
      const baselineFailDel = await r5Post('switch_proxy_node', {
        groupName: 'Auto-Group',
        proxyName: '',
        unfix: true,
      })
      mihomoFault = null
      assert.equal(baselineFailPut.status, 500)
      assert.equal(baselineFailDel.status, 500)
      assert.equal(
        writeCallsDuringFailedBaseline,
        0,
        'Baseline GET failure must abort with ZERO PUT/DELETE calls',
      )
      assert.equal((await getLiveGroup('Auto-Group')).fixed, 'HK-01')
      assert.equal(
        (await r5Post('get_profiles', {})).json.result.items
          .find((i) => i.uid === 'r5')
          .selected.find((s) => s.name === 'Auto-Group')?.now,
        'HK-01',
      )

      // (6) R-P0-05 Round 6 ②: unfix readback missing target group must fail (NEVER delete registry!)
      let deleteHits = 0
      let omitGroupOnce = false
      mihomoFault = async (port, secret, method, reqPath, body, realReq) => {
        if (method === 'DELETE' && reqPath === '/proxies/Auto-Group') {
          deleteHits++
          // Simulate DELETE silently failing to clear fixed while subsequent GET omits Auto-Group
          omitGroupOnce = true
          return {}
        }
        if (omitGroupOnce && method === 'GET' && reqPath === '/proxies') {
          omitGroupOnce = false
          const real = await realReq(port, secret, method, reqPath, body)
          const copy = structuredClone(real)
          delete copy.proxies['Auto-Group']
          return copy
        }
        return undefined
      }
      const unfixMissingGroup = await r5Post('switch_proxy_node', {
        groupName: 'Auto-Group',
        proxyName: '',
        unfix: true,
      })
      mihomoFault = null
      assert.equal(deleteHits, 1)
      assert.equal(
        unfixMissingGroup.status,
        500,
        'Missing target group after unfix DELETE must fail, never succeed and delete registry',
      )
      assert.equal((await getLiveGroup('Auto-Group')).fixed, 'HK-01')
      assert.equal(
        (await r5Post('get_profiles', {})).json.result.items
          .find((i) => i.uid === 'r5')
          .selected.find((s) => s.name === 'Auto-Group')?.now,
        'HK-01',
      )

      // (7) R-P0-05 Round 7: Persistent group type change (URLTest -> Selector now=Relay-01)
      //     during unfix MUST refuse compensation PUT/DELETE (total mutation calls === 1),
      //     keep new Selector untouched on Relay-01, keep old registry on HK-01, and pause auto-publish!
      let typeChangeMutationCalls = 0
      let typeChangedSelectorNow = 'Relay-01'
      let afterFirstDelete = false
      mihomoFault = async (port, secret, method, reqPath, body, realReq) => {
        if (method === 'DELETE' && reqPath === '/proxies/Auto-Group') {
          typeChangeMutationCalls++
          afterFirstDelete = true
          return {}
        }
        if (afterFirstDelete && method === 'PUT' && reqPath === '/proxies/Auto-Group') {
          typeChangeMutationCalls++
          if (body?.name) typeChangedSelectorNow = body.name
          return {}
        }
        if (afterFirstDelete && method === 'GET' && reqPath === '/proxies') {
          const real = await realReq(port, secret, method, reqPath, body)
          const copy = structuredClone(real)
          copy.proxies['Auto-Group'] = {
            ...copy.proxies['Auto-Group'],
            type: 'Selector',
            now: typeChangedSelectorNow,
            fixed: '',
          }
          return copy
        }
        return undefined
      }
      const unfixTypeChanged = await r5Post('switch_proxy_node', {
        groupName: 'Auto-Group',
        proxyName: '',
        unfix: true,
      })
      mihomoFault = null
      assert.equal(unfixTypeChanged.status, 500)
      assert.equal(
        typeChangeMutationCalls,
        1,
        'Persistent group type change must refuse compensation write (only initial DELETE allowed)',
      )
      assert.equal(
        typeChangedSelectorNow,
        'Relay-01',
        'New Selector group selection must NOT be overwritten by compensation PUT',
      )
      assert.equal(
        (await r5Post('get_profiles', {})).json.result.items
          .find((i) => i.uid === 'r5')
          .selected.find((s) => s.name === 'Auto-Group')?.now,
        'HK-01',
        'Old registry selection must remain intact when group type changed',
      )
      assert.equal(
        r5App.profilePublisher.isAutoPublishPaused().paused,
        true,
        'Refused type-mismatch compensation must mark state uncertain and pause auto-publish',
      )
    } finally {
      await r5App.shutdown()
    }

    // Batch A (A1 / A2 / A3) Node engine + publisher integration verification:
    // Verify REAL line-engine.cjs functions + profile-publisher.cjs against
    // the EXACT same shared quality-library.ts used by frontend preview.
    const qualityLib = await import(
      pathToFileURL(
        path.resolve(__dirname, '..', 'src', 'services', 'quality-library.ts'),
      ).href
    )
    const batchADir = path.join(tmpRoot, 'batch-a-engine')
    fs.mkdirSync(path.join(batchADir, 'favorites'), { recursive: true })
    fs.mkdirSync(path.join(batchADir, 'profiles'), { recursive: true })
    fs.mkdirSync(path.join(batchADir, 'retest-cooldown'), { recursive: true })

    const batchACond = {
      ...qualityLib.createDefaultScreeningConditions(),
      publishMode: 'combined',
      publishLimit: 12,
    }
    const tBatch = 1_760_000_000_000

    // (A2) Non-favorite passes -> enters 30d cooldown -> patrol observes IP change & offline->ok->ok
    //      -> survives reload of quality-state.json -> cooldown file deleted & re-screen unblocked!
    const a2Id = 'OVPN TCP 198.51.100.77:1194 AA223344'
    const a2Label = 'OVPN TCP | 60.0 Mbps / 80 ms | 住宅·风险2 | JP Tokyo | 203.0.113.77 | AA223344'
    const a2Labels = { [a2Id]: a2Label }
    const a2Node = {
      name: a2Id,
      type: 'openvpn',
      server: '198.51.100.77',
      port: 1194,
      proto: 'tcp',
    }
    syncScreeningQualityState({
      engineDir: batchADir,
      rows: [
        {
          Profile: a2Id,
          Status: 'Passed',
          ExitIP: '203.0.113.77',
          FraudScore: 2,
          Residential: true,
          Mbps: 60,
          DelayMs: 80,
          CheckedAt: new Date(tBatch).toISOString(),
        },
      ],
      labels: a2Labels,
      favoriteIds: new Set(),
      conditions: batchACond,
      now: tBatch,
      qualityLib,
    })
    const a2CooldownPath = path.join(
      batchADir,
      'retest-cooldown',
      `${sha256Text(a2Id)}.json`,
    )
    fs.writeFileSync(
      a2CooldownPath,
      JSON.stringify({
        profile: a2Id,
        until: tBatch + 30 * 24 * 60 * 60 * 1000,
        label: a2Label,
      }),
      'utf8',
    )

    // Before patrol drift: candidate is skipped by cooldown
    const planBeforeDrift = planScreeningCandidates({
      cached: [{ node: a2Node, fullPath: path.join(batchADir, 'profiles', 'a2.ovpn') }],
      favoriteIds: new Set(),
      cooldowns: new Set([a2Id]),
      qualityState: readQualityState(batchADir),
      now: tBatch + 10_000,
      qualityLib,
    })
    assert.equal(planBeforeDrift.toTest.length, 0)
    assert.deepEqual(planBeforeDrift.skippedByCooldown, [a2Id])

    // Patrol observes exit IP drift -> invalidates score, deletes cooldown file, persists quality-state.json
    const patrolRes = syncPatrolQualityState({
      engineDir: batchADir,
      nodes: [{ ...a2Node, name: a2Label }],
      rows: [{ key: sha256Text(a2Label), state: 'ok', ip: '203.0.113.200', ms: 95 }],
      labels: a2Labels,
      favoriteIds: new Set(),
      now: tBatch + 60_000,
      qualityLib,
    })
    assert.deepEqual(patrolRes.clearedCooldownIds, [a2Id])
    assert.equal(
      fs.existsSync(a2CooldownPath),
      false,
      'IP drift during patrol must remove on-disk cooldown file',
    )

    // Re-read quality-state.json fresh (simulating process restart) -> must force re-screen!
    const reloadedStateAfterDrift = readQualityState(batchADir)
    assert.equal(
      reloadedStateAfterDrift.entries[a2Id].quality.status,
      'invalidated_by_ip_change',
    )
    const planAfterRestart = planScreeningCandidates({
      cached: [{ node: a2Node, fullPath: path.join(batchADir, 'profiles', 'a2.ovpn') }],
      favoriteIds: new Set(),
      cooldowns: new Set([a2Id]), // even if a stale cooldown set was passed, quality-state recheck wins
      qualityState: reloadedStateAfterDrift,
      now: tBatch + 70_000,
      qualityLib,
    })
    assert.equal(planAfterRestart.toTest.length, 1)
    assert.deepEqual(planAfterRestart.recheckForced, [a2Id])

    // Offline -> 2 consecutive plain patrol ok's must STILL require full re-screen across restarts
    const a2RecId = 'OVPN TCP 198.51.100.78:1194 BB223344'
    const a2RecLabel = 'OVPN TCP | 55.0 Mbps / 85 ms | 住宅·风险1 | JP Osaka | 203.0.113.78 | BB223344'
    const a2RecNode = {
      name: a2RecLabel,
      type: 'openvpn',
      server: '198.51.100.78',
      port: 1194,
      proto: 'tcp',
    }
    syncScreeningQualityState({
      engineDir: batchADir,
      rows: [
        {
          Profile: a2RecId,
          Status: 'Passed',
          ExitIP: '203.0.113.78',
          FraudScore: 1,
          Residential: true,
          Mbps: 55,
          DelayMs: 85,
          CheckedAt: new Date(tBatch).toISOString(),
        },
      ],
      labels: { [a2RecId]: a2RecLabel },
      favoriteIds: new Set(),
      conditions: batchACond,
      now: tBatch,
      qualityLib,
    })
    syncPatrolQualityState({
      engineDir: batchADir,
      nodes: [a2RecNode],
      rows: [{ key: sha256Text(a2RecLabel), state: 'failed' }],
      labels: { [a2RecId]: a2RecLabel },
      favoriteIds: new Set(),
      now: tBatch + 10_000,
      qualityLib,
    })
    syncPatrolQualityState({
      engineDir: batchADir,
      nodes: [a2RecNode],
      rows: [{ key: sha256Text(a2RecLabel), state: 'ok', ip: '203.0.113.78', ms: 88 }],
      labels: { [a2RecId]: a2RecLabel },
      favoriteIds: new Set(),
      now: tBatch + 20_000,
      qualityLib,
    })
    syncPatrolQualityState({
      engineDir: batchADir,
      nodes: [a2RecNode],
      rows: [{ key: sha256Text(a2RecLabel), state: 'ok', ip: '203.0.113.78', ms: 84 }],
      labels: { [a2RecId]: a2RecLabel },
      favoriteIds: new Set(),
      now: tBatch + 30_000,
      qualityLib,
    })
    const recPersisted = readQualityState(batchADir).entries[a2RecId]
    assert.equal(recPersisted.liveStatus, 'recheck_needed')
    assert.equal(recPersisted.recheckReason, 'recovered_from_offline')

    // (A3) Engine vs Frontend preview parity + Option 1 confirmed-bad favorite handling
    const pubDir = path.join(tmpRoot, 'batch-a-pub')
    fs.mkdirSync(path.join(pubDir, 'favorites'), { recursive: true })
    fs.mkdirSync(path.join(pubDir, 'profiles'), { recursive: true })
    const pubLabels = {}
    const pubFavNodes = []
    const pubFavIds = new Set()
    const pubRows = []
    const byProfileId = new Map()

    // 13 retainable favorites (including 2 offline) + 1 confirmed-bad non-active fav + 1 confirmed-bad active fav
    for (let i = 1; i <= 15; i++) {
      const id = `OVPN TCP 198.51.110.${i}:1194 FA0000${String(i).padStart(2, '0')}`
      const name = `OVPN TCP | ${60 - i}.0 Mbps | JP Tokyo | 203.0.113.${i} | FA0000${String(i).padStart(2, '0')}`
      pubLabels[id] = name
      pubFavIds.add(id)
      const favNode = {
        name,
        type: 'openvpn',
        server: `198.51.110.${i}`,
        port: 1194,
        proto: 'tcp',
      }
      pubFavNodes.push(favNode)
      fs.writeFileSync(
        path.join(pubDir, 'favorites', `${sha256Text(name)}.json`),
        JSON.stringify(favNode, null, 2),
        'utf8',
      )
      const isBad = i >= 14
      pubRows.push({
        Profile: id,
        Status: isBad ? 'Filtered' : 'Passed',
        ExitIP: `203.0.113.${i}`,
        FraudScore: isBad ? 88 : (i % 4),
        Residential: !isBad,
        Mbps: isBad ? null : 60 - i,
        DelayMs: 90 + i,
        CheckedAt: new Date(tBatch).toISOString(),
      })
    }
    // 14 current-round newly passed non-favorites
    const currentRoundNewPassedRows = []
    for (let i = 1; i <= 14; i++) {
      const digest8 = `EE0000${String(i).padStart(2, '0')}`
      const id = `OVPN TCP 198.51.120.${i}:1194 ${digest8}`
      const name = `OVPN TCP | ${75 - i}.0 Mbps | JP Osaka | 203.0.114.${i} | ${digest8}`
      pubLabels[id] = name
      const fileName = `198.51.120.${i}-1194-tcp-client-${digest8}00000000.ovpn`
      const fullPath = path.join(pubDir, 'profiles', fileName)
      fs.writeFileSync(
        fullPath,
        fakeOvpn
          .replace('proto tcp', 'proto tcp-client')
          .replace('198.51.100.42', `198.51.120.${i}`),
        'utf8',
      )
      const candNode = {
        name: id,
        type: 'openvpn',
        server: `198.51.120.${i}`,
        port: 1194,
        proto: 'tcp',
      }
      byProfileId.set(id, { node: candNode, fullPath })
      const row = {
        Profile: id,
        Status: 'Passed',
        ExitIP: `203.0.114.${i}`,
        FraudScore: i % 3,
        Residential: true,
        Mbps: 75 - i,
        DelayMs: 80 + i,
        CheckedAt: new Date(tBatch).toISOString(),
      }
      pubRows.push(row)
      currentRoundNewPassedRows.push(row)
    }

    syncScreeningQualityState({
      engineDir: pubDir,
      rows: pubRows,
      labels: pubLabels,
      favoriteIds: pubFavIds,
      conditions: batchACond,
      now: tBatch,
      qualityLib,
    })
    // Mark favorites #12 and #13 as offline via patrol
    syncPatrolQualityState({
      engineDir: pubDir,
      nodes: [pubFavNodes[11], pubFavNodes[12]],
      rows: [
        { key: sha256Text(pubFavNodes[11].name), state: 'failed' },
        { key: sha256Text(pubFavNodes[12].name), state: 'failed' },
      ],
      labels: pubLabels,
      favoriteIds: pubFavIds,
      now: tBatch + 5_000,
      qualityLib,
    })

    const pubQualityState = readQualityState(pubDir)
    const badInactiveFavName = pubFavNodes[13].name
    const badActiveFavName = pubFavNodes[14].name

    for (const [mode, expectedCount] of [
      ['combined', 25], // 13 eligible favs (incl. 2 offline) + 12 current-round new passes
      ['favorites', 13], // ALL 13 eligible favs, NOT truncated to 12
      ['tested', 12], // ONLY 12 current-round passes
    ]) {
      const modeCond = { ...batchACond, publishMode: mode, publishLimit: 12 }
      const engineRes = buildEnginePublishPlan({
        latestFavorites: pubFavNodes,
        passedRows: currentRoundNewPassedRows,
        byProfileId,
        labels: pubLabels,
        qualityState: pubQualityState,
        conditions: modeCond,
        activeProtectedNames: [badActiveFavName],
        now: tBatch + 10_000,
        qualityLib,
      })
      assert.equal(
        engineRes.publishRefs.length,
        expectedCount,
        `Engine publishRefs length for mode=${mode} must equal ${expectedCount}`,
      )
      assert.equal(
        engineRes.plan.counts.excludedRejectedFavorites,
        2,
        'Both confirmed-bad favorites must be flagged as excludedRejectedFavorites',
      )
      assert.equal(
        engineRes.publishRefs.some(
          (r) => r.name === badInactiveFavName || r.name === badActiveFavName,
        ),
        false,
        'Confirmed-bad favorites must not enter eligible publishRefs',
      )
    }

    // Verify profilePublisher Option 1:
    // - mergeLatestFavorites=true MUST NOT merge back non-active confirmed-bad favorite
    // - active confirmed-bad favorite (already in overlay + active in Mihomo) MUST stay protected!
    // - both favorite JSON files MUST remain untouched on disk!
    const combinedEngine = buildEnginePublishPlan({
      latestFavorites: pubFavNodes,
      passedRows: currentRoundNewPassedRows,
      byProfileId,
      labels: pubLabels,
      qualityState: pubQualityState,
      conditions: { ...batchACond, publishMode: 'combined', publishLimit: 12 },
      activeProtectedNames: [badActiveFavName],
      now: tBatch + 10_000,
      qualityLib,
    })
    const opt1Pub = createProfilePublisher({
      engineDir: pubDir,
      composerLib: {
        composeChainProfile: (b) => ({ yaml: yaml.dump(b) }),
        parseProfileYaml: (t) => yaml.load(t),
      },
      getCurrentUid: () => 'p-opt1',
      readBaseProfileYaml: () => 'proxies: []\n',
      getProtectedActiveNodeNames: async () => [badActiveFavName],
      reloadCoreConfig: async () => {},
    })
    // Seed previous overlay containing the active bad favorite
    await opt1Pub.publishOverlay({
      baseline: opt1Pub.captureBaseline(),
      refs: [
        {
          name: badActiveFavName,
          sourceKind: 'favorite',
          refKey: sha256Text(badActiveFavName),
        },
      ],
      mergeLatestFavorites: false,
    })
    // Now publish combined plan with mergeLatestFavorites=true and excludedFavoriteKeys
    const opt1Res = await opt1Pub.publishOverlay({
      baseline: opt1Pub.captureBaseline(),
      refs: combinedEngine.publishRefs,
      publishMode: 'combined',
      mergeLatestFavorites: true,
      excludedFavoriteKeys: combinedEngine.excludedFavoriteKeys,
    })
    assert.equal(opt1Res.ok, true)
    const finalOverlayNames = opt1Pub
      .getRefsForProfile('p-opt1')
      .map((r) => r.name)
    assert.equal(
      finalOverlayNames.includes(badInactiveFavName),
      false,
      'Non-active confirmed-bad favorite must NOT be merged back from disk under Option 1',
    )
    assert.equal(
      finalOverlayNames.includes(badActiveFavName),
      true,
      'Active confirmed-bad favorite must remain protected in overlay to prevent silent disconnect',
    )
    assert.equal(
      finalOverlayNames.length,
      26,
      'Overlay must contain 13 eligible favs + 12 current-round passes + 1 active protected bad fav = 26',
    )
    assert.equal(
      fs.existsSync(
        path.join(pubDir, 'favorites', `${sha256Text(badInactiveFavName)}.json`),
      ),
      true,
      'User favorite file on disk must remain untouched under Option 1',
    )
    console.log(
      '[PASS] Batch A (A1/A2/A3) Node engine & Option 1 publisher parity verified (quality-state.json persistence across restarts, 13+12=25/13/12 publish modes, Option 1 bad-favorite exclusion + active protection).',
    )

    // Round 9 Codex Batch A follow-up verification (A2-1, A2-2, A3-1, A1-1, A3-2, A3-3):
    // 1. A2-1: Real `screenCandidateWithDeps` -> `syncScreeningQualityState` -> disk reload -> `planScreeningCandidates`
    const a21Dir = path.join(tmpRoot, 'round9-a21')
    fs.mkdirSync(path.join(a21Dir, 'profiles'), { recursive: true })
    fs.mkdirSync(path.join(a21Dir, 'retest-cooldown'), { recursive: true })
    const a21Cond = {
      ...qualityLib.createDefaultScreeningConditions(),
      minMbps: 0,
      publishMode: 'tested',
      publishLimit: 12,
    }
    const a21Id1 = 'OVPN TCP 198.51.130.1:1194 A2100001'
    const a21Node1 = {
      name: a21Id1,
      type: 'openvpn',
      server: '198.51.130.1',
      port: 1194,
      proto: 'tcp',
    }
    // Baseline: IP1 passed and cooled down
    syncScreeningQualityState({
      engineDir: a21Dir,
      rows: [
        {
          Profile: a21Id1,
          Status: 'Passed',
          ExitIP: '203.0.113.11',
          FraudScore: 2,
          Residential: true,
          Mbps: 50,
          DelayMs: 80,
          CheckedAt: new Date(tBatch).toISOString(),
        },
      ],
      favoriteIds: new Set(),
      conditions: a21Cond,
      now: tBatch,
      qualityLib,
    })
    // (a) IPPure returns valid IP2 but missing fraudScore -> row must retain ExitIP=IP2 and invalidate IP1!
    const incompleteIp2Row = await screenCandidateWithDeps({
      bench: { endpoint: { port: 1 } },
      slot: { name: 'Probe-0', port: 2 },
      node: a21Node1,
      frontName: 'HK-01',
      entryPort: 3,
      cond: a21Cond,
      signal: new AbortController().signal,
      mihomoApiFn: async () => ({ delay: 90 }),
      httpsDownloadFn: async ({ host }) => {
        if (host === 'my.ippure.com') {
          return JSON.stringify({ ip: '203.0.113.22', isResidential: true })
        }
        throw new Error('unexpected host')
      },
      nowFn: () => tBatch + 10_000,
      qualityLib,
    })
    assert.equal(incompleteIp2Row.Status, 'Failed')
    assert.equal(incompleteIp2Row.ExitIP, '203.0.113.22')
    syncScreeningQualityState({
      engineDir: a21Dir,
      rows: [incompleteIp2Row],
      favoriteIds: new Set(),
      conditions: a21Cond,
      now: tBatch + 10_000,
      qualityLib,
    })
    const a21StateAfterIp2 = readQualityState(a21Dir)
    assert.equal(a21StateAfterIp2.entries[a21Id1].currentExitIp, '203.0.113.22')
    assert.equal(
      a21StateAfterIp2.entries[a21Id1].quality.status,
      'invalidated_by_ip_change',
      'A2-1: IP2 partial IPPure reply must immediately invalidate IP1 score',
    )
    assert.equal(
      planScreeningCandidates({
        cached: [{ node: a21Node1, fullPath: path.join(a21Dir, 'profiles', 'n1.ovpn') }],
        favoriteIds: new Set(),
        cooldowns: new Set([a21Id1]),
        qualityState: a21StateAfterIp2,
        now: tBatch + 15_000,
        qualityLib,
      }).toTest.length,
      1,
    )

    // (b) IPPure succeeds, Cloudflare download speed test times out, minMbps=0 -> MUST NOT pass or enter cooldown!
    const a21Id2 = 'OVPN TCP 198.51.130.2:1194 A2100002'
    const a21Node2 = {
      name: a21Id2,
      type: 'openvpn',
      server: '198.51.130.2',
      port: 1194,
      proto: 'tcp',
    }
    const speedTimeoutRow = await screenCandidateWithDeps({
      bench: { endpoint: { port: 1 } },
      slot: { name: 'Probe-0', port: 2 },
      node: a21Node2,
      frontName: 'HK-01',
      entryPort: 3,
      cond: a21Cond,
      signal: new AbortController().signal,
      mihomoApiFn: async () => ({ delay: 85 }),
      httpsDownloadFn: async ({ host }) => {
        if (host === 'my.ippure.com') {
          return JSON.stringify({
            ip: '203.0.113.33',
            isResidential: true,
            fraudScore: 1,
            countryCode: 'JP',
          })
        }
        throw new Error('Speed download timed out')
      },
      nowFn: () => tBatch + 20_000,
      qualityLib,
    })
    assert.equal(speedTimeoutRow.Status, 'Failed')
    syncScreeningQualityState({
      engineDir: a21Dir,
      rows: [speedTimeoutRow],
      favoriteIds: new Set(),
      conditions: a21Cond,
      now: tBatch + 20_000,
      qualityLib,
    })
    const a21StateAfterTimeout = readQualityState(a21Dir)
    assert.notEqual(
      a21StateAfterTimeout.entries[a21Id2].quality.status,
      'passed',
      'A2-1: Speed-test Failed row must NEVER be promoted to passed at minMbps=0',
    )
    assert.equal(
      qualityLib.shouldSkipForCooldown(
        a21StateAfterTimeout.entries[a21Id2],
        tBatch + 25_000,
      ),
      false,
    )
    assert.equal(
      planScreeningCandidates({
        cached: [{ node: a21Node2, fullPath: path.join(a21Dir, 'profiles', 'n2.ovpn') }],
        favoriteIds: new Set(),
        cooldowns: new Set(),
        qualityState: a21StateAfterTimeout,
        now: tBatch + 25_000,
        qualityLib,
      }).toTest.length,
      1,
    )

    // (c) Complete success control passes and enters cooldown
    const completePassRow = await screenCandidateWithDeps({
      bench: { endpoint: { port: 1 } },
      slot: { name: 'Probe-0', port: 2 },
      node: a21Node2,
      frontName: 'HK-01',
      entryPort: 3,
      cond: a21Cond,
      signal: new AbortController().signal,
      mihomoApiFn: async () => ({ delay: 82 }),
      httpsDownloadFn: async ({ host }) => {
        if (host === 'my.ippure.com') {
          return JSON.stringify({
            ip: '203.0.113.33',
            isResidential: true,
            fraudScore: 1,
            countryCode: 'JP',
          })
        }
        return JSON.stringify({ mbps: 42.5 })
      },
      nowFn: () => tBatch + 30_000,
      qualityLib,
    })
    assert.equal(completePassRow.Status, 'Passed')
    syncScreeningQualityState({
      engineDir: a21Dir,
      rows: [completePassRow],
      favoriteIds: new Set(),
      conditions: a21Cond,
      now: tBatch + 30_000,
      qualityLib,
    })
    assert.equal(
      qualityLib.shouldSkipForCooldown(
        readQualityState(a21Dir).entries[a21Id2],
        tBatch + 35_000,
      ),
      true,
    )

    // 2. A2-2: t1 IP1 pass -> t3 patrol IP2 -> late t2 IP1 pass via settleScreeningRound must NOT publish/cooldown/overwrite
    const a22Dir = path.join(tmpRoot, 'round9-a22')
    fs.mkdirSync(path.join(a22Dir, 'profiles'), { recursive: true })
    const a22Id = 'OVPN TCP 198.51.131.1:1194 A2200001'
    const a22Label = 'OVPN TCP | 60.0 Mbps / 80 ms | 住宅·风险1 | JP Tokyo | 203.0.113.41 | A2200001'
    fs.writeFileSync(
      path.join(a22Dir, 'stable-labels.json'),
      JSON.stringify({ [a22Id]: a22Label }),
      'utf8',
    )
    syncScreeningQualityState({
      engineDir: a22Dir,
      rows: [
        {
          Profile: a22Id,
          Status: 'Passed',
          ExitIP: '203.0.113.41',
          FraudScore: 1,
          Residential: true,
          Mbps: 60,
          DelayMs: 80,
          CheckedAt: new Date(tBatch).toISOString(),
        },
      ],
      labels: { [a22Id]: a22Label },
      favoriteIds: new Set(),
      conditions: a21Cond,
      now: tBatch,
      qualityLib,
    })
    syncPatrolQualityState({
      engineDir: a22Dir,
      nodes: [
        {
          name: a22Label,
          type: 'openvpn',
          server: '198.51.131.1',
          port: 1194,
          proto: 'tcp',
        },
      ],
      rows: [{ key: sha256Text(a22Label), state: 'ok', ip: '203.0.113.42', ms: 85 }],
      labels: { [a22Id]: a22Label },
      favoriteIds: new Set(),
      now: tBatch + 20_000,
      qualityLib,
    })
    const staleSettled = await settleScreeningRound({
      engineDir: a22Dir,
      rows: [
        {
          Profile: a22Id,
          Status: 'Passed',
          ExitIP: '203.0.113.41',
          FraudScore: 1,
          Residential: true,
          Mbps: 62,
          DelayMs: 78,
          CheckedAt: new Date(tBatch + 10_000).toISOString(), // t2 < t3
        },
      ],
      byProfileId: new Map(),
      conditions: { ...a21Cond, publishMode: 'tested', favoriteMode: 'manual' },
      publishBaseline: null,
      onPublishExits: async ({ refs }) => ({ ok: true, published: refs.length, skipped: null }),
      now: tBatch + 25_000,
      qualityLib,
    })
    assert.equal(staleSettled.freshPassedRows.length, 0, 'Late t2 screening must not count as freshPassed')
    assert.equal(
      readQualityState(a22Dir).entries[a22Id].currentExitIp,
      '203.0.113.42',
    )
    assert.equal(
      readQualityState(a22Dir).entries[a22Id].quality.status,
      'invalidated_by_ip_change',
    )
    assert.equal(
      fs.existsSync(
        path.join(a22Dir, 'retest-cooldown', `${sha256Text(a22Id)}.json`),
      ),
      false,
      'Late t2 screening must not write cooldown file',
    )

    // 3. A3-1: Unified Option 1 across ALL publish/favorite entry points:
    //    (a) tested mode valid round with 0 passes empties inactive old ref;
    //    (b) unfavorite -> re-favorite rejected node saves disk file but returns synced=false, skipped='quality_rejected';
    //    (c) active rejected favorite protected while active, then immediately removed by cleanupRetiredUnlocked when user leaves it!
    const a31Dir = path.join(tmpRoot, 'round9-a31')
    fs.mkdirSync(path.join(a31Dir, 'favorites'), { recursive: true })
    const a31Id = 'OVPN TCP 198.51.132.1:1194 A3100001'
    const a31Name = 'OVPN TCP | 50.0 Mbps | JP Tokyo | 203.0.113.61 | A3100001'
    const a31Key = sha256Text(a31Name)
    const a31FavNode = {
      name: a31Name,
      type: 'openvpn',
      server: '198.51.132.1',
      port: 1194,
      proto: 'tcp',
    }
    fs.writeFileSync(
      path.join(a31Dir, 'stable-labels.json'),
      JSON.stringify({ [a31Id]: a31Name }),
      'utf8',
    )
    fs.writeFileSync(
      path.join(a31Dir, 'favorites', `${a31Key}.json`),
      JSON.stringify(a31FavNode, null, 2),
      'utf8',
    )
    let activeProtectedList = []
    const a31Pub = createProfilePublisher({
      engineDir: a31Dir,
      composerLib: {
        composeChainProfile: (b) => ({ yaml: yaml.dump(b) }),
        parseProfileYaml: (t) => yaml.load(t),
      },
      getCurrentUid: () => 'p-a31',
      readBaseProfileYaml: () => 'proxies: []\n',
      getProtectedActiveNodeNames: async () => activeProtectedList,
      getExcludedFavoriteKeys: () =>
        readExcludedFavoriteKeysForEngine(a31Dir, qualityLib),
      reloadCoreConfig: async () => {},
    })
    // Seed initial overlay with the favorite
    await a31Pub.publishOverlay({
      baseline: a31Pub.captureBaseline(),
      refs: [{ name: a31Name, sourceKind: 'favorite', refKey: a31Key }],
      mergeLatestFavorites: false,
    })
    assert.equal(a31Pub.getRefsForProfile('p-a31').length, 1)

    // (a) tested mode valid round rejects the favorite & has 0 passes -> overlay MUST be emptied!
    let testedPublishCalls = 0
    const testedEmptySettle = await settleScreeningRound({
      engineDir: a31Dir,
      rows: [
        {
          Profile: a31Id,
          Status: 'Filtered',
          ExitIP: '203.0.113.61',
          FraudScore: 88,
          Residential: false,
          CheckedAt: new Date(tBatch + 10_000).toISOString(),
        },
      ],
      byProfileId: new Map(),
      conditions: { ...a21Cond, publishMode: 'tested', publishLimit: 12 },
      publishBaseline: a31Pub.captureBaseline(),
      onPublishExits: async ({ baseline, refs, publishMode, excludedFavoriteKeys }) => {
        testedPublishCalls++
        return a31Pub.publishOverlay({
          baseline,
          refs,
          publishMode,
          excludedFavoriteKeys,
        })
      },
      now: tBatch + 10_000,
      qualityLib,
    })
    assert.equal(testedPublishCalls, 1, 'A3-1: tested mode valid 0-pass round must invoke publish')
    assert.equal(testedEmptySettle.published, 0)
    assert.equal(a31Pub.getRefsForProfile('p-a31').length, 0, 'A3-1: inactive stale ref must be removed in tested mode')
    assert.equal(
      fs.existsSync(path.join(a31Dir, 'favorites', `${a31Key}.json`)),
      true,
      'Favorite disk file stays preserved',
    )

    // (b) Unfavorite -> manual re-favorite of rejected node must save disk file WITHOUT syncing to overlay!
    await a31Pub.retireFavoriteFromOverlay({ refKey: a31Key, targetUid: 'p-a31' })
    const reFavRes = await a31Pub.addFavoriteAtomic({
      refKey: a31Key,
      node: a31FavNode,
      ref: { name: a31Name, sourceKind: 'favorite', refKey: a31Key },
      targetUid: 'p-a31',
    })
    assert.equal(reFavRes.ok, true)
    assert.equal(reFavRes.synced, false)
    assert.equal(reFavRes.skipped, 'quality_rejected')
    assert.equal(a31Pub.getRefsForProfile('p-a31').length, 0)
    assert.equal(
      fs.existsSync(path.join(a31Dir, 'favorites', `${a31Key}.json`)),
      true,
    )

    // (c) Active protected rejected favorite stays while active, then cleanupRetiredUnlocked drops it once user leaves!
    // Temporarily simulate it was already in overlay when it became rejected while active
    const a31ActivePub = createProfilePublisher({
      engineDir: a31Dir,
      composerLib: {
        composeChainProfile: (b) => ({ yaml: yaml.dump(b) }),
        parseProfileYaml: (t) => yaml.load(t),
      },
      getCurrentUid: () => 'p-a31-act',
      readBaseProfileYaml: () => 'proxies: []\n',
      getProtectedActiveNodeNames: async () => activeProtectedList,
      getExcludedFavoriteKeys: () =>
        readExcludedFavoriteKeysForEngine(a31Dir, qualityLib),
      reloadCoreConfig: async () => {},
    })
    // First put it in manifest before rejection (by writing directly via a pass, then rejecting)
    syncScreeningQualityState({
      engineDir: a31Dir,
      rows: [
        {
          Profile: a31Id,
          Status: 'Passed',
          ExitIP: '203.0.113.61',
          FraudScore: 1,
          Residential: true,
          Mbps: 50,
          DelayMs: 80,
          CheckedAt: new Date(tBatch + 20_000).toISOString(),
        },
      ],
      labels: { [a31Id]: a31Name },
      favoriteIds: new Set([a31Id]),
      conditions: a21Cond,
      now: tBatch + 20_000,
      qualityLib,
    })
    await a31ActivePub.publishOverlay({
      baseline: a31ActivePub.captureBaseline(),
      refs: [{ name: a31Name, sourceKind: 'favorite', refKey: a31Key }],
      mergeLatestFavorites: false,
    })
    assert.equal(a31ActivePub.getRefsForProfile('p-a31-act').length, 1)
    // User is actively using it when it becomes rejected
    activeProtectedList = [a31Name]
    syncScreeningQualityState({
      engineDir: a31Dir,
      rows: [
        {
          Profile: a31Id,
          Status: 'Filtered',
          ExitIP: '203.0.113.61',
          FraudScore: 95,
          Residential: false,
          CheckedAt: new Date(tBatch + 30_000).toISOString(),
        },
      ],
      labels: { [a31Id]: a31Name },
      favoriteIds: new Set([a31Id]),
      conditions: a21Cond,
      now: tBatch + 30_000,
      qualityLib,
    })
    await a31ActivePub.publishOverlay({
      baseline: a31ActivePub.captureBaseline(),
      refs: [],
      publishMode: 'favorites',
      mergeLatestFavorites: true,
    })
    assert.deepEqual(
      a31ActivePub.getRefsForProfile('p-a31-act').map((r) => r.name),
      [a31Name],
      'Active rejected favorite must stay protected while in use',
    )
    // Now user switches away -> cleanupRetiredUnlocked must immediately drop the rejected ref while keeping favorite file!
    activeProtectedList = []
    const cleanOutcome = await a31ActivePub.cleanupRetiredUnlocked('p-a31-act')
    assert.equal(cleanOutcome.cleaned, 1)
    assert.equal(a31ActivePub.getRefsForProfile('p-a31-act').length, 0)
    assert.equal(
      fs.existsSync(path.join(a31Dir, 'favorites', `${a31Key}.json`)),
      true,
      'User favorite file on disk must remain intact after leaving active rejected exit',
    )

    // 4. A3-3: EXACT cross-end ordered identity parity between frontend
    //    (loadArchive -> entriesFromArchive -> selectPublishPlan) and Node engine
    //    (syncScreeningQualityState -> buildEnginePublishPlan) under IDENTICAL tied scores!
    const nodeModule = require('node:module')
    if (typeof nodeModule.registerHooks === 'function') {
      const srcRoot = path.resolve(__dirname, '..', 'src')
      const { fileURLToPath } = require('node:url')
      nodeModule.registerHooks({
        resolve(specifier, context, nextResolve) {
          if (specifier.startsWith('@/')) {
            const rel = specifier.slice(2)
            const candidate = path.join(srcRoot, `${rel}.ts`)
            if (fs.existsSync(candidate)) {
              return nextResolve(pathToFileURL(candidate).href, context)
            }
          }
          if (
            (specifier.startsWith('./') || specifier.startsWith('../')) &&
            !path.extname(specifier) &&
            context.parentURL?.startsWith('file:')
          ) {
            const parentDir = path.dirname(fileURLToPath(context.parentURL))
            const candidate = path.resolve(parentDir, `${specifier}.ts`)
            if (fs.existsSync(candidate)) {
              return nextResolve(pathToFileURL(candidate).href, context)
            }
          }
          return nextResolve(specifier, context)
        },
      })
    }
    const lineArchiveMod = await import(
      pathToFileURL(
        path.resolve(__dirname, '..', 'src', 'services', 'line-archive.ts'),
      ).href
    )
    const parityDir = path.join(tmpRoot, 'round9-a33-parity')
    fs.mkdirSync(path.join(parityDir, 'favorites'), { recursive: true })
    fs.mkdirSync(path.join(parityDir, 'profiles'), { recursive: true })
    const parityLabels = {}
    const parityFavNodes = []
    const parityFavIds = new Set()
    const parityByProfileId = new Map()
    const parityRows = []
    const parityNewRows = []
    const parityVirtualFiles = new Map()
    const parityCsvLines = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
    ]

    // 13 tied favorites + 15 tied newly passed non-favorites (ALL same risk=2, speed=50, delay=90!)
    for (let i = 1; i <= 13; i++) {
      const digest8 = `FA0000${String(i).padStart(2, '0')}`
      const id = `OVPN TCP 198.51.140.${i}:1194 ${digest8}`
      const label = `OVPN TCP | 50.0 Mbps / 90 ms | 住宅·风险2 | JP Tokyo | 203.0.115.${i} | ${digest8}`
      parityLabels[id] = label
      parityFavIds.add(id)
      const favNode = {
        name: label,
        type: 'openvpn',
        server: `198.51.140.${i}`,
        port: 1194,
        proto: 'tcp',
      }
      parityFavNodes.push(favNode)
      const hash = sha256Text(label)
      fs.writeFileSync(
        path.join(parityDir, 'favorites', `${hash}.json`),
        JSON.stringify(favNode, null, 2),
        'utf8',
      )
      parityVirtualFiles.set(`favorites/${hash}.json`, async () => '')
      const row = {
        Profile: id,
        Status: 'Passed',
        ExitIP: `203.0.115.${i}`,
        FraudScore: 2,
        Residential: true,
        Mbps: 50,
        DelayMs: 90,
        CheckedAt: '2026-12-22T08:00:00Z',
      }
      parityRows.push(row)
      parityCsvLines.push(
        `"${id}","Passed","203.0.115.${i}","2","true","50","90","JP","Tokyo","Minato","2026-12-22T08:00:00Z",""`,
      )
    }
    for (let i = 1; i <= 15; i++) {
      const digest8 = `EE0000${String(i).padStart(2, '0')}`
      const id = `OVPN TCP 198.51.141.${i}:1194 ${digest8}`
      const label = `OVPN TCP | 50.0 Mbps / 90 ms | 住宅·风险2 | JP Osaka | 203.0.116.${i} | ${digest8}`
      parityLabels[id] = label
      const fileName = `198.51.141.${i}-1194-tcp-client-${digest8}00000000.ovpn`
      const fullPath = path.join(parityDir, 'profiles', fileName)
      fs.writeFileSync(
        fullPath,
        fakeOvpn
          .replace('proto tcp', 'proto tcp-client')
          .replace('198.51.100.42', `198.51.141.${i}`),
        'utf8',
      )
      parityByProfileId.set(id, {
        node: {
          name: id,
          type: 'openvpn',
          server: `198.51.141.${i}`,
          port: 1194,
          proto: 'tcp',
        },
        fullPath,
      })
      const row = {
        Profile: id,
        Status: 'Passed',
        ExitIP: `203.0.116.${i}`,
        FraudScore: 2,
        Residential: true,
        Mbps: 50,
        DelayMs: 90,
        CheckedAt: '2026-12-22T08:00:00Z',
      }
      parityRows.push(row)
      parityNewRows.push(row)
      parityCsvLines.push(
        `"${id}","Passed","203.0.116.${i}","2","true","50","90","JP","Osaka","Osaka","2026-12-22T08:00:00Z",""`,
      )
    }
    parityVirtualFiles.set(
      'stable-labels.json',
      async () => JSON.stringify(parityLabels),
    )
    parityVirtualFiles.set(
      'reports/2026-12-22_08-00-00_abcdef/results.csv',
      async () => parityCsvLines.join('\r\n'),
    )
    syncScreeningQualityState({
      engineDir: parityDir,
      rows: parityRows,
      labels: parityLabels,
      favoriteIds: parityFavIds,
      conditions: batchACond,
      now: Date.parse('2026-12-22T08:00:00Z'),
      qualityLib,
    })
    const parityArchive = await lineArchiveMod.loadArchive(
      async () => parityVirtualFiles,
    )
    const parityFrontendEntries = qualityLib.entriesFromArchive(
      parityArchive,
      batchACond,
    )
    const parityRoundPassedIds = parityArchive.lines
      .filter((l) => l.inLatestTaskRound === true)
      .map((l) => (l.profileId || l.key).trim().toUpperCase())
    const parityQualityState = readQualityState(parityDir)

    for (const mode of ['combined', 'favorites', 'tested']) {
      const modeCond = { ...batchACond, publishMode: mode, publishLimit: 12 }
      const frontendIds = qualityLib
        .selectPublishPlan({
          entries: parityFrontendEntries,
          conditions: modeCond,
          currentRoundPassedIds: parityRoundPassedIds,
        })
        .selected.map((e) => e.identity)
      const engineIds = buildEnginePublishPlan({
        latestFavorites: parityFavNodes,
        passedRows: parityRows,
        byProfileId: parityByProfileId,
        labels: parityLabels,
        qualityState: parityQualityState,
        conditions: modeCond,
        now: Date.parse('2026-12-22T08:00:00Z'),
        qualityLib,
      }).plan.selected.map((e) => e.identity)
      assert.deepEqual(
        frontendIds,
        engineIds,
        `A3-3: Frontend and Node engine MUST select identical ordered identities under tied scores for mode=${mode}`,
      )
    }
    console.log(
      '[PASS] Round 9 Batch A follow-up matrix (A2-1 partial IP2 invalidation & speed-timeout no-pass, A2-2 t1/t3/t2 late-screening guard, A3-1 tested-mode empty replace + re-favorite quality_rejected + active-exit leave cleanup, A3-3 exact frontend-vs-engine ordered identity parity under tied scores) verified.',
    )

    // Round 10 Codex Batch A closure verification (A2-2 interleaved download window,
    // A3-1 5-case tested matrix + candidate->favorite->rejected->leave + same-name diff-id guard):
    // 1. A2-2: t1 IP1 pass -> t2 IPPure reads IP1 -> t3 patrol observes IP2 DURING download -> t4 download finishes (OK & timeout)
    const r10A22Dir = path.join(tmpRoot, 'round10-a22-window')
    fs.mkdirSync(path.join(r10A22Dir, 'favorites'), { recursive: true })
    fs.mkdirSync(path.join(r10A22Dir, 'profiles'), { recursive: true })
    const r10Id = 'OVPN TCP 198.51.150.1:1194 R1000001'
    const r10Label = 'OVPN TCP | 60.0 Mbps / 80 ms | 住宅·风险1 | JP Tokyo | 203.0.117.1 | R1000001'
    const r10Node = {
      name: r10Id,
      type: 'openvpn',
      server: '198.51.150.1',
      port: 1194,
      proto: 'tcp',
    }
    const r10FavPath = path.join(r10A22Dir, 'favorites', `${sha256Text(r10Label)}.json`)
    fs.writeFileSync(r10FavPath, JSON.stringify({ ...r10Node, name: r10Label }, null, 2), 'utf8')
    fs.writeFileSync(
      path.join(r10A22Dir, 'stable-labels.json'),
      JSON.stringify({ [r10Id]: r10Label }),
      'utf8',
    )
    for (const downloadShouldFail of [false, true]) {
      // Reset to t1 IP1 passed
      syncScreeningQualityState({
        engineDir: r10A22Dir,
        rows: [
          {
            Profile: r10Id,
            Status: 'Passed',
            ExitIP: '203.0.117.1',
            FraudScore: 1,
            Residential: true,
            Mbps: 60,
            DelayMs: 80,
            CheckedAt: new Date(tBatch).toISOString(),
            IpObservedAt: new Date(tBatch).toISOString(),
          },
        ],
        labels: { [r10Id]: r10Label },
        favoriteIds: new Set([r10Id]),
        conditions: a21Cond,
        now: tBatch,
        qualityLib,
      })
      let clock = tBatch + 10_000 // t2
      const row = await screenCandidateWithDeps({
        bench: { endpoint: { port: 1 } },
        slot: { name: 'Probe-0', port: 2 },
        node: r10Node,
        frontName: 'HK-01',
        entryPort: 3,
        cond: a21Cond,
        signal: new AbortController().signal,
        mihomoApiFn: async () => ({ delay: 80 }),
        httpsDownloadFn: async ({ host }) => {
          if (host === 'my.ippure.com') {
            return JSON.stringify({
              ip: '203.0.117.1',
              isResidential: true,
              fraudScore: 1,
              countryCode: 'JP',
            })
          }
          // Interleave t3 patrol observing IP2 DURING slow download!
          clock = tBatch + 20_000 // t3
          syncPatrolQualityState({
            engineDir: r10A22Dir,
            nodes: [{ ...r10Node, name: r10Label }],
            rows: [
              {
                key: sha256Text(r10Label),
                state: 'ok',
                ip: '203.0.117.2',
                ms: 88,
                at: clock,
              },
            ],
            labels: { [r10Id]: r10Label },
            favoriteIds: new Set([r10Id]),
            now: clock,
            qualityLib,
          })
          clock = tBatch + 30_000 // t4
          if (downloadShouldFail) throw new Error('download timeout')
          return JSON.stringify({ mbps: 65 })
        },
        nowFn: () => clock,
        qualityLib,
      })
      let reloadHits = 0
      const settled = await settleScreeningRound({
        engineDir: r10A22Dir,
        rows: [row],
        byProfileId: new Map(),
        conditions: { ...a21Cond, publishMode: 'tested', publishLimit: 12 },
        publishBaseline: null,
        onPublishExits: async () => {
          reloadHits++
          return { ok: true, published: 0, skipped: null }
        },
        now: clock,
        qualityLib,
      })
      const persisted = readQualityState(r10A22Dir).entries[r10Id]
      assert.equal(persisted.currentExitIp, '203.0.117.2', 'A2-2: must retain t3 IP2 across t4 download')
      assert.equal(persisted.quality.status, 'invalidated_by_ip_change')
      assert.equal(persisted.recheckReason, 'ip_changed')
      assert.equal(settled.freshPassedRows.length, 0)
      assert.equal(reloadHits, 0, 'Stale/failed round must NOT trigger tested publish reload')
    }

    // 2. A3-1 Sub-issue 1: 5-case `tested` matrix with REAL profilePublisher + reconstructed publisher reload
    const r10MatDir = path.join(tmpRoot, 'round10-a31-matrix')
    fs.mkdirSync(path.join(r10MatDir, 'favorites'), { recursive: true })
    fs.mkdirSync(path.join(r10MatDir, 'profiles'), { recursive: true })
    const matDigest = 'AB100001'
    const matId = `OVPN TCP 198.51.151.1:1194 ${matDigest}`
    const matName = `OVPN TCP | 50.0 Mbps | JP Tokyo | 203.0.118.1 | ${matDigest}`
    const matKey = sha256Text(matName)
    const matCandFile = `198.51.151.1-1194-tcp-client-${matDigest}00000000.ovpn`
    const matCandPath = path.join(r10MatDir, 'profiles', matCandFile)
    fs.writeFileSync(
      matCandPath,
      fakeOvpn
        .replace('proto tcp', 'proto tcp-client')
        .replace('198.51.100.42', '198.51.151.1'),
      'utf8',
    )
    const matNode = {
      name: matName,
      type: 'openvpn',
      server: '198.51.151.1',
      port: 1194,
      proto: 'tcp',
    }
    fs.writeFileSync(
      path.join(r10MatDir, 'favorites', `${matKey}.json`),
      JSON.stringify(matNode, null, 2),
      'utf8',
    )
    fs.writeFileSync(
      path.join(r10MatDir, 'stable-labels.json'),
      JSON.stringify({ [matId]: matName }),
      'utf8',
    )
    const makeMatPublisher = (onReload) =>
      createProfilePublisher({
        engineDir: r10MatDir,
        composerLib: {
          composeChainProfile: (b) => ({ yaml: yaml.dump(b) }),
          parseProfileYaml: (t) => yaml.load(t),
        },
        getCurrentUid: () => 'p-mat',
        readBaseProfileYaml: () => 'proxies: []\n',
        getProtectedActiveNodeNames: async () => [],
        getExcludedFavoriteKeys: () =>
          readExcludedFavoriteKeysForEngine(r10MatDir, qualityLib),
        getExcludedIdentities: () =>
          readExcludedIdentitiesForEngine(r10MatDir, qualityLib),
        resolveRefIdentity: (ref, node) =>
          resolveNodeIdentity(
            node || { name: ref?.name || '' },
            { [matId]: matName },
            qualityLib,
          ).identity,
        reloadCoreConfig: async () => {
          onReload?.()
        },
      })
    let matReloads = 0
    const matPub = makeMatPublisher(() => matReloads++)
    await matPub.publishOverlay({
      baseline: matPub.captureBaseline(),
      refs: [{ name: matName, sourceKind: 'favorite', refKey: matKey, identity: matId }],
      mergeLatestFavorites: false,
    })
    const runMatCase = async (rows, nowVal) => {
      matReloads = 0
      const res = await settleScreeningRound({
        engineDir: r10MatDir,
        rows,
        byProfileId: new Map([[matId, { node: { ...matNode, name: matId }, fullPath: matCandPath }]]),
        conditions: { ...a21Cond, publishMode: 'tested', publishLimit: 12 },
        publishBaseline: matPub.captureBaseline(),
        onPublishExits: async ({ baseline, refs, publishMode, excludedFavoriteKeys }) =>
          matPub.publishOverlay({ baseline, refs, publishMode, excludedFavoriteKeys }),
        now: nowVal,
        qualityLib,
      })
      const reconstructedRefs = makeMatPublisher().getRefsForProfile('p-mat').length
      return { res, reloads: matReloads, reconstructedRefs }
    }
    // (1) 0 rows -> 0 reloads, keeps 1 ref
    const c1 = await runMatCase([], tBatch + 1000)
    assert.equal(c1.reloads, 0)
    assert.equal(c1.reconstructedRefs, 1)
    assert.equal(c1.res.publishSkipped, 'no_candidates')
    // (2) all Failed -> 0 reloads, keeps 1 ref
    const c2 = await runMatCase(
      [{ Profile: matId, Status: 'Failed', CheckedAt: new Date(tBatch + 2000).toISOString(), Detail: 'timeout' }],
      tBatch + 2000,
    )
    assert.equal(c2.reloads, 0)
    assert.equal(c2.reconstructedRefs, 1)
    assert.equal(c2.res.publishSkipped, 'all_failed')
    // (3) stale t2 pass after t3 IP2 patrol -> 0 reloads, keeps 1 ref
    syncPatrolQualityState({
      engineDir: r10MatDir,
      nodes: [matNode],
      rows: [{ key: matKey, state: 'ok', ip: '203.0.118.9', ms: 90, at: tBatch + 5000 }],
      labels: { [matId]: matName },
      favoriteIds: new Set([matId]),
      now: tBatch + 5000,
      qualityLib,
    })
    const c3 = await runMatCase(
      [
        {
          Profile: matId,
          Status: 'Passed',
          ExitIP: '203.0.118.1',
          FraudScore: 1,
          Residential: true,
          Mbps: 50,
          DelayMs: 80,
          CheckedAt: new Date(tBatch + 3000).toISOString(),
        },
      ],
      tBatch + 6000,
    )
    assert.equal(c3.reloads, 0)
    assert.equal(c3.reconstructedRefs, 1)
    assert.equal(c3.res.publishSkipped, 'all_stale')
    // (4) fresh core rejection -> 1 reload, emptied to 0 refs, favorite file preserved
    const c4 = await runMatCase(
      [
        {
          Profile: matId,
          Status: 'Filtered',
          ExitIP: '203.0.118.9',
          FraudScore: 88,
          Residential: false,
          CheckedAt: new Date(tBatch + 8000).toISOString(),
        },
      ],
      tBatch + 8000,
    )
    assert.equal(c4.reloads, 1)
    assert.equal(c4.reconstructedRefs, 0)
    assert.equal(fs.existsSync(path.join(r10MatDir, 'favorites', `${matKey}.json`)), true)
    // (5) fresh complete pass -> 1 reload, 1 ref
    const c5 = await runMatCase(
      [
        {
          Profile: matId,
          Status: 'Passed',
          ExitIP: '203.0.118.9',
          FraudScore: 1,
          Residential: true,
          Mbps: 55,
          DelayMs: 85,
          CheckedAt: new Date(tBatch + 9000).toISOString(),
        },
      ],
      tBatch + 9000,
    )
    assert.equal(c5.reloads, 1)
    assert.equal(c5.reconstructedRefs, 1)

    // 3. A3-1 Sub-issue 2: Candidate-published -> favorited -> rejected while active -> left -> cleaned=1
    //    AND same-name different-identity ref is NOT mistakenly removed!
    const r10CandDir = path.join(tmpRoot, 'round10-a31-cand')
    fs.mkdirSync(path.join(r10CandDir, 'favorites'), { recursive: true })
    fs.mkdirSync(path.join(r10CandDir, 'profiles'), { recursive: true })
    const candDigest = 'CD100001'
    const candId = `OVPN TCP 198.51.152.1:1194 ${candDigest}`
    const candName = `OVPN TCP | 52.0 Mbps | JP Tokyo | 203.0.119.1 | ${candDigest}`
    const candKey = sha256Text(candName)
    const candFile = `198.51.152.1-1194-tcp-client-${candDigest}00000000.ovpn`
    const candPath = path.join(r10CandDir, 'profiles', candFile)
    fs.writeFileSync(
      candPath,
      fakeOvpn
        .replace('proto tcp', 'proto tcp-client')
        .replace('198.51.100.42', '198.51.152.1'),
      'utf8',
    )
    const otherDigest = 'CD200002'
    const otherId = `OVPN TCP 198.51.152.2:1194 ${otherDigest}`
    const otherFile = `198.51.152.2-1194-tcp-client-${otherDigest}00000000.ovpn`
    fs.writeFileSync(
      path.join(r10CandDir, 'profiles', otherFile),
      fakeOvpn
        .replace('proto tcp', 'proto tcp-client')
        .replace('198.51.100.42', '198.51.152.2'),
      'utf8',
    )
    fs.writeFileSync(
      path.join(r10CandDir, 'stable-labels.json'),
      JSON.stringify({ [candId]: candName }),
      'utf8',
    )
    let candProtected = []
    const makeCandPub = () =>
      createProfilePublisher({
        engineDir: r10CandDir,
        composerLib: {
          composeChainProfile: (b) => ({ yaml: yaml.dump(b) }),
          parseProfileYaml: (t) => yaml.load(t),
        },
        getCurrentUid: () => 'p-cand',
        readBaseProfileYaml: () => 'proxies: []\n',
        getProtectedActiveNodeNames: async () => candProtected,
        getExcludedFavoriteKeys: () =>
          readExcludedFavoriteKeysForEngine(r10CandDir, qualityLib),
        getExcludedIdentities: () =>
          readExcludedIdentitiesForEngine(r10CandDir, qualityLib),
        resolveRefIdentity: (ref, node) =>
          resolveNodeIdentity(
            node || { name: ref?.name || '' },
            { [candId]: candName },
            qualityLib,
          ).identity,
        reloadCoreConfig: async () => {},
      })
    const candPub = makeCandPub()
    // Seed as legacy `candidate` ref (even WITHOUT `identity` field!)
    await candPub.publishOverlay({
      baseline: candPub.captureBaseline(),
      refs: [{ name: candName, sourceKind: 'candidate', refFile: candFile }],
      mergeLatestFavorites: false,
    })
    // User favorites it while active & healthy -> upgrades candidate ref to favorite with identity
    const favUpRes = await candPub.addFavoriteAtomic({
      refKey: candKey,
      node: {
        name: candName,
        type: 'openvpn',
        server: '198.51.152.1',
        port: 1194,
        proto: 'tcp',
      },
      ref: { name: candName, sourceKind: 'favorite', refKey: candKey, identity: candId },
      targetUid: 'p-cand',
    })
    assert.equal(favUpRes.ok, true)
    assert.equal(favUpRes.synced, true)
    // Now becomes rejected while active -> stays protected
    candProtected = [candName]
    syncScreeningQualityState({
      engineDir: r10CandDir,
      rows: [
        {
          Profile: candId,
          Status: 'Filtered',
          ExitIP: '203.0.119.1',
          FraudScore: 95,
          Residential: false,
          CheckedAt: new Date(tBatch + 10_000).toISOString(),
        },
      ],
      labels: { [candId]: candName },
      favoriteIds: new Set([candId]),
      conditions: a21Cond,
      now: tBatch + 10_000,
      qualityLib,
    })
    await candPub.publishOverlay({
      baseline: candPub.captureBaseline(),
      refs: [],
      publishMode: 'combined',
      mergeLatestFavorites: true,
    })
    assert.equal(candPub.getRefsForProfile('p-cand').length, 1)
    // User leaves active exit -> cleanupRetiredUnlocked must clean it AND survive reconstruction!
    candProtected = []
    const candClean = await candPub.cleanupRetiredUnlocked('p-cand')
    assert.equal(candClean.cleaned, 1)
    assert.equal(makeCandPub().getRefsForProfile('p-cand').length, 0)
    assert.equal(fs.existsSync(path.join(r10CandDir, 'favorites', `${candKey}.json`)), true)

    // Also verify legacy un-upgraded `candidate` ref (no `identity` field) gets cleaned when rejected,
    // while a same-name DIFFERENT-identity candidate ref is NOT mistakenly removed!
    const candPub2 = createProfilePublisher({
      engineDir: r10CandDir,
      composerLib: {
        composeChainProfile: (b) => ({ yaml: yaml.dump(b) }),
        parseProfileYaml: (t) => yaml.load(t),
      },
      getCurrentUid: () => 'p-cand2',
      readBaseProfileYaml: () => 'proxies: []\n',
      getProtectedActiveNodeNames: async () => [],
      getExcludedIdentities: () =>
        readExcludedIdentitiesForEngine(r10CandDir, qualityLib),
      reloadCoreConfig: async () => {},
    })
    // Same-name different-identity ref (otherId is NOT rejected!)
    await candPub2.publishOverlay({
      baseline: candPub2.captureBaseline(),
      refs: [
        {
          name: candName,
          sourceKind: 'candidate',
          refFile: otherFile,
          identity: otherId,
        },
      ],
      mergeLatestFavorites: false,
    })
    const diffIdClean = await candPub2.cleanupRetiredUnlocked('p-cand2')
    assert.equal(diffIdClean.cleaned, 0, 'Different identity sharing display name must NOT be evicted')
    assert.equal(candPub2.getRefsForProfile('p-cand2').length, 1)

    console.log(
      '[PASS] Round 10 Batch A closure matrix (A2-2 IPPure->patrol->download window, A3-1 5-case tested matrix + candidate-to-favorite active leave cleanup + same-name diff-identity guard) verified.',
    )

    // Round 11 Codex Batch A final closure matrix:
    // (1) A3-1 cross-profile same-display-name source protection (Y healthy, Y rejected,
    //     legacy ref without identity, AND same-identity X re-favorite control)
    const composerLib = await import(
      pathToFileURL(
        path.resolve(__dirname, '..', 'src', 'services', 'profile-composer.ts'),
      ).href
    )
    const crossDir = path.join(tmpRoot, 'round11-a31-cross-profile')
    fs.mkdirSync(path.join(crossDir, 'favorites'), { recursive: true })
    const sharedDisplayName =
      'OVPN TCP | 50.0 Mbps | JP Tokyo | 203.0.113.1 | 11223344'
    const sharedKey = sha256Text(sharedDisplayName)
    const nodeX = {
      name: sharedDisplayName,
      type: 'openvpn',
      server: '192.0.2.1',
      port: 1194,
      proto: 'tcp',
    }
    const nodeY = {
      name: sharedDisplayName,
      type: 'openvpn',
      server: '192.0.2.2',
      port: 1194,
      proto: 'tcp',
    }
    const idX = 'OVPN TCP 192.0.2.1:1194 11223344'
    const idY = 'OVPN TCP 192.0.2.2:1194 11223344'
    const baseYamlProfileA = [
      'proxies:',
      '  - name: HK-Front',
      '    type: ss',
      '    server: 198.51.100.1',
      '    port: 443',
      '    cipher: aes-128-gcm',
      '    password: test',
      'proxy-groups:',
      '  - name: Proxies',
      '    type: select',
      '    proxies:',
      '      - HK-Front',
      'rules:',
      '  - MATCH,Proxies',
    ].join('\n')

    let activeUid = 'prof-A'
    let protectedByUid = { 'prof-A': [sharedDisplayName], 'prof-B': [] }
    let activeConfigByUid = {
      'prof-A': { proxies: [nodeX] },
      'prof-B': { proxies: [nodeY] },
    }
    const makeCrossPub = () =>
      createProfilePublisher({
        engineDir: crossDir,
        composerLib,
        getCurrentUid: () => activeUid,
        readBaseProfileYaml: () => baseYamlProfileA,
        getProtectedActiveNodeNames: async (uid) => protectedByUid[uid] || [],
        getExcludedFavoriteKeys: () =>
          readExcludedFavoriteKeysForEngine(crossDir, qualityLib),
        getExcludedIdentities: () =>
          readExcludedIdentitiesForEngine(crossDir, qualityLib),
        resolveRefIdentity: (ref, node) =>
          resolveNodeIdentity(node || { name: ref?.name || '' }, {}, qualityLib)
            .identity,
        reloadCoreConfig: async () => {},
      })
    const crossPub = makeCrossPub()
    const crossEngine = createLineEngine({
      mihomoBin: 'unused',
      coreHome: crossDir,
      engineDir: crossDir,
      composerLib,
      qualityLib,
      getActiveConfig: () => activeConfigByUid[activeUid],
      getCurrentUid: () => activeUid,
      onAddFavoriteAtomic: (p) => crossPub.addFavoriteAtomic(p),
      onRetireFavorite: (p) => crossPub.retireFavoriteFromOverlay(p),
    })
    try {
      // Step 1: Profile A passes & favorites X (192.0.2.1), keeps active, then unfavorites X
      syncScreeningQualityState({
        engineDir: crossDir,
        rows: [
          {
            Profile: idX,
            Status: 'Passed',
            ExitIP: '203.0.113.1',
            FraudScore: 1,
            Residential: true,
            Mbps: 50,
            DelayMs: 80,
            CheckedAt: new Date(tBatch).toISOString(),
          },
        ],
        favoriteIds: new Set([idX]),
        conditions: a21Cond,
        now: tBatch,
        qualityLib,
      })
      const favXRes = await crossEngine.toggleFavorite({
        label: sharedDisplayName,
        favorite: true,
      })
      assert.equal(favXRes.ok, true)
      assert.equal(favXRes.synced, true)

      const unfavXRes = await crossEngine.toggleFavorite({
        key: sharedKey,
        favorite: false,
      })
      assert.equal(unfavXRes.keptForActiveChain, true)
      assert.equal(
        crossPub.getOverlayExitsForProfile('prof-A')[0]?.server,
        '192.0.2.1',
      )

      // Step 2: Switch to Profile B with同名 Y (192.0.2.2) — test BOTH Y healthy AND Y rejected!
      activeUid = 'prof-B'
      for (const yRejected of [false, true]) {
        syncScreeningQualityState({
          engineDir: crossDir,
          rows: [
            {
              Profile: idY,
              Status: yRejected ? 'Filtered' : 'Passed',
              ExitIP: '203.0.113.2',
              FraudScore: yRejected ? 90 : 1,
              Residential: !yRejected,
              Mbps: yRejected ? null : 55,
              DelayMs: 85,
              CheckedAt: new Date(tBatch + (yRejected ? 2000 : 1000)).toISOString(),
            },
          ],
          favoriteIds: new Set(),
          conditions: a21Cond,
          now: tBatch + (yRejected ? 2000 : 1000),
          qualityLib,
        })
        let conflictThrown = false
        try {
          await crossEngine.toggleFavorite({
            label: sharedDisplayName,
            favorite: true,
          })
        } catch (err) {
          conflictThrown = err?.code === 'FAVORITE_IDENTITY_CONFLICT'
        }
        assert.equal(
          conflictThrown,
          true,
          `A3-1: Cross-profile same-name favorite (yRejected=${yRejected}) must throw FAVORITE_IDENTITY_CONFLICT`,
        )
        assert.equal(
          fs.existsSync(path.join(crossDir, 'favorites', `${sharedKey}.json`)),
          false,
          'Rejected cross-profile favorite must NOT write favorites/<hash>.json',
        )
        assert.equal(
          fs.existsSync(
            path.join(crossDir, 'retired-favorites', `${sharedKey}.json`),
          ),
          true,
          'Protected retired-favorites/<hash>.json for X must remain untouched',
        )

        // Step 3: Switch back to A, reconstruct publisher from disk, verify refs + resolved node + composed YAML!
        activeUid = 'prof-A'
        const rebuiltCrossPub = makeCrossPub()
        assert.equal(rebuiltCrossPub.getRefsForProfile('prof-A')[0]?.identity, idX)
        assert.equal(
          rebuiltCrossPub.getOverlayExitsForProfile('prof-A')[0]?.server,
          '192.0.2.1',
        )
        const composedA = rebuiltCrossPub.applyOverlayToParsedBase(
          composerLib.parseProfileYaml(baseYamlProfileA),
          'prof-A',
        )
        const composedProxyA = composedA.proxies.find(
          (p) => p.name === sharedDisplayName,
        )
        assert.equal(
          composedProxyA?.server,
          '192.0.2.1',
          'A3-1: Synthesized overlay config for Profile A must STILL route to 192.0.2.1 (X), never 192.0.2.2 (Y)',
        )
        activeUid = 'prof-B'
      }

      // Same-identity X re-favorite control succeeds and remains 192.0.2.1
      activeUid = 'prof-A'
      const reFavX = await crossEngine.toggleFavorite({
        label: sharedDisplayName,
        favorite: true,
      })
      assert.equal(reFavX.ok, true)
      assert.equal(
        makeCrossPub().getOverlayExitsForProfile('prof-A')[0]?.server,
        '192.0.2.1',
      )
      // Unfavorite X and leave active protection -> cleanupRetiredUnlocked cleans 1!
      await crossEngine.toggleFavorite({ key: sharedKey, favorite: false })
      protectedByUid['prof-A'] = []
      const cleanedA = await crossPub.cleanupRetiredUnlocked('prof-A')
      assert.equal(cleanedA.cleaned, 1)
      assert.equal(makeCrossPub().getRefsForProfile('prof-A').length, 0)
    } finally {
      crossEngine.dispose()
    }

    // (2) A3-2 Desktop `readArchiveSnapshot` -> `loadArchive` -> `selectPublishPlan` verification:
    //     Cover missing R2 CSV, oversized (>12 MiB) R2 CSV, and same-second reverse-ordered directories!
    const snapBaseDir = path.join(tmpRoot, 'round11-a32-snapshot')
    const runSnapshotTestedCount = async (dir) => {
      const snap = readArchiveSnapshot(dir)
      const archive = await lineArchiveMod.loadArchive(
        async () =>
          new Map(Object.entries(snap).map(([k, v]) => [k, async () => v])),
      )
      const entries = qualityLib.entriesFromArchive(archive, a21Cond)
      const plan = qualityLib.selectPublishPlan({
        entries,
        conditions: { publishMode: 'tested', publishLimit: 12 },
        currentRoundPassedIds: archive.lines
          .filter((l) => l.inLatestTaskRound === true)
          .map((l) => (l.profileId || l.key).trim().toUpperCase()),
      })
      return { archive, testedCount: plan.counts.totalSelected }
    }
    const snapId = 'OVPN TCP 198.51.160.1:1194 55667788'
    const snapLabel =
      'OVPN TCP | 60.0 Mbps | JP Tokyo | 203.0.113.60 | 55667788'
    const snapR1Csv = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      `"${snapId}","Passed","203.0.113.60","2","true","60","85","JP","Tokyo","Chuo","2026-12-23T10:00:00.100Z",""`,
    ].join('\r\n')

    // (a) Missing R2 CSV + newer all_failed last-screen.json
    const snapDirA = path.join(snapBaseDir, 'missing-r2')
    fs.mkdirSync(path.join(snapDirA, 'reports', '2026-12-23_09-00-00_111111'), {
      recursive: true,
    })
    fs.writeFileSync(
      path.join(snapDirA, 'stable-labels.json'),
      JSON.stringify({ [snapId]: snapLabel }),
      'utf8',
    )
    fs.writeFileSync(
      path.join(
        snapDirA,
        'reports',
        '2026-12-23_09-00-00_111111',
        'results.csv',
      ),
      snapR1Csv,
      'utf8',
    )
    fs.writeFileSync(
      path.join(snapDirA, 'last-screen.json'),
      JSON.stringify({
        version: 2,
        taskId: '2026-12-23_10-00-00_222222',
        reportRound: '2026-12-23_10-00-00_222222',
        lastAt: Date.parse('2026-12-23T10:00:05Z'),
        status: 'all_failed',
        total: 1,
        passed: 0,
        passedIds: [],
        passedKeys: [],
      }),
      'utf8',
    )
    const snapResA = await runSnapshotTestedCount(snapDirA)
    assert.equal(snapResA.testedCount, 0)
    assert.equal(snapResA.archive.taskRoundSource, 'settled')
    assert.equal(snapResA.archive.latestTaskRoundUnreadable, true)
    assert.equal(snapResA.archive.latestRound, '2026-12-23_09-00-00_111111')

    // (b) Oversized (>12 MiB) R2 CSV + newer all_failed last-screen.json
    const snapDirB = path.join(snapBaseDir, 'oversized-r2')
    fs.mkdirSync(path.join(snapDirB, 'reports', '2026-12-23_09-00-00_111111'), {
      recursive: true,
    })
    fs.mkdirSync(path.join(snapDirB, 'reports', '2026-12-23_10-00-00_222222'), {
      recursive: true,
    })
    fs.writeFileSync(
      path.join(snapDirB, 'stable-labels.json'),
      JSON.stringify({ [snapId]: snapLabel }),
      'utf8',
    )
    fs.writeFileSync(
      path.join(
        snapDirB,
        'reports',
        '2026-12-23_09-00-00_111111',
        'results.csv',
      ),
      snapR1Csv,
      'utf8',
    )
    fs.writeFileSync(
      path.join(
        snapDirB,
        'reports',
        '2026-12-23_10-00-00_222222',
        'results.csv',
      ),
      Buffer.alloc(12 * 1024 * 1024 + 1024, 0x20),
    )
    fs.writeFileSync(
      path.join(snapDirB, 'last-screen.json'),
      JSON.stringify({
        version: 2,
        taskId: '2026-12-23_10-00-00_222222',
        reportRound: '2026-12-23_10-00-00_222222',
        lastAt: Date.parse('2026-12-23T10:00:05Z'),
        status: 'all_failed',
        total: 1,
        passed: 0,
        passedIds: [],
        passedKeys: [],
      }),
      'utf8',
    )
    const snapResB = await runSnapshotTestedCount(snapDirB)
    assert.equal(snapResB.testedCount, 0)
    assert.equal(snapResB.archive.taskRoundSource, 'settled')
    assert.equal(snapResB.archive.latestTaskRoundUnreadable, true)

    // (c) Same-second reverse-ordered directories (`abcdef` older 1-pass vs `000001` newer 0-pass)
    const snapDirC = path.join(snapBaseDir, 'same-second')
    fs.mkdirSync(path.join(snapDirC, 'reports', '2026-12-23_10-00-00_abcdef'), {
      recursive: true,
    })
    fs.mkdirSync(path.join(snapDirC, 'reports', '2026-12-23_10-00-00_000001'), {
      recursive: true,
    })
    fs.writeFileSync(
      path.join(snapDirC, 'stable-labels.json'),
      JSON.stringify({ [snapId]: snapLabel }),
      'utf8',
    )
    fs.writeFileSync(
      path.join(
        snapDirC,
        'reports',
        '2026-12-23_10-00-00_abcdef',
        'results.csv',
      ),
      snapR1Csv,
      'utf8',
    )
    fs.writeFileSync(
      path.join(
        snapDirC,
        'reports',
        '2026-12-23_10-00-00_000001',
        'results.csv',
      ),
      [
        '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
        `"${snapId}","Failed","","","","","","JP","Tokyo","Chuo","2026-12-23T10:00:00.800Z","timeout"`,
      ].join('\r\n'),
      'utf8',
    )
    fs.writeFileSync(
      path.join(snapDirC, 'last-screen.json'),
      JSON.stringify({
        version: 2,
        taskId: '2026-12-23_10-00-00_000001',
        reportRound: '2026-12-23_10-00-00_000001',
        lastAt: Date.parse('2026-12-23T10:00:00.900Z'),
        status: 'all_failed',
        total: 1,
        passed: 0,
        passedIds: [],
        passedKeys: [],
      }),
      'utf8',
    )
    const snapResC = await runSnapshotTestedCount(snapDirC)
    assert.equal(snapResC.testedCount, 0)
    assert.equal(snapResC.archive.taskRoundSource, 'settled')
    assert.equal(
      snapResC.archive.latestTaskRound,
      '2026-12-23_10-00-00_000001',
    )

    console.log(
      '[PASS] Round 11 Batch A final closure matrix (A3-1 cross-profile same-name identity conflict guard + synthesized server verification, A3-2 desktop readArchiveSnapshot missing/oversized/same-second reconciliation, A2-2 reverse-order ipObservedAt) verified.',
    )

    // Round 12 Codex Batch A closure verification:
    // (1) A3-1 ALL 6 cells (auto/manual x combined/favorites/tested) for BOTH retired-protected
    //     and still-favorited active X (192.0.2.1) vs colliding same-name candidate Y (192.0.2.2)
    for (const xRetired of [true, false]) {
      for (const favMode of ['auto', 'manual']) {
        for (const pubMode of ['combined', 'favorites', 'tested']) {
          const cellDir = path.join(
            tmpRoot,
            `r12-cell-${xRetired ? 'ret' : 'fav'}-${favMode}-${pubMode}`,
          )
          fs.mkdirSync(path.join(cellDir, 'favorites'), { recursive: true })
          fs.mkdirSync(path.join(cellDir, 'profiles'), { recursive: true })
          const cellDigest = '11223344'
          const cellLabel = `OVPN TCP | 50.0 Mbps | JP Tokyo | 203.0.113.1 | ${cellDigest}`
          const cellKey = sha256Text(cellLabel)
          const cellNodeX = {
            name: cellLabel,
            type: 'openvpn',
            server: '192.0.2.1',
            port: 1194,
            proto: 'tcp',
          }
          const cellIdX = `OVPN TCP 192.0.2.1:1194 ${cellDigest}`
          const cellIdY = `OVPN TCP 192.0.2.2:1194 ${cellDigest}`
          const yFileName = `192.0.2.2-1194-tcp-client-${cellDigest}00000000.ovpn`
          const yFullPath = path.join(cellDir, 'profiles', yFileName)
          const yOvpnText = fakeOvpn
            .replace('proto tcp', 'proto tcp-client')
            .replace('198.51.100.42', '192.0.2.2')
          fs.writeFileSync(yFullPath, yOvpnText, 'utf8')
          const parsedY = parseOvpnToMihomoNode(yFileName, yOvpnText)
          assert.equal(parsedY.name, cellIdY)

          // Historical stable-labels.json maps candidate Y's identity to the shared label L!
          fs.writeFileSync(
            path.join(cellDir, 'stable-labels.json'),
            JSON.stringify({ [cellIdY]: cellLabel }),
            'utf8',
          )

          let cellProtected = [cellLabel]
          const makeCellPub = () =>
            createProfilePublisher({
              engineDir: cellDir,
              composerLib,
              getCurrentUid: () => 'prof-A',
              readBaseProfileYaml: () => baseYamlProfileA,
              getProtectedActiveNodeNames: async () => cellProtected,
              getExcludedFavoriteKeys: () =>
                readExcludedFavoriteKeysForEngine(cellDir, qualityLib),
              getExcludedIdentities: () =>
                readExcludedIdentitiesForEngine(cellDir, qualityLib),
              reloadCoreConfig: async () => {},
            })
          const cellPub = makeCellPub()
          await cellPub.addFavoriteAtomic({
            refKey: cellKey,
            node: cellNodeX,
            ref: {
              name: cellLabel,
              sourceKind: 'favorite',
              refKey: cellKey,
              identity: cellIdX,
            },
            targetUid: 'prof-A',
          })
          if (xRetired) {
            const retRes = await cellPub.retireFavoriteFromOverlay({
              refKey: cellKey,
              targetUid: 'prof-A',
            })
            assert.equal(retRes.keptForActiveChain, true)
          }

          // Now run real settleScreeningRound where candidate Y passes!
          await settleScreeningRound({
            engineDir: cellDir,
            rows: [
              {
                Profile: cellIdY,
                Status: 'Passed',
                ExitIP: '203.0.113.2',
                FraudScore: 1,
                Residential: true,
                Mbps: 65,
                DelayMs: 75,
                CheckedAt: new Date(tBatch + 5000).toISOString(),
              },
            ],
            byProfileId: new Map([[cellIdY, { node: parsedY, fullPath: yFullPath }]]),
            conditions: {
              ...a21Cond,
              favoriteMode: favMode,
              publishMode: pubMode,
              publishLimit: 12,
            },
            publishBaseline: cellPub.captureBaseline(),
            onPublishExits: async ({ baseline, refs, publishMode, excludedFavoriteKeys }) =>
              cellPub.publishOverlay({
                baseline,
                refs,
                publishMode,
                excludedFavoriteKeys,
              }),
            now: tBatch + 5000,
            qualityLib,
          })

          // Verify reconstructed publisher & synthesized config STILL route L to 192.0.2.1 (X)!
          const rebuilt = makeCellPub()
          const heldRefs = rebuilt.getRefsForProfile('prof-A')
          assert.equal(heldRefs.length, 1)
          assert.equal(heldRefs[0].identity, cellIdX)
          assert.equal(heldRefs[0].sourceKind, 'favorite')
          assert.equal(
            rebuilt.getOverlayExitsForProfile('prof-A')[0]?.server,
            '192.0.2.1',
            `A3-1 (${xRetired ? 'retired' : 'fav'}/${favMode}/${pubMode}): active X must stay 192.0.2.1`,
          )
          const composed = rebuilt.applyOverlayToParsedBase(
            composerLib.parseProfileYaml(baseYamlProfileA),
            'prof-A',
          )
          assert.equal(
            composed.proxies.find((p) => p.name === cellLabel)?.server,
            '192.0.2.1',
          )
          // In auto mode, colliding Y must NOT be marked favorite=true in quality-state.json!
          if (favMode === 'auto') {
            assert.equal(
              readQualityState(cellDir).entries[cellIdY]?.favorite,
              false,
              'Conflicting auto-favorite candidate Y must NOT be marked favorite=true',
            )
          }
          // After leaving retired X, cleanupRetiredUnlocked cleans it cleanly
          if (xRetired) {
            cellProtected = []
            const cleaned = await cellPub.cleanupRetiredUnlocked('prof-A')
            assert.equal(cleaned.cleaned, 1)
          }
        }
      }
    }

    // (2) A3-1 Domain HTTPS favorite regression + IPv4 control + mixed publish (2 exits)
    const httpsDir = path.join(tmpRoot, 'r12-domain-https')
    fs.mkdirSync(path.join(httpsDir, 'favorites'), { recursive: true })
    fs.mkdirSync(path.join(httpsDir, 'profiles'), { recursive: true })
    const httpsName = 'HTTPS | JP Tokyo | 203.0.113.22 | 5678EF01'
    const httpsKey = sha256Text(httpsName)
    const httpsNode = {
      name: httpsName,
      type: 'http',
      server: 'jp-edge.example.test',
      port: 443,
      tls: true,
    }
    const httpsIdUpper = 'HTTPS JP-EDGE.EXAMPLE.TEST:443 5678EF01'
    const ovpnDigestH = '99AABBCC'
    const ovpnNameH = `OVPN TCP | 60.0 Mbps | JP Osaka | 203.0.113.33 | ${ovpnDigestH}`
    const ovpnIdH = `OVPN TCP 198.51.180.1:1194 ${ovpnDigestH}`
    const ovpnFileH = `198.51.180.1-1194-tcp-client-${ovpnDigestH}00000000.ovpn`
    fs.writeFileSync(
      path.join(httpsDir, 'profiles', ovpnFileH),
      fakeOvpn
        .replace('proto tcp', 'proto tcp-client')
        .replace('198.51.100.42', '198.51.180.1'),
      'utf8',
    )
    const makeHttpsPub = () =>
      createProfilePublisher({
        engineDir: httpsDir,
        composerLib,
        getCurrentUid: () => 'prof-https',
        readBaseProfileYaml: () => baseYamlProfileA,
        getProtectedActiveNodeNames: async () => [],
        reloadCoreConfig: async () => {},
      })
    const httpsPub = makeHttpsPub()
    const addHttpsRes = await httpsPub.addFavoriteAtomic({
      refKey: httpsKey,
      node: httpsNode,
      ref: {
        name: httpsName,
        sourceKind: 'favorite',
        refKey: httpsKey,
        identity: httpsIdUpper,
      },
      targetUid: 'prof-https',
    })
    assert.equal(addHttpsRes.ok, true)
    assert.equal(addHttpsRes.synced, true, 'Domain HTTPS favorite must sync cleanly')
    const rebuiltHttps = makeHttpsPub()
    assert.equal(rebuiltHttps.getOverlayExitsForProfile('prof-https').length, 1)
    assert.equal(
      rebuiltHttps.getOverlayExitsForProfile('prof-https')[0]?.server,
      'jp-edge.example.test',
    )
    const mixedHttpsPub = await httpsPub.publishOverlay({
      baseline: httpsPub.captureBaseline(),
      refs: [
        {
          name: httpsName,
          sourceKind: 'favorite',
          refKey: httpsKey,
          identity: httpsIdUpper,
        },
        {
          name: ovpnNameH,
          sourceKind: 'candidate',
          refFile: ovpnFileH,
          identity: ovpnIdH,
        },
      ],
      publishMode: 'combined',
      mergeLatestFavorites: true,
    })
    assert.equal(mixedHttpsPub.ok, true)
    assert.equal(mixedHttpsPub.published, 2, 'Combined publish with domain HTTPS + OpenVPN must publish 2 exits')

    // (3) A3-1 Corrupt favorites/ (missing proto) vs valid retired-favorites/ + mismatched candidate identity
    const corruptDir = path.join(tmpRoot, 'r12-corrupt-read-guard')
    fs.mkdirSync(path.join(corruptDir, 'favorites'), { recursive: true })
    fs.mkdirSync(path.join(corruptDir, 'retired-favorites'), { recursive: true })
    fs.mkdirSync(path.join(corruptDir, 'profiles'), { recursive: true })
    const cDigest = 'DD112233'
    const cName = `OVPN TCP | 50.0 Mbps | JP Tokyo | 203.0.113.88 | ${cDigest}`
    const cKey = sha256Text(cName)
    const cIdX = `OVPN TCP 192.0.2.10:1194 ${cDigest}`
    // Corrupt favorites/ file (missing proto, wrong server 192.0.2.99)
    fs.writeFileSync(
      path.join(corruptDir, 'favorites', `${cKey}.json`),
      JSON.stringify({ name: cName, type: 'openvpn', server: '192.0.2.99', port: 1194 }),
      'utf8',
    )
    // Valid matching retired-favorites/ file (192.0.2.10, proto tcp)
    fs.writeFileSync(
      path.join(corruptDir, 'retired-favorites', `${cKey}.json`),
      JSON.stringify({ name: cName, type: 'openvpn', proto: 'tcp', server: '192.0.2.10', port: 1194 }),
      'utf8',
    )
    const resolvedFromValidRetired = resolveExitRefs(corruptDir, [
      { name: cName, sourceKind: 'favorite', refKey: cKey, identity: cIdX },
    ])
    assert.equal(resolvedFromValidRetired.length, 1)
    assert.equal(
      resolvedFromValidRetired[0].server,
      '192.0.2.10',
      'Matching retired-favorites file must beat unverifiable/corrupt favorites file',
    )
    // Mismatched candidate identity must fail closed!
    const mismatchOvpnFile = `192.0.2.77-1194-tcp-client-${cDigest}00000000.ovpn`
    fs.writeFileSync(
      path.join(corruptDir, 'profiles', mismatchOvpnFile),
      fakeOvpn
        .replace('proto tcp', 'proto tcp-client')
        .replace('198.51.100.42', '192.0.2.77'),
      'utf8',
    )
    assert.equal(
      resolveExitRefs(corruptDir, [
        { name: cName, sourceKind: 'candidate', refFile: mismatchOvpnFile, identity: cIdX },
      ]).length,
      0,
      'Candidate ref whose .ovpn parses to a different server/identity must fail closed',
    )

    console.log(
      '[PASS] Round 12 Batch A final closure matrix (A3-1 all 6 auto/manual x combined/favorites/tested protected-X cells, domain HTTPS favorite + mixed publish, corrupt-fav vs valid-retired & candidate mismatch fail-closed) verified.',
    )

    // Round 13/14 Codex A3-1 legacy upgrade & unified favorite ref closure matrix:
    // Covers ALL 4 real 423f1ac legacy formats (`OVPN TCP | JP Tokyo`, `OVPN TCP | JP Tokyo | AABBCCDD`,
    // plain HTTPS `Tokyo` with 64-hex hash, AND `HTTPS | Tokyo` with uppercase display name `HTTPS | TOKYO`),
    // plus re-favorite in-place ref repair, next-round background `settleScreeningRound` in BOTH
    // `combined` (2 exits) and `favorites` (1 exit) modes, ambiguous multi-source fail-closed,
    // and same-name different-endpoint conflict guard!
    const upgDir = path.join(tmpRoot, 'r13-legacy-upgrade')
    fs.mkdirSync(path.join(upgDir, 'favorites'), { recursive: true })
    fs.mkdirSync(path.join(upgDir, 'profiles'), { recursive: true })
    const noSuffixOvpnLabel = 'OVPN TCP | JP Tokyo'
    const noSuffixOvpnKey = sha256Text(noSuffixOvpnLabel)
    const noSuffixOvpnId = 'OVPN TCP 198.51.190.10:1194 AABBCCDD'
    const noSuffixOvpnNode = {
      name: noSuffixOvpnLabel,
      type: 'openvpn',
      proto: 'tcp',
      server: '198.51.190.10',
      port: 1194,
    }
    const noSuffixOvpnFile = '198.51.190.10-1194-tcp-client-AABBCCDD00000000.ovpn'
    fs.writeFileSync(
      path.join(upgDir, 'profiles', noSuffixOvpnFile),
      fakeOvpn
        .replace('proto tcp', 'proto tcp-client')
        .replace('198.51.100.42', '198.51.190.10'),
      'utf8',
    )
    const plainHttpsLabel = 'HTTPS | Tokyo'
    const plainHttpsKey = sha256Text(plainHttpsLabel)
    const plainHttpsNode = {
      name: plainHttpsLabel,
      type: 'http',
      server: 'tokyo-legacy.example.test',
      port: 443,
      tls: true,
    }
    const bareHttpsLabel = 'Tokyo'
    const bareHttpsKey = sha256Text(bareHttpsLabel)
    const bareHttpsNode = {
      name: bareHttpsLabel,
      type: 'http',
      server: 'tokyo-bare.example.test',
      port: 443,
      tls: true,
    }
    const suffixOvpnLabel = 'OVPN TCP | JP Tokyo | AABBCCDD'
    const suffixOvpnKey = sha256Text(suffixOvpnLabel)
    const suffixOvpnId = 'OVPN TCP 198.51.190.11:1194 AABBCCDD'
    const suffixOvpnNode = {
      name: suffixOvpnLabel,
      type: 'openvpn',
      proto: 'tcp',
      server: '198.51.190.11',
      port: 1194,
    }
    fs.writeFileSync(
      path.join(upgDir, 'stable-labels.json'),
      JSON.stringify({
        [noSuffixOvpnId]: noSuffixOvpnLabel,
        [suffixOvpnId]: suffixOvpnLabel,
      }),
      'utf8',
    )
    // Simulate ALL 4 real 423f1ac legacy disk favorites & manifest formats:
    // - `OVPN TCP | JP Tokyo` -> canonical Profile ID from unique stable-labels
    // - `OVPN TCP | JP Tokyo | AABBCCDD` -> canonical Profile ID
    // - `Tokyo` -> 64-hex SHA-256 label hash
    // - `HTTPS | Tokyo` -> REAL 423f1ac uppercase display name `HTTPS | TOKYO`!
    fs.writeFileSync(
      path.join(upgDir, 'favorites', `${noSuffixOvpnKey}.json`),
      JSON.stringify(noSuffixOvpnNode, null, 2),
      'utf8',
    )
    fs.writeFileSync(
      path.join(upgDir, 'favorites', `${suffixOvpnKey}.json`),
      JSON.stringify(suffixOvpnNode, null, 2),
      'utf8',
    )
    fs.writeFileSync(
      path.join(upgDir, 'favorites', `${bareHttpsKey}.json`),
      JSON.stringify(bareHttpsNode, null, 2),
      'utf8',
    )
    fs.writeFileSync(
      path.join(upgDir, 'favorites', `${plainHttpsKey}.json`),
      JSON.stringify(plainHttpsNode, null, 2),
      'utf8',
    )
    fs.writeFileSync(
      path.join(upgDir, 'published-overlay.json'),
      JSON.stringify(
        {
          version: 1,
          byProfile: {
            'prof-upg': {
              revision: 1,
              baseFingerprint: sha256Text(baseYamlProfileA),
              updatedAt: tBatch,
              refs: [
                {
                  name: noSuffixOvpnLabel,
                  sourceKind: 'favorite',
                  refKey: noSuffixOvpnKey,
                  identity: noSuffixOvpnId,
                },
                {
                  name: suffixOvpnLabel,
                  sourceKind: 'favorite',
                  refKey: suffixOvpnKey,
                  identity: suffixOvpnId,
                },
                {
                  name: bareHttpsLabel,
                  sourceKind: 'favorite',
                  refKey: bareHttpsKey,
                  identity: bareHttpsKey.toUpperCase(), // real 423f1ac 64-hex hash for `Tokyo`
                },
                {
                  name: plainHttpsLabel,
                  sourceKind: 'favorite',
                  refKey: plainHttpsKey,
                  identity: 'HTTPS | TOKYO', // real 423f1ac uppercase display name for `HTTPS | Tokyo`!
                },
              ],
            },
          },
        },
        null,
        2,
      ),
      'utf8',
    )
    const makeUpgPub = () =>
      createProfilePublisher({
        engineDir: upgDir,
        composerLib,
        getCurrentUid: () => 'prof-upg',
        readBaseProfileYaml: () => baseYamlProfileA,
        getProtectedActiveNodeNames: async () => [],
        resolveRefIdentity: (ref, node) =>
          resolveNodeIdentity(
            node || { name: ref?.name || '' },
            { [noSuffixOvpnId]: noSuffixOvpnLabel, [suffixOvpnId]: suffixOvpnLabel },
            qualityLib,
          ).identity,
        reloadCoreConfig: async () => {},
      })
    const upgPub = makeUpgPub()
    // Upgrade verification: ALL 4 real 423f1ac legacy refs must resolve AND synthesize exact original endpoints!
    const upgExits = upgPub.getOverlayExitsForProfile('prof-upg')
    assert.equal(upgExits.length, 4, 'All 4 upgraded 423f1ac legacy favorites must resolve')
    const upgComposed = upgPub.applyOverlayToParsedBase(
      composerLib.parseProfileYaml(baseYamlProfileA),
      'prof-upg',
    )
    assert.equal(
      upgComposed.proxies.find((p) => p.name === noSuffixOvpnLabel)?.server,
      '198.51.190.10',
    )
    assert.equal(
      upgComposed.proxies.find((p) => p.name === suffixOvpnLabel)?.server,
      '198.51.190.11',
    )
    assert.equal(
      upgComposed.proxies.find((p) => p.name === bareHttpsLabel)?.server,
      'tokyo-bare.example.test',
    )
    assert.equal(
      upgComposed.proxies.find((p) => p.name === plainHttpsLabel)?.server,
      'tokyo-legacy.example.test',
    )
    assert.equal(
      upgComposed.proxies.find((p) => p.name === plainHttpsLabel)?.port,
      443,
    )

    // Re-favoriting `HTTPS | Tokyo` on an upgraded 423f1ac manifest repairs the legacy
    // uppercase `identity: "HTTPS | TOKYO"` ref in-place to verified `endpoint`!
    const repairRes = await upgPub.addFavoriteAtomic({
      refKey: plainHttpsKey,
      node: plainHttpsNode,
      ref: { name: plainHttpsLabel, sourceKind: 'favorite', refKey: plainHttpsKey },
      targetUid: 'prof-upg',
    })
    assert.equal(repairRes.ok, true)
    assert.equal(repairRes.synced, true)
    assert.equal(repairRes.repairedRef, true)
    const repairedRef = makeUpgPub()
      .getRefsForProfile('prof-upg')
      .find((r) => r.name === plainHttpsLabel)
    assert.equal(repairedRef?.identity, undefined, 'Repaired plain HTTPS ref must not carry raw uppercase display name identity')
    assert.equal(repairedRef?.endpoint, 'http||tokyo-legacy.example.test:443')

    // Ambiguous multi-source disk files (different endpoints in favorites/ vs retired-favorites/)
    // under a legacy non-Profile-ID ref without endpoint must fail closed!
    const ambigDir = path.join(tmpRoot, 'r14-legacy-ambig')
    fs.mkdirSync(path.join(ambigDir, 'favorites'), { recursive: true })
    fs.mkdirSync(path.join(ambigDir, 'retired-favorites'), { recursive: true })
    fs.writeFileSync(
      path.join(ambigDir, 'favorites', `${plainHttpsKey}.json`),
      JSON.stringify(plainHttpsNode, null, 2),
      'utf8',
    )
    fs.writeFileSync(
      path.join(ambigDir, 'retired-favorites', `${plainHttpsKey}.json`),
      JSON.stringify({ ...plainHttpsNode, server: 'other-tokyo.example.test' }, null, 2),
      'utf8',
    )
    assert.equal(
      resolveExitRefs(ambigDir, [
        {
          name: plainHttpsLabel,
          sourceKind: 'favorite',
          refKey: plainHttpsKey,
          identity: 'HTTPS | TOKYO',
        },
      ]).length,
      0,
      'Legacy display-name ref with two distinct valid endpoints on disk must fail closed',
    )

    // Fresh toggleFavorite + duplicate favorite + leave inactive + next-round settleScreeningRound
    // in BOTH `combined` (2 exits) AND `favorites` (1 exit) modes!
    const freshUpgDir = path.join(tmpRoot, 'r13-fresh-no-suffix')
    fs.mkdirSync(path.join(freshUpgDir, 'favorites'), { recursive: true })
    fs.mkdirSync(path.join(freshUpgDir, 'profiles'), { recursive: true })
    fs.writeFileSync(
      path.join(freshUpgDir, 'profiles', noSuffixOvpnFile),
      fakeOvpn
        .replace('proto tcp', 'proto tcp-client')
        .replace('198.51.100.42', '198.51.190.10'),
      'utf8',
    )
    const nextRoundOvpnId = 'OVPN TCP 198.51.191.20:1194 EE112233'
    const nextRoundOvpnFile = '198.51.191.20-1194-tcp-client-EE11223300000000.ovpn'
    const nextRoundOvpnPath = path.join(freshUpgDir, 'profiles', nextRoundOvpnFile)
    fs.writeFileSync(
      nextRoundOvpnPath,
      fakeOvpn
        .replace('proto tcp', 'proto tcp-client')
        .replace('198.51.100.42', '198.51.191.20'),
      'utf8',
    )
    fs.writeFileSync(
      path.join(freshUpgDir, 'stable-labels.json'),
      JSON.stringify({ [noSuffixOvpnId]: noSuffixOvpnLabel }),
      'utf8',
    )
    const makeFreshUpgPub = () =>
      createProfilePublisher({
        engineDir: freshUpgDir,
        composerLib,
        getCurrentUid: () => 'prof-fresh',
        readBaseProfileYaml: () => baseYamlProfileA,
        getProtectedActiveNodeNames: async () => [], // HTTPS is NOT active/protected!
        resolveRefIdentity: (ref, node) =>
          resolveNodeIdentity(
            node || { name: ref?.name || '' },
            { [noSuffixOvpnId]: noSuffixOvpnLabel },
            qualityLib,
          ).identity,
        reloadCoreConfig: async () => {},
      })
    const freshUpgPub = makeFreshUpgPub()
    let freshActiveConfig = { proxies: [plainHttpsNode] }
    const freshUpgEngine = createLineEngine({
      mihomoBin: 'unused',
      coreHome: freshUpgDir,
      engineDir: freshUpgDir,
      composerLib,
      qualityLib,
      getActiveConfig: () => freshActiveConfig,
      getCurrentUid: () => 'prof-fresh',
      onAddFavoriteAtomic: (p) => freshUpgPub.addFavoriteAtomic(p),
      onRetireFavorite: (p) => freshUpgPub.retireFavoriteFromOverlay(p),
    })
    try {
      const f1 = await freshUpgEngine.toggleFavorite({
        label: noSuffixOvpnLabel,
        favorite: true,
      })
      assert.equal(f1.ok, true)
      assert.equal(f1.synced, true)

      const f2 = await freshUpgEngine.toggleFavorite({
        label: plainHttpsLabel,
        favorite: true,
      })
      assert.equal(f2.ok, true)
      assert.equal(f2.synced, true)

      // Duplicate favorite call on same endpoint must stay synced and keep exact endpoint
      const f2Dup = await freshUpgEngine.toggleFavorite({
        label: plainHttpsLabel,
        favorite: true,
      })
      assert.equal(f2Dup.ok, true)
      assert.equal(f2Dup.synced, true)

      const rebuiltFresh = makeFreshUpgPub()
      assert.equal(rebuiltFresh.getOverlayExitsForProfile('prof-fresh').length, 2)
      assert.equal(
        rebuiltFresh
          .getOverlayExitsForProfile('prof-fresh')
          .find((n) => n.name === noSuffixOvpnLabel)?.server,
        '198.51.190.10',
      )
      assert.equal(
        rebuiltFresh
          .getOverlayExitsForProfile('prof-fresh')
          .find((n) => n.name === plainHttpsLabel)?.server,
        'tokyo-legacy.example.test',
      )

      // Remove no-suffix OVPN favorite so ONLY inactive `HTTPS | Tokyo` favorite remains,
      // then run real `settleScreeningRound` with a brand-new OpenVPN candidate in BOTH
      // `combined` (must publish 2 exits!) and `favorites` (must publish 1 exit, zero abort!).
      await freshUpgEngine.toggleFavorite({
        label: noSuffixOvpnLabel,
        favorite: false,
      })
      const nextRoundRows = [
        {
          Profile: nextRoundOvpnId,
          Status: 'Passed',
          ExitIP: '203.0.119.20',
          FraudScore: 1,
          Residential: true,
          Mbps: 62,
          DelayMs: 80,
          Country: 'JP',
          Region: 'Osaka',
          City: 'Osaka',
          CheckedAt: new Date(tBatch + 60_000).toISOString(),
          IpObservedAt: new Date(tBatch + 60_000).toISOString(),
        },
      ]
      const nextRoundByProfile = new Map([
        [
          nextRoundOvpnId,
          {
            fullPath: nextRoundOvpnPath,
            node: {
              name: nextRoundOvpnId,
              type: 'openvpn',
              proto: 'tcp',
              server: '198.51.191.20',
              port: 1194,
            },
          },
        ],
      ])

      const combinedSettled = await settleScreeningRound({
        engineDir: freshUpgDir,
        rows: nextRoundRows,
        byProfileId: nextRoundByProfile,
        conditions: { ...a21Cond, publishMode: 'combined', publishLimit: 12 },
        publishBaseline: freshUpgPub.captureBaseline(),
        onPublishExits: (payload) => freshUpgPub.publishOverlay(payload),
        now: tBatch + 60_000,
        qualityLib,
      })
      assert.equal(combinedSettled.published, 2, 'Next-round combined publish MUST retain inactive HTTPS | Tokyo + new OVPN (2 exits)')
      const rebuiltAfterCombined = makeFreshUpgPub()
      const composedCombined = rebuiltAfterCombined.applyOverlayToParsedBase(
        composerLib.parseProfileYaml(baseYamlProfileA),
        'prof-fresh',
      )
      assert.equal(rebuiltAfterCombined.getOverlayExitsForProfile('prof-fresh').length, 2)
      assert.equal(
        composedCombined.proxies.find((p) => p.name === plainHttpsLabel)?.server,
        'tokyo-legacy.example.test',
      )
      assert.equal(
        composedCombined.proxies.find((p) => p.name === plainHttpsLabel)?.port,
        443,
      )
      const persistedHttpsRef = rebuiltAfterCombined
        .getRefsForProfile('prof-fresh')
        .find((r) => r.name === plainHttpsLabel)
      assert.equal(persistedHttpsRef?.identity, undefined)
      assert.equal(persistedHttpsRef?.endpoint, 'http||tokyo-legacy.example.test:443')

      const favOnlySettled = await settleScreeningRound({
        engineDir: freshUpgDir,
        rows: nextRoundRows,
        byProfileId: nextRoundByProfile,
        conditions: { ...a21Cond, publishMode: 'favorites', publishLimit: 12 },
        publishBaseline: freshUpgPub.captureBaseline(),
        onPublishExits: (payload) => freshUpgPub.publishOverlay(payload),
        now: tBatch + 120_000,
        qualityLib,
      })
      assert.equal(favOnlySettled.published, 1, 'Next-round favorites-only publish MUST publish inactive HTTPS | Tokyo (1 exit, zero abort)')
      const rebuiltAfterFavOnly = makeFreshUpgPub()
      const composedFavOnly = rebuiltAfterFavOnly.applyOverlayToParsedBase(
        composerLib.parseProfileYaml(baseYamlProfileA),
        'prof-fresh',
      )
      assert.equal(rebuiltAfterFavOnly.getOverlayExitsForProfile('prof-fresh').length, 1)
      assert.equal(
        composedFavOnly.proxies.find((p) => p.name === plainHttpsLabel)?.server,
        'tokyo-legacy.example.test',
      )
      assert.equal(
        composedFavOnly.proxies.find((p) => p.name === plainHttpsLabel)?.port,
        443,
      )

      // Same-name different-endpoint conflict on plain-name HTTPS must still be blocked!
      freshActiveConfig = {
        proxies: [{ ...plainHttpsNode, server: 'hijack.example.test' }],
      }
      let plainConflict = false
      try {
        await freshUpgEngine.toggleFavorite({
          label: plainHttpsLabel,
          favorite: true,
        })
      } catch (err) {
        plainConflict = err?.code === 'FAVORITE_IDENTITY_CONFLICT'
      }
      assert.equal(
        plainConflict,
        true,
        'Different endpoint under same plain HTTPS label must throw FAVORITE_IDENTITY_CONFLICT',
      )
      assert.equal(
        JSON.parse(
          fs.readFileSync(
            path.join(freshUpgDir, 'favorites', `${plainHttpsKey}.json`),
            'utf8',
          ),
        ).server,
        'tokyo-legacy.example.test',
        'Conflict rejection must leave original favorite disk file completely untouched',
      )
    } finally {
      freshUpgEngine.dispose()
    }

    console.log(
      '[PASS] Round 13/14 Batch A closure matrix (A3-1 all 4 real 423f1ac legacy formats, re-favorite repair, next-round combined=2 & favorites=1 publish, ambiguous fail-closed, endpoint conflict guard) verified.',
    )

    // =========================================================================
    // Batch B (B1 · P1-04 & B3 · P1-05) Real Mihomo + Real Filesystem Security
    // =========================================================================
    // B1 · P1-04: Verify BOTH Alpha/Beta (non-cyclic append) AND Beta->Alpha
    // (DAG catch-all wrapper) inside REAL Mihomo v1.19.32 via `create_profile`
    // + `patch_profiles_config` + live `/proxies` default selection check!
    const b1Exit = {
      name: 'HTTPS | JP Osaka | 203.0.113.21 | B1000001',
      type: 'http',
      server: 'jp-b1.example.test',
      port: 443,
      tls: true,
    }
    const b1BaseAlphaBeta = composerLib.parseProfileYaml(
      [
        'mode: rule',
        'proxies:',
        '  - { name: JP-01, type: http, server: 198.51.100.1, port: 8080 }',
        '  - { name: HK-01, type: http, server: 198.51.100.2, port: 8080 }',
        'proxy-groups:',
        '  - name: Alpha',
        '    type: select',
        '    proxies: [JP-01, DIRECT]',
        '  - name: Beta',
        '    type: select',
        '    proxies: [DIRECT, HK-01]',
        'rules:',
        '  - MATCH,Alpha',
      ].join('\n'),
    )
    const b1Composed = composerLib.composeChainProfile(
      b1BaseAlphaBeta,
      [b1Exit],
      { preferredGroup: 'Beta', preferredGroupMode: 'existing' },
    )
    assert.deepEqual(b1Composed.profile.rules, ['MATCH,Alpha'])
    assert.equal(
      composerLib.hasProxyGroupCycle(b1Composed.profile['proxy-groups'] || []),
      false,
    )
    await ipc('create_profile', {
      item: { type: 'local', name: 'B1-AlphaBeta' },
      fileData: b1Composed.yaml,
    })
    const profsAfterB1 = await ipc('get_profiles')
    const b1Prof = profsAfterB1.items.find((i) => i.name === 'B1-AlphaBeta')
    assert.ok(b1Prof?.uid)
    await ipc('patch_profiles_config', { profiles: { current: b1Prof.uid } })
    const b1LiveView = await ipc('get_proxy_view')
    const liveAlpha = b1LiveView.groups.find((g) => g.name === 'Alpha')
    const liveBeta = b1LiveView.groups.find((g) => g.name === 'Beta')
    assert.equal(
      liveAlpha?.now,
      'JP-01',
      'B1 live Mihomo: Alpha default selection MUST stay JP-01 (not DIRECT!)',
    )
    assert.ok(
      liveAlpha?.members?.some((m) => m.name === 'Beta'),
      'B1 live Mihomo: Beta MUST be reachable from Alpha',
    )
    assert.equal(
      liveBeta?.now,
      'DIRECT',
      'B1 live Mihomo: Beta original first member DIRECT MUST remain preserved',
    )
    assert.ok(
      liveBeta?.members?.some((m) => m.name === b1Exit.name),
      'B1 live Mihomo: composed exit MUST be selectable in Beta',
    )
    console.log(
      '[PASS] B1 · P1-04 live Mihomo Alpha/Beta reachability & default selection (Alpha.now=JP-01, Beta reachable, Beta.now=DIRECT) verified.',
    )

    // B1 reverse cycle-avoidance (Beta=[DIRECT, Alpha], MATCH,Alpha) in live Mihomo
    const b1BaseReverse = composerLib.parseProfileYaml(
      [
        'mode: rule',
        'proxies:',
        '  - { name: JP-01, type: http, server: 198.51.100.1, port: 8080 }',
        'proxy-groups:',
        '  - name: Alpha',
        '    type: select',
        '    proxies: [JP-01, DIRECT]',
        '  - name: Beta',
        '    type: select',
        '    proxies: [DIRECT, Alpha]',
        'rules:',
        '  - MATCH,Alpha',
      ].join('\n'),
    )
    const b1RevComposed = composerLib.composeChainProfile(
      b1BaseReverse,
      [b1Exit],
      { preferredGroup: 'Beta', preferredGroupMode: 'existing' },
    )
    assert.equal(b1RevComposed.catchAllGroup, '默认分流')
    assert.equal(
      composerLib.hasProxyGroupCycle(
        b1RevComposed.profile['proxy-groups'] || [],
      ),
      false,
    )
    await ipc('create_profile', {
      item: { type: 'local', name: 'B1-ReverseWrapper' },
      fileData: b1RevComposed.yaml,
    })
    const profsAfterB1Rev = await ipc('get_profiles')
    const b1RevProf = profsAfterB1Rev.items.find(
      (i) => i.name === 'B1-ReverseWrapper',
    )
    assert.ok(b1RevProf?.uid)
    await ipc('patch_profiles_config', { profiles: { current: b1RevProf.uid } })
    const b1RevView = await ipc('get_proxy_view')
    const liveWrapper = b1RevView.groups.find((g) => g.name === '默认分流')
    assert.equal(
      liveWrapper?.now,
      'Alpha',
      'B1 reverse wrapper live Mihomo: default catch-all MUST stay Alpha',
    )
    assert.ok(
      liveWrapper?.members?.some((m) => m.name === 'Beta'),
      'B1 reverse wrapper live Mihomo: Beta MUST be reachable via catch-all wrapper',
    )
    // Restore original active profile `p1`
    await ipc('patch_profiles_config', { profiles: { current: 'p1' } })
    console.log(
      '[PASS] B1 · P1-04 live Mihomo cycle-free DAG catch-all wrapper (Beta->Alpha) verified.',
    )

    // B3 · P1-05 (Part 1): Trusted File Provider security boundary fixtures
    const provTmpBase = path.join(tmpRoot, 'b3-prov-sandbox')
    const provTrustedRoot = path.join(provTmpBase, 'trusted')
    const provSiblingEvil = path.join(provTmpBase, 'trusted-evil')
    fs.mkdirSync(path.join(provTrustedRoot, 'providers', 'sub'), {
      recursive: true,
    })
    fs.mkdirSync(provSiblingEvil, { recursive: true })
    const validProviderYaml = [
      'proxies:',
      '  - name: Prov-HK-TLS',
      '    type: http',
      '    server: hk-prov.example.test',
      '    port: 443',
      '    tls: true',
    ].join('\n')
    fs.writeFileSync(
      path.join(provTrustedRoot, 'providers', 'sub', 'airport.yaml'),
      validProviderYaml,
      'utf8',
    )
    fs.writeFileSync(
      path.join(provSiblingEvil, 'secret.yaml'),
      validProviderYaml,
      'utf8',
    )
    fs.writeFileSync(
      path.join(provTrustedRoot, 'providers', 'not-yaml.txt'),
      'API_TOKEN=synthetic-secret-value\n',
      'utf8',
    )
    fs.writeFileSync(
      path.join(provTrustedRoot, 'providers', 'oversized.yaml'),
      'proxies:\n' + '  - { name: X, type: ss, server: 1.1.1.1, port: 443 }\n'.repeat(50),
      'utf8',
    )
    // Create a real NTFS directory junction inside trustedRoot pointing to sibling evil dir!
    const junctionPath = path.join(provTrustedRoot, 'providers', 'evil-link')
    fs.symlinkSync(provSiblingEvil, junctionPath, 'junction')

    const makeProvProfile = (provPath) => ({
      'proxy-providers': {
        corp: { type: 'file', path: provPath },
      },
    })

    // 1. Valid subdirectory loads cleanly AND composes with real Mihomo -t acceptance
    const loadedOk = loadTrustedFileProviders({
      parsedProfile: makeProvProfile('./providers/sub/airport.yaml'),
      trustedRootDir: provTrustedRoot,
      composerLib,
    })
    assert.equal(loadedOk.providerNodes.corp.length, 1)
    assert.equal(loadedOk.providerNodes.corp[0].name, 'Prov-HK-TLS')

    const assertProvReject = (provPath, expectedCode, extraOpts = {}) => {
      let caught = null
      try {
        loadTrustedFileProviders({
          parsedProfile: makeProvProfile(provPath),
          trustedRootDir: provTrustedRoot,
          composerLib,
          ...extraOpts,
        })
      } catch (err) {
        caught = err
      }
      assert.ok(caught, `Expected provider path "${provPath}" to be rejected`)
      assert.equal(
        caught.code,
        expectedCode,
        `Expected code ${expectedCode} for "${provPath}", got ${caught.code}: ${caught.message}`,
      )
      assert.equal(
        caught.message.includes(provTrustedRoot),
        false,
        'Error message must not leak absolute host path',
      )
    }

    // 2. Sibling prefix directory escape (`../trusted-evil/secret.yaml`) -> PROVIDER_PATH_ESCAPE
    assertProvReject('../trusted-evil/secret.yaml', 'PROVIDER_PATH_ESCAPE')
    // 3. Absolute path, drive-relative path, UNC network share -> PROVIDER_PATH_INVALID
    assertProvReject('C:\\Windows\\win.ini', 'PROVIDER_PATH_INVALID')
    assertProvReject('C:providers/sub/airport.yaml', 'PROVIDER_PATH_INVALID')
    assertProvReject('\\\\server\\share\\airport.yaml', 'PROVIDER_PATH_INVALID')
    assertProvReject('/etc/passwd', 'PROVIDER_PATH_INVALID')
    // 4. Out-of-bounds Windows NTFS junction (`providers/evil-link/secret.yaml`) -> PROVIDER_PATH_ESCAPE
    assertProvReject('providers/evil-link/secret.yaml', 'PROVIDER_PATH_ESCAPE')
    // 5. Missing file -> PROVIDER_FILE_MISSING
    assertProvReject('providers/sub/missing.yaml', 'PROVIDER_FILE_MISSING')
    // 6. Directory target -> PROVIDER_FILE_NOT_REGULAR
    assertProvReject('providers/sub', 'PROVIDER_FILE_NOT_REGULAR')
    // 7. Oversized file -> PROVIDER_FILE_TOO_LARGE
    assertProvReject('providers/oversized.yaml', 'PROVIDER_FILE_TOO_LARGE', {
      maxBytes: 128,
    })
    // 8. Arbitrary non-provider text file -> PROVIDER_YAML_INVALID (no raw leak)
    assertProvReject('providers/not-yaml.txt', 'PROVIDER_YAML_INVALID')

    // 9. Permission-denied file on Windows via icacls (always restored in finally!)
    if (process.platform === 'win32') {
      const deniedFile = path.join(provTrustedRoot, 'providers', 'denied.yaml')
      fs.writeFileSync(deniedFile, validProviderYaml, 'utf8')
      const currentUser = process.env.USERNAME || os.userInfo().username
      try {
        execFileSync(
          'icacls',
          [deniedFile, '/inheritance:r', '/deny', `${currentUser}:(R)`],
          { windowsHide: true, stdio: 'pipe' },
        )
        assertProvReject('providers/denied.yaml', 'PROVIDER_FILE_FORBIDDEN')
      } finally {
        try {
          execFileSync(
            'icacls',
            [deniedFile, '/remove:d', currentUser, '/grant', `${currentUser}:(F)`],
            { windowsHide: true, stdio: 'pipe' },
          )
        } catch {}
      }
    }
    console.log(
      '[PASS] B3 · P1-05 trusted File Provider boundary fixtures (valid subdir, sibling prefix, drive/UNC/absolute, NTFS junction escape, missing, dir, oversized, invalid YAML, permission denied) verified.',
    )

    // B3 · P1-05 (Part 2): Authenticated `/__engine/profile-providers` endpoint on live desktop client
    const coreHomeProvDir = path.join(fakeState, 'core-home', 'providers')
    fs.mkdirSync(coreHomeProvDir, { recursive: true })
    fs.writeFileSync(
      path.join(coreHomeProvDir, 'live-sub.yaml'),
      validProviderYaml,
      'utf8',
    )
    const liveFileProvProfileYaml = [
      'mode: rule',
      'proxy-providers:',
      '  livecorp:',
      '    type: file',
      '    path: providers/live-sub.yaml',
      'proxy-groups:',
      '  - name: Proxies',
      '    type: select',
      '    use: [livecorp]',
      'rules:',
      '  - MATCH,Proxies',
    ].join('\n')
    await ipc('create_profile', {
      item: { type: 'local', name: 'B3-FileProvider-Live' },
      fileData: liveFileProvProfileYaml,
    })
    const profsForB3 = await ipc('get_profiles')
    const b3ProvProf = profsForB3.items.find(
      (i) => i.name === 'B3-FileProvider-Live',
    )
    assert.ok(b3ProvProf?.uid)
    const provEndpointRes = await fetch(
      `${app.url}/__engine/profile-providers?uid=${encodeURIComponent(b3ProvProf.uid)}`,
      { headers: authedHeaders() },
    )
    assert.equal(provEndpointRes.status, 200)
    const provEndpointJson = await provEndpointRes.json()
    assert.equal(provEndpointJson.providerNodes.livecorp.length, 1)
    assert.equal(provEndpointJson.providerNodes.livecorp[0].name, 'Prov-HK-TLS')
    // Unauthenticated call to /__engine/profile-providers must be rejected
    assert.equal(
      (
        await fetch(
          `${app.url}/__engine/profile-providers?uid=${encodeURIComponent(b3ProvProf.uid)}`,
        )
      ).status,
      401,
    )
    // Also verify live File-Provider profile with overlay exit applies cleanly via profilePublisher
    const b3OverlayDir = path.join(tmpRoot, 'b3-file-prov-overlay')
    fs.mkdirSync(path.join(b3OverlayDir, 'favorites'), { recursive: true })
    const b3FavExit = {
      name: 'Tokyo',
      type: 'http',
      server: 'jp-overlay.example.test',
      port: 443,
      tls: true,
    }
    const b3FavKey = sha256Text('Tokyo')
    fs.writeFileSync(
      path.join(b3OverlayDir, 'favorites', `${b3FavKey}.json`),
      JSON.stringify(b3FavExit, null, 2),
      'utf8',
    )
    const b3Pub = createProfilePublisher({
      engineDir: b3OverlayDir,
      composerLib,
      getCurrentUid: () => 'fp-1',
      readBaseProfileYaml: () => liveFileProvProfileYaml,
      getProtectedActiveNodeNames: async () => [],
      reloadCoreConfig: async () => {},
    })
    const addB3Res = await b3Pub.addFavoriteAtomic({
      refKey: b3FavKey,
      node: b3FavExit,
      ref: { name: 'Tokyo', sourceKind: 'favorite', refKey: b3FavKey },
      targetUid: 'fp-1',
    })
    assert.equal(addB3Res.ok, true)
    assert.equal(addB3Res.synced, true)
    const fpComposed = b3Pub.applyOverlayToParsedBase(
      composerLib.parseProfileYaml(liveFileProvProfileYaml),
      'fp-1',
      { providerNodes: provEndpointJson.providerNodes },
    )
    assert.ok(
      fpComposed.proxies.some((p) => p.name === 'A | livecorp | Prov-HK-TLS'),
      'File-provider-only base + overlay exit must expand provider front A node',
    )
    assert.ok(
      fpComposed.proxies.some((p) => p.name === 'Tokyo'),
      'File-provider-only base + overlay exit must retain plain-name HTTPS exit',
    )
    console.log(
      '[PASS] B3 · P1-05 authenticated /__engine/profile-providers host endpoint verified.',
    )

    // B3 · P1-05 (Part 3): End-to-end TLS Front vs Exit separation in line-engine + runtime sanitize + restart
    const b3RoleDir = path.join(tmpRoot, 'b3-tls-roles')
    fs.mkdirSync(path.join(b3RoleDir, 'favorites'), { recursive: true })
    const b3SubTlsFront = {
      name: 'HK-Sub-TLS',
      type: 'http',
      server: 'hk-sub.example.test',
      port: 443,
      tls: true,
    }
    const b3PlainHttpsExit = {
      name: 'Tokyo',
      type: 'http',
      server: 'jp-exit.example.test',
      port: 443,
      tls: true,
    }
    const b3ExitKey = sha256Text(b3PlainHttpsExit.name)
    fs.writeFileSync(
      path.join(b3RoleDir, 'favorites', `${b3ExitKey}.json`),
      JSON.stringify(b3PlainHttpsExit, null, 2),
      'utf8',
    )
    const b3Engine = createLineEngine({
      mihomoBin: 'unused',
      coreHome: b3RoleDir,
      engineDir: b3RoleDir,
      composerLib,
      qualityLib,
      getActiveConfig: () => ({ proxies: [b3SubTlsFront, b3PlainHttpsExit] }),
      getCurrentUid: () => 'prof-b3',
      getAttachedExitNames: () => ['Tokyo'],
    })
    try {
      const fronts = b3Engine.getFrontCandidates()
      const exits = b3Engine.getExitNodesForPatrol()
      assert.deepEqual(
        fronts.map((n) => n.name),
        ['HK-Sub-TLS'],
        'B3: plain-name subscription TLS proxy MUST be front A only; plain-name favorited HTTPS exit MUST NOT be front A',
      )
      assert.deepEqual(
        exits.map((n) => n.name),
        ['Tokyo'],
        'B3: plain-name favorited HTTPS exit MUST be exit B only; plain-name subscription TLS proxy MUST NOT be exit B',
      )
      const sanitizedRuntime = sanitizeRuntimeConfigForClient(
        { proxies: [b3SubTlsFront, b3PlainHttpsExit], 'proxy-groups': [], rules: [] },
        { attachedExitNames: ['Tokyo'] },
      )
      assert.deepEqual(sanitizedRuntime.attachedExitNames, ['Tokyo'])
      assert.equal(
        composerLib.classifyProxyRole(b3SubTlsFront, {
          attachedExitNames: new Set(sanitizedRuntime.attachedExitNames),
        }),
        'front',
      )
      assert.equal(
        composerLib.classifyProxyRole(b3PlainHttpsExit, {
          attachedExitNames: new Set(sanitizedRuntime.attachedExitNames),
        }),
        'exit',
      )
    } finally {
      b3Engine.dispose()
    }
    console.log(
      '[PASS] B3 · P1-05 end-to-end TLS front vs exit role separation (line-engine + runtime sanitize + role classifier) verified.',
    )

    // B3 · P1-05 (Round 16 Part 4): Saved un-favorited plain-name HTTPS exit + base `HTTPS Tokyo` front
    // via real `/__engine/save-composed-profile`, live switch, get_runtime_config, line-engine, AND restart!
    const b3SaveBase = composerLib.parseProfileYaml(
      [
        'mode: rule',
        'proxies:',
        '  - { name: JP-01, type: http, server: 198.51.100.1, port: 443, tls: true }',
        '  - { name: HTTPS Tokyo, type: http, server: 198.51.100.2, port: 443, tls: true }',
        'proxy-groups:',
        '  - name: Proxies',
        '    type: select',
        '    proxies: [JP-01, HTTPS Tokyo]',
        'rules:',
        '  - MATCH,Proxies',
      ].join('\n'),
    )
    const b3SavedPlainExit = {
      name: 'Tokyo',
      type: 'http',
      server: 'tokyo-saved.example.test',
      port: 443,
      tls: true,
    }
    const b3SavedComposed = composerLib.composeChainProfile(b3SaveBase, [
      b3SavedPlainExit,
    ])
    const saveComposedRes = await fetch(
      `${app.url}/__engine/save-composed-profile`,
      {
        method: 'POST',
        headers: authedHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          item: { type: 'local', name: 'B3-Saved-Plain-HTTPS', desc: 'r16' },
          fileData: b3SavedComposed.yaml,
          composedMeta: b3SavedComposed.meta,
        }),
      },
    )
    assert.equal(saveComposedRes.status, 200)
    const saveComposedJson = await saveComposedRes.json()
    assert.equal(saveComposedJson.ok, true)
    assert.ok(saveComposedJson.uid)

    // Switch live Mihomo to this saved profile (empty favorites, empty overlay, empty chains!)
    await ipc('patch_profiles_config', {
      profiles: { current: saveComposedJson.uid },
    })
    const b3SavedRuntimeCfg = await ipc('get_runtime_config')
    assert.deepEqual(
      b3SavedRuntimeCfg.attachedExitNames,
      ['Tokyo'],
      'Saved un-favorited plain-name HTTPS exit MUST persist in attachedExitNames',
    )
    assert.ok(
      b3SavedRuntimeCfg.confirmedFrontNames.includes('HTTPS Tokyo'),
      'Base subscription TLS front named `HTTPS Tokyo` MUST persist in confirmedFrontNames',
    )
    assert.ok(b3SavedRuntimeCfg.confirmedFrontNames.includes('JP-01'))
    assert.equal(b3SavedRuntimeCfg.composedTargetGroup, 'Proxies')

    // Verify exact role sets survive re-reading persisted profiles.json (simulating full restart)
    const persistedReg = JSON.parse(
      fs.readFileSync(path.join(fakeState, 'profiles.json'), 'utf8'),
    )
    const persistedSavedItem = persistedReg.items.find(
      (i) => i.uid === saveComposedJson.uid,
    )
    assert.ok(persistedSavedItem?.composedMeta)
    const rebuiltRoleSets = resolveVerifiedRoleSets({
      cfg: b3SavedRuntimeCfg,
      profileItem: persistedSavedItem,
      overlayExits: [],
      favoriteNodes: [],
      composerLib,
    })
    assert.deepEqual(rebuiltRoleSets.attachedExitNames, ['Tokyo'])
    assert.ok(rebuiltRoleSets.confirmedFrontNames.includes('HTTPS Tokyo'))

    // Verify lineEngine using the SAME verified role sets puts JP-01 & HTTPS Tokyo in Front A and Tokyo in Exit B
    const b3SavedEngineDir = path.join(tmpRoot, 'b3-saved-engine')
    const b3SavedEngine = createLineEngine({
      mihomoBin: 'unused',
      coreHome: b3SavedEngineDir,
      engineDir: b3SavedEngineDir,
      composerLib,
      qualityLib,
      getActiveConfig: () => b3SavedRuntimeCfg,
      getCurrentUid: () => saveComposedJson.uid,
      getRoleContext: () => rebuiltRoleSets,
    })
    try {
      assert.deepEqual(
        b3SavedEngine.getFrontCandidates().map((n) => n.name).sort(),
        ['HTTPS Tokyo', 'JP-01'],
        'Engine front candidates MUST include JP-01 & base HTTPS Tokyo, never saved Tokyo exit',
      )
      assert.deepEqual(
        b3SavedEngine.getExitNodesForPatrol().map((n) => n.name),
        ['Tokyo'],
        'Engine patrol exits MUST include saved Tokyo exit, never base HTTPS Tokyo front',
      )
    } finally {
      b3SavedEngine.dispose()
    }

    // Cross-profile same-name different-endpoint isolation:
    // Global favorite `Tokyo @ tokyo-saved.example.test:443` MUST NOT pollute another
    // profile's subscription TLS front `Tokyo @ other-sub.example.test:443`!
    const otherProfileCfg = {
      proxies: [
        {
          name: 'Tokyo',
          type: 'http',
          server: 'other-sub.example.test',
          port: 443,
          tls: true,
        },
      ],
    }
    const crossProfRoles = resolveVerifiedRoleSets({
      cfg: otherProfileCfg,
      profileItem: { uid: 'other-sub' },
      overlayExits: [],
      favoriteNodes: [b3SavedPlainExit],
      composerLib,
    })
    assert.deepEqual(
      crossProfRoles.attachedExitNames,
      [],
      'Global favorite Tokyo must NOT pollute another profile with same-name different-server TLS proxy',
    )
    assert.equal(
      composerLib.classifyProxyRole(otherProfileCfg.proxies[0], {
        attachedExitNames: new Set(crossProfRoles.attachedExitNames),
        confirmedFrontNames: new Set(crossProfRoles.confirmedFrontNames),
      }),
      'front',
    )
    console.log(
      '[PASS] B3 · P1-05 (Round 16) saved un-favorited plain HTTPS exit, base HTTPS Tokyo front, restart persistence, and cross-profile endpoint isolation verified.',
    )

    // B3 · P1-05 (Round 16 Part 5): Alpha/Beta composed targetGroup metadata in live Mihomo
    const saveAlphaBetaRes = await fetch(
      `${app.url}/__engine/save-composed-profile`,
      {
        method: 'POST',
        headers: authedHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          item: { type: 'local', name: 'B3-AlphaBeta-Meta', desc: 'r16' },
          fileData: b1Composed.yaml,
          composedMeta: b1Composed.meta,
        }),
      },
    )
    assert.equal(saveAlphaBetaRes.status, 200)
    const saveAlphaBetaJson = await saveAlphaBetaRes.json()
    await ipc('patch_profiles_config', {
      profiles: { current: saveAlphaBetaJson.uid },
    })
    const abRuntimeCfg = await ipc('get_runtime_config')
    const abLiveView = await ipc('get_proxy_view')
    assert.equal(abRuntimeCfg.composedTargetGroup, 'Beta')
    assert.equal(abRuntimeCfg.composedCatchAllGroup, 'Alpha')
    assert.equal(
      abLiveView.groups.find((g) => g.name === 'Alpha')?.now,
      'JP-01',
      'Alpha/Beta live default traffic MUST remain Alpha -> JP-01 while composedTargetGroup exposes Beta',
    )
    console.log(
      '[PASS] B3 · P1-05 (Round 16) Alpha/Beta composedTargetGroup=Beta with live default Alpha->JP-01 preserved verified.',
    )

    // B3 · P1-05 (Round 16 Part 6): Provider-only first use WITHOUT overlay + idempotent re-publish + materialized standalone YAML
    await ipc('patch_profiles_config', {
      profiles: { current: b3ProvProf.uid },
    })
    const fpFirstUseCfg = await ipc('get_runtime_config')
    const fpFirstUseView = await ipc('get_proxy_view')
    assert.ok(
      fpFirstUseCfg.proxies.some((p) => p.name === 'A | livecorp | Prov-HK-TLS'),
      'File-provider-only profile MUST expose concrete Front A node on first use even with ZERO overlay exits',
    )
    assert.ok(
      fpFirstUseView.groups
        .find((g) => g.name === 'Proxies')
        ?.members?.some((m) => m.name === 'A | livecorp | Prov-HK-TLS'),
      'File-provider-only profile selector group MUST expose concrete Front A alias in live Mihomo on first use',
    )

    // Save composed File-Provider profile then re-publish with a second OpenVPN exit (idempotent alias reuse!)
    const fpComposed1 = composerLib.composeChainProfile(
      composerLib.parseProfileYaml(liveFileProvProfileYaml),
      [b3SavedPlainExit],
      { providerNodes: provEndpointJson.providerNodes },
    )
    const secondOvpnB3 = {
      name: 'OVPN TCP | JP Osaka | 203.0.113.88 | B3R16001',
      type: 'openvpn',
      proto: 'tcp',
      server: '198.51.100.88',
      port: 1194,
    }
    const fpComposed2 = composerLib.composeChainProfile(
      composerLib.parseProfileYaml(fpComposed1.yaml),
      [secondOvpnB3],
      { providerNodes: provEndpointJson.providerNodes },
    )
    assert.equal(
      fpComposed2.profile.proxies.filter(
        (p) => p.name === 'A | livecorp | Prov-HK-TLS',
      ).length,
      1,
      'Idempotent re-compose MUST keep exactly 1 provider alias (no duplicate, no existing-alias error)',
    )
    assert.ok(
      fpComposed2.profile.proxies.some((p) => p.name === secondOvpnB3.name),
    )

    // Materialized standalone File Provider passes real Mihomo -t even inside an empty core-home with NO disk provider file!
    const matStandalone = composerLib.composeChainProfile(
      composerLib.parseProfileYaml(liveFileProvProfileYaml),
      [b3SavedPlainExit],
      {
        providerNodes: provEndpointJson.providerNodes,
        materializeProviders: new Set(['livecorp']),
      },
    )
    assert.deepEqual(matStandalone.externalFileDependencies, [])
    const saveMatRes = await fetch(
      `${app.url}/__engine/save-composed-profile`,
      {
        method: 'POST',
        headers: authedHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          item: { type: 'local', name: 'B3-Materialized-Inline', desc: 'r16' },
          fileData: matStandalone.yaml,
          composedMeta: matStandalone.meta,
        }),
      },
    )
    assert.equal(saveMatRes.status, 200)
    // Restore original active profile `p1`
    await ipc('patch_profiles_config', { profiles: { current: 'p1' } })
    console.log(
      '[PASS] B3 · P1-05 (Round 16) provider-only first use without overlay, idempotent re-publish, and materialized self-contained inline provider verified in live Mihomo.',
    )

    // B3 · P1-05 (Round 17 Part 7): Two-pass save via /__engine/profile-providers (inherited composedMeta)
    // Pass 1: save `JP-01` + plain-name HTTPS `Tokyo` -> read back via real endpoints -> Pass 2: append `V-01`
    const r17ProvRes = await fetch(
      `${app.url}/__engine/profile-providers?uid=${encodeURIComponent(saveComposedJson.uid)}`,
      { headers: authedHeaders() },
    )
    assert.equal(r17ProvRes.status, 200)
    const r17ProvJson = await r17ProvRes.json()
    assert.ok(r17ProvJson.composedMeta)
    const r17Pass1Yaml = await ipc('read_profile_file', {
      index: saveComposedJson.uid,
    })
    const parsedR17Ovpn = parseOvpnToMihomoNode(
      '198.51.100.77-1194-tcp-client-a170000100000000.ovpn',
      fakeOvpn
        .replace('proto tcp', 'proto tcp-client')
        .replace('198.51.100.42', '198.51.100.77'),
    )
    assert.ok(parsedR17Ovpn && parsedR17Ovpn.type === 'openvpn')
    const r17OvpnExit = {
      ...parsedR17Ovpn,
      name: 'OVPN TCP | JP Tokyo | 203.0.113.77 | A1700001',
    }
    // Verify two-pass inheritance with OpenVPN exit at composer + role-set layer
    const r17Pass2Ovpn = composerLib.composeChainProfile(
      composerLib.parseProfileYaml(r17Pass1Yaml),
      [r17OvpnExit],
      { inheritedMeta: r17ProvJson.composedMeta },
    )
    assert.deepEqual(
      r17Pass2Ovpn.meta.exits.map((e) => e.name),
      ['Tokyo', r17OvpnExit.name],
    )
    assert.deepEqual(
      r17Pass2Ovpn.meta.baseFronts.map((f) => f.name),
      ['JP-01', 'HTTPS Tokyo'],
    )

    // Verify full real Mihomo live save + switch + get_runtime_config two-pass with second exit `V-01`
    const r17LiveExit2 = {
      name: 'V-01',
      type: 'http',
      server: 'v01-r17.example.test',
      port: 443,
      tls: true,
    }
    const r17Pass2Composed = composerLib.composeChainProfile(
      composerLib.parseProfileYaml(r17Pass1Yaml),
      [r17LiveExit2],
      { inheritedMeta: r17ProvJson.composedMeta },
    )
    const r17Save2Res = await fetch(
      `${app.url}/__engine/save-composed-profile`,
      {
        method: 'POST',
        headers: authedHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          item: { type: 'local', name: 'B3-R17-TwoPass', desc: 'r17' },
          fileData: r17Pass2Composed.yaml,
          composedMeta: r17Pass2Composed.meta,
        }),
      },
    )
    assert.equal(r17Save2Res.status, 200)
    const r17Save2Json = await r17Save2Res.json()
    await ipc('patch_profiles_config', {
      profiles: { current: r17Save2Json.uid },
    })
    const r17RuntimeCfg = await ipc('get_runtime_config')
    assert.deepEqual(
      [...r17RuntimeCfg.attachedExitNames].sort(),
      ['Tokyo', 'V-01'],
      'Two-pass saved profile MUST preserve Tokyo in Exit B alongside newly appended V-01',
    )
    assert.deepEqual(
      [...r17RuntimeCfg.confirmedFrontNames].sort(),
      ['HTTPS Tokyo', 'JP-01'],
      'Two-pass saved profile MUST keep JP-01 & base HTTPS Tokyo in Front A, never Tokyo',
    )
    console.log(
      '[PASS] B3 · P1-05 (Round 17) two-pass composed profile save inherits unchanged plain-name HTTPS exit Tokyo alongside new exit V-01 (OpenVPN + live Mihomo HTTPS) verified.',
    )

    // B3 · P1-05 (Round 17 Part 8): Live Mihomo Alpha/Beta & ReverseWrapper chain selection vs active MATCH path
    const homeChainMod = await import(
      pathToFileURL(
        path.resolve(__dirname, '..', 'src', 'services', 'home-chain.ts'),
      ).href
    ).catch(() => null)
    // Helper mirroring `traceEffectiveMatchPath` directly on live Mihomo view + runtime rules
    const traceLiveMatch = (view, rules, targetGroup) => {
      const mRule = (rules || []).find((r) => /^MATCH\s*,/i.test(r))
      const mPolicy = mRule ? (mRule.split(',')[1] || '').trim() : ''
      const byName = new Map((view.groups || []).map((g) => [g.name, g]))
      const trail = []
      const seen = new Set()
      let cur = mPolicy
      let reachesTarget = false
      while (cur && !seen.has(cur)) {
        seen.add(cur)
        trail.push(cur)
        if (cur === targetGroup) {
          reachesTarget = true
          break
        }
        cur = byName.get(cur)?.now
      }
      return { matchPolicy: mPolicy, trail, reachesTarget }
    }

    // 1. Alpha/Beta live Mihomo: connect HK-01 -> b1Exit inside Beta -> Alpha MUST stay JP-01 until explicitly switched!
    await ipc('patch_profiles_config', {
      profiles: { current: saveAlphaBetaJson.uid },
    })
    await ipc('set_proxy_chain', {
      profileUid: saveAlphaBetaJson.uid,
      groupNames: ['Beta'],
      action: { connect: ['HK-01', b1Exit.name] },
    })
    const abAfterChainView = await ipc('get_proxy_view')
    const abAfterChainCfg = await ipc('get_runtime_config')
    const abTraceBefore = traceLiveMatch(
      abAfterChainView,
      abAfterChainCfg.rules,
      'Beta',
    )
    assert.equal(abTraceBefore.reachesTarget, false)
    assert.deepEqual(abTraceBefore.trail, ['Alpha', 'JP-01'])
    assert.equal(
      abAfterChainView.groups.find((g) => g.name === 'Alpha')?.now,
      'JP-01',
    )
    assert.ok(
      String(
        abAfterChainView.groups.find((g) => g.name === 'Beta')?.now || '',
      ).includes('HK-01'),
    )
    // Explicit user parent switch Alpha -> Beta: now real Mihomo MATCH path reaches Beta!
    await ipc('switch_proxy_node', {
      groupName: 'Alpha',
      proxyName: 'Beta',
      unfix: false,
    })
    const abAfterEnableView = await ipc('get_proxy_view')
    const abTraceAfter = traceLiveMatch(
      abAfterEnableView,
      abAfterChainCfg.rules,
      'Beta',
    )
    assert.equal(abTraceAfter.reachesTarget, true)
    assert.deepEqual(abTraceAfter.trail, ['Alpha', 'Beta'])

    // 2. Reverse wrapper (默认分流 -> Alpha -> JP-01) live Mihomo: connect chain in Beta -> 默认分流 stays Alpha until explicit switch!
    await ipc('patch_profiles_config', {
      profiles: { current: b1RevProf.uid },
    })
    await ipc('set_proxy_chain', {
      profileUid: b1RevProf.uid,
      groupNames: ['Beta'],
      action: { connect: ['JP-01', b1Exit.name] },
    })
    const revAfterChainView = await ipc('get_proxy_view')
    const revAfterChainCfg = await ipc('get_runtime_config')
    const revTraceBefore = traceLiveMatch(
      revAfterChainView,
      revAfterChainCfg.rules,
      'Beta',
    )
    assert.equal(revTraceBefore.reachesTarget, false)
    assert.deepEqual(revTraceBefore.trail, ['默认分流', 'Alpha', 'JP-01'])
    await ipc('switch_proxy_node', {
      groupName: '默认分流',
      proxyName: 'Beta',
      unfix: false,
    })
    const revAfterEnableView = await ipc('get_proxy_view')
    const revTraceAfter = traceLiveMatch(
      revAfterEnableView,
      revAfterChainCfg.rules,
      'Beta',
    )
    assert.equal(revTraceAfter.reachesTarget, true)
    assert.deepEqual(revTraceAfter.trail, ['默认分流', 'Beta'])
    void homeChainMod

    // Restore original active profile `p1`
    await ipc('patch_profiles_config', { profiles: { current: 'p1' } })
    console.log(
      '[PASS] B3 · P1-05 (Round 17) live Mihomo Alpha/Beta & 默认分流 active MATCH path tracking + explicit parent enable verified.',
    )

    // =========================================================================
    // Batch C (C1 · P1-09, C2 · P2-08, C3 · P2-01/02) Verification Suite
    // =========================================================================
    const netMod = require('node:net')
    const composerModC = await import(
      pathToFileURL(
        path.resolve(__dirname, '..', 'src', 'services', 'profile-composer.ts'),
      ).href
    )

    // --- C1 · P1-09 (1/3): Front ordering, non-regional retention, host normalization ---
    {
      const hk1 = { name: 'HK-01', type: 'ss', server: 'HK.Example.Test.', port: 443 }
      const hk1SameHost = { name: 'HK-02', type: 'ss', server: 'hk.example.test', port: 8443 }
      const sg1 = { name: 'SG-01', type: 'ss', server: 'sg.example.test', port: 443 }
      const v6a = { name: 'HK-v6-A', type: 'ss', server: '[2001:db8::1]', port: 443 }
      const v6b = { name: 'HK-v6-B', type: 'ss', server: '2001:DB8::1.', port: 8443 }

      assert.equal(hostOf(hk1), 'hk.example.test')
      assert.equal(hostOf(hk1), hostOf(hk1SameHost))
      assert.equal(hostOf(v6a), '2001:db8::1')
      assert.equal(hostOf(v6a), hostOf(v6b))

      // 1 HK + 1 SG: SG MUST be retained after HK so cross-host secondary patrol works!
      const orderedHkSg = orderFrontCandidatesByHost([sg1, hk1], composerModC)
      assert.deepEqual(
        orderedHkSg.map((f) => f.name),
        ['HK-01', 'SG-01'],
        'C1: HK front must come first while non-regional SG front is retained for secondary patrol',
      )

      // 10 fronts on Host A + 1 on Host B: Host B interleaved to position #2!
      const tenHostA = Array.from({ length: 10 }, (_, idx) => ({
        name: `HK-A-${idx + 1}`,
        type: 'ss',
        server: idx % 2 === 0 ? 'host-a.example.test' : 'HOST-A.example.test.',
        port: 10000 + idx,
      }))
      const oneHostB = {
        name: 'HK-B-1',
        type: 'ss',
        server: 'host-b.example.test',
        port: 443,
      }
      const interleaved = orderFrontCandidatesByHost(
        [...tenHostA, oneHostB],
        composerModC,
      )
      assert.equal(interleaved.length, 11)
      assert.equal(interleaved[0].name, 'HK-A-1')
      assert.equal(interleaved[1].name, 'HK-B-1')
      // Cross-host filter after primary=HK-A-1 must exclude all same-host A variants and keep Host B
      const secondaryPool = interleaved.filter((f) => hostOf(f) !== hostOf(interleaved[0]))
      assert.deepEqual(secondaryPool.map((f) => f.name), ['HK-B-1'])
      console.log(
        '[PASS] C1 · P1-09 (1/3) orderFrontCandidatesByHost & normalized hostOf (HK+SG retention, 10xA+1xB round-robin interleaving, IPv6/case/dot normalization) verified.',
      )
    }

    // --- C1 · P1-09 (2/3): selectLiveEntryWithDeps batched fallback past index 8 + abort ---
    {
      const twelveFronts = Array.from({ length: 12 }, (_, idx) => ({
        name: `Front-${idx + 1}`,
        type: 'ss',
        server: `h${idx + 1}.example.test`,
        port: 443,
      }))
      const attempted = []
      const disposed = []
      const selected = await selectLiveEntryWithDeps(
        twelveFronts,
        new AbortController().signal,
        {
          batchSize: 8,
          maxAttempts: 24,
          startEntryFn: async (front) => {
            attempted.push(front.name)
            return {
              front,
              port: 18000,
              host: hostOf(front),
              dispose: async () => disposed.push(front.name),
            }
          },
          checkIpFn: async () => {
            if (attempted.length < 9) {
              throw new Error(`simulated failure #${attempted.length}`)
            }
            return '198.51.100.9'
          },
        },
      )
      assert.equal(selected.front.name, 'Front-9', 'C1: must reach 9th front when 1..8 fail')
      assert.equal(attempted.length, 9)
      assert.equal(disposed.length, 8, 'C1: all 8 failed entries must be disposed')

      // Abort mid-selection disposes active entry and stops immediately
      const ac = new AbortController()
      const abortDisposed = []
      let abortAttempts = 0
      await assert.rejects(
        selectLiveEntryWithDeps(twelveFronts, ac.signal, {
          batchSize: 8,
          maxAttempts: 24,
          startEntryFn: async (front) => {
            abortAttempts++
            return {
              front,
              port: 18001,
              host: hostOf(front),
              dispose: async () => abortDisposed.push(front.name),
            }
          },
          checkIpFn: async () => {
            ac.abort(new Error('cancelled-by-test'))
            throw new Error('aborted')
          },
        }),
      )
      assert.equal(abortAttempts, 1, 'C1: abort must stop without trying next front')
      assert.deepEqual(abortDisposed, ['Front-1'])
      console.log(
        '[PASS] C1 · P1-09 (2/3) selectLiveEntryWithDeps batched fallback past index 8 (9th front succeeds, failed entries disposed, abort halts immediately) verified.',
      )
    }

    // --- C1 · P1-09 (3/3): Dual-front matrix + Codex R16 same-name different-endpoint patrol attribution ---
    {
      const nSample = { name: 'Tokyo', type: 'http', server: 'ep1.example.test', port: 443, tls: true }
      assert.equal(combinePatrolObservation(nSample, { missed: true }, null).state, 'pending')
      assert.equal(combinePatrolObservation(nSample, { missed: true }, { unknown: true }).state, 'pending')
      assert.equal(combinePatrolObservation(nSample, { unknown: true }, { unknown: true }).state, 'unknown')
      assert.equal(combinePatrolObservation(nSample, { reachable: true }, { missed: true }).state, 'noIp')
      assert.equal(combinePatrolObservation(nSample, { missed: true }, { ip: '203.0.113.55', ms: 72 }).state, 'recovered')
      assert.equal(combinePatrolObservation(nSample, { missed: true }, { missed: true }).state, 'failed')

      const c1Dir = path.join(tmpRoot, 'c1-same-name-patrol')
      fs.mkdirSync(path.join(c1Dir, 'favorites'), { recursive: true })
      const favTokyo = {
        name: 'Tokyo',
        type: 'http',
        server: 'fav-tokyo.example.test',
        port: 443,
        tls: true,
      }
      const activeTokyo = {
        name: 'Tokyo',
        type: 'http',
        server: 'active-tokyo.example.test',
        port: 8443,
        tls: true,
      }
      fs.writeFileSync(
        path.join(c1Dir, 'favorites', `${sha256Text(favTokyo.name)}.json`),
        JSON.stringify(favTokyo, null, 2),
        'utf8',
      )
      const c1Engine = createLineEngine({
        mihomoBin: 'mihomo',
        coreHome: path.join(c1Dir, 'core'),
        engineDir: c1Dir,
        composerLib: composerModC,
        qualityLib,
        autoSchedule: false,
        getActiveConfig: () => ({
          proxies: [
            { name: 'HK-01', type: 'ss', server: 'hk.example.test', port: 443 },
            activeTokyo,
          ],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: ['HK-01', 'Tokyo'] }],
          rules: ['MATCH,Proxy'],
        }),
        getRoleContext: () => ({
          attachedExitNames: ['Tokyo'],
          confirmedFrontNames: ['HK-01'],
        }),
      })
      try {
        const patrolNodes = c1Engine.getExitNodesForPatrol()
        assert.equal(
          patrolNodes.length,
          2,
          'C1 memo: same-name global favorite & different-endpoint active exit must BOTH be included in patrol',
        )
        assert.notEqual(
          patrolResultKey(patrolNodes[0], composerModC),
          patrolResultKey(patrolNodes[1], composerModC),
        )

        const epFav = composerModC.nodeEndpointSignature(favTokyo)
        const epAct = composerModC.nodeEndpointSignature(activeTokyo)
        const nowC1 = 1_765_000_000_000
        syncPatrolQualityState({
          engineDir: c1Dir,
          nodes: [favTokyo, activeTokyo],
          rows: [
            { key: sha256Text('Tokyo'), endpoint: epFav, state: 'ok', ip: '203.0.113.101', ms: 66 },
            { key: sha256Text('Tokyo'), endpoint: epAct, state: 'failed' },
          ],
          labels: {},
          favoriteIds: new Set([resolveNodeIdentity(favTokyo, {}, qualityLib).identity]),
          now: nowC1,
          qualityLib,
          composerLib: composerModC,
        })
        const qC1 = readQualityState(c1Dir)
        const idFav = resolveNodeIdentity(favTokyo, {}, qualityLib).identity
        const idAct = resolveNodeIdentity(activeTokyo, {}, qualityLib).identity
        assert.notEqual(idFav, idAct)
        assert.equal(qC1.entries[idFav].liveStatus, 'online')
        assert.equal(qC1.entries[idFav].currentExitIp, '203.0.113.101')
        assert.equal(qC1.entries[idAct].liveStatus, 'offline')
      } finally {
        c1Engine.dispose()
      }
      console.log(
        '[PASS] C1 · P1-09 (3/3) dual-front patrol matrix & Codex R16 same-name different-endpoint patrol deduplication + quality-state attribution verified.',
      )
    }

    // --- C2 · P2-08 (1/3, 2/3, 3/3): Virtual-clock scheduler state machine ---
    {
      const c2Dir = path.join(tmpRoot, 'c2-scheduler')
      fs.mkdirSync(path.join(c2Dir, 'favorites'), { recursive: true })
      const c2Fav = {
        name: 'OVPN TCP | 60.0 Mbps | JP Tokyo | 203.0.113.88 | C2000001',
        type: 'http',
        server: 'c2-exit.example.test',
        port: 443,
        tls: true,
      }
      fs.writeFileSync(
        path.join(c2Dir, 'favorites', `${sha256Text(c2Fav.name)}.json`),
        JSON.stringify(c2Fav, null, 2),
        'utf8',
      )

      let virtualNow = 1_770_000_000_000
      let patrolRuns = 0
      let screenRuns = 0
      let publishCalls = 0
      let patrolMode = 'ok' // 'ok' | 'hang-abort' | 'fail'
      let screenMode = 'ok' // 'ok' | 'hang-abort' | 'fail'
      let releasePatrol = null
      let releaseScreen = null

      const makeC2Engine = () =>
        createLineEngine({
          mihomoBin: 'mihomo',
          coreHome: path.join(c2Dir, 'core'),
          engineDir: c2Dir,
          composerLib: composerModC,
          qualityLib,
          nowFn: () => virtualNow,
          autoSchedule: false,
          getActiveConfig: () => ({
            proxies: [
              { name: 'HK-01', type: 'ss', server: 'hk-c2.example.test', port: 443 },
              c2Fav,
            ],
            'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: ['HK-01', c2Fav.name] }],
            rules: ['MATCH,Proxy'],
          }),
          getRoleContext: () => ({
            attachedExitNames: [c2Fav.name],
            confirmedFrontNames: ['HK-01'],
          }),
          onPublishExits: async () => {
            publishCalls++
            return { ok: true, published: 1, skipped: null }
          },
          _patrolRunner: async ({ signal }) => {
            patrolRuns++
            if (patrolMode === 'fail') throw new Error('simulated patrol failure')
            if (patrolMode === 'hang-abort') {
              await new Promise((resolve, reject) => {
                releasePatrol = resolve
                signal.addEventListener('abort', () => reject(signal.reason), { once: true })
              })
            }
          },
          _screenRunner: async ({ signal }) => {
            screenRuns++
            if (screenMode === 'fail') throw new Error('simulated screen failure')
            if (screenMode === 'hang-abort') {
              await new Promise((resolve, reject) => {
                releaseScreen = resolve
                signal.addEventListener('abort', () => reject(signal.reason), { once: true })
              })
            }
            publishCalls++
            return { passed: 3, published: 3, passedKeys: ['k1', 'k2', 'k3'] }
          },
        })

      const flushMicrotasks = async () => {
        for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r))
      }

      // (1/3) Due interval triggers auto-run, duplicate manual call single-flight, user cancel never restarts on next 30s ticks
      const eng1 = makeC2Engine()
      eng1.updateConditions({ patrolIntervalMinutes: 60, screenIntervalHours: 2 })
      // Initial run due immediately on fresh engine
      const tick0 = eng1.runScheduledTick()
      assert.equal(tick0.triggered, 'patrol')
      await flushMicrotasks()
      assert.equal(patrolRuns, 1)
      assert.equal(eng1.getStatus().patrol.lastOutcome, 'succeeded')
      assert.equal(eng1.getStatus().patrol.nextAutoRunAt, virtualNow + 60 * 60000)

      // Next tick triggers due screen task
      const tickScreen0 = eng1.runScheduledTick()
      assert.equal(tickScreen0.triggered, 'screen')
      await flushMicrotasks()
      assert.equal(screenRuns, 1)
      assert.equal(eng1.getStatus().screen.passed, 3)
      const prevScreenSuccessAt = eng1.getStatus().screen.lastSuccessAt
      assert.equal(prevScreenSuccessAt, virtualNow)

      // Single-flight concurrency guard: duplicate startPatrol while running starts ONLY 1 task
      patrolMode = 'hang-abort'
      await eng1.startPatrol()
      await eng1.startPatrol()
      assert.equal(patrolRuns, 2, 'C2: concurrent startPatrol must not spawn duplicate run')
      // Cancel patrol -> next 3 consecutive 30s ticks MUST NOT restart it!
      virtualNow += 10_000
      eng1.stopPatrol()
      await flushMicrotasks()
      assert.equal(eng1.getStatus().patrol.lastOutcome, 'cancelled')
      assert.equal(eng1.getStatus().patrol.nextAutoRunAt, virtualNow + 60 * 60000)
      for (let t = 0; t < 3; t++) {
        virtualNow += 30_000
        assert.equal(eng1.runScheduledTick().triggered, null)
      }
      assert.equal(patrolRuns, 2, 'C2: cancelled patrol must NOT auto-restart on 30s ticks')

      // Cancel screen -> no overlay publish, lastSuccessAt preserved, passed zeroed, waits full interval
      const publishBeforeCancel = publishCalls
      screenMode = 'hang-abort'
      await eng1.startScreen()
      assert.equal(screenRuns, 2)
      virtualNow += 5_000
      eng1.stopScreen()
      await flushMicrotasks()
      const stAfterScreenCancel = eng1.getStatus().screen
      assert.equal(stAfterScreenCancel.lastOutcome, 'cancelled')
      assert.equal(stAfterScreenCancel.lastSuccessAt, prevScreenSuccessAt)
      assert.equal(stAfterScreenCancel.passed, 0)
      assert.equal(stAfterScreenCancel.published, 0)
      assert.equal(publishCalls, publishBeforeCancel, 'C2: cancelled screen must never publish')
      for (let t = 0; t < 3; t++) {
        virtualNow += 30_000
        assert.equal(eng1.runScheduledTick().triggered, null)
      }
      assert.equal(screenRuns, 2)
      void releasePatrol
      void releaseScreen
      console.log(
        '[PASS] C2 · P2-08 (1/3) virtual-clock due trigger, single-flight guard, and user-cancel full-interval suppression (zero 30s restart, zero cancelled publish) verified.',
      )

      // (2/3) Consecutive failures -> bounded exponential backoff (5m -> 10m -> 20m -> 40m -> 60m cap) + manual bypass
      eng1.updateConditions({ screenIntervalHours: 0 })
      patrolMode = 'fail'
      const expectedBackoffsMin = [5, 10, 20, 40, 60, 60]
      for (let idx = 0; idx < expectedBackoffsMin.length; idx++) {
        const expectedDelayMs = expectedBackoffsMin[idx] * 60_000
        if (idx === 0) {
          await eng1.startPatrol()
        } else {
          // One millisecond before backoff expires -> MUST NOT trigger
          virtualNow = eng1.getStatus().patrol.nextAutoRunAt - 1
          assert.equal(eng1.runScheduledTick().triggered, null)
          // At exact backoff boundary -> MUST trigger
          virtualNow = eng1.getStatus().patrol.nextAutoRunAt
          assert.equal(eng1.runScheduledTick().triggered, 'patrol')
        }
        await flushMicrotasks()
        const pst = eng1.getStatus().patrol
        assert.equal(pst.lastOutcome, 'failed')
        assert.equal(pst.consecutiveFailures, idx + 1)
        assert.equal(
          pst.nextAutoRunAt,
          virtualNow + expectedDelayMs,
          `C2: failure #${idx + 1} must back off by ${expectedBackoffsMin[idx]}m`,
        )
      }

      // Failed screening resets passed=0 (never copies prior round) and manual run bypasses active backoff
      eng1.updateConditions({ screenIntervalHours: 2 })
      screenMode = 'fail'
      await eng1.startScreen()
      await flushMicrotasks()
      assert.equal(eng1.getStatus().screen.lastOutcome, 'failed')
      assert.equal(eng1.getStatus().screen.passed, 0)
      assert.equal(eng1.getStatus().screen.consecutiveFailures, 1)
      // Manual startPatrol works immediately even while patrol is in 60m backoff!
      patrolMode = 'ok'
      const runsBeforeManual = patrolRuns
      await eng1.startPatrol()
      await flushMicrotasks()
      assert.equal(patrolRuns, runsBeforeManual + 1)
      assert.equal(eng1.getStatus().patrol.consecutiveFailures, 0)
      assert.equal(eng1.getStatus().patrol.lastOutcome, 'succeeded')
      console.log(
        '[PASS] C2 · P2-08 (2/3) bounded exponential backoff (5m->10m->20m->40m->60m cap), failed-screen zeroing, and manual override verified.',
      )

      // (3/3) Restart persistence (scheduler-state.json), interval=0 disable, interval edit, and dispose()
      const savedScreenNextAt = eng1.getStatus().screen.nextAutoRunAt
      const savedPatrolNextAt = eng1.getStatus().patrol.nextAutoRunAt
      eng1.dispose()
      // Disposed engine must never trigger even when virtual clock jumps far ahead
      const beforeDisposedTickRuns = patrolRuns
      virtualNow += 10 * 3600_000
      assert.equal(eng1.runScheduledTick().triggered, null)
      assert.equal(patrolRuns, beforeDisposedTickRuns)

      // Reset clock back before saved nextAutoRunAt and recreate engine against same engineDir
      virtualNow = savedScreenNextAt - 10_000
      const eng2 = makeC2Engine()
      try {
        assert.equal(
          eng2.getStatus().screen.nextAutoRunAt,
          savedScreenNextAt,
          'C2: recreated engine must restore screen nextAutoRunAt from scheduler-state.json',
        )
        assert.equal(eng2.getStatus().screen.consecutiveFailures, 1)
        assert.equal(eng2.getStatus().patrol.nextAutoRunAt, savedPatrolNextAt)
        assert.equal(eng2.runScheduledTick().triggered, null)

        // Setting interval to 0 disables auto-run completely
        eng2.updateConditions({ patrolIntervalMinutes: 0, screenIntervalHours: 0 })
        assert.equal(eng2.getStatus().patrol.nextAutoRunAt, null)
        assert.equal(eng2.getStatus().screen.nextAutoRunAt, null)
        virtualNow += 24 * 3600_000
        assert.equal(eng2.runScheduledTick().triggered, null)

        // Re-enabling interval recalculates cleanly from persisted lastFinishedAt
        eng2.updateConditions({ patrolIntervalMinutes: 30 })
        assert.ok(Number.isFinite(eng2.getStatus().patrol.nextAutoRunAt))
        assert.equal(eng2.runScheduledTick().triggered, 'patrol')
        await flushMicrotasks()
      } finally {
        eng2.dispose()
      }
      console.log(
        '[PASS] C2 · P2-08 (3/3) scheduler-state.json restart persistence, interval=0 disable/re-enable, and dispose() guard verified.',
      )
    }

    // --- C3 · P2-01/02 (1/3): Probe secret collection & diagnostic redaction ---
    {
      const sampleProxies = [
        {
          name: 'hop-0',
          type: 'http',
          server: 'proxy.example.test',
          port: 443,
          username: 'probe-user-xyz',
          password: 'SYNTHETIC_NODE_SECRET_42',
          tls: true,
        },
        {
          name: 'hop-1',
          type: 'vless',
          server: 'exit.example.test',
          port: 443,
          uuid: '11111111-2222-3333-4444-555555555555',
        },
      ]
      const secrets = collectProbeSecrets(sampleProxies, ['SYNTHETIC_PROBE_AUTH_99'])
      const rawDiag =
        'connect http://bob:URLPASS_77@proxy.example.test:443/sub?token=TOK_123&password=PWD_456&ok=1 auth=SYNTHETIC_PROBE_AUTH_99 pw=SYNTHETIC_NODE_SECRET_42 u=probe-user-xyz id=11111111-2222-3333-4444-555555555555'
      const safe = sanitizeProbeDiagnostic(rawDiag, secrets)
      for (const forbidden of [
        'SYNTHETIC_PROBE_AUTH_99',
        'SYNTHETIC_NODE_SECRET_42',
        'probe-user-xyz',
        '11111111-2222-3333-4444-555555555555',
        'URLPASS_77',
        'TOK_123',
        'PWD_456',
      ]) {
        assert.equal(
          safe.includes(forbidden),
          false,
          `C3: diagnostic must redact secret ${forbidden}`,
        )
      }
      assert.ok(safe.includes('proxy.example.test:443'))
      assert.ok(safe.includes('[redacted]'))
      console.log(
        '[PASS] C3 · P2-01/02 (1/3) collectProbeSecrets & sanitizeProbeDiagnostic redaction (probe password, node fields, URL userinfo, sensitive query params) verified.',
      )
    }

    // --- C3 · P2-01/02 (2/3): Synthetic child process fault matrix (exit, broken stdin, >64KB stderr flood, timeout, cancel) ---
    {
      // Reserve an unused ephemeral port nothing listens on
      const reserveUnusedPort = () =>
        new Promise((resolve, reject) => {
          const s = netMod.createServer()
          s.once('error', reject)
          s.listen(0, '127.0.0.1', () => {
            const p = s.address().port
            s.close(() => resolve(p))
          })
        })
      const unusedPort = await reserveUnusedPort()
      const testSecret = 'SYNTHETIC_C3_PROBE_SECRET'
      const logLines = []
      const captureLog = (lvl, msg) => logLines.push(`[${lvl}] ${msg}`)

      // 1. Immediate exit (code 7) with secret in stderr
      const dir1 = fs.mkdtempSync(path.join(tmpRoot, 'c3-exit-'))
      const resExit = await runDualHopProbeProcess({
        binary: process.execPath,
        args: ['-e', `process.stderr.write('boom ${testSecret}\\n'); process.exit(7);`],
        probeDir: dir1,
        probeCfg: { secret: testSecret },
        ports: [unusedPort],
        secrets: [testSecret],
        timeoutMs: 4000,
        portWaitMs: 3000,
        writeLog: captureLog,
      })
      assert.equal(resExit.ok, false)
      assert.equal(fs.existsSync(dir1), false, 'C3: temp probeDir must be deleted after immediate exit')
      assert.equal(resExit.redactedStderr.includes(testSecret), false)
      assert.ok(resExit.redactedStderr.includes('[redacted]'))
      assert.equal(
        logLines.some((l) => l.includes(testSecret)),
        false,
        'C3: structured warning log must never contain unredacted secret',
      )

      // 2. Broken stdin (256 KiB payload to fast-exiting child) -> no uncaught EPIPE
      const dir2 = fs.mkdtempSync(path.join(tmpRoot, 'c3-stdin-'))
      const resStdin = await runDualHopProbeProcess({
        binary: process.execPath,
        args: ['-e', 'process.exit(3);'],
        probeDir: dir2,
        probeCfg: 'x'.repeat(256 * 1024),
        ports: [unusedPort],
        secrets: [testSecret],
        timeoutMs: 4000,
        portWaitMs: 2000,
        writeLog: captureLog,
      })
      assert.equal(resStdin.ok, false)
      assert.equal(fs.existsSync(dir2), false, 'C3: temp probeDir must be deleted after broken stdin')

      // 3. Continuous >64 KiB stderr flood -> concurrent drain prevents pipe deadlock & caps retained bytes <= 512
      const dir3 = fs.mkdtempSync(path.join(tmpRoot, 'c3-flood-'))
      const resFlood = await runDualHopProbeProcess({
        binary: process.execPath,
        args: [
          '-e',
          `const chunk = 'FLOOD_${testSecret}_0123456789ABCDEF\\n'.repeat(100); for (let i = 0; i < 40; i++) process.stderr.write(chunk); process.exit(9);`,
        ],
        probeDir: dir3,
        probeCfg: {},
        ports: [unusedPort],
        secrets: [testSecret],
        timeoutMs: 5000,
        portWaitMs: 3000,
        writeLog: captureLog,
      })
      assert.equal(resFlood.ok, false)
      assert.equal(fs.existsSync(dir3), false)
      assert.ok(resFlood.redactedStderr.length <= 512)
      assert.equal(resFlood.redactedStderr.includes(testSecret), false)
      assert.ok(resFlood.redactedStderr.includes('[redacted]'))

      // 4. Total timeout (300ms) kills & reaps long-lived child cleanly
      const dir4 = fs.mkdtempSync(path.join(tmpRoot, 'c3-timeout-'))
      const resTimeout = await runDualHopProbeProcess({
        binary: process.execPath,
        args: ['-e', 'setInterval(() => {}, 1000);'],
        probeDir: dir4,
        probeCfg: {},
        ports: [unusedPort],
        secrets: [testSecret],
        timeoutMs: 300,
        portWaitMs: 5000,
        writeLog: captureLog,
      })
      assert.equal(resTimeout.ok, false)
      assert.equal(resTimeout.stage, 'timeout')
      assert.ok(resTimeout.elapsedMs < 3500)
      assert.equal(fs.existsSync(dir4), false, 'C3: temp probeDir must be deleted after total timeout')

      // 5. Rapid cancellation stops child & returns empty results cleanly
      const dir5 = fs.mkdtempSync(path.join(tmpRoot, 'c3-cancel-'))
      let cancelledFlag = false
      setTimeout(() => {
        cancelledFlag = true
      }, 120)
      const resCancel = await runDualHopProbeProcess({
        binary: process.execPath,
        args: ['-e', 'setInterval(() => {}, 1000);'],
        probeDir: dir5,
        probeCfg: {},
        ports: [unusedPort],
        secrets: [testSecret],
        isCancelled: () => cancelledFlag,
        timeoutMs: 5000,
        portWaitMs: 5000,
        writeLog: captureLog,
      })
      assert.equal(resCancel.stage, 'cancelled')
      assert.deepEqual(resCancel.results, [])
      assert.ok(resCancel.elapsedMs < 3500)
      assert.equal(fs.existsSync(dir5), false, 'C3: temp probeDir must be deleted after cancellation')
      console.log(
        '[PASS] C3 · P2-01/02 (2/3) runDualHopProbeProcess fault matrix (immediate exit, broken stdin, >64KiB stderr flood, total timeout kill/reap, cancellation, temp dir cleanup & redaction) verified.',
      )
    }

    // --- C3 · P2-01/02 (3/3): Candidate cleanup retry & owned stale file sweep ---
    {
      let transientCount = 0
      const retryOk = cleanupCandidateFileWithRetry(
        'synthetic.yaml',
        () => {
          transientCount++
          if (transientCount < 3) throw new Error('EBUSY')
        },
        { maxAttempts: 3 },
      )
      assert.equal(retryOk.ok, true)
      assert.equal(retryOk.attempts, 3)

      const retryFail = cleanupCandidateFileWithRetry(
        'synthetic.yaml',
        () => {
          throw new Error('EPERM')
        },
        { maxAttempts: 3 },
      )
      assert.equal(retryFail.ok, false)
      assert.equal(retryFail.attempts, 3)

      const sweepDir = path.join(tmpRoot, 'c3-sweep-core')
      fs.mkdirSync(sweepDir, { recursive: true })
      fs.writeFileSync(path.join(sweepDir, 'runtime-config.yaml'), 'keep: true\n', 'utf8')
      fs.writeFileSync(path.join(sweepDir, 'foreign-user-note.yaml'), 'keep: true\n', 'utf8')
      fs.writeFileSync(path.join(sweepDir, 'runtime-config.candidate.yaml'), 'keep: true\n', 'utf8')
      fs.writeFileSync(path.join(sweepDir, 'runtime-config.candidate.12345.1.yaml'), 'stale: 1\n', 'utf8')
      fs.writeFileSync(path.join(sweepDir, 'runtime-config.candidate.99999.42.yaml'), 'stale: 2\n', 'utf8')

      const removed = sweepOwnedStaleCandidateFiles(sweepDir)
      assert.deepEqual(
        [...removed].sort(),
        [
          'runtime-config.candidate.12345.1.yaml',
          'runtime-config.candidate.99999.42.yaml',
        ],
      )
      assert.equal(fs.existsSync(path.join(sweepDir, 'runtime-config.yaml')), true)
      assert.equal(fs.existsSync(path.join(sweepDir, 'foreign-user-note.yaml')), true)
      assert.equal(fs.existsSync(path.join(sweepDir, 'runtime-config.candidate.yaml')), true)
      console.log(
        '[PASS] C3 · P2-01/02 (3/3) cleanupCandidateFileWithRetry (transient recovery & bounded failure) and sweepOwnedStaleCandidateFiles (owned-pattern-only sweep) verified.',
      )
    }

    // --- Round 20 Codex Batch C Closure Tests (C1, C2, C3) ---
    // 1. C1 Round 20: Canonical IPv6 host equality + HTTPS-prefixed & label-bound same-name endpoint separation
    {
      const v6Short = { name: 'HK-v6-Short', type: 'ss', server: '[2001:db8::1]', port: 443 }
      const v6Full = { name: 'HK-v6-Full', type: 'ss', server: '2001:0db8:0:0:0:0:0:1', port: 8443 }
      const v6Other = { name: 'HK-v6-Other', type: 'ss', server: '2001:0db8::2', port: 443 }
      assert.equal(
        hostOf(v6Short),
        hostOf(v6Full),
        'C1 R20: equivalent IPv6 representations must normalize to the exact same host',
      )
      assert.notEqual(hostOf(v6Short), hostOf(v6Other))
      const afterPrimarySameV6 = [v6Short, v6Full].filter(
        (f) => hostOf(f) !== hostOf(v6Short),
      )
      assert.equal(
        afterPrimarySameV6.length,
        0,
        'C1 R20: equivalent IPv6 must NOT qualify as a second independent host',
      )
      const afterPrimaryDistinctV6 = [v6Short, v6Full, v6Other].filter(
        (f) => hostOf(f) !== hostOf(v6Short),
      )
      assert.deepEqual(
        afterPrimaryDistinctV6.map((f) => f.name),
        ['HK-v6-Other'],
      )

      // Same-name `HTTPS | Tokyo` AND no-suffix OpenVPN with stable-labels binding ONLY endpoint F
      const c1R20Dir = path.join(tmpRoot, 'c1-r20-identity')
      fs.mkdirSync(path.join(c1R20Dir, 'favorites'), { recursive: true })
      const httpsFav = {
        name: 'HTTPS | Tokyo',
        type: 'http',
        server: 'fav-https.example.test',
        port: 443,
        tls: true,
      }
      const httpsActive = {
        name: 'HTTPS | Tokyo',
        type: 'http',
        server: 'active-https.example.test',
        port: 8443,
        tls: true,
      }
      const ovpnFav = {
        name: 'Legacy Tokyo OVPN',
        type: 'openvpn',
        server: '198.51.100.11',
        port: 1194,
        proto: 'tcp',
      }
      const ovpnActive = {
        name: 'Legacy Tokyo OVPN',
        type: 'openvpn',
        server: '198.51.100.22',
        port: 1194,
        proto: 'tcp',
      }
      const r20Labels = {
        'OVPN TCP 198.51.100.11:1194 AABBCCDD': 'Legacy Tokyo OVPN',
      }
      const idHttpsFav = resolveNodeIdentity(httpsFav, r20Labels, qualityLib, composerModC).identity
      const idHttpsAct = resolveNodeIdentity(httpsActive, r20Labels, qualityLib, composerModC).identity
      assert.notEqual(
        idHttpsFav,
        idHttpsAct,
        'C1 R20: HTTPS | Tokyo with distinct endpoints must NEVER collide in quality-state identity',
      )
      const idOvpnFav = resolveNodeIdentity(ovpnFav, r20Labels, qualityLib, composerModC).identity
      const idOvpnAct = resolveNodeIdentity(ovpnActive, r20Labels, qualityLib, composerModC).identity
      assert.equal(idOvpnFav, 'OVPN TCP 198.51.100.11:1194 AABBCCDD')
      assert.notEqual(
        idOvpnFav,
        idOvpnAct,
        'C1 R20: label-bound OpenVPN endpoint F must NOT absorb same-name different-endpoint A',
      )

      const r20FavIds = new Set([idHttpsFav, idOvpnFav])
      syncPatrolQualityState({
        engineDir: c1R20Dir,
        nodes: [httpsFav, httpsActive, ovpnFav, ovpnActive],
        rows: [
          {
            key: sha256Text('HTTPS | Tokyo'),
            endpoint: composerModC.nodeEndpointSignature(httpsFav),
            state: 'ok',
            ip: '203.0.113.10',
            ms: 68,
          },
          {
            key: sha256Text('HTTPS | Tokyo'),
            endpoint: composerModC.nodeEndpointSignature(httpsActive),
            state: 'failed',
          },
          {
            key: sha256Text('Legacy Tokyo OVPN'),
            endpoint: composerModC.nodeEndpointSignature(ovpnFav),
            state: 'ok',
            ip: '203.0.113.20',
            ms: 74,
          },
          {
            key: sha256Text('Legacy Tokyo OVPN'),
            endpoint: composerModC.nodeEndpointSignature(ovpnActive),
            state: 'failed',
          },
        ],
        labels: r20Labels,
        favoriteIds: r20FavIds,
        now: 1_771_000_000_000,
        qualityLib,
        composerLib: composerModC,
      })
      const qR20 = readQualityState(c1R20Dir)
      assert.equal(Object.keys(qR20.entries).length, 4)
      assert.equal(qR20.entries[idHttpsFav].liveStatus, 'online')
      assert.equal(qR20.entries[idHttpsFav].favorite, true)
      assert.equal(qR20.entries[idHttpsAct].liveStatus, 'offline')
      assert.equal(qR20.entries[idHttpsAct].favorite, false)
      assert.equal(qR20.entries[idOvpnFav].liveStatus, 'online')
      assert.equal(qR20.entries[idOvpnFav].favorite, true)
      assert.equal(qR20.entries[idOvpnAct].liveStatus, 'offline')
      assert.equal(qR20.entries[idOvpnAct].favorite, false)
      console.log(
        '[PASS] C1 · P1-09 (Round 20) canonical IPv6 host equality + HTTPS-prefixed & label-bound same-name endpoint identity separation verified.',
      )
    }

    // 2. C2 Round 20: Gated publish-queue cancellation (stopScreen / dispose / normal), mid-run interval edits, and busy bench.dispose() release
    {
      const c2R20Dir = path.join(tmpRoot, 'c2-r20-publish-cancel')
      fs.mkdirSync(path.join(c2R20Dir, 'profiles'), { recursive: true })
      fs.mkdirSync(path.join(c2R20Dir, 'favorites'), { recursive: true })
      const candId = 'OVPN TCP 198.51.140.1:1194 C2200001'
      const candFile = '198.51.140.1-1194-tcp-client-c220000100000000.ovpn'
      const candFullPath = path.join(c2R20Dir, 'profiles', candFile)
      fs.writeFileSync(
        candFullPath,
        fakeOvpn
          .replace('proto tcp', 'proto tcp-client')
          .replace('198.51.100.42', '198.51.140.1'),
        'utf8',
      )
      const candNode = {
        name: candId,
        type: 'openvpn',
        server: '198.51.140.1',
        port: 1194,
        proto: 'tcp',
      }

      let nowR20 = 1_772_000_000_000
      let reloadCount = 0
      let gatePromise = null
      let releaseGate = null
      const armGate = () => {
        gatePromise = new Promise((resolve) => {
          releaseGate = resolve
        })
      }
      const makeR20Pub = () =>
        createProfilePublisher({
          engineDir: c2R20Dir,
          composerLib: composerModC,
          getCurrentUid: () => 'p-r20',
          readBaseProfileYaml: () => 'proxies: []\n',
          getProtectedActiveNodeNames: async () => [],
          reloadCoreConfig: async () => {
            reloadCount++
          },
          runSerialized: async (fn) => {
            if (gatePromise) await gatePromise
            return fn()
          },
        })
      const r20Pub = makeR20Pub()

      let disposeShouldThrow = false
      const makeR20Engine = () =>
        createLineEngine({
          mihomoBin: 'mihomo',
          coreHome: path.join(c2R20Dir, 'core'),
          engineDir: c2R20Dir,
          composerLib: composerModC,
          qualityLib,
          nowFn: () => nowR20,
          autoSchedule: false,
          getActiveConfig: () => ({
            proxies: [
              { name: 'HK-01', type: 'ss', server: 'hk-r20.example.test', port: 443 },
            ],
            'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: ['HK-01'] }],
            rules: ['MATCH,Proxy'],
          }),
          getRoleContext: () => ({
            attachedExitNames: [],
            confirmedFrontNames: ['HK-01'],
          }),
          capturePublishBaseline: () => r20Pub.captureBaseline(),
          verifyPublishBaseline: (b) => r20Pub.verifyBaseline(b),
          getReferencedCandidateFiles: () => r20Pub.getReferencedCandidateFiles(),
          onPublishExits: (payload) => r20Pub.publishOverlay(payload),
          _screenProbe: async () => ({
            total: 1,
            byProfileId: new Map([[candId, { node: candNode, fullPath: candFullPath }]]),
            rows: [
              {
                Profile: candId,
                Status: 'Passed',
                ExitIP: '203.0.113.140',
                FraudScore: 1,
                Residential: true,
                Mbps: 65,
                DelayMs: 75,
                Country: 'JP',
                Region: 'Tokyo',
                City: 'Minato',
                CheckedAt: new Date(nowR20).toISOString(),
              },
            ],
            bench: {
              dispose: async () => {
                if (disposeShouldThrow) throw new Error('EBUSY: temp bench dir locked')
              },
            },
            entry: { dispose: async () => {} },
          }),
        })

      const flush = async () => {
        for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r))
      }

      // (a) stopScreen while queued in runSerialized -> 0 reloads, 0 overlay, 0 favorites, cancelled!
      const engA = makeR20Engine()
      engA.updateConditions({
        favoriteMode: 'auto',
        publishMode: 'combined',
        patrolIntervalMinutes: 0,
        screenIntervalHours: 2,
      })
      armGate()
      await engA.startScreen()
      await flush()
      assert.equal(engA.getStatus().screen.stage, 'publishing')
      assert.equal(reloadCount, 0)
      engA.stopScreen()
      releaseGate()
      gatePromise = null
      await flush()
      assert.equal(reloadCount, 0, 'C2 R20: stopScreen while queued must cause ZERO Mihomo reloads')
      assert.equal(r20Pub.getRefsForProfile('p-r20').length, 0)
      assert.equal(makeR20Pub().getRefsForProfile('p-r20').length, 0)
      assert.equal(fs.readdirSync(path.join(c2R20Dir, 'favorites')).length, 0)
      assert.equal(engA.getStatus().screen.lastOutcome, 'cancelled')
      assert.equal(engA.getStatus().screen.lastSuccessAt, null)
      assert.equal(engA.getStatus().screen.running, false)

      // (b) dispose while queued in runSerialized -> 0 reloads, 0 overlay, cancelled!
      armGate()
      await engA.startScreen()
      await flush()
      assert.equal(engA.getStatus().screen.stage, 'publishing')
      engA.dispose()
      releaseGate()
      gatePromise = null
      await flush()
      assert.equal(reloadCount, 0, 'C2 R20: dispose while queued must cause ZERO Mihomo reloads')
      assert.equal(makeR20Pub().getRefsForProfile('p-r20').length, 0)
      assert.equal(engA.getStatus().screen.lastOutcome, 'cancelled')
      assert.equal(engA.getStatus().screen.running, false)

      // (c) Normal uncancelled run + mid-run interval change (2h -> 7h) + bench.dispose() throws EBUSY
      const engB = makeR20Engine()
      disposeShouldThrow = true
      armGate()
      await engB.startScreen()
      await flush()
      assert.equal(engB.getStatus().screen.stage, 'publishing')
      // Change screenIntervalHours from 2h -> 7h while running!
      engB.updateConditions({ screenIntervalHours: 7 })
      releaseGate()
      gatePromise = null
      await flush()
      assert.equal(reloadCount, 1, 'C2 R20: uncancelled run must reload once')
      assert.equal(makeR20Pub().getRefsForProfile('p-r20').length, 1)
      const stB = engB.getStatus().screen
      assert.equal(stB.lastOutcome, 'succeeded')
      assert.equal(stB.running, false, 'C2 R20: EBUSY bench.dispose() must NEVER leave engine stuck running')
      assert.equal(stB.stage, 'idle')
      assert.equal(
        stB.nextAutoRunAt,
        nowR20 + 7 * 3600_000,
        'C2 R20: mid-run 2h->7h interval change must NOT be overwritten by stale 2h snapshot',
      )
      // Old 2h mark must NOT trigger; new 7h mark triggers once!
      nowR20 += 2 * 3600_000
      assert.equal(engB.runScheduledTick().triggered, null)
      nowR20 += 5 * 3600_000
      disposeShouldThrow = false
      assert.equal(engB.runScheduledTick().triggered, 'screen')
      await flush()
      assert.equal(engB.getStatus().screen.running, false)

      // Mid-run patrol interval edit (30m -> 120m, and 120m -> 0 disables completely)
      let releasePatrolR20 = null
      const engPat = createLineEngine({
        mihomoBin: 'mihomo',
        coreHome: path.join(c2R20Dir, 'core'),
        engineDir: path.join(c2R20Dir, 'patrol-mid-edit'),
        composerLib: composerModC,
        qualityLib,
        nowFn: () => nowR20,
        autoSchedule: false,
        getActiveConfig: () => ({
          proxies: [
            { name: 'HK-01', type: 'ss', server: 'hk-r20.example.test', port: 443 },
            { name: 'Exit-1', type: 'http', server: 'exit-r20.example.test', port: 443, tls: true },
          ],
          'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: ['HK-01', 'Exit-1'] }],
          rules: ['MATCH,Proxy'],
        }),
        getRoleContext: () => ({
          attachedExitNames: ['Exit-1'],
          confirmedFrontNames: ['HK-01'],
        }),
        _patrolRunner: async () => {
          await new Promise((resolve) => {
            releasePatrolR20 = resolve
          })
        },
      })
      try {
        engPat.updateConditions({ patrolIntervalMinutes: 30, screenIntervalHours: 0 })
        await engPat.startPatrol()
        engPat.updateConditions({ patrolIntervalMinutes: 120 })
        releasePatrolR20()
        await flush()
        assert.equal(engPat.getStatus().patrol.nextAutoRunAt, nowR20 + 120 * 60_000)
        // Old 30m point does not fire
        nowR20 += 30 * 60_000
        assert.equal(engPat.runScheduledTick().triggered, null)
        // Setting interval to 0 mid-run clears nextAutoRunAt on completion
        await engPat.startPatrol()
        engPat.updateConditions({ patrolIntervalMinutes: 0 })
        releasePatrolR20()
        await flush()
        assert.equal(engPat.getStatus().patrol.nextAutoRunAt, null)
        nowR20 += 24 * 3600_000
        assert.equal(engPat.runScheduledTick().triggered, null)
      } finally {
        engPat.dispose()
        engB.dispose()
      }
      console.log(
        '[PASS] C2 · P2-08 (Round 20) gated publish-queue stop/dispose 0-reload cancellation, mid-run interval edits (2h->7h, 30m->120m->0), and EBUSY bench.dispose() release verified.',
      )
    }

    // 3. C3 Round 20: Truncation-boundary redaction (zero partial prefix leak), shutdown() waits for close + rmdir, helper-copy failure cleans probeDir
    {
      const boundarySecret = 'SYNTHETIC_BOUNDARY_SECRET_TOKEN_XYZ987'
      const unusedPortR20 = await new Promise((resolve, reject) => {
        const s = netMod.createServer()
        s.once('error', reject)
        s.listen(0, '127.0.0.1', () => {
          const p = s.address().port
          s.close(() => resolve(p))
        })
      })

      // (a) Secret straddling the 4096-byte capture boundary in a REAL Node child process
      const bDir = fs.mkdtempSync(path.join(tmpRoot, 'c3-r20-boundary-'))
      const bLogs = []
      const bRes = await runDualHopProbeProcess({
        binary: process.execPath,
        args: [
          '-e',
          `process.stderr.write('err host.example.test ' + 'a '.repeat(2028) + '${boundarySecret}' + ' tail\\n'); process.exit(5);`,
        ],
        probeDir: bDir,
        probeCfg: {},
        ports: [unusedPortR20],
        secrets: [boundarySecret],
        timeoutMs: 5000,
        portWaitMs: 3000,
        writeLog: (_lvl, msg) => bLogs.push(msg),
      })
      assert.equal(bRes.ok, false)
      assert.equal(fs.existsSync(bDir), false)
      assert.equal(
        bRes.redactedStderr.includes(boundarySecret.slice(0, 10)),
        false,
        'C3 R20: secret split across capture boundary must NOT leak prefix characters',
      )
      assert.equal(
        bLogs.some((m) => m.includes('SYNTHETIC_BOUNDARY')),
        false,
        'C3 R20: warning log must NOT contain boundary-split secret prefix',
      )

      // (b) createProbeManager.shutdown() waits until child close AND probeDir deletion finish!
      const createdDirs = []
      const pm = createProbeManager({
        binary: process.execPath,
        coreHome: path.join(tmpRoot, 'c3-r20-empty-home'),
        mkdtempFn: () => {
          const d = fs.mkdtempSync(path.join(tmpRoot, 'c3-r20-pm-'))
          createdDirs.push(d)
          return d
        },
      })
      const gen1 = pm.beginGeneration()
      const probePromise = pm.execute({
        gen: gen1,
        args: ['-e', 'setInterval(() => {}, 1000);'],
        probeCfg: {},
        ports: [unusedPortR20],
        authHeader: '',
        secrets: [],
      })
      // Let child actually spawn before shutdown
      await new Promise((r) => setTimeout(r, 150))
      assert.equal(createdDirs.length, 1)
      assert.equal(fs.existsSync(createdDirs[0]), true)
      await pm.shutdown()
      // Right when shutdown() resolves, child MUST be closed & probeDir MUST already be gone!
      assert.equal(
        fs.existsSync(createdDirs[0]),
        false,
        'C3 R20: shutdown() must not return before probeDir is removed',
      )
      assert.equal(pm.getActiveCount(), 0)
      assert.equal(pm.beginGeneration(), null, 'C3 R20: post-shutdown beginGeneration must be blocked')
      await probePromise

      // (c) Helper-file copy failure STILL deletes newly created probeDir!
      const copyFailDirs = []
      const pmCopyFail = createProbeManager({
        binary: process.execPath,
        coreHome: path.join(tmpRoot, 'c3-r20-empty-home'),
        mkdtempFn: () => {
          const d = fs.mkdtempSync(path.join(tmpRoot, 'c3-r20-copyfail-'))
          copyFailDirs.push(d)
          return d
        },
        copyHelperFilesFn: () => {
          throw new Error('EACCES: simulated geoip copy failure')
        },
      })
      const genCopy = pmCopyFail.beginGeneration()
      await assert.rejects(
        pmCopyFail.execute({
          gen: genCopy,
          probeCfg: {},
          ports: [unusedPortR20],
          authHeader: '',
          secrets: [],
        }),
        /EACCES/,
      )
      assert.equal(copyFailDirs.length, 1)
      assert.equal(
        fs.existsSync(copyFailDirs[0]),
        false,
        'C3 R20: helper-file copy failure must still remove probeDir',
      )
      console.log(
        '[PASS] C3 · P2-01/02 (Round 20) boundary-split secret redaction, shutdown() waiting for child close + probeDir cleanup, and helper-copy failure cleanup verified.',
      )
    }

    // --- Round 21 Codex Batch C Final Closure Test: C2 Single Irreversible Commit Boundary ---
    {
      const runC2BoundaryCase = async (mode) => {
        const dir = path.join(tmpRoot, `c2-r21-${mode}`)
        fs.mkdirSync(path.join(dir, 'profiles'), { recursive: true })
        fs.mkdirSync(path.join(dir, 'favorites'), { recursive: true })
        const cId = 'OVPN TCP 198.51.141.1:1194 C2210001'
        const cFile = '198.51.141.1-1194-tcp-client-c221000100000000.ovpn'
        const cFullPath = path.join(dir, 'profiles', cFile)
        fs.writeFileSync(
          cFullPath,
          fakeOvpn
            .replace('proto tcp', 'proto tcp-client')
            .replace('198.51.100.42', '198.51.141.1'),
          'utf8',
        )
        const cNode = {
          name: cId,
          type: 'openvpn',
          server: '198.51.141.1',
          port: 1194,
          proto: 'tcp',
        }
        const tNow = 1_776_000_000_000
        let reloads = 0
        let protectedReads = 0
        let gateQueue = null
        let releaseQueue = null
        let gateProtected = null
        let releaseProtected = null
        let gateReload = null
        let releaseReload = null
        let onProtectedEntered = null
        let onReloadEntered = null

        if (mode === 'queue_stop' || mode === 'queue_dispose') {
          gateQueue = new Promise((r) => {
            releaseQueue = r
          })
        }
        if (mode === 'protected_stop') {
          gateProtected = new Promise((r) => {
            releaseProtected = r
          })
        }
        if (mode === 'reload_stop' || mode === 'reload_dispose') {
          gateReload = new Promise((r) => {
            releaseReload = r
          })
        }

        const makePub = () =>
          createProfilePublisher({
            engineDir: dir,
            composerLib: composerModC,
            getCurrentUid: () => 'p-r21',
            readBaseProfileYaml: () => 'proxies: []\n',
            getProtectedActiveNodeNames: async () => {
              protectedReads++
              if (onProtectedEntered) onProtectedEntered()
              if (gateProtected) await gateProtected
              return []
            },
            reloadCoreConfig: async () => {
              reloads++
              if (onReloadEntered) onReloadEntered()
              if (gateReload) await gateReload
            },
            runSerialized: async (fn) => {
              if (gateQueue) await gateQueue
              return fn()
            },
          })

        const pub = makePub()
        const eng = createLineEngine({
          mihomoBin: 'mihomo',
          coreHome: path.join(dir, 'core'),
          engineDir: dir,
          composerLib: composerModC,
          qualityLib,
          nowFn: () => tNow,
          autoSchedule: false,
          getActiveConfig: () => ({
            proxies: [
              { name: 'HK-01', type: 'ss', server: 'hk-r21.example.test', port: 443 },
            ],
            'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: ['HK-01'] }],
            rules: ['MATCH,Proxy'],
          }),
          getRoleContext: () => ({
            attachedExitNames: [],
            confirmedFrontNames: ['HK-01'],
          }),
          capturePublishBaseline: () => pub.captureBaseline(),
          verifyPublishBaseline: (b) => pub.verifyBaseline(b),
          getReferencedCandidateFiles: () => pub.getReferencedCandidateFiles(),
          onPublishExits: (payload) => pub.publishOverlay(payload),
          _screenProbe: async () => ({
            total: 1,
            byProfileId: new Map([[cId, { node: cNode, fullPath: cFullPath }]]),
            rows: [
              {
                Profile: cId,
                Status: 'Passed',
                ExitIP: '203.0.113.141',
                FraudScore: 1,
                Residential: true,
                Mbps: 65,
                DelayMs: 75,
                Country: 'JP',
                Region: 'Tokyo',
                City: 'Minato',
                CheckedAt: new Date(tNow).toISOString(),
              },
            ],
            bench: { dispose: async () => {} },
            entry: { dispose: async () => {} },
          }),
        })
        eng.updateConditions({
          favoriteMode: 'auto',
          publishMode: 'combined',
          patrolIntervalMinutes: 0,
          screenIntervalHours: 2,
        })

        const flush = async () => {
          for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r))
        }

        let stopRes = null
        let stageAtReload = ''
        let cancellableAtReload = null

        const protectedHit = new Promise((r) => {
          onProtectedEntered = r
        })
        const reloadHit = new Promise((r) => {
          onReloadEntered = r
        })

        await eng.startScreen()

        if (mode === 'queue_stop') {
          await flush()
          stopRes = eng.stopScreen()
          releaseQueue()
        } else if (mode === 'queue_dispose') {
          await flush()
          eng.dispose()
          releaseQueue()
        } else if (mode === 'protected_stop') {
          await protectedHit
          stopRes = eng.stopScreen()
          releaseProtected()
        } else if (mode === 'reload_stop') {
          await reloadHit
          stageAtReload = eng.getStatus().screen.stage
          cancellableAtReload = eng.getStatus().screen.cancellable
          stopRes = eng.stopScreen()
          releaseReload()
        } else if (mode === 'reload_dispose') {
          await reloadHit
          stageAtReload = eng.getStatus().screen.stage
          cancellableAtReload = eng.getStatus().screen.cancellable
          eng.dispose()
          releaseReload()
        }

        await flush()
        const st = eng.getStatus().screen
        const rebuiltRefs = makePub().getRefsForProfile('p-r21').length
        const favCount = fs.readdirSync(path.join(dir, 'favorites')).length
        const reportsDir = path.join(dir, 'reports')
        const reportCount = fs.existsSync(reportsDir)
          ? fs.readdirSync(reportsDir).length
          : 0
        eng.dispose()
        return {
          reloads,
          protectedReads,
          rebuiltRefs,
          favCount,
          reportCount,
          stopRes,
          stageAtReload,
          cancellableAtReload,
          lastOutcome: st.lastOutcome,
          published: st.published,
          lastSuccessAt: st.lastSuccessAt,
          running: st.running,
        }
      }

      // 1. Queued in runSerialized -> cancelled, 0 reloads, 0 refs/favs/reports
      for (const m of ['queue_stop', 'queue_dispose']) {
        const res = await runC2BoundaryCase(m)
        assert.equal(res.reloads, 0, `C2 R21 ${m}: 0 reloads`)
        assert.equal(res.rebuiltRefs, 0)
        assert.equal(res.favCount, 0)
        assert.equal(res.reportCount, 0)
        assert.equal(res.lastOutcome, 'cancelled')
        assert.equal(res.lastSuccessAt, null)
        assert.equal(res.running, false)
        if (m === 'queue_stop') assert.equal(res.stopRes.cancelAccepted, true)
      }

      // 2. Stopped while awaiting single getProtectedActiveNodeNames -> cancelled, 0 reloads, 0 refs/favs/reports
      const resProt = await runC2BoundaryCase('protected_stop')
      assert.equal(resProt.protectedReads, 1)
      assert.equal(resProt.reloads, 0)
      assert.equal(resProt.rebuiltRefs, 0)
      assert.equal(resProt.favCount, 0)
      assert.equal(resProt.reportCount, 0)
      assert.equal(resProt.lastOutcome, 'cancelled')
      assert.equal(resProt.lastSuccessAt, null)
      assert.equal(resProt.stopRes.cancelAccepted, true)

      // 3. Stopped / disposed during reloadCoreConfig (AFTER commit boundary) -> stop rejected, single protected read,
      //    real commit completes AND reported state faithfully matches (succeeded, published=1, report=1, lastSuccessAt set)!
      for (const m of ['reload_stop', 'reload_dispose']) {
        const res = await runC2BoundaryCase(m)
        assert.equal(
          res.protectedReads,
          1,
          `C2 R21 ${m}: redundant 2nd getProtectedActiveNodeNames must be eliminated`,
        )
        assert.equal(res.stageAtReload, 'committing')
        assert.equal(res.cancellableAtReload, false)
        if (m === 'reload_stop') {
          assert.equal(res.stopRes.cancelAccepted, false)
          assert.equal(res.stopRes.cancelRejectedReason, 'committing')
        }
        assert.equal(res.reloads, 1)
        assert.equal(res.rebuiltRefs, 1)
        assert.equal(res.favCount, 1)
        assert.equal(res.reportCount, 1)
        assert.equal(res.lastOutcome, 'succeeded')
        assert.equal(res.published, 1)
        assert.equal(res.lastSuccessAt, 1_776_000_000_000)
        assert.equal(res.running, false)
      }

      // 4. Normal uncancelled control -> exact parity with committed reload
      const resNormal = await runC2BoundaryCase('normal')
      assert.equal(resNormal.protectedReads, 1)
      assert.equal(resNormal.reloads, 1)
      assert.equal(resNormal.rebuiltRefs, 1)
      assert.equal(resNormal.favCount, 1)
      assert.equal(resNormal.reportCount, 1)
      assert.equal(resNormal.lastOutcome, 'succeeded')
      assert.equal(resNormal.published, 1)
      assert.equal(resNormal.lastSuccessAt, 1_776_000_000_000)

      console.log(
        '[PASS] C2 · P2-08 (Round 21) single irreversible commit boundary (queue/protected cancel=0-reload vs committing reload stop/dispose rejected & faithfully reported as succeeded with 1 protected read) verified.',
      )
    }

    // =========================================================================
    // Batch D2 (Round 28): Standalone `create_profile` rejects remote creation
    // with ZERO file writes & ZERO registry mutations; local creation still works;
    // `__live_metrics { kind: 'logs' }` streams incremental parsed Mihomo logs.
    // =========================================================================
    {
      const profilesDirPath = path.join(fakeState, 'profiles')
      const filesBefore = fs.readdirSync(profilesDirPath).sort()
      const regBefore = await ipc('get_profiles')
      const countBefore = regBefore.items.length

      let remoteErr = null
      try {
        await ipc('create_profile', {
          item: {
            type: 'remote',
            name: 'Should-Not-Create',
            url: 'https://example.invalid/sub.yaml',
          },
          fileData: null,
        })
      } catch (err) {
        remoteErr = err
      }
      assert.ok(
        remoteErr,
        'D2: standalone create_profile MUST reject remote profile creation',
      )
      assert.match(String(remoteErr.message || remoteErr), /远程订阅|本地/)
      const filesAfterRemote = fs.readdirSync(profilesDirPath).sort()
      assert.deepEqual(
        filesAfterRemote,
        filesBefore,
        'D2: rejected remote create_profile MUST perform zero file writes',
      )
      const regAfterRemote = await ipc('get_profiles')
      assert.equal(
        regAfterRemote.items.length,
        countBefore,
        'D2: rejected remote create_profile MUST perform zero registry writes',
      )

      // Local YAML creation must remain intact
      await ipc('create_profile', {
        item: { type: 'local', name: 'D2-Local-Check', desc: 'local ok' },
        fileData: sampleProfile,
      })
      const regAfterLocal = await ipc('get_profiles')
      assert.equal(regAfterLocal.items.length, countBefore + 1)
      const createdLocal = regAfterLocal.items.find(
        (i) => i.name === 'D2-Local-Check',
      )
      assert.ok(createdLocal)
      assert.equal(createdLocal.type, 'local')

      // Incremental log cursor streaming from real Mihomo stdout
      const rawLogs = await ipc('get_clash_logs')
      assert.ok(Array.isArray(rawLogs) && rawLogs.length > 0)
      const logInit = await ipc('__live_metrics', {
        kind: 'logs',
        cursor: null,
      })
      assert.equal(typeof logInit.cursor, 'number')
      assert.ok(logInit.cursor > 0)
      assert.deepEqual(logInit.entries, [])
      const logFromZero = await ipc('__live_metrics', {
        kind: 'logs',
        cursor: 0,
      })
      assert.ok(
        Array.isArray(logFromZero.entries) && logFromZero.entries.length > 0,
        'D2: incremental log cursor must deliver parsed Mihomo entries',
      )
      assert.ok(
        ['debug', 'info', 'warning', 'error'].includes(
          logFromZero.entries[0].type,
        ),
      )
      assert.equal(typeof logFromZero.entries[0].payload, 'string')
      const logSteady = await ipc('__live_metrics', {
        kind: 'logs',
        cursor: logFromZero.cursor,
      })
      assert.deepEqual(logSteady.entries, [])

      console.log(
        '[PASS] Batch D2 (Round 28) standalone remote create_profile zero-write rejection, local YAML creation, and incremental Mihomo log cursor verified.',
      )
    }

    console.log(
      '[PASS] Round 5/6/7 regression matrix (URLTest auto<->fixed mode+node compensation, baseline GET failure 0-write abort, unfix missing-group & persistent type-change 0-compensation-write rejection, implicit GLOBAL rejection & mismatch, atomic runtime-config.yaml write-failure recovery) verified.',
    )

    console.log(
      '[PASS] Round 4 regression matrix (rollbackErrors reporting, stale targetUid isolation, active-exit-missing rejection, markStateUncertain pause, save/enhance strictExistingSelections, last-profile delete guard, finally candidate cleanup isolation) verified.',
    )
    console.log(
      '[PASS] Round 2 regression matrix (single-hop unfavorite + auto-GC, rapid unfavorite->refavorite, tested-only mode, stale UID reject, inner rollback pause, missing-ref throw, unregistered YAML & explicit-empty preservation, registry rollback) verified.',
    )
    console.log(
      '[PASS] Built-in engine status, condition persistence, and favorite toggle verified.',
    )
    console.log(
      '[PASS] Read-only archive auto-mount verified (allowlist enforced, zero secret leakage)!',
    )
    console.log(
      '[PASS] Imported Clash profile with YAML << merges, stripped named-pipe/TUN, and restored active A->B chain in live Mihomo!',
    )
  } finally {
    await app.shutdown()
    fs.rmSync(tmpRoot, { recursive: true, force: true, maxRetries: 3 })
  }
})().catch((e) => {
  console.error(e)
  process.exitCode = 1
})
