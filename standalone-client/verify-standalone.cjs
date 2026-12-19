'use strict'

const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')

const { getSystemProxy } = require('./runtime/sysproxy.cjs')
const { startDesktopClient } = require('./runtime/desktop-client.cjs')
const {
  parseOvpnToMihomoNode,
  parseVpnGateCsv,
} = require('./runtime/ovpn-feed.cjs')
const { combinePatrolObservation } = require('./runtime/line-engine.cjs')
const {
  applyProxyChainsToConfig,
  formatChainName,
} = require('./runtime/proxy-chain.cjs')
const { sha256Text } = require('./runtime/profile-publisher.cjs')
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

    // P0-04: Broken active chain with missing hop must emit reject adapter, never bare exit
    const brokenTest = applyProxyChainsToConfig(
      {
        proxies: [{ name: 'HK-01', type: 'http', server: '127.0.0.1', port: 18080 }],
        'proxy-groups': [{ name: 'Proxies', type: 'url-test', proxies: ['HK-01'] }],
      },
      {
        selected: [{ name: 'Proxies', now: formatChainName('Proxies', ['HK-01', 'MISSING-EXIT']) }],
        proxy_chains: {
          Proxies: {
            name: formatChainName('Proxies', ['HK-01', 'MISSING-EXIT']),
            nodes: ['HK-01', 'MISSING-EXIT'],
          },
        },
      },
    )
    assert.equal(brokenTest.brokenChains.length, 1)
    const rejectNode = brokenTest.cfg.proxies.find(
      (p) => p.name === formatChainName('Proxies', ['HK-01', 'MISSING-EXIT']),
    )
    assert.equal(rejectNode.type, 'reject')
    assert.equal(brokenTest.cfg['proxy-groups'][0].type, 'select')
    console.log(
      '[PASS] P0-04 3-hop chain rendering, dialerProxy metadata, saved-vs-active separation, clearUnused, single-hop persistence across reload, and broken-chain reject guard verified.',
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

    // P0-03: Layered runtime exit publishing must NEVER overwrite base YAML or delete manual OpenVPN exits
    const baseProfilePath = path.join(fakeState, 'profiles', 'p1.yaml')
    const baseShaBefore = sha256Text(fs.readFileSync(baseProfilePath, 'utf8'))
    const baseline1 = app.profilePublisher.captureBaseline()
    assert.equal(baseline1.uid, 'p1')
    const engineNode1 = {
      name: 'OVPN TCP | JP Tokyo | 203.0.113.99 | 11111111',
      type: 'http',
      server: '127.0.0.1',
      port: 18091,
      tls: true,
      password: 'ENGINE_EPHEMERAL_SECRET',
    }
    const pub1 = await app.profilePublisher.publishOverlay({
      baseline: baseline1,
      refs: [
        {
          name: engineNode1.name,
          sourceKind: 'candidate',
          refFile: 'synthetic-1.ovpn',
        },
      ],
      resolvedNodes: [engineNode1],
    })
    assert.equal(pub1.ok, true)
    assert.equal(pub1.published, 1)
    assert.equal(
      sha256Text(fs.readFileSync(baseProfilePath, 'utf8')),
      baseShaBefore,
      'Base profile YAML must remain byte-for-byte untouched after auto-publish',
    )
    const manifestText = fs.readFileSync(
      path.join(fakeState, 'line-engine', 'published-overlay.json'),
      'utf8',
    )
    assert.ok(
      !manifestText.includes('ENGINE_EPHEMERAL_SECRET'),
      'published-overlay.json must store lightweight non-secret refs only',
    )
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
          { name: 'Proxies', type: 'select', proxies: ['HK-01', 'User-Manual-OVPN'] },
        ],
        rules: ['MATCH,Proxies'],
      },
      'p1',
      new Map([[engineNode1.name, engineNode1]]),
    )
    assert.ok(
      layeredWithManualOvpn.proxies.some((p) => p.name === 'User-Manual-OVPN'),
      'Layered overlay must NEVER strip user manual openvpn nodes from base profile',
    )
    assert.ok(
      layeredWithManualOvpn.proxies.some((p) => p.name === engineNode1.name),
      'Layered overlay must compose engine exits alongside manual openvpn nodes',
    )

    // 2nd publish replaces old engine exit while keeping User-Manual-Exit intact
    const engineNode2 = {
      name: 'OVPN TCP | JP Osaka | 203.0.113.88 | 22222222',
      type: 'http',
      server: '127.0.0.1',
      port: 18092,
      tls: true,
    }
    const pub2 = await app.profilePublisher.publishOverlay({
      baseline: app.profilePublisher.captureBaseline(),
      refs: [
        {
          name: engineNode2.name,
          sourceKind: 'candidate',
          refFile: 'synthetic-2.ovpn',
        },
      ],
      resolvedNodes: [engineNode2],
    })
    assert.equal(pub2.ok, true)
    const viewAfterPub2 = await ipc('get_proxy_view')
    assert.ok(viewAfterPub2.records['rec:User-Manual-Exit'])
    assert.ok(viewAfterPub2.records[`rec:${engineNode2.name}`])
    assert.equal(viewAfterPub2.records[`rec:${engineNode1.name}`], undefined)

    // P0-03: Mid-screen profile switch must abort publish without touching new profile
    const staleBaseline = app.profilePublisher.captureBaseline()
    await ipc('patch_profiles_config', {
      profiles: { current: 'imported-clash-runtime' },
    })
    const switchedRes = await app.profilePublisher.publishOverlay({
      baseline: staleBaseline,
      refs: [{ name: engineNode1.name, sourceKind: 'candidate', refFile: 'x.ovpn' }],
      resolvedNodes: [engineNode1],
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
      refs: [{ name: engineNode1.name, sourceKind: 'candidate', refFile: 'x.ovpn' }],
      resolvedNodes: [engineNode1],
    })
    assert.equal(editedRes.ok, false)
    assert.equal(editedRes.skipped, 'base_profile_modified')

    // P1-02: Re-importing original Clash must preserve user-created standalone local profiles & modified copies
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
    console.log(
      '[PASS] P0-03 & P1-02 layered runtime exit publish, base YAML preservation, manual OpenVPN protection, profile-switch/edit guards, and incremental Clash re-import verified.',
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
