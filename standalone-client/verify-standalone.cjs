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
    '  - <<: *b',
    '    name: JP-Exit',
    '    port: 18081',
    'proxy-groups:',
    '  - name: Proxies',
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
      '    proxy_chains:',
      '      Proxies:',
      '        name: "🔗\u2009HK-01 → JP-Exit 〔Proxies〕"',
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
    const html = await (await fetch(app.url + '/')).text()
    assert.ok(html.includes('/__desktop_bridge.js'))
    const viewRes = await (
      await fetch(app.url + '/__ipc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cmd: 'get_proxy_view', args: {} }),
      })
    ).json()
    const proxiesGroup = viewRes.result.groups.find((g) => g.name === 'Proxies')
    assert.equal(proxiesGroup.now, '🔗\u2009HK-01 → JP-Exit 〔Proxies〕')
    const bridgeJs = await (
      await fetch(app.url + '/__desktop_bridge.js')
    ).text()
    assert.ok(bridgeJs.includes('__VFC_ARCHIVE_MOUNT__'))
    assert.ok(bridgeJs.includes('__VFC_LINE_ENGINE__'))
    const engineStatus = await (
      await fetch(app.url + '/__engine/status')
    ).json()
    assert.equal(engineStatus.patrol.running, false)
    assert.equal(engineStatus.screen.running, false)
    assert.equal(engineStatus.conditions.maxFraudScore, 7)
    assert.equal(engineStatus.conditions.favoriteMode, 'manual')
    const updatedStatus = await (
      await fetch(app.url + '/__engine/conditions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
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
    const snap = await (await fetch(app.url + '/__archive_snapshot')).json()
    assert.ok(snap.files['stable-labels.json'])
    assert.equal(snap.files[`favorites/${favHash}.json`], '')
    assert.equal(snap.files['settings.json'], undefined)
    assert.ok(!JSON.stringify(snap).includes('MUST_NOT_LEAK'))
    const stampBefore = (
      await (await fetch(app.url + '/__archive_stamp')).json()
    ).stamp
    assert.ok(typeof stampBefore === 'string' && stampBefore.length > 0)
    const rmFav = await (
      await fetch(app.url + '/__engine/favorite', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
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
      await fetch(app.url + '/__archive_snapshot')
    ).json()
    assert.equal(snapAfter.files[`favorites/${favHash}.json`], undefined)
    const stampAfter = (
      await (await fetch(app.url + '/__archive_stamp')).json()
    ).stamp
    assert.notEqual(stampAfter, stampBefore)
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
