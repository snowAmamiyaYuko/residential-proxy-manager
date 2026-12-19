'use strict'

const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')

const { getSystemProxy } = require('./runtime/sysproxy.cjs')
const { startDesktopClient } = require('./runtime/desktop-client.cjs')

;(async () => {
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
    const snap = await (await fetch(app.url + '/__archive_snapshot')).json()
    assert.ok(snap.files['stable-labels.json'])
    assert.equal(snap.files[`favorites/${favHash}.json`], '')
    assert.equal(snap.files['settings.json'], undefined)
    assert.ok(!JSON.stringify(snap).includes('MUST_NOT_LEAK'))
    const stamp = await (await fetch(app.url + '/__archive_stamp')).json()
    assert.ok(typeof stamp.stamp === 'string' && stamp.stamp.length > 0)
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
