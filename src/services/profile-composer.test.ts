import { describe, expect, it } from 'vitest'

import {
  canUseAsExit,
  canUseAsFront,
  classifyProxyRole,
  composeChainProfile,
  extractEntryDns,
  extractEntryHosts,
  hasProxyGroupCycle,
  isRegionalFront,
  parseExitNodesYaml,
  parseProfileYaml,
  ProfileComposeError,
  type ClashProxyNode,
} from './profile-composer'

const syntheticOpenVpnExit: ClashProxyNode = {
  name: 'OVPN TCP | JP Tokyo | 203.0.113.20 | A1B2C3D4',
  type: 'openvpn',
  server: '198.51.100.20',
  port: 1194,
  proto: 'tcp',
  cipher: 'AES-128-CBC',
  'remote-dns-resolve': true,
}

const syntheticHttpsExit: ClashProxyNode = {
  name: 'HTTPS | JP Osaka | 203.0.113.21 | E5F60718',
  type: 'http',
  server: 'jp-exit.example.test',
  port: 443,
  tls: true,
  sni: 'jp-exit.example.test',
}

describe('profile-composer', () => {
  it('resolves YAML 1.1 merge keys with correct precedence', () => {
    const doc = parseProfileYaml(`
base-a: &a
  type: ss
  cipher: aes-256-gcm
  udp: true
base-b: &b
  cipher: chacha20-ietf-poly1305
  port: 8388
proxies:
  - <<: [*a, *b]
    name: HK-Merged
    server: 198.51.100.5
`)
    expect(doc.proxies?.[0]).toMatchObject({
      name: 'HK-Merged',
      type: 'ss',
      cipher: 'aes-256-gcm',
      port: 8388,
      udp: true,
      server: '198.51.100.5',
    })
  })

  it('expands proxy-providers into standalone A nodes and composes dual-protocol exits while preserving rules', () => {
    const base = parseProfileYaml(`
mixed-port: 7890
mode: rule
proxy-providers:
  airport:
    type: http
    url: https://provider.example.test/sub.yaml
    filter: 'HK|JP'
    exclude-filter: 'Expired'
    exclude-type: openvpn
    override:
      additional-prefix: '[Fast] '
      additional-suffix: ' Edge'
      udp: true
      proxy-name:
        - pattern: foo
proxies:
  - name: Direct-A
    type: vmess
    server: 198.51.100.1
    port: 443
  - name: PreChained
    type: vmess
    server: 198.51.100.2
    port: 443
    dialer-proxy: Direct-A
proxy-groups:
  - name: MainRoute
    type: select
    proxies:
      - Proxies
      - DIRECT
  - name: Proxies
    type: select
    proxies:
      - Direct-A
rules:
  - DOMAIN-SUFFIX,local.test,DIRECT
  - MATCH,MainRoute
`)

    const plainHttpNotExit: ClashProxyNode = {
      name: 'Plain-HTTP',
      type: 'http',
      server: '198.51.100.99',
      port: 8080,
      tls: false,
    }
    const preChainedExit: ClashProxyNode = {
      ...syntheticOpenVpnExit,
      name: 'OVPN-PreChained',
      'dialer-proxy': 'Direct-A',
    }

    const result = composeChainProfile(
      base,
      [
        syntheticOpenVpnExit,
        syntheticHttpsExit,
        plainHttpNotExit,
        preChainedExit,
      ],
      {
        providerNodes: {
          airport: [
            {
              name: 'HK-01',
              type: 'trojan',
              server: '198.51.100.11',
              port: 443,
            },
            {
              name: 'HK-Expired',
              type: 'trojan',
              server: '198.51.100.12',
              port: 443,
            },
            {
              name: 'US-01',
              type: 'trojan',
              server: '198.51.100.13',
              port: 443,
            },
          ],
        },
      },
    )

    expect(result.group).toBe('Proxies')
    expect(result.frontNodes.map((n) => n.name)).toEqual([
      'Direct-A',
      'A | airport | [Fast] HK-01 Edge',
    ])
    expect(result.published.map((n) => n.name)).toEqual([
      syntheticOpenVpnExit.name,
      syntheticHttpsExit.name,
    ])
    expect(result.published.every((n) => !n['dialer-proxy'])).toBe(true)
    expect(result.ordinary?.name).toBe('Direct-A')
    // Earlier rules and MATCH -> MainRoute (which routes to Proxies) are preserved intact.
    expect(result.profile.rules).toEqual([
      'DOMAIN-SUFFIX,local.test,DIRECT',
      'MATCH,MainRoute',
    ])
    // Original proxy-providers remain intact.
    expect(result.profile['proxy-providers']?.airport).toBeDefined()
    // Re-parsing emitted YAML succeeds and retains the expanded provider + dual-protocol exits.
    const reparsed = parseProfileYaml(result.yaml)
    expect(
      reparsed.proxies?.some((p) => p.name === syntheticHttpsExit.name),
    ).toBe(true)
    expect(
      reparsed.proxies?.some(
        (p) => p.name === 'A | airport | [Fast] HK-01 Edge',
      ),
    ).toBe(true)
  })

  it('creates a selector group and updates MATCH when base has no matching select group', () => {
    const base = parseProfileYaml(`
proxies:
  - name: SG-01
    type: ss
    server: 198.51.100.3
    port: 8388
rules:
  - IP-CIDR,10.0.0.0/8,DIRECT
  - MATCH,DIRECT
`)
    const result = composeChainProfile(base, [syntheticOpenVpnExit])
    expect(result.group).toBe('Proxies')
    expect(result.profile['proxy-groups']?.[0]?.proxies).toEqual([
      'DIRECT',
      'SG-01',
      syntheticOpenVpnExit.name,
    ])
    expect(result.profile.rules).toEqual([
      'IP-CIDR,10.0.0.0/8,DIRECT',
      'MATCH,Proxies',
    ])
  })

  it('validates front/exit node eligibility, entry DNS extraction, and regional fronts', () => {
    expect(canUseAsFront(syntheticOpenVpnExit)).toBe(false)
    expect(canUseAsExit(syntheticOpenVpnExit)).toBe(true)
    expect(canUseAsExit(syntheticHttpsExit)).toBe(true)
    expect(
      canUseAsExit({
        name: 'BadPort',
        type: 'http',
        server: 'example.test',
        port: 70000,
        tls: true,
      }),
    ).toBe(false)

    const dns = extractEntryDns({
      dns: {
        enable: true,
        listen: '127.0.0.1:1053',
        ipv6: false,
        nameserver: ['https://dns.example.test/dns-query', '1.1.1.1#Proxies'],
        'proxy-server-nameserver': ['127.0.0.1:1053', '223.5.5.5'],
        'default-nameserver': ['114.114.114.114', '127.0.0.1:1053'],
      },
    })
    expect(dns).toEqual({
      enable: true,
      'respect-rules': false,
      ipv6: false,
      nameserver: ['https://dns.example.test/dns-query', '223.5.5.5'],
      'proxy-server-nameserver': [
        'https://dns.example.test/dns-query',
        '223.5.5.5',
      ],
      'default-nameserver': ['114.114.114.114'],
    })

    expect(isRegionalFront({ name: 'A | sub | 香港 BGP 01' })).toBe(true)
    expect(isRegionalFront({ name: 'A | sub | TW-Taipei-02' })).toBe(true)
    expect(isRegionalFront({ name: 'A | sub | JP-Tokyo-01' })).toBe(false)
  })

  it('parses dual-protocol exit lists from raw proxy lists or full Clash profiles', () => {
    const fromList = parseExitNodesYaml(`
- name: 'OVPN TCP | JP Tokyo | 203.0.113.20 | A1B2C3D4'
  type: openvpn
  server: 198.51.100.20
  port: 1194
  proto: tcp
- name: 'HTTPS | JP Osaka | 203.0.113.21 | E5F60718'
  type: http
  server: jp-exit.example.test
  port: 443
  tls: true
- name: 'Plain-HTTP-Ignored'
  type: http
  server: 198.51.100.99
  port: 8080
`)
    expect(fromList.map((n) => n.name)).toEqual([
      'OVPN TCP | JP Tokyo | 203.0.113.20 | A1B2C3D4',
      'HTTPS | JP Osaka | 203.0.113.21 | E5F60718',
    ])

    const fromMapping = parseExitNodesYaml(`
proxies:
  - name: 'HTTPS | JP Tokyo | 203.0.113.22 | 5678EF01'
    type: http
    server: jp2.example.test
    port: 443
    tls: true
`)
    expect(fromMapping).toHaveLength(1)
  })

  it('B1 · P1-04: preserves original MATCH policy reachability, default traffic, member order, and DAG acyclicity when selecting existing Beta', () => {
    // Case 1: Exact reproduced scenario (MATCH,Alpha; Alpha=[JP-01, DIRECT]; Beta=[DIRECT, HK-01]; preferredGroup=Beta)
    const baseAlphaBeta = parseProfileYaml(`
proxies:
  - name: JP-01
    type: ss
    server: 198.51.100.1
    port: 8388
  - name: HK-01
    type: ss
    server: 198.51.100.2
    port: 8388
proxy-groups:
  - name: Alpha
    type: select
    proxies: [JP-01, DIRECT]
  - name: Beta
    type: select
    proxies: [DIRECT, HK-01]
rules:
  - MATCH,Alpha
`)
    const res1 = composeChainProfile(baseAlphaBeta, [syntheticOpenVpnExit], {
      preferredGroup: 'Beta',
      preferredGroupMode: 'existing',
    })
    expect(res1.group).toBe('Beta')
    expect(res1.catchAllGroup).toBe('Alpha')
    // MATCH stays on Alpha so default traffic remains JP-01 (never flips to DIRECT!)
    expect(res1.profile.rules).toEqual(['MATCH,Alpha'])
    const alpha1 = res1.profile['proxy-groups']?.find((g) => g.name === 'Alpha')
    const beta1 = res1.profile['proxy-groups']?.find((g) => g.name === 'Beta')
    expect(alpha1?.proxies).toEqual(['JP-01', 'DIRECT', 'Beta'])
    expect(beta1?.proxies).toEqual([
      'DIRECT',
      'HK-01',
      'JP-01',
      syntheticOpenVpnExit.name,
    ])
    expect(hasProxyGroupCycle(res1.profile['proxy-groups'] ?? [])).toBe(false)

    // Case 2: Beta already routes to Alpha (Beta=[DIRECT, Alpha]) -> must NOT create Alpha->Beta->Alpha cycle!
    // Wraps MATCH in a DAG catch-all `[Alpha, Beta]` so default stays Alpha and Beta order is intact.
    const baseReverse = parseProfileYaml(`
proxies:
  - name: JP-01
    type: ss
    server: 198.51.100.1
    port: 8388
proxy-groups:
  - name: Alpha
    type: select
    proxies: [JP-01, DIRECT]
  - name: Beta
    type: select
    proxies: [DIRECT, Alpha]
rules:
  - MATCH,Alpha
`)
    const res2 = composeChainProfile(baseReverse, [syntheticOpenVpnExit], {
      preferredGroup: 'Beta',
      preferredGroupMode: 'existing',
    })
    expect(res2.group).toBe('Beta')
    expect(res2.catchAllGroup).toBe('默认分流')
    expect(res2.profile.rules).toEqual(['MATCH,默认分流'])
    const wrapper2 = res2.profile['proxy-groups']?.find(
      (g) => g.name === '默认分流',
    )
    expect(wrapper2?.proxies).toEqual(['Alpha', 'Beta'])
    const beta2 = res2.profile['proxy-groups']?.find((g) => g.name === 'Beta')
    expect(beta2?.proxies).toEqual([
      'DIRECT',
      'Alpha',
      'JP-01',
      syntheticOpenVpnExit.name,
    ])
    expect(hasProxyGroupCycle(res2.profile['proxy-groups'] ?? [])).toBe(false)

    // Case 3: Non-select MATCH (`url-test` AutoFast) + existing Beta -> wrapper preserves AutoFast default
    const baseUrlTest = parseProfileYaml(`
proxies:
  - name: JP-01
    type: ss
    server: 198.51.100.1
    port: 8388
proxy-groups:
  - name: AutoFast
    type: url-test
    proxies: [JP-01]
    url: https://www.google.co.jp
    interval: 300
  - name: Beta
    type: select
    proxies: [DIRECT, JP-01]
rules:
  - MATCH,AutoFast
`)
    const res3 = composeChainProfile(baseUrlTest, [syntheticOpenVpnExit], {
      preferredGroup: 'Beta',
      preferredGroupMode: 'existing',
    })
    expect(res3.catchAllGroup).toBe('默认分流')
    expect(res3.profile.rules).toEqual(['MATCH,默认分流'])
    expect(
      res3.profile['proxy-groups']?.find((g) => g.name === '默认分流')?.proxies,
    ).toEqual(['AutoFast', 'Beta'])
    expect(hasProxyGroupCycle(res3.profile['proxy-groups'] ?? [])).toBe(false)

    // Case 4: Distinguishes explicit existing vs explicit create & rejects unsupported FINAL rules
    expect(() =>
      composeChainProfile(baseAlphaBeta, [syntheticOpenVpnExit], {
        preferredGroup: 'MissingGroup',
        preferredGroupMode: 'existing',
      }),
    ).toThrowError(ProfileComposeError)
    expect(() =>
      composeChainProfile(baseUrlTest, [syntheticOpenVpnExit], {
        preferredGroup: 'AutoFast',
        preferredGroupMode: 'existing',
      }),
    ).toThrowError(ProfileComposeError)
    expect(() =>
      composeChainProfile(baseAlphaBeta, [syntheticOpenVpnExit], {
        preferredGroup: 'Beta',
        preferredGroupMode: 'create',
      }),
    ).toThrowError(ProfileComposeError)

    const resCreate = composeChainProfile(
      baseAlphaBeta,
      [syntheticOpenVpnExit],
      {
        preferredGroup: 'NewChain',
        preferredGroupMode: 'create',
      },
    )
    expect(resCreate.group).toBe('NewChain')
    expect(resCreate.profile.rules).toEqual(['MATCH,NewChain'])
    expect(
      resCreate.profile['proxy-groups']?.find((g) => g.name === 'NewChain')
        ?.proxies?.[0],
    ).toBe('Alpha')

    const baseFinal = parseProfileYaml(`
proxies:
  - name: JP-01
    type: ss
    server: 198.51.100.1
    port: 8388
proxy-groups:
  - name: Alpha
    type: select
    proxies: [JP-01]
rules:
  - FINAL,Alpha
`)
    expect(() =>
      composeChainProfile(baseFinal, [syntheticOpenVpnExit]),
    ).toThrowError(/FINAL/)
  })

  it('B3 · P1-05: separates plain-name TLS front vs exit roles, requires provider files explicitly, and blocks name collisions', () => {
    const plainBaseTls: ClashProxyNode = {
      name: 'HK-TLS-Front',
      type: 'http',
      server: 'hk-sub.example.test',
      port: 443,
      tls: true,
    }
    const plainAttachedHttpsExit: ClashProxyNode = {
      name: 'Tokyo',
      type: 'http',
      server: 'jp-exit.example.test',
      port: 443,
      tls: true,
    }

    // Mutually exclusive role classification across base, exit, and merged runtime contexts
    expect(classifyProxyRole(plainBaseTls, { source: 'base' })).toBe('front')
    expect(classifyProxyRole(plainBaseTls, {})).toBe('front')
    expect(classifyProxyRole(plainAttachedHttpsExit, { source: 'exit' })).toBe(
      'exit',
    )
    expect(
      classifyProxyRole(plainAttachedHttpsExit, {
        attachedExitNames: new Set(['Tokyo']),
      }),
    ).toBe('exit')
    expect(
      classifyProxyRole(plainBaseTls, {
        attachedExitNames: new Set(['Tokyo']),
      }),
    ).toBe('front')
    expect(classifyProxyRole(syntheticOpenVpnExit, { source: 'base' })).toBe(
      'exit',
    )

    // File-provider-only base without injected providerNodes surfaces PROVIDER_FILES_REQUIRED
    const fileProviderOnlyBase = parseProfileYaml(`
proxy-providers:
  corp:
    type: file
    path: ./providers/corp.yaml
proxy-groups:
  - name: Proxies
    type: select
    use: [corp]
rules:
  - MATCH,Proxies
`)
    let providerErr: unknown
    try {
      composeChainProfile(fileProviderOnlyBase, [plainAttachedHttpsExit])
    } catch (err) {
      providerErr = err
    }
    expect(providerErr).toBeInstanceOf(ProfileComposeError)
    expect((providerErr as ProfileComposeError).code).toBe(
      'PROVIDER_FILES_REQUIRED',
    )

    // With providerNodes injected (including a plain-name TLS front!), composes cleanly
    const composedProvider = composeChainProfile(
      fileProviderOnlyBase,
      [syntheticOpenVpnExit, plainAttachedHttpsExit],
      { providerNodes: { corp: [plainBaseTls] } },
    )
    expect(composedProvider.frontNodes.map((n) => n.name)).toEqual([
      'A | corp | HK-TLS-Front',
    ])
    expect(composedProvider.published.map((n) => n.name)).toEqual([
      syntheticOpenVpnExit.name,
      'Tokyo',
    ])

    // Collision 1: Provider node collides with inline base proxy
    const inlineCollisionBase = parseProfileYaml(`
proxies:
  - name: HK-01
    type: ss
    server: 198.51.100.1
    port: 8388
proxy-providers:
  airport:
    type: file
    path: providers/airport.yaml
rules:
  - MATCH,DIRECT
`)
    expect(() =>
      composeChainProfile(inlineCollisionBase, [], {
        providerNodes: {
          airport: [
            { name: 'HK-01', type: 'trojan', server: '198.51.100.9', port: 443 },
          ],
        },
      }),
    ).toThrowError(/Proxy name conflict/)

    // Collision 2: Attached exit collides with inline base proxy
    expect(() =>
      composeChainProfile(inlineCollisionBase, [
        { ...plainAttachedHttpsExit, name: 'HK-01' },
      ]),
    ).toThrowError(/Proxy name conflict/)

    // Collision 3: Attached exit collides with provider raw node name or expanded alias
    expect(() =>
      composeChainProfile(
        fileProviderOnlyBase,
        [{ ...plainAttachedHttpsExit, name: 'HK-TLS-Front' }],
        { providerNodes: { corp: [plainBaseTls] } },
      ),
    ).toThrowError(/Proxy name conflict/)
    expect(() =>
      composeChainProfile(
        fileProviderOnlyBase,
        [{ ...plainAttachedHttpsExit, name: 'A | corp | HK-TLS-Front' }],
        { providerNodes: { corp: [plainBaseTls] } },
      ),
    ).toThrowError(/Proxy name conflict/)
  })

  it('B3 · P1-05 (Round 16): supports idempotent re-composition across inline/file/http providers, blocks conflicting alias endpoints, materializes standalone file providers, and preserves confirmed base front roles', () => {
    const providerNode: ClashProxyNode = {
      name: 'HK-01',
      type: 'http',
      server: 'hk-prov.example.test',
      port: 443,
      tls: true,
    }
    const baseHttpsFront: ClashProxyNode = {
      name: 'HTTPS Tokyo',
      type: 'http',
      server: 'sub-https.example.test',
      port: 443,
      tls: true,
    }
    const secondOvpnExit: ClashProxyNode = {
      ...syntheticOpenVpnExit,
      name: 'OVPN TCP | JP Osaka | 203.0.113.55 | B3160002',
      server: '198.51.100.55',
    }

    // 1. Confirmed base front literally named `HTTPS Tokyo` stays 'front'
    expect(
      classifyProxyRole(baseHttpsFront, {
        confirmedFrontNames: new Set(['HTTPS Tokyo']),
      }),
    ).toBe('front')

    // 2. Idempotent re-compose across inline, file, and cached http providers
    const providerCases: Array<{
      kind: string
      yaml: string
      nodes: Record<string, ClashProxyNode[]>
    }> = [
      {
        kind: 'inline',
        yaml: `
proxy-providers:
  pool:
    type: inline
    payload:
      - { name: HK-01, type: http, server: hk-prov.example.test, port: 443, tls: true }
proxy-groups:
  - name: Proxies
    type: select
    use: [pool]
rules:
  - MATCH,Proxies
`,
        nodes: {},
      },
      {
        kind: 'file',
        yaml: `
proxy-providers:
  pool:
    type: file
    path: providers/pool.yaml
proxy-groups:
  - name: Proxies
    type: select
    use: [pool]
rules:
  - MATCH,Proxies
`,
        nodes: { pool: [providerNode] },
      },
      {
        kind: 'http',
        yaml: `
proxy-providers:
  pool:
    type: http
    url: https://provider.example.test/sub.yaml
    path: providers/pool-cache.yaml
proxy-groups:
  - name: Proxies
    type: select
    use: [pool]
rules:
  - MATCH,Proxies
`,
        nodes: { pool: [providerNode] },
      },
    ]

    for (const tc of providerCases) {
      const first = composeChainProfile(
        parseProfileYaml(tc.yaml),
        [syntheticHttpsExit],
        { providerNodes: tc.nodes },
      )
      // Re-compose the saved YAML from `first` while appending a second OpenVPN exit:
      const second = composeChainProfile(
        parseProfileYaml(first.yaml),
        [secondOvpnExit],
        { providerNodes: tc.nodes },
      )
      const aliasCount = (second.profile.proxies ?? []).filter(
        (p) => p.name === 'A | pool | HK-01',
      ).length
      expect(aliasCount).toBe(1)
      expect(
        second.profile.proxies?.some((p) => p.name === secondOvpnExit.name),
      ).toBe(true)
    }

    // 3. Conflicting endpoint under existing `A | pool | HK-01` alias STILL throws PROXY_NAME_CONFLICT
    const conflictingAliasBase = parseProfileYaml(`
proxies:
  - { name: 'A | pool | HK-01', type: http, server: hijack.example.test, port: 443, tls: true }
proxy-providers:
  pool:
    type: file
    path: providers/pool.yaml
rules:
  - MATCH,DIRECT
`)
    expect(() =>
      composeChainProfile(conflictingAliasBase, [], {
        providerNodes: { pool: [providerNode] },
      }),
    ).toThrowError(/Proxy name conflict/)

    // 4. Materializing a user-selected standalone file provider produces self-contained inline YAML
    const standaloneFileBase = parseProfileYaml(`
proxy-providers:
  corp:
    type: file
    path: ./local-corp.yaml
proxy-groups:
  - name: Proxies
    type: select
    use: [corp]
rules:
  - MATCH,Proxies
`)
    const materialized = composeChainProfile(
      standaloneFileBase,
      [syntheticOpenVpnExit],
      {
        providerNodes: { corp: [providerNode] },
        materializeProviders: new Set(['corp']),
      },
    )
    expect(materialized.externalFileDependencies).toEqual([])
    expect(materialized.profile['proxy-providers']?.corp?.type).toBe('inline')
    expect(materialized.profile['proxy-providers']?.corp?.path).toBeUndefined()
    expect(
      Array.isArray(materialized.profile['proxy-providers']?.corp?.payload),
    ).toBe(true)

    // 5. Round 17 B3-2: Re-composing a saved profile inherits unchanged plain-name HTTPS exit
    //    when appending a new OpenVPN exit, while rejecting inheritance if the endpoint changed!
    const baseForTwoPass = parseProfileYaml(`
proxies:
  - { name: JP-01, type: http, server: 198.51.100.1, port: 443, tls: true }
proxy-groups:
  - name: Proxies
    type: select
    proxies: [JP-01]
rules:
  - MATCH,Proxies
`)
    const plainTokyoExit: ClashProxyNode = {
      name: 'Tokyo',
      type: 'http',
      server: 'tokyo-saved.example.test',
      port: 443,
      tls: true,
    }
    const pass1 = composeChainProfile(baseForTwoPass, [plainTokyoExit])
    expect(pass1.meta.exits.map((e) => e.name)).toEqual(['Tokyo'])
    expect(pass1.meta.baseFronts.map((f) => f.name)).toEqual(['JP-01'])

    const pass2 = composeChainProfile(
      parseProfileYaml(pass1.yaml),
      [secondOvpnExit],
      { inheritedMeta: pass1.meta },
    )
    expect(pass2.meta.exits.map((e) => e.name)).toEqual([
      'Tokyo',
      secondOvpnExit.name,
    ])
    expect(pass2.meta.baseFronts.map((f) => f.name)).toEqual(['JP-01'])

    // Endpoint-changed control: Tokyo's server was modified -> MUST NOT inherit exit role!
    const mutatedYaml = pass1.yaml.replace(
      'tokyo-saved.example.test',
      'tokyo-different.example.test',
    )
    const pass2Changed = composeChainProfile(
      parseProfileYaml(mutatedYaml),
      [secondOvpnExit],
      { inheritedMeta: pass1.meta },
    )
    expect(pass2Changed.meta.exits.map((e) => e.name)).toEqual([
      secondOvpnExit.name,
    ])
    expect(pass2Changed.meta.baseFronts.map((f) => f.name)).toEqual([
      'JP-01',
      'Tokyo',
    ])
  })

  it('preserves static hosts and wires ephemeral loopback DNS listener for hosts-backed probes', () => {
    const profile = parseProfileYaml(`
dns:
  enable: true
  listen: 127.0.0.1:7874
  use-hosts: true
  use-system-hosts: false
  ipv6: false
  nameserver:
    - 119.29.29.29
    - 223.5.5.5
  proxy-server-nameserver:
    - udp://127.0.0.1:7874
hosts:
  relay.example.test: target.example.test
  multi.example.test:
    - 198.51.100.10
    - 198.51.100.11
proxies:
  - { name: JP-IEPL, type: http, server: relay.example.test, port: 443, tls: true }
rules:
  - MATCH,DIRECT
`)
    const hosts = extractEntryHosts(profile)
    expect(hosts).toEqual({
      'relay.example.test': 'target.example.test',
      'multi.example.test': ['198.51.100.10', '198.51.100.11'],
    })

    // Without hostsDnsPort: keeps upstream direct resolvers and preserves use-hosts
    const plainDns = extractEntryDns(profile)
    expect(plainDns?.['use-hosts']).toBe(true)
    expect(plainDns?.['proxy-server-nameserver']).toEqual([
      '119.29.29.29',
      '223.5.5.5',
    ])

    // With ephemeral hostsDnsPort: points proxy-server-nameserver to probe's own loopback DNS listener
    const hostsDns = extractEntryDns(profile, { hostsDnsPort: 19874 })
    expect(hostsDns?.listen).toBe('127.0.0.1:19874')
    expect(hostsDns?.['use-hosts']).toBe(true)
    expect(hostsDns?.['proxy-server-nameserver']).toEqual([
      'udp://127.0.0.1:19874',
    ])
    expect(hostsDns?.nameserver).toEqual(['119.29.29.29', '223.5.5.5'])
  })
})
