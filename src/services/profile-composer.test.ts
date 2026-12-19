import { describe, expect, it } from 'vitest'

import {
  canUseAsExit,
  canUseAsFront,
  composeChainProfile,
  extractEntryDns,
  isRegionalFront,
  parseExitNodesYaml,
  parseProfileYaml,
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
})
