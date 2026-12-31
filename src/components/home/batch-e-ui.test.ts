import { createElement, type ContextType } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'

import {
  buildHomeChainChoices,
  validateExitSelectionTarget,
  type useHomeChain,
} from '@/hooks/use-home-chain'
import { LineArchiveContext } from '@/hooks/use-line-archive'
import zhHome from '@/locales/zh/home.json'
import type { Archive, Check, LineRecord } from '@/services/line-archive'
import { resolveLineStatus } from '@/services/line-status'
import type { ProxyViewV1 } from '@/types/proxy-view'

import { LineDashboard } from './line-dashboard'
import { LineDetails } from './line-details'
import { LinePicker } from './line-picker'

const zh = zhHome.lines

function makeLine(overrides: Partial<LineRecord> = {}): LineRecord {
  return {
    key: 'k-tokyo-1',
    profileId: 'OVPN TCP 11111111',
    label: 'OVPN TCP 11111111',
    location: '日本 东京',
    protocol: 'TCP',
    ip: '198.51.100.10',
    risk: 9,
    speed: 44.2,
    delay: 130,
    measured: '2026-12-29T01:00:00Z',
    favorite: true,
    ...overrides,
  }
}

function makeArchive(lines: LineRecord[], checks: Check[]): Archive {
  return {
    lines,
    checks,
    unreadable: 0,
    unmatched: 0,
    checking: false,
  }
}

describe('Batch E1 · UI-03 component rendering invariants', () => {
  it('renders independent active ring + IP-changed orb & never marks healthy active line broken when another favorite is offline', () => {
    const activeLine = makeLine({
      key: 'k-active',
      label: 'OVPN TCP AAAAAAAA',
      location: '日本 东京',
      ip: '198.51.100.10',
    })
    const offlineOther = makeLine({
      key: 'k-other-down',
      label: 'OVPN TCP BBBBBBBB',
      location: '日本 大阪',
      ip: '198.51.100.20',
    })

    // 1. Active line has IP drift; other line is offline -> active row keeps
    //    `data-current="true"` AND `data-tone="uncertain"` AND explicit text label.
    const archiveDrift = makeArchive(
      [activeLine, offlineOther],
      [
        {
          at: 1798509600000,
          key: 'k-active',
          state: 'ok',
          ip: '203.0.113.88',
          ms: 90,
        },
        {
          at: 1798509600000,
          key: 'k-other-down',
          state: 'failed',
          ip: '',
        },
      ],
    )

    const chain = {
      front: 'HK-IEPL-01',
      exit: 'OVPN TCP AAAAAAAA',
      groupName: 'Proxy',
      routeStatus: {
        targetCarriesDefaultTraffic: true,
        trail: ['Proxy'],
        effectiveTarget: 'Proxy',
        mode: 'rule',
        matchRule: 'MATCH,Proxy',
      },
      enableDefaultRoute: vi.fn(),
      choices: [],
      blocked: undefined,
      pending: false,
      choose: vi.fn(),
      result: undefined,
      advanced: false,
      clearResult: vi.fn(),
      ips: ['198.51.100.1', '203.0.113.88'],
      latency: 88,
    } as unknown as ReturnType<typeof useHomeChain>

    const ctx = {
      archive: archiveDrift,
      discovered: undefined,
      clearDiscovered: vi.fn(),
      reading: false,
      failed: false,
      choose: vi.fn(),
      importFiles: vi.fn(),
      refresh: vi.fn(),
      forget: vi.fn(),
    } as unknown as NonNullable<ContextType<typeof LineArchiveContext>>

    const htmlDrift = renderToStaticMarkup(
      createElement(
        LineArchiveContext,
        { value: ctx },
        createElement(LineDashboard, {
          text: zh,
          runtime: {
            chain,
            proxy: true,
            tun: false,
            mode: 'rule',
            running: true,
            onManage: vi.fn(),
          },
        }),
      ),
    )

    expect(htmlDrift).toContain('data-current="true"')
    expect(htmlDrift).toContain('data-tone="uncertain"')
    expect(htmlDrift).toContain(`aria-label="${zh.enabled} · ${zh.changed}"`)
    expect(htmlDrift).toContain('tabindex="0"')

    // 2. Active line healthy while another favorite is offline -> must NOT show
    //    `t.lost` ("线路断开") on the active connection badge!
    const archiveHealthyActive = makeArchive(
      [activeLine, offlineOther],
      [
        {
          at: 1798509600000,
          key: 'k-active',
          state: 'ok',
          ip: '198.51.100.10',
          ms: 95,
        },
        {
          at: 1798509600000,
          key: 'k-other-down',
          state: 'failed',
          ip: '',
        },
      ],
    )
    const htmlHealthy = renderToStaticMarkup(
      createElement(
        LineArchiveContext,
        { value: { ...ctx, archive: archiveHealthyActive } },
        createElement(LineDashboard, {
          text: zh,
          runtime: {
            chain: {
              ...chain,
              ips: ['198.51.100.1', '198.51.100.10'],
            } as unknown as ReturnType<typeof useHomeChain>,
            proxy: true,
            tun: false,
            mode: 'rule',
            running: true,
            onManage: vi.fn(),
          },
        }),
      ),
    )

    expect(htmlHealthy).toContain(zh.active)
    expect(htmlHealthy).not.toContain(`>${zh.lost}<`)
  })

  it('pins "不使用后置节点" first in LinePicker and never stitches new IP with stale risk/speed', () => {
    const ipChangedLine = makeLine({
      key: 'k-drift',
      label: 'OVPN TCP DRIFT001',
      location: '日本 东京',
      ip: '198.51.100.10',
      risk: 7,
      speed: 88.5,
      delay: 60,
    })
    const activeOfflineLine = makeLine({
      key: 'k-down-cur',
      label: 'OVPN TCP DOWN0001',
      location: '日本 大阪',
      ip: '198.51.100.20',
      risk: 5,
      speed: 55.0,
      delay: 75,
    })

    const driftCheck: Check = {
      at: 1798509600000,
      key: 'k-drift',
      state: 'ok',
      ip: '203.0.113.77',
      ms: 90,
    }
    const downCheck: Check = {
      at: 1798509600000,
      key: 'k-down-cur',
      state: 'failed',
      ip: '',
    }

    const pickerChain = {
      front: 'HK-IEPL-01',
      exit: 'OVPN TCP DOWN0001',
      groupName: 'Proxy',
      routeStatus: {
        targetCarriesDefaultTraffic: true,
        trail: ['Proxy'],
        effectiveTarget: 'Proxy',
        mode: 'rule',
        matchRule: 'MATCH,Proxy',
      },
      enableDefaultRoute: vi.fn(),
      choices: [
        {
          name: 'OVPN TCP DRIFT001',
          type: 'OpenVPN',
          exit: true,
          delay: 60,
          liveDelay: 55,
          offline: false,
          ip: '203.0.113.77',
          line: ipChangedLine,
          check: driftCheck,
          checking: false,
        },
        {
          name: 'OVPN TCP DOWN0001',
          type: 'OpenVPN',
          exit: true,
          delay: 75,
          liveDelay: 70,
          offline: true,
          ip: '',
          line: activeOfflineLine,
          check: downCheck,
          checking: false,
        },
      ],
      blocked: undefined,
      pending: false,
      choose: vi.fn(),
      result: undefined,
      advanced: false,
      clearResult: vi.fn(),
      ips: ['198.51.100.1', ''],
      latency: undefined,
    } as unknown as ReturnType<typeof useHomeChain>

    const html = renderToStaticMarkup(
      createElement(LinePicker, {
        chain: pickerChain,
        side: 'exit',
        text: zh,
        close: vi.fn(),
      }),
    )

    // "不使用后置节点" must appear BEFORE any exit node option
    const noneIdx = html.indexOf(zh.noExit)
    const activeIdx = html.indexOf('日本 大阪')
    const driftIdx = html.indexOf('日本 东京')
    expect(noneIdx).toBeGreaterThan(-1)
    expect(activeIdx).toBeGreaterThan(noneIdx)
    expect(driftIdx).toBeGreaterThan(activeIdx)

    // Active offline exit keeps active ring + red down tone
    expect(html).toContain('data-current="true"')
    expect(html).toContain('data-tone="down"')
    expect(html).toContain(`aria-label="${zh.enabled} · ${zh.offline}"`)

    // IP-changed exit MUST NOT stitch stale "88.5 Mbps" or "风险 7" onto the new IP
    expect(html).toContain('203.0.113.77')
    expect(html).toContain('旧 IP 198.51.100.10')
    expect(html).not.toContain('88.5 Mbps')
    expect(html).not.toContain(`${zh.risk} 7`)
  })

  it('annotates historical IP and timestamp in LineDetails when IP drifted', () => {
    const line = makeLine({
      key: 'k-drift',
      ip: '198.51.100.10',
      risk: 11,
      speed: 52.3,
      delay: 145,
      measured: '2026-12-29T01:00:00Z',
    })
    const check: Check = {
      at: 1798509600000,
      key: 'k-drift',
      state: 'ok',
      ip: '203.0.113.42',
      ms: 88,
    }
    const status = resolveLineStatus({ isCurrent: true, line, check }, zh)

    const html = renderToStaticMarkup(
      createElement(
        LineArchiveContext,
        { value: null },
        createElement(LineDetails, {
          line,
          check,
          status,
          text: zh,
          close: vi.fn(),
        }),
      ),
    )

    expect(html).toContain(`${zh.enabled} · ${zh.changed}`)
    expect(html).toContain('历史成绩 · 旧 IP 198.51.100.10')
    expect(html).toContain('203.0.113.42')
  })

  it('prevents same-name different-endpoint misattribution and blocks conflicting double-click under both check orders (Round 33 E1-1)', () => {
    const favoriteF = makeLine({
      key: 'k-tokyo-shared',
      profileId: 'OVPN TCP 192.0.2.8:1194 FFFFFFFF',
      label: 'Tokyo',
      location: '日本 东京',
      ip: '198.51.100.8',
      delay: 75,
    })

    const checkFUp: Check = {
      at: 1798509600000,
      key: 'k-tokyo-shared',
      endpoint: 'openvpn|tcp||192.0.2.8:1194',
      state: 'ok',
      ip: '198.51.100.8',
      ms: 75,
    }
    const checkADown: Check = {
      at: 1798509600000,
      key: 'k-tokyo-shared',
      endpoint: 'openvpn|tcp||192.0.2.9:1194',
      state: 'failed',
      ip: '',
    }

    const view = {
      standalone: ['HK-01', 'Tokyo'],
      groups: [
        {
          name: 'Proxy',
          type: 'Selector',
          now: 'HK-01 -> Tokyo',
          members: [
            { kind: 'node', recordId: 'HK-01', name: 'HK-01' },
            { kind: 'node', recordId: 'Tokyo', name: 'Tokyo' },
          ],
        },
      ],
      records: {
        'HK-01': {
          name: 'HK-01',
          type: 'Shadowsocks',
          history: [],
          source: { kind: 'core', proxyName: 'HK-01' },
        },
        Tokyo: {
          name: 'Tokyo',
          type: 'OpenVPN',
          history: [],
          source: { kind: 'core', proxyName: 'Tokyo' },
        },
      },
    } as unknown as ProxyViewV1

    const profile = {
      uid: 'u1',
      proxy_chains: { Proxy: { name: 'HK-01 -> Tokyo', nodes: ['HK-01', 'Tokyo'] } },
    } as unknown as IProfileItem

    // Runtime profile has exit A at 192.0.2.9:1194 (different endpoint from favorite F at 192.0.2.8:1194)
    const runtimeCfgConflict = {
      proxies: [
        { name: 'HK-01', type: 'ss', server: '198.51.100.1', port: 443 },
        {
          name: 'Tokyo',
          type: 'openvpn',
          proto: 'tcp',
          server: '192.0.2.9',
          port: 1194,
        },
      ],
    }

    // Verify BOTH check array orders produce identical verified bindings & UI
    for (const checks of [
      [checkFUp, checkADown],
      [checkADown, checkFUp],
    ]) {
      const archive: Archive = {
        ...makeArchive([favoriteF], checks),
        checkedAt: 1798509600000,
      }
      const choices = buildHomeChainChoices({
        view,
        groupName: 'Proxy',
        profile,
        runtimeCfg: runtimeCfgConflict,
        archive,
      })

      const exitA = choices.find((c) => c.name === 'Tokyo' && c.exit)
      expect(exitA).toBeDefined()
      expect(exitA?.line).toBeUndefined()
      expect(exitA?.endpoint).toBe('openvpn|tcp||192.0.2.9:1194')
      expect(exitA?.check?.state).toBe('failed')

      // Command boundary blocks double-click switching favorite F onto conflicting exit A!
      expect(
        validateExitSelectionTarget(choices, 'Tokyo', undefined, favoriteF),
      ).toBe('endpointConflict')
      expect(
        validateExitSelectionTarget(choices, 'Tokyo', 'Tokyo', favoriteF),
      ).toBe('endpointConflict')

      const chain = {
        front: 'HK-01',
        exit: 'Tokyo',
        groupName: 'Proxy',
        routeStatus: {
          targetCarriesDefaultTraffic: true,
          trail: ['Proxy'],
          matchPolicy: 'Proxy',
          targetGroup: 'Proxy',
        },
        enableDefaultRoute: vi.fn(),
        choices,
        blocked: undefined,
        pending: false,
        choose: vi.fn(),
        result: undefined,
        advanced: false,
        clearResult: vi.fn(),
        ips: ['198.51.100.1', ''],
        latency: undefined,
      } as unknown as ReturnType<typeof useHomeChain>

      const ctx = {
        archive,
        discovered: undefined,
        clearDiscovered: vi.fn(),
        reading: false,
        failed: false,
        choose: vi.fn(),
        importFiles: vi.fn(),
        refresh: vi.fn(),
        forget: vi.fn(),
      } as unknown as NonNullable<ContextType<typeof LineArchiveContext>>

      // Home Dashboard: favorite F must NOT be marked active ("使用中"), stays healthy ("可用"),
      // while hero banner accurately reflects active exit A disconnected.
      const dashHtml = renderToStaticMarkup(
        createElement(
          LineArchiveContext,
          { value: ctx },
          createElement(LineDashboard, {
            text: zh,
            runtime: {
              chain,
              proxy: true,
              tun: false,
              mode: 'rule',
              running: true,
              onManage: vi.fn(),
            },
          }),
        ),
      )
      expect(dashHtml).not.toContain('data-current="true"')
      expect(dashHtml).not.toContain(`${zh.enabled} · ${zh.ok}`)
      expect(dashHtml).toContain(`aria-label="${zh.ok}"`)
      expect(dashHtml).toContain('data-tone="up"')
      expect(dashHtml).toContain(zh.lost)

      // LinePicker: runtime exit A is active AND offline
      const pickerHtml = renderToStaticMarkup(
        createElement(LinePicker, {
          chain,
          side: 'exit',
          text: zh,
          close: vi.fn(),
        }),
      )
      expect(pickerHtml).toContain('data-current="true"')
      expect(pickerHtml).toContain('data-tone="down"')
      expect(pickerHtml).toContain(`aria-label="${zh.enabled} · ${zh.offline}"`)
    }

    // Reverse check: active A is healthy, same-name favorite F is offline -> MUST NOT mark A broken!
    const archiveReverse: Archive = {
      ...makeArchive(
        [favoriteF],
        [
          {
            at: 1798509600000,
            key: 'k-tokyo-shared',
            endpoint: 'openvpn|tcp||192.0.2.8:1194',
            state: 'failed',
            ip: '',
          },
          {
            at: 1798509600000,
            key: 'k-tokyo-shared',
            endpoint: 'openvpn|tcp||192.0.2.9:1194',
            state: 'ok',
            ip: '198.51.100.9',
            ms: 68,
          },
        ],
      ),
      checkedAt: 1798509600000,
    }
    const reverseChoices = buildHomeChainChoices({
      view,
      groupName: 'Proxy',
      profile,
      runtimeCfg: runtimeCfgConflict,
      archive: archiveReverse,
    })
    const reverseDashHtml = renderToStaticMarkup(
      createElement(
        LineArchiveContext,
        {
          value: {
            archive: archiveReverse,
            discovered: undefined,
            clearDiscovered: vi.fn(),
            reading: false,
            failed: false,
            choose: vi.fn(),
            importFiles: vi.fn(),
            refresh: vi.fn(),
            forget: vi.fn(),
          } as unknown as NonNullable<ContextType<typeof LineArchiveContext>>,
        },
        createElement(LineDashboard, {
          text: zh,
          runtime: {
            chain: {
              front: 'HK-01',
              exit: 'Tokyo',
              groupName: 'Proxy',
              routeStatus: {
                targetCarriesDefaultTraffic: true,
                trail: ['Proxy'],
                matchPolicy: 'Proxy',
                targetGroup: 'Proxy',
              },
              enableDefaultRoute: vi.fn(),
              choices: reverseChoices,
              blocked: undefined,
              pending: false,
              choose: vi.fn(),
              result: undefined,
              advanced: false,
              clearResult: vi.fn(),
              ips: ['198.51.100.1', ''],
              latency: 68,
            } as unknown as ReturnType<typeof useHomeChain>,
            proxy: true,
            tun: false,
            mode: 'rule',
            running: true,
            onManage: vi.fn(),
          },
        }),
      ),
    )
    expect(reverseDashHtml).toContain(zh.active)
    expect(reverseDashHtml).not.toContain(`>${zh.lost}<`)

    // Positive control: matching endpoint (192.0.2.8:1194) binds favorite F and allows switch
    const matchingChoices = buildHomeChainChoices({
      view,
      groupName: 'Proxy',
      profile,
      runtimeCfg: {
        proxies: [
          { name: 'HK-01', type: 'ss', server: '198.51.100.1', port: 443 },
          {
            name: 'Tokyo',
            type: 'openvpn',
            proto: 'tcp',
            server: '192.0.2.8',
            port: 1194,
          },
        ],
      },
      archive: makeArchive([favoriteF], [checkFUp]),
    })
    expect(matchingChoices.find((c) => c.name === 'Tokyo')?.line?.key).toBe(
      favoriteF.key,
    )
    expect(
      validateExitSelectionTarget(matchingChoices, 'Tokyo', undefined, favoriteF),
    ).toBe('ok')
  })

  it('separates group-selected from active default route in both LineDashboard and LinePicker (Round 33 E1-2)', () => {
    const osaka = makeLine({
      key: 'k-osaka',
      label: 'Osaka',
      location: '日本 大阪',
      delay: 70,
      ip: '198.51.100.11',
    })
    const tokyo = makeLine({
      key: 'k-tokyo',
      label: 'Tokyo',
      location: '日本 东京',
      delay: 120,
      ip: '198.51.100.12',
    })
    const nagoya = makeLine({
      key: 'k-nagoya',
      label: 'Nagoya',
      location: '日本 名古屋',
      delay: 190,
      ip: '198.51.100.13',
    })
    const checks: Check[] = [
      { at: 1798509600000, key: 'k-osaka', state: 'ok', ip: osaka.ip, ms: 70 },
      { at: 1798509600000, key: 'k-tokyo', state: 'ok', ip: tokyo.ip, ms: 120 },
      { at: 1798509600000, key: 'k-nagoya', state: 'ok', ip: nagoya.ip, ms: 190 },
    ]
    const archive = makeArchive([tokyo, nagoya, osaka], checks)
    const choices = [tokyo, nagoya, osaka].map((line, i) => ({
      name: line.label,
      type: 'OpenVPN',
      exit: true,
      line,
      check: checks.find((c) => c.key === line.key),
      checking: false,
      offline: false,
      ip: line.ip,
      delay: line.delay ?? undefined,
      liveDelay: undefined,
      endpoint: `openvpn|tcp|192.0.2.${20 + i}:1194`,
    }))

    const makeChainForTraffic = (carriesDefault: boolean) =>
      ({
        front: 'HK-01',
        exit: 'Tokyo',
        groupName: 'Beta',
        routeStatus: {
          targetCarriesDefaultTraffic: carriesDefault,
          trail: carriesDefault ? ['Alpha', 'Beta'] : ['Alpha', 'JP-01'],
          matchPolicy: 'Alpha',
          targetGroup: 'Beta',
        },
        enableDefaultRoute: vi.fn(),
        choices,
        blocked: undefined,
        pending: false,
        choose: vi.fn(),
        result: undefined,
        advanced: false,
        clearResult: vi.fn(),
        ips: ['198.51.100.1', tokyo.ip],
        latency: 45,
      }) as unknown as ReturnType<typeof useHomeChain>

    const ctx = {
      archive,
      discovered: undefined,
      clearDiscovered: vi.fn(),
      reading: false,
      failed: false,
      choose: vi.fn(),
      importFiles: vi.fn(),
      refresh: vi.fn(),
      forget: vi.fn(),
    } as unknown as NonNullable<ContextType<typeof LineArchiveContext>>

    // 1. Default traffic NOT via Beta -> NEITHER Dashboard nor Picker pins Tokyo or marks "使用中"
    const inactiveChain = makeChainForTraffic(false)
    const dashInactive = renderToStaticMarkup(
      createElement(
        LineArchiveContext,
        { value: ctx },
        createElement(LineDashboard, {
          text: zh,
          runtime: {
            chain: inactiveChain,
            proxy: true,
            tun: false,
            mode: 'rule',
            running: true,
            onManage: vi.fn(),
          },
        }),
      ),
    )
    const pickerInactive = renderToStaticMarkup(
      createElement(LinePicker, {
        chain: inactiveChain,
        side: 'exit',
        text: zh,
        close: vi.fn(),
      }),
    )

    expect(dashInactive).not.toContain('data-current="true"')
    expect(pickerInactive).not.toContain('data-current="true"')
    expect(pickerInactive).not.toContain(`${zh.enabled} · `)
    expect(pickerInactive).toContain(`(${zh.groupSelected})`)
    // Both views order identically: Osaka (70ms) < Tokyo (120ms) < Nagoya (190ms)
    expect(dashInactive.indexOf('日本 大阪')).toBeLessThan(
      dashInactive.indexOf('日本 东京'),
    )
    expect(dashInactive.indexOf('日本 东京')).toBeLessThan(
      dashInactive.indexOf('日本 名古屋'),
    )
    expect(pickerInactive.indexOf('日本 大阪')).toBeLessThan(
      pickerInactive.indexOf('日本 东京'),
    )
    expect(pickerInactive.indexOf('日本 东京')).toBeLessThan(
      pickerInactive.indexOf('日本 名古屋'),
    )

    // 2. Enable default route -> BOTH Dashboard and Picker pin Tokyo first with "使用中"
    const activeChain = makeChainForTraffic(true)
    const dashActive = renderToStaticMarkup(
      createElement(
        LineArchiveContext,
        { value: ctx },
        createElement(LineDashboard, {
          text: zh,
          runtime: {
            chain: activeChain,
            proxy: true,
            tun: false,
            mode: 'rule',
            running: true,
            onManage: vi.fn(),
          },
        }),
      ),
    )
    const pickerActive = renderToStaticMarkup(
      createElement(LinePicker, {
        chain: activeChain,
        side: 'exit',
        text: zh,
        close: vi.fn(),
      }),
    )

    expect(dashActive).toContain('data-current="true"')
    expect(pickerActive).toContain('data-current="true"')
    expect(dashActive).toContain(`aria-label="${zh.enabled} · ${zh.ok}"`)
    expect(pickerActive).toContain(`aria-label="${zh.enabled} · ${zh.ok}"`)
    expect(dashActive.indexOf('日本 东京')).toBeLessThan(
      dashActive.indexOf('日本 大阪'),
    )
    expect(pickerActive.indexOf('日本 东京')).toBeLessThan(
      pickerActive.indexOf('日本 大阪'),
    )
  })

  it('keeps clicked patrol check IP separate from live observedIp in LineDetails (Round 34 E1 memo)', () => {
    const line = makeLine({
      key: 'k-same-ep',
      ip: '198.51.100.8',
      risk: 5,
      speed: 40,
      delay: 90,
    })
    const historicalCheck: Check = {
      at: 1798509600000,
      key: 'k-same-ep',
      state: 'ok',
      ip: '198.51.100.8',
      ms: 85,
    }
    const status = resolveLineStatus(
      {
        isCurrent: true,
        line,
        check: historicalCheck,
        observedIp: '203.0.113.77',
      },
      zh,
    )
    const html = renderToStaticMarkup(
      createElement(
        LineArchiveContext,
        { value: null },
        createElement(LineDetails, {
          line,
          check: historicalCheck,
          status,
          observedIp: '203.0.113.77',
          text: zh,
          close: vi.fn(),
        }),
      ),
    )
    expect(html).toContain(`<dt>${zh.checkedIp}</dt><dd>198.51.100.8</dd>`)
    expect(html).toContain('<dt>当前实测 IP</dt><dd>203.0.113.77</dd>')
  })
})
