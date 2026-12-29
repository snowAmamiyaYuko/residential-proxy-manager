import { createElement, type ContextType } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'

import type { useHomeChain } from '@/hooks/use-home-chain'
import { LineArchiveContext } from '@/hooks/use-line-archive'
import zhHome from '@/locales/zh/home.json'
import type { Archive, Check, LineRecord } from '@/services/line-archive'
import { resolveLineStatus } from '@/services/line-status'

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
})
