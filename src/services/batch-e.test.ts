import { describe, expect, it, vi } from 'vitest'

import zhHome from '@/locales/zh/home.json'
import {
  APPEARANCE_DEFAULTS,
  clampOpacity,
  computeAppearanceCssVars,
  syncAppearanceToRoot,
} from '@/services/client-appearance'
import { CLIENT_SKINS } from '@/services/client-skins'
import type { Check, LineRecord } from '@/services/line-archive'
import {
  createLineEngineCoordinator,
  type LineEngineBridge,
  type LineEngineStatus,
} from '@/services/line-engine-bridge'
import {
  compareExitLines,
  latencyTier,
  normalizeDelayMs,
  resolveLineStatus,
} from '@/services/line-status'

const zhLabels = zhHome.lines

function makeLine(overrides: Partial<LineRecord> = {}): LineRecord {
  return {
    key: 'k-default',
    profileId: 'OVPN TCP 00000001',
    label: 'OVPN TCP 00000001',
    location: '日本 东京',
    protocol: 'TCP',
    ip: '198.51.100.10',
    risk: 12,
    speed: 35.4,
    delay: 140,
    measured: '2026-12-29T01:00:00Z',
    favorite: true,
    ...overrides,
  }
}

function makeCheck(overrides: Partial<Check> = {}): Check {
  return {
    at: 1798509600000,
    key: 'k-default',
    state: 'ok',
    ip: '198.51.100.10',
    ms: 110,
    ...overrides,
  }
}

function makeEngineStatus(
  uid: string,
  revision: number,
  overrides: Partial<LineEngineStatus> = {},
): LineEngineStatus {
  return {
    overlay: {
      uid,
      revision,
      updatedAt: 1700000000000 + revision * 1000,
      paused: false,
    },
    patrol: {
      running: false,
      stage: '',
      done: 0,
      total: 0,
      lastAt: null,
      lastIssue: '',
    },
    screen: {
      running: false,
      stage: '',
      done: 0,
      total: 0,
      passed: 0,
      pruned: 0,
      published: 0,
      lastAt: null,
      lastError: '',
    },
    conditions: {
      maxFraudScore: 25,
      requireResidential: true,
      minMbps: 20,
      maxDelayMs: 600,
      publishMode: 'combined',
      favoriteMode: 'manual',
      publishLimit: 20,
      parallel: 4,
      speedTestMiB: 2,
      patrolIntervalMinutes: 60,
      screenIntervalHours: 0,
    },
    counts: { favorites: 1, cachedProfiles: 2, frozenCooldowns: 0 },
    ...overrides,
  }
}

describe('Batch E1 · UI-03: Unified line status, delay & deterministic sorting', () => {
  it('normalizes invalid latencies and maps latency tiers consistently', () => {
    expect(normalizeDelayMs(0)).toBeNull()
    expect(normalizeDelayMs(-5)).toBeNull()
    expect(normalizeDelayMs(16000)).toBeNull()
    expect(normalizeDelayMs(Number.NaN)).toBeNull()
    expect(normalizeDelayMs(99.6)).toBe(100)

    expect(latencyTier(80)).toBe('fast')
    expect(latencyTier(150)).toBe('good')
    expect(latencyTier(480)).toBe('slow')
    expect(latencyTier(750)).toBe('bad')
    expect(latencyTier(0)).toBeUndefined()
  })

  it('decouples active ring from health color across active healthy/offline/ip-changed/checking states', () => {
    const line = makeLine({ ip: '198.51.100.10', delay: 180, speed: 42.5, risk: 8 })

    const activeHealthy = resolveLineStatus(
      {
        isCurrent: true,
        line,
        check: makeCheck({ state: 'ok', ip: '198.51.100.10', ms: 120 }),
        liveDelay: 95,
      },
      zhLabels,
    )
    expect(activeHealthy.isCurrent).toBe(true)
    expect(activeHealthy.orbTone).toBe('up')
    expect(activeHealthy.orbLabel).toBe(`${zhLabels.enabled} · ${zhLabels.ok}`)
    expect(activeHealthy.effectiveDelay).toBe(95) // liveDelay > patrolDelay > screenedDelay
    expect(activeHealthy.qualityValid).toBe(true)

    const activeOffline = resolveLineStatus(
      {
        isCurrent: true,
        line,
        check: makeCheck({ state: 'failed', ip: '', ms: undefined }),
        offline: true,
      },
      zhLabels,
    )
    expect(activeOffline.isCurrent).toBe(true)
    expect(activeOffline.health).toBe('down')
    expect(activeOffline.orbTone).toBe('down')
    expect(activeOffline.orbLabel).toBe(`${zhLabels.enabled} · ${zhLabels.offline}`)
    expect(activeOffline.qualityValid).toBe(false)
    expect(activeOffline.effectiveDelay).toBeNull()
    expect(activeOffline.effectiveSpeed).toBeNull()
    expect(activeOffline.effectiveRisk).toBeNull()

    const activeIpChanged = resolveLineStatus(
      {
        isCurrent: true,
        line,
        check: makeCheck({ state: 'ok', ip: '203.0.113.99', ms: 85 }),
        liveDelay: 70,
      },
      zhLabels,
    )
    expect(activeIpChanged.isCurrent).toBe(true)
    expect(activeIpChanged.ipChanged).toBe(true)
    expect(activeIpChanged.health).toBe('uncertain')
    expect(activeIpChanged.orbTone).toBe('uncertain')
    expect(activeIpChanged.orbLabel).toBe(
      `${zhLabels.enabled} · ${zhLabels.changed}`,
    )
    // Stale scores MUST be invalidated on IP drift so they cannot enter sorting
    expect(activeIpChanged.qualityValid).toBe(false)
    expect(activeIpChanged.effectiveDelay).toBeNull()
    expect(activeIpChanged.effectiveSpeed).toBeNull()
    expect(activeIpChanged.effectiveRisk).toBeNull()
    expect(activeIpChanged.displayIp).toBe('203.0.113.99')
    expect(activeIpChanged.historicalIp).toBe('198.51.100.10')

    const activeChecking = resolveLineStatus(
      {
        isCurrent: true,
        line,
        check: makeCheck({ state: 'ok' }),
        checking: true,
      },
      zhLabels,
    )
    expect(activeChecking.isCurrent).toBe(true)
    expect(activeChecking.orbTone).toBe('checking')
    expect(activeChecking.orbLabel).toBe(
      `${zhLabels.enabled} · ${zhLabels.checking}`,
    )
  })

  it('produces identical deterministic ordering across Home Dashboard and LinePicker on full synthetic matrix', () => {
    const matrix = [
      // Active exit even if offline must stay pinned to top
      {
        id: 'active-offline',
        favorite: true,
        status: resolveLineStatus(
          {
            isCurrent: true,
            line: makeLine({ key: 'active-offline', location: '日本 东京', delay: 50 }),
            check: makeCheck({ state: 'failed', ms: undefined }),
          },
          zhLabels,
        ),
      },
      // Healthy non-favorite faster than healthy favorite
      {
        id: 'up-fast-nonfav',
        favorite: false,
        status: resolveLineStatus(
          {
            isCurrent: false,
            line: makeLine({
              key: 'up-fast-nonfav',
              location: '日本 东京',
              favorite: false,
              delay: 200,
              speed: 50,
              risk: 10,
            }),
            check: makeCheck({ state: 'ok', ms: 80 }),
          },
          zhLabels,
        ),
      },
      // Same-city same-name tied delay, higher speed wins
      {
        id: 'up-tie-high-speed',
        favorite: true,
        status: resolveLineStatus(
          {
            isCurrent: false,
            line: makeLine({
              key: 'up-tie-high-speed',
              location: '日本 东京',
              delay: 120,
              speed: 65,
              risk: 15,
            }),
            check: makeCheck({ state: 'ok', ms: 120 }),
          },
          zhLabels,
        ),
      },
      // Tied delay & speed, lower risk wins
      {
        id: 'up-tie-low-risk',
        favorite: true,
        status: resolveLineStatus(
          {
            isCurrent: false,
            line: makeLine({
              key: 'up-tie-low-risk',
              location: '日本 东京',
              delay: 120,
              speed: 65,
              risk: 5,
            }),
            check: makeCheck({ state: 'ok', ms: 120 }),
          },
          zhLabels,
        ),
      },
      // Identical metrics -> stableId tie-break
      {
        id: 'up-tie-id-a',
        favorite: true,
        status: resolveLineStatus(
          {
            isCurrent: false,
            line: makeLine({
              key: 'up-tie-id-a',
              location: '日本 东京',
              delay: 120,
              speed: 65,
              risk: 5,
            }),
            check: makeCheck({ state: 'ok', ms: 120 }),
          },
          zhLabels,
        ),
      },
      // Checking node sits between up and uncertain/untested
      {
        id: 'checking-node',
        favorite: true,
        status: resolveLineStatus(
          {
            isCurrent: false,
            line: makeLine({ key: 'checking-node', delay: 60 }),
            checking: true,
          },
          zhLabels,
        ),
      },
      // IP-changed node has invalidated scores -> cannot outrank healthy nodes even with low historical delay
      {
        id: 'ip-changed-node',
        favorite: true,
        status: resolveLineStatus(
          {
            isCurrent: false,
            line: makeLine({ key: 'ip-changed-node', ip: '198.51.100.1', delay: 30, speed: 99, risk: 0 }),
            check: makeCheck({ state: 'ok', ip: '203.0.113.55', ms: 30 }),
          },
          zhLabels,
        ),
      },
      // Untested with missing metrics
      {
        id: 'untested-missing',
        favorite: true,
        status: resolveLineStatus(
          {
            isCurrent: false,
            line: makeLine({ key: 'untested-missing', delay: null, speed: null, risk: null }),
          },
          zhLabels,
        ),
      },
      // Offline non-current sinks to bottom
      {
        id: 'down-node',
        favorite: true,
        status: resolveLineStatus(
          {
            isCurrent: false,
            line: makeLine({ key: 'down-node', delay: 20, speed: 100, risk: 0 }),
            check: makeCheck({ state: 'failed', ms: undefined }),
          },
          zhLabels,
        ),
      },
    ]

    const toEntries = () =>
      matrix.map((m) => ({
        status: m.status,
        favorite: m.favorite,
        stableId: m.id,
      }))

    // Delay-sort mode (Home Dashboard & Picker delay-sort): favorite weight removed
    const homeOrder = [...toEntries()]
      .sort((a, b) => compareExitLines(a, b, { preferFavorites: false }))
      .map((e) => e.stableId)
    const pickerDelayOrder = [...toEntries()]
      .reverse()
      .sort((a, b) => compareExitLines(a, b, { preferFavorites: false }))
      .map((e) => e.stableId)

    expect(homeOrder).toEqual(pickerDelayOrder)
    expect(homeOrder).toEqual([
      'active-offline',
      'up-fast-nonfav',
      'up-tie-id-a',
      'up-tie-low-risk',
      'up-tie-high-speed',
      'checking-node',
      'ip-changed-node',
      'untested-missing',
      'down-node',
    ])

    // Picker default mode (`preferFavorites: true`): favorite weight applies within same health group
    const pickerDefaultOrder = [...toEntries()]
      .sort((a, b) => compareExitLines(a, b, { preferFavorites: true }))
      .map((e) => e.stableId)
    expect(pickerDefaultOrder.slice(0, 5)).toEqual([
      'active-offline',
      'up-tie-id-a',
      'up-tie-low-risk',
      'up-tie-high-speed',
      'up-fast-nonfav',
    ])
    expect(pickerDefaultOrder.at(-1)).toBe('down-node')
  })
})

describe('Batch E2 · UI-04: Dual-skin appearance & independent 3-slider opacity matrix', () => {
  it('enforces defaults (0/58/62) and 1% step clamping', () => {
    expect(APPEARANCE_DEFAULTS).toEqual({
      shade: 0,
      cardShade: 58,
      subpageShade: 62,
    })
    expect(clampOpacity(-12, 58)).toBe(0)
    expect(clampOpacity(125, 58)).toBe(100)
    expect(clampOpacity(50.4, 58)).toBe(50)
    expect(clampOpacity(50.6, 58)).toBe(51)
    expect(clampOpacity(Number.NaN, 62)).toBe(62)
  })

  it('keeps background, home card, and subpage/dialog sliders strictly isolated across both skins at 0%/50%/100%', () => {
    const levels = [0, 50, 100] as const

    for (const skin of CLIENT_SKINS) {
      // 1. Vary background shade only -> card & subpage vars stay identical
      const bgSnapshots = levels.map((shade) =>
        computeAppearanceCssVars(skin, {
          shade,
          cardShade: 58,
          subpageShade: 62,
        }),
      )
      expect(bgSnapshots.map((v) => v['--shade'])).toEqual(['0', '0.5', '1'])
      for (const vars of bgSnapshots) {
        expect(vars['--card-alpha']).toBe('58%')
        expect(vars['--card-blur']).toBe('5.8px')
        expect(vars['--sub-alpha']).toBe('62%')
        expect(vars['--sub-blur']).toBe('7.44px')
      }

      // 2. Vary home card shade only -> background & subpage vars stay identical
      const cardSnapshots = levels.map((cardShade) =>
        computeAppearanceCssVars(skin, {
          shade: 0,
          cardShade,
          subpageShade: 62,
        }),
      )
      expect(cardSnapshots.map((v) => v['--card-alpha'])).toEqual([
        '0%',
        '50%',
        '100%',
      ])
      expect(cardSnapshots.map((v) => v['--card-blur'])).toEqual([
        '0px',
        '5px',
        '10px',
      ])
      for (const vars of cardSnapshots) {
        expect(vars['--shade']).toBe('0')
        expect(vars['--sub-alpha']).toBe('62%')
        expect(vars['--sub-blur']).toBe('7.44px')
      }

      // 3. Vary subpage/dialog shade only -> background & home card vars stay identical
      const subSnapshots = levels.map((subpageShade) =>
        computeAppearanceCssVars(skin, {
          shade: 0,
          cardShade: 58,
          subpageShade,
        }),
      )
      expect(subSnapshots.map((v) => v['--sub-alpha'])).toEqual([
        '0%',
        '50%',
        '100%',
      ])
      expect(subSnapshots.map((v) => v['--sub-blur'])).toEqual([
        '0px',
        '6px',
        '12px',
      ])
      expect(subSnapshots[0]['--sub-card']).toBe(
        'color-mix(in srgb,var(--surface) 0%,transparent)',
      )
      expect(subSnapshots[1]['--sub-card']).toBe(
        'color-mix(in srgb,var(--surface) 50%,transparent)',
      )
      expect(subSnapshots[2]['--sub-card']).toBe(
        'color-mix(in srgb,var(--surface) 100%,transparent)',
      )
      for (const vars of subSnapshots) {
        expect(vars['--shade']).toBe('0')
        expect(vars['--card-alpha']).toBe('58%')
        expect(vars['--card-blur']).toBe('5.8px')
      }
    }
  })

  it('syncs data-skin and opacity CSS vars onto document root for MUI Portals while preserving slider values on skin switch', () => {
    const attrs = new Map<string, string>()
    const styles = new Map<string, string>()
    const fakeRoot = {
      setAttribute: (k: string, v: string) => attrs.set(k, v),
      style: {
        setProperty: (k: string, v: string) => styles.set(k, v),
      },
    } as unknown as HTMLElement

    const values = { shade: 15, cardShade: 44, subpageShade: 73 }
    const [daySkin, moonSkin] = CLIENT_SKINS

    syncAppearanceToRoot(fakeRoot, daySkin, values)
    expect(attrs.get('data-skin')).toBe('sun')
    expect(styles.get('--shade')).toBe('0.15')
    expect(styles.get('--card-alpha')).toBe('44%')
    expect(styles.get('--sub-alpha')).toBe('73%')
    expect(styles.get('--sub-blur')).toBe('8.76px')

    // Switching skin updates data-skin & art without resetting slider percentages
    syncAppearanceToRoot(fakeRoot, moonSkin, values)
    expect(attrs.get('data-skin')).toBe('moon')
    expect(styles.get('--shade')).toBe('0.15')
    expect(styles.get('--card-alpha')).toBe('44%')
    expect(styles.get('--sub-alpha')).toBe('73%')
    expect(styles.get('--portrait')).toContain(moonSkin.art)
  })
})

describe('Round 30 D1 memo: targetOverlay guards interleaved v0->v1(other)->v2(mine) + transient status() error', () => {
  it('does not short-circuit on earlier unrelated v1 refresh when mutation committed v2 and status() transiently throws', async () => {
    let statusCalls = 0
    const bridge: LineEngineBridge = {
      status: vi.fn(async () => {
        statusCalls += 1
        if (statusCalls === 1) return makeEngineStatus('u1', 0)
        if (statusCalls === 2) return makeEngineStatus('u1', 1) // unrelated publish v1
        if (statusCalls === 3) throw new Error('transient IPC error')
        return makeEngineStatus('u1', 2) // recovered poll observes our v2
      }),
      startPatrol: vi.fn(),
      stopPatrol: vi.fn(),
      startScreen: vi.fn(),
      stopScreen: vi.fn(),
      updateConditions: vi.fn(),
      toggleFavorite: vi.fn(),
    }

    const refreshes: string[] = []
    const coordinator = createLineEngineCoordinator(bridge, {
      fastIntervalMs: 60000,
      idleIntervalMs: 60000,
    })
    const unreg = coordinator.registerRefreshHandler(async (kind) => {
      refreshes.push(kind)
    })

    // Initial poll sees v0
    await coordinator.pollOnce()
    expect(coordinator.getSnapshot()?.overlay?.revision).toBe(0)

    // Interleaved unrelated poll observes v1 -> runs publish refresh #1
    await coordinator.pollOnce()
    expect(coordinator.getSnapshot()?.overlay?.revision).toBe(1)
    expect(refreshes).toEqual(['publish'])

    // Our mutation started from v0 and committed v2, returning targetOverlay v2.
    // Status read #3 throws transiently: must NOT reuse v1!
    const outcome = await coordinator.awaitMutationSync({
      baseUid: 'u1',
      baseRevision: 0,
      targetOverlay: { uid: 'u1', revision: 2, paused: false },
      synced: true,
    })
    expect(outcome.deferredToNextPoll).toBe(true)
    expect(outcome.refreshCompleted).toBe(false)
    expect(refreshes).toEqual(['publish'])

    // Next recovered poll observes v2 -> triggers publish refresh #2 cleanly
    await coordinator.pollOnce()
    expect(coordinator.getSnapshot()?.overlay?.revision).toBe(2)
    expect(refreshes).toEqual(['publish', 'publish'])

    unreg()
    coordinator.dispose()
  })

  it('reuses v2 single-flight refresh if concurrent poll already observed v2 before transient status() throw', async () => {
    let statusCalls = 0
    const bridge: LineEngineBridge = {
      status: vi.fn(async () => {
        statusCalls += 1
        if (statusCalls === 1) return makeEngineStatus('u1', 0)
        if (statusCalls === 2) return makeEngineStatus('u1', 2)
        throw new Error('transient IPC error')
      }),
      startPatrol: vi.fn(),
      stopPatrol: vi.fn(),
      startScreen: vi.fn(),
      stopScreen: vi.fn(),
      updateConditions: vi.fn(),
      toggleFavorite: vi.fn(),
    }

    const refreshes: string[] = []
    const coordinator = createLineEngineCoordinator(bridge, {
      fastIntervalMs: 60000,
      idleIntervalMs: 60000,
    })
    const unreg = coordinator.registerRefreshHandler(async (kind) => {
      refreshes.push(kind)
    })

    await coordinator.pollOnce() // v0
    await coordinator.pollOnce() // concurrent poll already saw v2
    expect(refreshes).toEqual(['publish'])

    const outcome = await coordinator.awaitMutationSync({
      baseUid: 'u1',
      baseRevision: 0,
      targetOverlay: { uid: 'u1', revision: 2, paused: false },
      synced: true,
    })
    expect(outcome.refreshCompleted).toBe(true)
    expect(outcome.publishAdvanced).toBe(true)
    expect(refreshes).toEqual(['publish']) // zero duplicate refresh!

    unreg()
    coordinator.dispose()
  })

  it('runs only archive_only refresh when targetOverlay did not advance (e.g. keptForActiveChain)', async () => {
    const bridge: LineEngineBridge = {
      status: vi.fn(async () => makeEngineStatus('u1', 1)),
      startPatrol: vi.fn(),
      stopPatrol: vi.fn(),
      startScreen: vi.fn(),
      stopScreen: vi.fn(),
      updateConditions: vi.fn(),
      toggleFavorite: vi.fn(),
    }

    const refreshes: string[] = []
    const coordinator = createLineEngineCoordinator(bridge, {
      fastIntervalMs: 60000,
      idleIntervalMs: 60000,
    })
    const unreg = coordinator.registerRefreshHandler(async (kind) => {
      refreshes.push(kind)
    })

    await coordinator.pollOnce() // v1
    const outcome = await coordinator.awaitMutationSync({
      baseUid: 'u1',
      baseRevision: 1,
      targetOverlay: { uid: 'u1', revision: 1, paused: false },
      synced: true,
    })
    expect(outcome.publishAdvanced).toBe(false)
    expect(outcome.refreshCompleted).toBe(true)
    expect(refreshes).toEqual(['archive_only'])

    unreg()
    coordinator.dispose()
  })
})
