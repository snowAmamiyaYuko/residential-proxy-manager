import { describe, expect, it, vi } from 'vitest'

import { findAmbiguousLegacyChainGroups } from './home-chain'
import { findDiscoveredLine, loadArchive } from './line-archive'
import {
  createLineEngineCoordinator,
  formatFavoriteToggleFeedback,
  type LineEngineBridge,
  type LineEngineStatus,
} from './line-engine-bridge'
import {
  detectRuntimeMode,
  resolveRuntimeCapabilities,
} from './runtime-capabilities'

function makeStatus(overrides: Partial<LineEngineStatus> = {}): LineEngineStatus {
  return {
    overlay: {
      uid: 'u1',
      revision: 1,
      paused: false,
      pauseReason: '',
    },
    patrol: {
      running: false,
      stage: 'idle',
      done: 0,
      total: 0,
      lastAt: null,
      lastIssue: '',
    },
    screen: {
      running: false,
      stage: 'idle',
      cancellable: true,
      done: 0,
      total: 0,
      passed: 0,
      pruned: 0,
      published: 0,
      lastAt: null,
      lastError: '',
    },
    conditions: {
      maxFraudScore: 10,
      requireResidential: true,
      minMbps: 5,
      maxDelayMs: 3000,
      publishMode: 'combined',
      favoriteMode: 'manual',
      publishLimit: 25,
      parallel: 3,
      speedTestMiB: 2,
      patrolIntervalMinutes: 60,
      screenIntervalHours: 0,
    },
    counts: {
      favorites: 1,
      cachedProfiles: 10,
      frozenCooldowns: 0,
    },
    ...overrides,
  }
}

describe('Batch D1: engine coordinator & favorite feedback', () => {
  it('fires onPublishAdvance exactly once per confirmed (uid, revision) advance and discards stale late polls', async () => {
    let resolveSlowPoll!: (s: LineEngineStatus) => void
    const slowPollPromise = new Promise<LineEngineStatus>((resolve) => {
      resolveSlowPoll = resolve
    })
    let callCount = 0
    const bridge: LineEngineBridge = {
      status: vi.fn(() => {
        callCount++
        if (callCount === 1) {
          return Promise.resolve(
            makeStatus({ overlay: { uid: 'u1', revision: 1, paused: false } }),
          )
        }
        if (callCount === 2) {
          return slowPollPromise
        }
        return Promise.resolve(
          makeStatus({ overlay: { uid: 'u1', revision: 2, paused: false } }),
        )
      }),
      startPatrol: vi.fn(async () =>
        makeStatus({
          overlay: { uid: 'u1', revision: 2, paused: false },
          patrol: {
            running: true,
            stage: 'primary',
            done: 0,
            total: 3,
            lastAt: null,
            lastIssue: '',
          },
        }),
      ),
      stopPatrol: vi.fn(async () => makeStatus()),
      startScreen: vi.fn(async () => makeStatus()),
      stopScreen: vi.fn(async () => makeStatus()),
      updateConditions: vi.fn(async () => makeStatus()),
      toggleFavorite: vi.fn(async () => ({
        ok: true,
        favorite: true,
        key: 'k',
        synced: true,
      })),
    }

    const coord = createLineEngineCoordinator(bridge, {
      fastIntervalMs: 60_000,
      idleIntervalMs: 60_000,
    })
    const advances: Array<{ uid: string; revision: number }> = []
    coord.onPublishAdvance((info) => advances.push(info))

    // Initial poll sees rev=1 (baseline, no advance event)
    await Promise.resolve()
    await Promise.resolve()
    expect(advances).toEqual([])

    // Start a slow poll (seq 2), then run a newer action (seq 3) returning rev=2 + patrol.running=true
    const pSlow = coord.pollOnce()
    await coord.runAction((b) => b.startPatrol())
    expect(advances).toEqual([{ uid: 'u1', revision: 2 }])
    expect(coord.getSnapshot()?.patrol.running).toBe(true)

    // Late slow poll resolves with stale patrol.running=false & rev=1 -> MUST be discarded!
    resolveSlowPoll(
      makeStatus({
        overlay: { uid: 'u1', revision: 1, paused: false },
        patrol: {
          running: false,
          stage: 'idle',
          done: 0,
          total: 0,
          lastAt: null,
          lastIssue: '',
        },
      }),
    )
    await pSlow
    expect(coord.getSnapshot()?.patrol.running).toBe(true)
    expect(coord.getSnapshot()?.overlay?.revision).toBe(2)

    // Subsequent poll at the same rev=2 must NOT fire duplicate publish refreshes
    await coord.pollOnce()
    expect(advances).toEqual([{ uid: 'u1', revision: 2 }])
    coord.dispose()
  })

  it('formats all favorite & unfavorite outcomes distinctly without misreporting unfavorite failures as saved', () => {
    const addOk = formatFavoriteToggleFeedback(
      { ok: true, favorite: true, key: 'k', synced: true },
      true,
    )
    expect(addOk.tone).toBe('success')

    const addQuality = formatFavoriteToggleFeedback(
      {
        ok: true,
        favorite: true,
        key: 'k',
        synced: false,
        skipped: 'quality_rejected',
      },
      true,
    )
    expect(addQuality.tone).toBe('info')
    expect(addQuality.text).toContain('质量')

    const addSwitch = formatFavoriteToggleFeedback(
      {
        ok: true,
        favorite: true,
        key: 'k',
        synced: false,
        skipped: 'profile_switched',
      },
      true,
    )
    expect(addSwitch.tone).toBe('warning')
    expect(addSwitch.text).toContain('切换')

    const addFail = formatFavoriteToggleFeedback(
      {
        ok: true,
        favorite: true,
        key: 'k',
        synced: false,
        syncError: 'reload rejected',
      },
      true,
    )
    expect(addFail.tone).toBe('error')
    expect(addFail.text).toContain('reload rejected')

    const delActive = formatFavoriteToggleFeedback(
      {
        ok: true,
        favorite: false,
        key: 'k',
        synced: true,
        keptForActiveChain: true,
      },
      false,
    )
    expect(delActive.tone).toBe('info')
    expect(delActive.text).toContain('正在使用')

    const delSwitch = formatFavoriteToggleFeedback(
      {
        ok: true,
        favorite: false,
        key: 'k',
        synced: false,
        skipped: 'profile_switched',
      },
      false,
    )
    expect(delSwitch.tone).toBe('warning')
    expect(delSwitch.text).not.toContain('已保存到收藏')

    const delFail = formatFavoriteToggleFeedback(
      {
        ok: true,
        favorite: false,
        key: 'k',
        synced: false,
        syncError: 'core busy',
      },
      false,
    )
    expect(delFail.tone).toBe('error')
    expect(delFail.text).toContain('取消收藏')
    expect(delFail.text).not.toContain('已保存到收藏')
  })
})

describe('Batch D2: 3-runtime capabilities & legacy ambiguous chain detection', () => {
  it('separates native, standalone, and offline capabilities honestly', () => {
    const nativeCaps = resolveRuntimeCapabilities(
      detectRuntimeMode({ __TAURI_INTERNALS__: {} }),
    )
    expect(nativeCaps.mode).toBe('native')
    expect(nativeCaps.canControlTun).toBe(true)
    expect(nativeCaps.canManageService).toBe(true)
    expect(nativeCaps.canImportProfileUrl).toBe(true)
    expect(nativeCaps.canUpdateRemoteProfile).toBe(true)
    expect(nativeCaps.canControlWindow).toBe(true)

    const standaloneCaps = resolveRuntimeCapabilities(
      detectRuntimeMode({
        __TAURI_INTERNALS__: {},
        __VFC_STANDALONE__: true,
      }),
    )
    expect(standaloneCaps.mode).toBe('standalone')
    expect(standaloneCaps.canControlSystemProxy).toBe(true)
    expect(standaloneCaps.canViewCoreLogs).toBe(true)
    expect(standaloneCaps.canUseBuiltinEngine).toBe(true)
    expect(standaloneCaps.canControlTun).toBe(false)
    expect(standaloneCaps.canManageService).toBe(false)
    expect(standaloneCaps.canImportProfileUrl).toBe(false)
    expect(standaloneCaps.canUpdateRemoteProfile).toBe(false)
    expect(standaloneCaps.canControlWindow).toBe(false)
    expect(standaloneCaps.tunUnavailableReason).toBeTruthy()
    expect(standaloneCaps.remoteProfileUnavailableReason).toBeTruthy()

    const offlineCaps = resolveRuntimeCapabilities(detectRuntimeMode({}))
    expect(offlineCaps.mode).toBe('offline')
    expect(offlineCaps.canControlSystemProxy).toBe(false)
    expect(offlineCaps.canControlTun).toBe(false)
    expect(offlineCaps.canUseBuiltinEngine).toBe(false)
  })

  it('detects only ambiguous legacy proxy_chains groups even when another group has an explicit selection', () => {
    const profile = {
      uid: 'u1',
      selected: [{ name: 'Alpha', now: 'HK-01' }],
      proxy_chains: {
        Alpha: { name: '🔗\u2009HK-01 → Tokyo 〔Alpha〕', nodes: ['HK-01', 'Tokyo'] },
        Beta: { name: '🔗\u2009HK-01 → Osaka 〔Beta〕', nodes: ['HK-01', 'Osaka'] },
      },
    } as unknown as IProfileItem

    expect(findAmbiguousLegacyChainGroups(profile)).toEqual(['Beta'])
  })
})

describe('Batch D3: recent task vs last passed round & historical fallback guard', () => {
  const csvHeader =
    '"Status","Profile","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt"'
  const passRow =
    '"Passed","OVPN UDP 192.0.2.10:1194 AABBCCDD","198.51.100.10","2","True","24.5","120","JP","Tokyo","Minato","2026-12-28T08:30:00Z"'
  const failRow =
    '"Filtered","OVPN UDP 192.0.2.11:1194 11223344","198.51.100.11","85","False","3.1","500","JP","Tokyo","Shinjuku","2026-12-28T10:30:00Z"'

  function makeArchiveFiles(entries: Record<string, string>) {
    const map = new Map<string, () => Promise<string>>()
    for (const [k, v] of Object.entries(entries)) {
      map.set(k, async () => v)
    }
    return async () => map
  }

  it('distinguishes 0-pass / download-failed / cancelled / no-candidate runs from the prior passed round and suppresses false discovery banners', async () => {
    const round1 = '2026-12-28_08-30-00_aaaaaa'
    const round2 = '2026-12-28_10-30-00_bbbbbb'
    const labels = JSON.stringify({
      'OVPN UDP 192.0.2.10:1194 AABBCCDD': 'OVPN UDP | Tokyo AABBCCDD',
    })

    // 1. Round 1 passed
    const arch1 = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': labels,
        [`reports/${round1}/results.csv`]: `${csvHeader}\r\n${passRow}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: round1,
          reportRound: round1,
          lastAt: Date.parse('2026-12-28T08:30:05Z'),
          status: 'passed',
          total: 5,
          passed: 1,
          published: 1,
          passedIds: ['OVPN UDP 192.0.2.10:1194 AABBCCDD'],
          passedKeys: ['k1'],
          lastPassedRound: round1,
          lastPassedAt: Date.parse('2026-12-28T08:30:05Z'),
          lastPassedCount: 1,
        }),
      }),
    )
    expect(arch1.latestPassedRound).toBe(round1)
    expect(arch1.showingHistoricalFallback).toBeUndefined()

    // 2. Round 2 zero passed with downloadFailed=true reusing cache -> shows historical fallback, NO false discovery
    const arch2 = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': labels,
        [`reports/${round1}/results.csv`]: `${csvHeader}\r\n${passRow}\r\n`,
        [`reports/${round2}/results.csv`]: `${csvHeader}\r\n${failRow}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: round2,
          reportRound: round2,
          lastAt: Date.parse('2026-12-28T10:30:05Z'),
          status: 'zero_passed',
          total: 1,
          passed: 0,
          published: 0,
          passedIds: [],
          passedKeys: [],
          downloadFailed: true,
          downloadError: 'VPN Gate HTTP 503',
          lastPassedRound: round1,
          lastPassedAt: Date.parse('2026-12-28T08:30:05Z'),
          lastPassedCount: 1,
        }),
      }),
    )
    expect(arch2.latestTaskRound).toBe(round2)
    expect(arch2.latestPassedRound).toBe(round1)
    expect(arch2.displayRound).toBe(round1)
    expect(arch2.showingHistoricalFallback).toBe(true)
    expect(arch2.lastScreen?.downloadFailed).toBe(true)
    expect(findDiscoveredLine(arch1, arch2)).toBeUndefined()

    // 3. Round 3 cancelled (no new CSV) -> still shows round1 fallback, preserves lastPassedRound, NO discovery
    const arch3 = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': labels,
        [`reports/${round1}/results.csv`]: `${csvHeader}\r\n${passRow}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: 'cancelled-1798350000000',
          reportRound: null,
          lastAt: Date.parse('2026-12-28T11:00:00Z'),
          status: 'cancelled',
          total: 0,
          passed: 0,
          published: 0,
          passedIds: [],
          passedKeys: [],
          lastPassedRound: round1,
          lastPassedAt: Date.parse('2026-12-28T08:30:05Z'),
          lastPassedCount: 1,
        }),
      }),
    )
    expect(arch3.showingHistoricalFallback).toBe(true)
    expect(arch3.lastScreen?.status).toBe('cancelled')
    expect(arch3.lastScreen?.lastPassedRound).toBe(round1)
    expect(findDiscoveredLine(arch1, arch3)).toBeUndefined()
  })
})
