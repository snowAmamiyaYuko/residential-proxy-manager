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
    const actOutcome = await coord.runAction((b) => b.startPatrol())
    expect(actOutcome.accepted).toBe(true)
    expect(actOutcome.latest?.patrol.running).toBe(true)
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

  it('prevents duplicate refresh after manual favorite + immediate poll AND rejects late action responses in reverse race', async () => {
    let rev = 1
    let patrolRunning = false
    let resolveSlowAction!: (s: LineEngineStatus) => void
    const slowActionPromise = new Promise<LineEngineStatus>((resolve) => {
      resolveSlowAction = resolve
    })

    const bridge: LineEngineBridge = {
      status: vi.fn(async () =>
        makeStatus({
          overlay: { uid: 'u1', revision: rev, paused: false },
          patrol: {
            running: patrolRunning,
            stage: patrolRunning ? 'primary' : 'idle',
            done: 0,
            total: 1,
            lastAt: null,
            lastIssue: '',
          },
        }),
      ),
      startPatrol: vi.fn(() => slowActionPromise),
      stopPatrol: vi.fn(async () => makeStatus()),
      startScreen: vi.fn(async () => makeStatus()),
      stopScreen: vi.fn(async () => makeStatus()),
      updateConditions: vi.fn(async () => makeStatus()),
      toggleFavorite: vi.fn(async () => {
        rev = 2
        return { ok: true, favorite: true, key: 'k', synced: true }
      }),
    }

    const coord = createLineEngineCoordinator(bridge, {
      fastIntervalMs: 60_000,
      idleIntervalMs: 60_000,
    })
    let archiveReads = 0
    let queryRevalidations = 0
    const panelSnapshots: LineEngineStatus[] = []
    coord.subscribe((s) => panelSnapshots.push(s))
    coord.onPublishAdvance(() => {
      archiveReads += 1
      queryRevalidations += 1
    })

    // Establish baseline rev=1
    await Promise.resolve()
    await Promise.resolve()
    expect(archiveReads).toBe(0)
    expect(queryRevalidations).toBe(0)

    // Manual favorite bumps rev 1 -> 2; single coordinator sync fires onPublishAdvance ONCE
    const favRes = await bridge.toggleFavorite({
      key: 'k',
      label: 'OVPN UDP | Tokyo',
      favorite: true,
    })
    const syncRes = await coord.syncAfterMutation()
    expect(favRes.synced).toBe(true)
    expect(syncRes.publishAdvanced).toBe(true)
    expect(archiveReads).toBe(1)
    expect(queryRevalidations).toBe(1)

    // Subsequent poll sees same rev=2 -> ZERO additional refreshes!
    await coord.pollOnce()
    expect(archiveReads).toBe(1)
    expect(queryRevalidations).toBe(1)

    // Reverse race: slow control action (seq N) resolves AFTER a newer poll (seq N+1)
    const slowAct = coord.runAction((b) => b.startPatrol())
    rev = 3
    patrolRunning = false
    await coord.pollOnce()
    expect(coord.getSnapshot()?.overlay?.revision).toBe(3)
    expect(coord.getSnapshot()?.patrol.running).toBe(false)

    // Late action arrives claiming stale rev=2 & patrol.running=true -> MUST NOT roll back latest!
    resolveSlowAction(
      makeStatus({
        overlay: { uid: 'u1', revision: 2, paused: false },
        patrol: {
          running: true,
          stage: 'primary',
          done: 0,
          total: 1,
          lastAt: null,
          lastIssue: '',
        },
        cancelAccepted: false,
      }),
    )
    const outcome = await slowAct
    expect(outcome.accepted).toBe(false)
    expect(outcome.response.cancelAccepted).toBe(false)
    expect(outcome.latest?.overlay?.revision).toBe(3)
    expect(outcome.latest?.patrol.running).toBe(false)
    expect(panelSnapshots.at(-1)?.overlay?.revision).toBe(3)
    expect(panelSnapshots.at(-1)?.patrol.running).toBe(false)
    coord.dispose()
  })

  it('guarantees 1 archive read and 1 query batch across all 4 concurrent v0->v1 timing cases and local-only mutations', async () => {
    const runTimingCase = async (
      mode: 'sync_first' | 'poll_before_reply' | 'poll_races_sync' | 'transient_status_error',
    ) => {
      let rev = 0
      let archiveReads = 0
      let queryBatches = 0
      let statusCalls = 0
      let resolveSlowSyncStatus!: (s: LineEngineStatus) => void
      const slowSyncStatusPromise = new Promise<LineEngineStatus>((resolve) => {
        resolveSlowSyncStatus = resolve
      })

      const bridge: LineEngineBridge = {
        status: vi.fn(() => {
          statusCalls += 1
          // Call 1: initial baseline (v0)
          if (statusCalls === 1) {
            return Promise.resolve(
              makeStatus({ overlay: { uid: 'u1', revision: 0, paused: false } }),
            )
          }
          if (mode === 'poll_races_sync' && statusCalls === 2) {
            return slowSyncStatusPromise
          }
          if (mode === 'transient_status_error' && statusCalls === 2) {
            return Promise.reject(new Error('transient IPC error'))
          }
          return Promise.resolve(
            makeStatus({ overlay: { uid: 'u1', revision: rev, paused: false } }),
          )
        }),
        startPatrol: vi.fn(async () => makeStatus()),
        stopPatrol: vi.fn(async () => makeStatus()),
        startScreen: vi.fn(async () => makeStatus()),
        stopScreen: vi.fn(async () => makeStatus()),
        updateConditions: vi.fn(async () => makeStatus()),
        toggleFavorite: vi.fn(async () => {
          rev = 1
          return { ok: true, favorite: true, key: 'k', synced: true }
        }),
      }

      const coord = createLineEngineCoordinator(bridge, {
        fastIntervalMs: 60_000,
        idleIntervalMs: 60_000,
      })
      coord.registerRefreshHandler(async (kind) => {
        archiveReads += 1
        if (kind === 'publish') queryBatches += 1
      })

      // Wait for initial baseline v0 poll
      await Promise.resolve()
      await Promise.resolve()
      expect(coord.getSnapshot()?.overlay?.revision).toBe(0)
      expect(archiveReads).toBe(0)
      expect(queryBatches).toBe(0)

      const base = coord.getSnapshot()?.overlay
      if (mode === 'sync_first') {
        await bridge.toggleFavorite({ key: 'k', label: 'OVPN UDP | A', favorite: true })
        const out = await coord.awaitMutationSync({
          baseUid: base?.uid,
          baseRevision: base?.revision,
          synced: true,
        })
        expect(out.publishAdvanced).toBe(true)
        await coord.pollOnce()
      } else if (mode === 'poll_before_reply') {
        // Backend committed v1 and periodic poll observed it BEFORE toggleFavorite reply returned
        rev = 1
        await coord.pollOnce()
        expect(archiveReads).toBe(1)
        expect(queryBatches).toBe(1)
        const out = await coord.awaitMutationSync({
          baseUid: base?.uid,
          baseRevision: base?.revision,
          synced: true,
        })
        expect(out.publishAdvanced).toBe(true)
        expect(out.refreshCompleted).toBe(true)
      } else if (mode === 'poll_races_sync') {
        await bridge.toggleFavorite({ key: 'k', label: 'OVPN UDP | A', favorite: true })
        const pSync = coord.awaitMutationSync({
          baseUid: base?.uid,
          baseRevision: base?.revision,
          synced: true,
        })
        // Newer poll completes FIRST with v1
        await coord.pollOnce()
        expect(archiveReads).toBe(1)
        expect(queryBatches).toBe(1)
        // Older in-flight sync status returns late
        resolveSlowSyncStatus(
          makeStatus({ overlay: { uid: 'u1', revision: 1, paused: false } }),
        )
        const out = await pSync
        expect(out.publishAdvanced).toBe(true)
        expect(out.refreshCompleted).toBe(true)
      } else {
        // Transient status error right after toggleFavorite, then next poll recovers with v1
        await bridge.toggleFavorite({ key: 'k', label: 'OVPN UDP | A', favorite: true })
        const out = await coord.awaitMutationSync({
          baseUid: base?.uid,
          baseRevision: base?.revision,
          synced: true,
        })
        expect(out.deferredToNextPoll).toBe(true)
        expect(archiveReads).toBe(0)
        expect(queryBatches).toBe(0)
        await coord.pollOnce()
      }

      expect(archiveReads).toBe(1)
      expect(queryBatches).toBe(1)

      // Follow-up unversioned local-only mutation (`synced: false`) triggers ONLY 1 archive read, 0 query batches
      await coord.awaitMutationSync({
        baseUid: 'u1',
        baseRevision: 1,
        synced: false,
      })
      expect(archiveReads).toBe(2)
      expect(queryBatches).toBe(1)
      coord.dispose()
    }

    await runTimingCase('sync_first')
    await runTimingCase('poll_before_reply')
    await runTimingCase('poll_races_sync')
    await runTimingCase('transient_status_error')
  })

  it('does not short-circuit on an unrelated intermediate v1 when our own toggle committed v2', async () => {
    let rev = 0
    let archiveReads = 0
    let queryBatches = 0
    const bridge: LineEngineBridge = {
      status: vi.fn(async () =>
        makeStatus({ overlay: { uid: 'u1', revision: rev, paused: false } }),
      ),
      startPatrol: vi.fn(async () => makeStatus()),
      stopPatrol: vi.fn(async () => makeStatus()),
      startScreen: vi.fn(async () => makeStatus()),
      stopScreen: vi.fn(async () => makeStatus()),
      updateConditions: vi.fn(async () => makeStatus()),
      toggleFavorite: vi.fn(async () => {
        rev = 2
        return { ok: true, favorite: true, key: 'k', synced: true }
      }),
    }

    const coord = createLineEngineCoordinator(bridge, {
      fastIntervalMs: 60_000,
      idleIntervalMs: 60_000,
    })
    coord.registerRefreshHandler(async (kind) => {
      archiveReads += 1
      if (kind === 'publish') queryBatches += 1
    })
    await Promise.resolve()
    await Promise.resolve()
    expect(coord.getSnapshot()?.overlay?.revision).toBe(0)

    const base = coord.getSnapshot()?.overlay
    // Another operation commits v1 and poll observes & refreshes v1 while our toggle is in flight
    rev = 1
    await coord.pollOnce()
    expect(coord.getSnapshot()?.overlay?.revision).toBe(1)
    expect(archiveReads).toBe(1)
    expect(queryBatches).toBe(1)

    // Our own toggle commits v2 and returns -> awaitMutationSync MUST re-check status and catch up to v2!
    await bridge.toggleFavorite({ key: 'k', label: 'OVPN UDP | A', favorite: true })
    const out = await coord.awaitMutationSync({
      baseUid: base?.uid,
      baseRevision: base?.revision,
      synced: true,
    })
    expect(out.publishAdvanced).toBe(true)
    expect(out.refreshCompleted).toBe(true)
    expect(coord.getSnapshot()?.overlay?.revision).toBe(2)
    expect(archiveReads).toBe(2)
    expect(queryBatches).toBe(2)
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
    // Phase-1 isolated native build disables upstream Clash Verge service management
    // (`ISOLATED_SIDECAR_ONLY = true`), while retaining admin-mode TUN support.
    expect(nativeCaps.canManageService).toBe(false)
    expect(nativeCaps.serviceUnavailableReason).toBeTruthy()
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

  it('keeps v3 lastPassedRound as authoritative history when a newer all_stale CSV contains an older raw Passed row', async () => {
    const round1 = '2026-12-28_08-30-00_a11111'
    const round2 = '2026-12-28_09-30-00_b22222'
    const r1Rows = Array.from({ length: 8 }, (_, idx) => {
      const hex = `AA00000${idx}`
      return `"Passed","OVPN UDP 192.0.2.${10 + idx}:1194 ${hex}","198.51.100.${10 + idx}","2","True","25.0","110","JP","Tokyo","Ward${idx}","2026-12-28T08:30:00Z"`
    })
    const staleR2Row =
      '"Passed","OVPN UDP 192.0.2.99:1194 STALE001","198.51.100.99","1","True","30.0","90","JP","Osaka","Chuo","2026-12-28T07:00:00Z"'
    const labels: Record<string, string> = {
      'OVPN UDP 192.0.2.99:1194 STALE001': 'OVPN UDP | Osaka STALE001',
    }
    const r1Ids: string[] = []
    for (let idx = 0; idx < 8; idx++) {
      const id = `OVPN UDP 192.0.2.${10 + idx}:1194 AA00000${idx}`
      r1Ids.push(id)
      labels[id] = `OVPN UDP | Tokyo${idx} AA00000${idx}`
    }

    const arch = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': JSON.stringify(labels),
        [`reports/${round1}/results.csv`]: `${csvHeader}\r\n${r1Rows.join('\r\n')}\r\n`,
        [`reports/${round2}/results.csv`]: `${csvHeader}\r\n${staleR2Row}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: round2,
          reportRound: round2,
          lastAt: Date.parse('2026-12-28T09:30:05Z'),
          status: 'zero_passed',
          total: 1,
          passed: 0,
          published: 0,
          passedIds: [],
          passedKeys: [],
          lastPassedRound: round1,
          lastPassedAt: Date.parse('2026-12-28T08:30:05Z'),
          lastPassedCount: 8,
        }),
      }),
    )

    expect(arch.latestTaskRound).toBe(round2)
    expect(arch.latestPassedRound).toBe(round1)
    expect(arch.showingHistoricalFallback).toBe(true)
    const historyLines = arch.lines.filter((l) => l.inLatestRound)
    expect(historyLines).toHaveLength(8)
    expect(historyLines.some((l) => l.profileId?.includes('STALE001'))).toBe(
      false,
    )
    expect(arch.lines.filter((l) => l.inLatestTaskRound)).toHaveLength(0)
  })

  it('never leaks star-only unpassed favorites into history view and distinguishes downloadFailed with vs without cached candidates', async () => {
    const round0 = '2026-12-28_10-00-00_000000'
    const favLabel = 'OVPN UDP | StarOnly FAV00001'
    const digest = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(favLabel),
    )
    const favKey = Array.from(new Uint8Array(digest), (b) =>
      b.toString(16).padStart(2, '0'),
    ).join('')

    const archZeroWithFav = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': JSON.stringify({
          'OVPN UDP 192.0.2.50:1194 FAV00001': favLabel,
        }),
        'favorites.json': JSON.stringify({ [favKey]: true }),
        [`reports/${round0}/results.csv`]: `${csvHeader}\r\n${failRow}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: round0,
          reportRound: round0,
          lastAt: Date.parse('2026-12-28T10:00:05Z'),
          status: 'no_candidates',
          total: 0,
          passed: 0,
          published: 0,
          passedIds: [],
          passedKeys: [],
          downloadFailed: true,
          downloadError: 'upstream timeout',
          lastPassedRound: null,
          lastPassedAt: null,
          lastPassedCount: 0,
          lastPassedKeys: [],
        }),
      }),
    )

    expect(archZeroWithFav.latestPassedRound).toBeUndefined()
    expect(archZeroWithFav.lines.filter((l) => l.inLatestRound)).toHaveLength(0)
  })

  it('intersects historical round CSV with settled lastPassedIds/lastPassedKeys so stale Passed rows in a mixed round never reappear', async () => {
    const round1 = '2026-12-28_08-30-00_a11111'
    const round2 = '2026-12-28_09-30-00_b22222'
    const validId = 'OVPN UDP 192.0.2.10:1194 VALID001'
    const staleId = 'OVPN UDP 192.0.2.11:1194 STALE002'
    const validLabel = 'OVPN UDP | Tokyo VALID001'
    const staleLabel = 'OVPN UDP | Osaka STALE002'
    const digest = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(validLabel),
    )
    const validKey = Array.from(new Uint8Array(digest), (b) =>
      b.toString(16).padStart(2, '0'),
    ).join('')
    const mixedCsv = [
      csvHeader,
      `"Passed","${validId}","198.51.100.10","2","True","24.5","120","JP","Tokyo","Minato","2026-12-28T08:30:00Z"`,
      `"Passed","${staleId}","198.51.100.11","1","True","29.0","95","JP","Osaka","Chuo","2026-12-28T06:00:00Z"`,
    ].join('\r\n')

    // Case A: v3 with explicit `lastPassedIds`
    const archWithIds = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': JSON.stringify({
          [validId]: validLabel,
          [staleId]: staleLabel,
        }),
        [`reports/${round1}/results.csv`]: `${mixedCsv}\r\n`,
        [`reports/${round2}/results.csv`]: `${csvHeader}\r\n${failRow}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: round2,
          reportRound: round2,
          lastAt: Date.parse('2026-12-28T09:30:05Z'),
          status: 'zero_passed',
          total: 1,
          passed: 0,
          published: 0,
          passedIds: [],
          passedKeys: [],
          lastPassedHistoryState: 'known',
          lastPassedRound: round1,
          lastPassedAt: Date.parse('2026-12-28T08:30:05Z'),
          lastPassedCount: 1,
          lastPassedIds: [validId],
          lastPassedKeys: [validKey],
        }),
      }),
    )
    const histIds = archWithIds.lines.filter((l) => l.inLatestRound)
    expect(histIds).toHaveLength(1)
    expect(histIds[0]?.profileId).toBe(validId)

    // Case B: older v3 having only `lastPassedKeys` (no `lastPassedIds`)
    const archWithKeysOnly = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': JSON.stringify({
          [validId]: validLabel,
          [staleId]: staleLabel,
        }),
        [`reports/${round1}/results.csv`]: `${mixedCsv}\r\n`,
        [`reports/${round2}/results.csv`]: `${csvHeader}\r\n${failRow}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: round2,
          reportRound: round2,
          lastAt: Date.parse('2026-12-28T09:30:05Z'),
          status: 'zero_passed',
          total: 1,
          passed: 0,
          published: 0,
          passedIds: [],
          passedKeys: [],
          lastPassedRound: round1,
          lastPassedAt: Date.parse('2026-12-28T08:30:05Z'),
          lastPassedCount: 1,
          lastPassedKeys: [validKey],
        }),
      }),
    )
    const histKeys = archWithKeysOnly.lines.filter((l) => l.inLatestRound)
    expect(histKeys).toHaveLength(1)
    expect(histKeys[0]?.profileId).toBe(validId)

    // Case C (Round 30): Backward-compat for summary written with `lastPassedCount > 0`,
    // `lastPassedKeys` populated, and empty `lastPassedIds: []` -> must still use keys intersection!
    const archEmptyIdsWithKeys = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': JSON.stringify({
          [validId]: validLabel,
          [staleId]: staleLabel,
        }),
        [`reports/${round1}/results.csv`]: `${mixedCsv}\r\n`,
        [`reports/${round2}/results.csv`]: `${csvHeader}\r\n${failRow}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: round2,
          reportRound: round2,
          lastAt: Date.parse('2026-12-28T09:30:05Z'),
          status: 'zero_passed',
          total: 1,
          passed: 0,
          published: 0,
          passedIds: [],
          passedKeys: [],
          lastPassedHistoryState: 'known',
          lastPassedRound: round1,
          lastPassedAt: Date.parse('2026-12-28T08:30:05Z'),
          lastPassedCount: 1,
          lastPassedIds: [],
          lastPassedKeys: [validKey],
        }),
      }),
    )
    const histRecovered = archEmptyIdsWithKeys.lines.filter(
      (l) => l.inLatestRound,
    )
    expect(histRecovered).toHaveLength(1)
    expect(histRecovered[0]?.profileId).toBe(validId)
  })

  it('distinguishes legacy_unknown vs confirmed none for v3 lastPassedRound=null so upgraded archives keep prior CSV history', async () => {
    const round1 = '2026-12-28_08-30-00_a11111'
    const round2 = '2026-12-28_09-30-00_b22222'
    const labels = JSON.stringify({
      'OVPN UDP 192.0.2.10:1194 AABBCCDD': 'OVPN UDP | Tokyo AABBCCDD',
    })

    // Legacy unknown / pre-migration v3 `null` -> recovers Round 1 from CSV
    const archLegacyUnknown = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': labels,
        [`reports/${round1}/results.csv`]: `${csvHeader}\r\n${passRow}\r\n`,
        [`reports/${round2}/results.csv`]: `${csvHeader}\r\n${failRow}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: 'no-cand-1',
          reportRound: null,
          lastAt: Date.parse('2026-12-28T10:00:05Z'),
          status: 'no_candidates',
          total: 0,
          passed: 0,
          published: 0,
          passedIds: [],
          passedKeys: [],
          lastPassedHistoryState: 'legacy_unknown',
          lastPassedRound: null,
          lastPassedAt: null,
          lastPassedCount: 0,
          lastPassedKeys: [],
        }),
      }),
    )
    expect(archLegacyUnknown.latestPassedRound).toBe(round1)
    expect(archLegacyUnknown.lines.filter((l) => l.inLatestRound)).toHaveLength(1)
    expect(archLegacyUnknown.lines.filter((l) => l.inLatestTaskRound)).toHaveLength(0)

    // Confirmed `none` -> stays empty (never fabricates history from stale CSV)
    const archConfirmedNone = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': labels,
        [`reports/${round2}/results.csv`]: `${csvHeader}\r\n${passRow}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: round2,
          reportRound: round2,
          lastAt: Date.parse('2026-12-28T10:00:05Z'),
          status: 'all_stale',
          total: 1,
          passed: 0,
          published: 0,
          passedIds: [],
          passedKeys: [],
          lastPassedHistoryState: 'none',
          lastPassedRound: null,
          lastPassedAt: null,
          lastPassedCount: 0,
          lastPassedKeys: [],
        }),
      }),
    )
    expect(archConfirmedNone.latestPassedRound).toBeUndefined()
    expect(archConfirmedNone.lines.filter((l) => l.inLatestRound)).toHaveLength(0)
  })
})
