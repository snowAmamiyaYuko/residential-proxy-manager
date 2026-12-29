import type { ReactElement } from 'react'
import { describe, expect, it, vi } from 'vitest'

import enHome from '@/locales/en/home.json'
import { loadArchive, type Archive, type MountedArchive } from '@/services/line-archive'

// Stateful minimal React hook driver so we can execute the real `ArchiveTools`
// and `useLineArchive` components across multiple renders while preserving all
// `useState` / `useRef` slots in a zero-DOM Node test environment.
const hookState: {
  slots: unknown[]
  cursor: number
  contextValue: unknown
  effects: Array<() => void>
} = {
  slots: [],
  cursor: 0,
  contextValue: undefined,
  effects: [],
}

vi.mock('react', async () => {
  const actual = await vi.importActual<typeof import('react')>('react')
  return {
    ...actual,
    use: () => hookState.contextValue,
    useState: <T,>(initial: T | (() => T)) => {
      const idx = hookState.cursor++
      if (!(idx in hookState.slots)) {
        hookState.slots[idx] =
          typeof initial === 'function' ? (initial as () => T)() : initial
      }
      const setState = (next: T | ((prev: T) => T)) => {
        const prev = hookState.slots[idx] as T
        hookState.slots[idx] =
          typeof next === 'function' ? (next as (p: T) => T)(prev) : next
      }
      return [hookState.slots[idx] as T, setState] as const
    },
    useRef: <T,>(initial: T) => {
      const idx = hookState.cursor++
      if (!(idx in hookState.slots)) {
        hookState.slots[idx] = { current: initial }
      }
      return hookState.slots[idx] as { current: T }
    },
    useCallback: <T,>(fn: T) => fn,
    useEffect: (fn: () => void) => {
      hookState.effects.push(fn)
    },
  }
})

let latestQueryData: unknown = null
vi.mock('@/services/query-client', () => ({
  useQuery: () => ({
    data: latestQueryData,
    mutate: async (
      updater: unknown,
    ) => {
      latestQueryData =
        typeof updater === 'function'
          ? (updater as (prev: unknown) => unknown)(latestQueryData)
          : updater
      return latestQueryData
    },
  }),
  revalidateQueries: vi.fn(async () => {}),
}))

const { ArchiveTools } = await import('./archive-tools')
const { LineDetails } = await import('./line-details')
const { useLineArchive } = await import('@/hooks/use-line-archive')
const { createLineEngineCoordinator } = await import('@/services/line-engine-bridge')

function walkElements(
  node: unknown,
  visit: (el: ReactElement<Record<string, unknown>>) => void,
) {
  if (!node || typeof node !== 'object') return
  if (Array.isArray(node)) {
    for (const child of node) walkElements(child, visit)
    return
  }
  const el = node as ReactElement<Record<string, unknown>>
  if ('type' in el && 'props' in el) {
    visit(el)
    walkElements(el.props?.children, visit)
  }
}

function collectText(node: unknown): string {
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (!node || typeof node !== 'object') return ''
  if (Array.isArray(node)) return node.map(collectText).join('')
  const el = node as ReactElement<Record<string, unknown>>
  return collectText(el.props?.children)
}

function makeArchiveFiles(entries: Record<string, string>) {
  const map = new Map<string, () => Promise<string>>()
  for (const [k, v] of Object.entries(entries)) {
    map.set(k, async () => v)
  }
  return async () => map
}

const csvHeader =
  '"Status","Profile","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt"'

describe('Batch D3 stateful cross-round ArchiveTools (8 -> 0 -> new 1) & D1 overlapping archive reads', () => {
  it('updates row identities, counts, and headers live while keeping the same current-round page open across 8 -> 0 -> new 1', async () => {
    const r1 = '2026-12-28_08-00-00_a10001'
    const r2 = '2026-12-28_09-00-00_b20002'
    const r3 = '2026-12-28_10-00-00_c30003'

    const labels: Record<string, string> = {}
    const r1Ids: string[] = []
    const r1Rows: string[] = []
    for (let i = 1; i <= 8; i++) {
      const id = `OVPN UDP 192.0.2.${i}:1194 A000000${i}`
      r1Ids.push(id)
      labels[id] = `OVPN UDP | TokyoA${i} A000000${i}`
      r1Rows.push(
        `"Passed","${id}","198.51.100.${i}","2","True","24.0","110","JP","Tokyo","CityA${i}","2026-12-28T08:00:00Z"`,
      )
    }
    const r2FailRow =
      '"Filtered","OVPN UDP 192.0.2.50:1194 F0000050","198.51.100.50","85","False","2.0","600","JP","Tokyo","FailCity","2026-12-28T09:00:00Z"'
    const bId = 'OVPN UDP 192.0.2.99:1194 B0000099'
    labels[bId] = 'OVPN UDP | OsakaB1 B0000099'
    const r3Row = `"Passed","${bId}","198.51.100.99","1","True","32.0","95","JP","Osaka","CityB1","2026-12-28T10:00:00Z"`

    const arch1 = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': JSON.stringify(labels),
        [`reports/${r1}/results.csv`]: `${csvHeader}\r\n${r1Rows.join('\r\n')}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: r1,
          reportRound: r1,
          lastAt: Date.parse('2026-12-28T08:00:05Z'),
          status: 'passed',
          total: 8,
          passed: 8,
          published: 8,
          passedIds: r1Ids,
          passedKeys: [],
          lastPassedRound: r1,
          lastPassedAt: Date.parse('2026-12-28T08:00:05Z'),
          lastPassedCount: 8,
        }),
      }),
    )

    const arch2 = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': JSON.stringify(labels),
        [`reports/${r1}/results.csv`]: `${csvHeader}\r\n${r1Rows.join('\r\n')}\r\n`,
        [`reports/${r2}/results.csv`]: `${csvHeader}\r\n${r2FailRow}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: r2,
          reportRound: r2,
          lastAt: Date.parse('2026-12-28T09:00:05Z'),
          status: 'zero_passed',
          total: 1,
          passed: 0,
          published: 0,
          passedIds: [],
          passedKeys: [],
          lastPassedRound: r1,
          lastPassedAt: Date.parse('2026-12-28T08:00:05Z'),
          lastPassedCount: 8,
        }),
      }),
    )

    const arch3 = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': JSON.stringify(labels),
        [`reports/${r1}/results.csv`]: `${csvHeader}\r\n${r1Rows.join('\r\n')}\r\n`,
        [`reports/${r2}/results.csv`]: `${csvHeader}\r\n${r2FailRow}\r\n`,
        [`reports/${r3}/results.csv`]: `${csvHeader}\r\n${r3Row}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: r3,
          reportRound: r3,
          lastAt: Date.parse('2026-12-28T10:00:05Z'),
          status: 'passed',
          total: 1,
          passed: 1,
          published: 1,
          passedIds: [bId],
          passedKeys: [],
          lastPassedRound: r3,
          lastPassedAt: Date.parse('2026-12-28T10:00:05Z'),
          lastPassedCount: 1,
        }),
      }),
    )

    // Reset stateful hook slots for ArchiveTools
    hookState.slots = []
    const openLibrary = vi.fn()
    const renderArchiveTools = (archive: Archive, library: boolean) => {
      hookState.cursor = 0
      hookState.contextValue = {
        archive,
        discovered: undefined,
        clearDiscovered: vi.fn(),
        reading: false,
        failed: false,
        choose: vi.fn(),
        importFiles: vi.fn(),
        refresh: vi.fn(),
        forget: vi.fn(),
      }
      return ArchiveTools({
        text: enHome.lines,
        library,
        openLibrary,
      })
    }

    // Step 0: Render summary view and invoke real EnginePanel's `onOpenRecent`
    // (including edge case where empty `[]` is passed — must NOT fall back to history!).
    const summaryTree = renderArchiveTools(arch1, false)
    let onOpenRecent: ((keys?: string[]) => void) | undefined
    walkElements(summaryTree, (el) => {
      if (typeof el.props?.onOpenRecent === 'function') {
        onOpenRecent = el.props.onOpenRecent as (keys?: string[]) => void
      }
    })
    expect(onOpenRecent).toBeTypeOf('function')
    onOpenRecent?.([])
    expect(openLibrary).toHaveBeenCalledTimes(1)

    const extractRowsAndHeader = (tree: unknown) => {
      const rowKeys: string[] = []
      let header = ''
      let countBadge = ''
      walkElements(tree, (el) => {
        if (el.type === 'tr' && typeof el.key === 'string') {
          rowKeys.push(el.key)
        }
        if (el.type === 'p' && el.props?.className === 'tools-engine-meta') {
          header = collectText(el)
        }
        if (el.type === 'span' && collectText(el).includes(' / ')) {
          countBadge = collectText(el)
        }
      })
      return { rowKeys, header, countBadge, fullText: collectText(tree) }
    }

    // Round 1 (8 passed): shows exactly 8 lines from R1
    const view1 = extractRowsAndHeader(renderArchiveTools(arch1, true))
    expect(view1.rowKeys).toHaveLength(8)
    expect(view1.countBadge).toBe('8 / 8')
    expect(view1.header).toContain('共 8 条')
    expect(view1.fullText).toContain('CityA1')

    // Round 2 (0 passed) while staying on the SAME open current-round page:
    // MUST immediately drop to 0 rows (NOT keep Round 1's 8 rows!)
    const view2 = extractRowsAndHeader(renderArchiveTools(arch2, true))
    expect(view2.rowKeys).toHaveLength(0)
    expect(view2.countBadge).toBe('0 / 0')
    expect(view2.header).toContain('0 条')
    expect(view2.fullText).not.toContain('CityA1')

    // Round 3 (1 new line B1) while staying on the SAME open current-round page:
    // MUST immediately show ONLY B1 (none of R1's A1..A8!)
    const view3 = extractRowsAndHeader(renderArchiveTools(arch3, true))
    expect(view3.rowKeys).toHaveLength(1)
    expect(view3.countBadge).toBe('1 / 1')
    expect(view3.header).toContain('共 1 条')
    expect(view3.fullText).toContain('CityB1')
    expect(view3.fullText).not.toContain('CityA1')
  })

  it('never leaks star-only unpassed favorites into history view and distinguishes downloadFailed with vs without cached candidates', async () => {
    const round0 = '2026-12-28_10-00-00_000000'
    const failRow =
      '"Filtered","OVPN UDP 192.0.2.11:1194 11223344","198.51.100.11","85","False","3.1","500","JP","Tokyo","Shinjuku","2026-12-28T10:30:00Z"'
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

    hookState.slots = []
    hookState.cursor = 0
    hookState.contextValue = {
      archive: archZeroWithFav,
      discovered: undefined,
      clearDiscovered: vi.fn(),
      reading: false,
      failed: false,
      choose: vi.fn(),
      importFiles: vi.fn(),
      refresh: vi.fn(),
      forget: vi.fn(),
    }
    const treeZero = ArchiveTools({
      text: enHome.lines,
      library: true,
      openLibrary: vi.fn(),
    })
    const textZero = collectText(treeZero)
    expect(textZero).not.toContain('展示最近一轮通过记录')
    expect(textZero).not.toContain('已复用缓存候选')
    expect(textZero).toContain('无可用缓存候选')
    expect(textZero).not.toContain('StarOnly')
    expect(textZero).toContain('0 / 0')

    // Contrast: downloadFailed=true WITH actual cached candidates tested (total=5)
    const archCacheReuse = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': JSON.stringify({
          'OVPN UDP 192.0.2.50:1194 FAV00001': favLabel,
        }),
        [`reports/${round0}/results.csv`]: `${csvHeader}\r\n${failRow}\r\n`,
        'last-screen.json': JSON.stringify({
          version: 3,
          taskId: round0,
          reportRound: round0,
          lastAt: Date.parse('2026-12-28T10:00:05Z'),
          status: 'zero_passed',
          total: 5,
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
    hookState.slots = []
    hookState.cursor = 0
    hookState.contextValue = {
      archive: archCacheReuse,
      discovered: undefined,
      clearDiscovered: vi.fn(),
      reading: false,
      failed: false,
      choose: vi.fn(),
      importFiles: vi.fn(),
      refresh: vi.fn(),
      forget: vi.fn(),
    }
    const textReuse = collectText(
      ArchiveTools({
        text: enHome.lines,
        library: true,
        openLibrary: vi.fn(),
      }),
    )
    expect(textReuse).toContain('已复用缓存候选')
  })

  it('discards out-of-order late archive reads in useLineArchive when round2 finishes before slow round1', async () => {
    hookState.slots = []
    latestQueryData = null
    const r1 = '2026-12-28_08-00-00_a00001'
    const r2 = '2026-12-28_09-00-00_b00002'
    const row1 =
      '"Passed","OVPN UDP 192.0.2.1:1194 SLOW0001","198.51.100.1","2","True","20.0","100","JP","Tokyo","SlowCity","2026-12-28T08:00:00Z"'
    const row2 =
      '"Passed","OVPN UDP 192.0.2.2:1194 FAST0002","198.51.100.2","1","True","35.0","80","JP","Osaka","FastCity","2026-12-28T09:00:00Z"'

    let resolveSlowRead!: (files: Map<string, () => Promise<string>>) => void
    const slowReadPromise = new Promise<Map<string, () => Promise<string>>>(
      (resolve) => {
        resolveSlowRead = resolve
      },
    )

    let callIndex = 0
    const mount: MountedArchive = {
      stamp: async () => `stamp-${callIndex}`,
      read: async () => {
        callIndex += 1
        if (callIndex === 1) return slowReadPromise
        return makeArchiveFiles({
          'stable-labels.json': JSON.stringify({
            'OVPN UDP 192.0.2.2:1194 FAST0002': 'OVPN UDP | FastCity FAST0002',
          }),
          [`reports/${r2}/results.csv`]: `${csvHeader}\r\n${row2}\r\n`,
        })()
      },
    }

    // Seed initial mount in query data so `refresh` uses `mount`
    latestQueryData = { archive: undefined, mount, stamp: 'init' }
    hookState.cursor = 0
    const hook = useLineArchive()
    expect(hook.refresh).toBeTypeOf('function')

    // Start slow read #1, then start fast read #2 which completes first
    const pSlow = hook.refresh!()
    const pFast = hook.refresh!()
    await pFast

    const afterFast = latestQueryData as { archive?: Archive }
    expect(afterFast.archive?.latestRound).toBe(r2)
    expect(afterFast.archive?.lines[0]?.location).toContain('FastCity')

    // Now slow read #1 finishes late -> MUST be discarded so round2 stays intact!
    resolveSlowRead(
      await makeArchiveFiles({
        'stable-labels.json': JSON.stringify({
          'OVPN UDP 192.0.2.1:1194 SLOW0001': 'OVPN UDP | SlowCity SLOW0001',
        }),
        [`reports/${r1}/results.csv`]: `${csvHeader}\r\n${row1}\r\n`,
      })(),
    )
    await pSlow

    const afterSlow = latestQueryData as { archive?: Archive }
    expect(afterSlow.archive?.latestRound).toBe(r2)
    expect(afterSlow.archive?.lines[0]?.location).toContain('FastCity')
  })

  it('uses newer CSV rows and timestamp instead of stale last-screen.json when taskRoundSource is report_estimate', async () => {
    const roundA = '2026-12-28_08-00-00_aaaaaa'
    const roundB = '2026-12-28_10-30-00_bbbbbb'
    const idA = 'OVPN UDP 192.0.2.10:1194 AAAA0001'
    const idB = 'OVPN UDP 192.0.2.20:1194 BBBB0002'
    const labelA = 'OVPN UDP | TokyoA AAAA0001'
    const labelB = 'OVPN UDP | OsakaB BBBB0002'
    const digestA = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(labelA),
    )
    const keyA = Array.from(new Uint8Array(digestA), (b) =>
      b.toString(16).padStart(2, '0'),
    ).join('')

    const staleSummary = JSON.stringify({
      version: 3,
      taskId: roundA,
      reportRound: roundA,
      lastAt: Date.parse('2026-12-28T08:00:05Z'),
      status: 'completed',
      total: 1,
      passed: 1,
      published: 1,
      passedIds: [idA],
      passedKeys: [keyA],
      lastPassedHistoryState: 'known',
      lastPassedRound: roundA,
      lastPassedAt: Date.parse('2026-12-28T08:00:05Z'),
      lastPassedCount: 1,
      lastPassedIds: [idA],
      lastPassedKeys: [keyA],
    })
    const rowA = `"Passed","${idA}","198.51.100.10","2","True","24.0","110","JP","Tokyo","CityA","2026-12-28T08:00:00Z"`
    const rowBZero = `"Filtered","${idB}","198.51.100.20","85","False","2.0","500","JP","Osaka","CityB","2026-12-28T10:30:00Z"`
    const rowBPass = `"Passed","${idB}","198.51.100.20","1","True","30.0","90","JP","Osaka","CityB","2026-12-28T10:30:00Z"`

    const renderCurrentRound = (archive: Archive) => {
      hookState.slots = []
      hookState.cursor = 0
      hookState.contextValue = {
        archive,
        discovered: undefined,
        clearDiscovered: vi.fn(),
        reading: false,
        failed: false,
        choose: vi.fn(),
        importFiles: vi.fn(),
        refresh: vi.fn(),
        forget: vi.fn(),
      }
      const summaryTree = ArchiveTools({
        text: enHome.lines,
        library: false,
        openLibrary: vi.fn(),
      })
      let onOpenRecent: ((keys?: string[]) => void) | undefined
      walkElements(summaryTree, (el) => {
        if (typeof el.props?.onOpenRecent === 'function') {
          onOpenRecent = el.props.onOpenRecent as (keys?: string[]) => void
        }
      })
      onOpenRecent?.()
      hookState.cursor = 0
      return collectText(
        ArchiveTools({
          text: enHome.lines,
          library: true,
          openLibrary: vi.fn(),
        }),
      )
    }

    // Subcase 1: Newer CSV Round B has 0 passed -> current round view shows 0 rows & 10:30, NOT stale A / 08:00!
    const archZeroNew = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': JSON.stringify({ [idA]: labelA, [idB]: labelB }),
        [`reports/${roundA}/results.csv`]: `${csvHeader}\r\n${rowA}\r\n`,
        [`reports/${roundB}/results.csv`]: `${csvHeader}\r\n${rowBZero}\r\n`,
        'last-screen.json': staleSummary,
      }),
    )
    expect(archZeroNew.taskRoundSource).toBe('report_estimate')
    const txtZero = renderCurrentRound(archZeroNew)
    expect(txtZero).toContain('0 / 0')
    expect(txtZero).toContain('10:30')
    expect(txtZero).toContain('报告估算')
    expect(txtZero).not.toContain('CityA')

    // Subcase 2: Newer CSV Round B has ONLY B passed -> current round view shows ONLY B & 10:30, NOT stale A!
    const archPassNew = await loadArchive(
      makeArchiveFiles({
        'stable-labels.json': JSON.stringify({ [idA]: labelA, [idB]: labelB }),
        [`reports/${roundA}/results.csv`]: `${csvHeader}\r\n${rowA}\r\n`,
        [`reports/${roundB}/results.csv`]: `${csvHeader}\r\n${rowBPass}\r\n`,
        'last-screen.json': staleSummary,
      }),
    )
    expect(archPassNew.taskRoundSource).toBe('report_estimate')
    const txtPass = renderCurrentRound(archPassNew)
    expect(txtPass).toContain('1 / 1')
    expect(txtPass).toContain('10:30')
    expect(txtPass).toContain('CityB')
    expect(txtPass).not.toContain('CityA')
  })

  it('holds busy until slow archive refresh finishes and flips button label immediately in LineDetails', async () => {
    let rev = 0
    let archiveReads = 0
    let queryBatches = 0
    let resolveSlowArchive!: () => void
    const slowArchivePromise = new Promise<void>((resolve) => {
      resolveSlowArchive = resolve
    })
    const toggleCalls: Array<{ favorite: boolean }> = []
    const bridge = {
      status: vi.fn(async () => ({
        overlay: { uid: 'u1', revision: rev, paused: false },
        patrol: { running: false, stage: 'idle', done: 0, total: 0, lastAt: null, lastIssue: '' },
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
          publishMode: 'combined' as const,
          favoriteMode: 'manual' as const,
          publishLimit: 25,
          parallel: 3,
          speedTestMiB: 2,
          patrolIntervalMinutes: 60,
          screenIntervalHours: 0,
        },
        counts: { favorites: 0, cachedProfiles: 1, frozenCooldowns: 0 },
      })),
      startPatrol: vi.fn(async () => {
        throw new Error('unused')
      }),
      stopPatrol: vi.fn(async () => {
        throw new Error('unused')
      }),
      startScreen: vi.fn(async () => {
        throw new Error('unused')
      }),
      stopScreen: vi.fn(async () => {
        throw new Error('unused')
      }),
      updateConditions: vi.fn(async () => {
        throw new Error('unused')
      }),
      toggleFavorite: vi.fn(async (payload: { favorite: boolean }) => {
        toggleCalls.push({ favorite: payload.favorite })
        rev += 1
        return { ok: true, favorite: payload.favorite, key: 'k1', synced: true }
      }),
    }

    const prevWin = (globalThis as { window?: unknown }).window
    ;(globalThis as { window?: unknown }).window = {
      __VFC_LINE_ENGINE__: bridge,
    }
    const coord = createLineEngineCoordinator(bridge, {
      fastIntervalMs: 60_000,
      idleIntervalMs: 60_000,
    })
    // Also wire the shared coordinator's single refresh handler via getSharedLineEngineCoordinator
    const { getSharedLineEngineCoordinator } = await import(
      '@/services/line-engine-bridge'
    )
    const shared = getSharedLineEngineCoordinator()!
    const unregister = shared.registerRefreshHandler(async (kind) => {
      archiveReads += 1
      if (kind === 'publish') queryBatches += 1
      await slowArchivePromise
    })
    await Promise.resolve()
    await Promise.resolve()

    try {
      hookState.slots = []
      const baseLine = {
        key: 'k1',
        label: 'OVPN UDP | Tokyo',
        location: '日本 · 东京',
        ip: '198.51.100.1',
        protocol: 'UDP',
        risk: 2,
        speed: 25,
        delay: 90,
        measured: '2026-12-28T08:00:00Z',
        favorite: false,
      }
      const renderDetails = (favorite: boolean) => {
        hookState.cursor = 0
        hookState.contextValue = {
          archive: undefined,
          discovered: undefined,
          clearDiscovered: vi.fn(),
          reading: false,
          failed: false,
          choose: vi.fn(),
          importFiles: vi.fn(),
          refresh: vi.fn(async () => {
            archiveReads += 1
          }),
          forget: vi.fn(),
        }
        const tree = LineDetails({
          line: { ...baseLine, favorite },
          text: enHome.lines,
          close: vi.fn(),
        })
        let favBtn: ReactElement<Record<string, unknown>> | undefined
        walkElements(tree, (el) => {
          if (
            el.type === 'button' &&
            (collectText(el) === '加入收藏' || collectText(el) === '取消收藏')
          ) {
            favBtn = el
          }
        })
        return {
          label: favBtn ? collectText(favBtn) : '',
          disabled: Boolean(favBtn?.props?.disabled),
          onClick: favBtn?.props?.onClick as (() => void) | undefined,
        }
      }

      const before = renderDetails(false)
      expect(before.label).toBe('加入收藏')
      expect(before.disabled).toBe(false)

      // Trigger favorite toggle while archive read is still pending (slowArchivePromise)
      const clickPromise = Promise.resolve(before.onClick?.())
      await new Promise((r) => setTimeout(r, 15))

      // Mid-flight: archive hasn't updated `line.favorite` yet, BUT button is STILL
      // disabled (`busy === true`) AND already flipped to `取消收藏`!
      const midFlight = renderDetails(false)
      expect(midFlight.disabled).toBe(true)
      expect(midFlight.label).toBe('取消收藏')

      // Finish slow archive read -> busy clears, total refreshes for v0->v1 is strictly 1 / 1!
      resolveSlowArchive()
      await clickPromise
      await new Promise((r) => setTimeout(r, 15))

      const after = renderDetails(true)
      expect(after.disabled).toBe(false)
      expect(after.label).toBe('取消收藏')
      expect(archiveReads).toBe(1)
      expect(queryBatches).toBe(1)
      expect(toggleCalls).toEqual([{ favorite: true }])
    } finally {
      unregister()
      coord.dispose()
      shared.dispose()
      if (prevWin === undefined) {
        delete (globalThis as { window?: unknown }).window
      } else {
        ;(globalThis as { window?: unknown }).window = prevWin
      }
    }
  })

  it('keeps mounted Home LineDetails in sync when another view (Toolbox) toggles the same line back in both directions', async () => {
    const runDualViewFlow = async (initialFavorite: boolean) => {
      let rev = 1
      let liveFavorite = initialFavorite
      const submittedFavorites: boolean[] = []
      const bridge = {
        status: vi.fn(async () => ({
          overlay: { uid: 'u1', revision: rev, paused: false },
          patrol: { running: false, stage: 'idle', done: 0, total: 0, lastAt: null, lastIssue: '' },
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
            publishMode: 'combined' as const,
            favoriteMode: 'manual' as const,
            publishLimit: 25,
            parallel: 3,
            speedTestMiB: 2,
            patrolIntervalMinutes: 60,
            screenIntervalHours: 0,
          },
          counts: { favorites: liveFavorite ? 1 : 0, cachedProfiles: 1, frozenCooldowns: 0 },
        })),
        startPatrol: vi.fn(async () => {
          throw new Error('unused')
        }),
        stopPatrol: vi.fn(async () => {
          throw new Error('unused')
        }),
        startScreen: vi.fn(async () => {
          throw new Error('unused')
        }),
        stopScreen: vi.fn(async () => {
          throw new Error('unused')
        }),
        updateConditions: vi.fn(async () => {
          throw new Error('unused')
        }),
        toggleFavorite: vi.fn(async (payload: { favorite: boolean }) => {
          submittedFavorites.push(payload.favorite)
          liveFavorite = payload.favorite
          rev += 1
          return { ok: true, favorite: payload.favorite, key: 'k-tokyo', synced: true }
        }),
      }

      const prevWin = (globalThis as { window?: unknown }).window
      ;(globalThis as { window?: unknown }).window = {
        __VFC_LINE_ENGINE__: bridge,
      }
      const { getSharedLineEngineCoordinator } = await import(
        '@/services/line-engine-bridge'
      )
      const shared = getSharedLineEngineCoordinator()!
      const unregister = shared.registerRefreshHandler(async () => {})
      await Promise.resolve()
      await Promise.resolve()

      try {
        // Keep the SAME Home LineDetails hook slots mounted across all 3 actions!
        const homeSlots: unknown[] = []
        const baseLine = {
          key: 'k-tokyo',
          label: 'OVPN UDP | Tokyo',
          location: '日本 · 东京',
          ip: '198.51.100.1',
          protocol: 'UDP',
          risk: 2,
          speed: 25,
          delay: 90,
          measured: '2026-12-28T08:00:00Z',
          favorite: initialFavorite,
        }
        const renderHomeDetails = () => {
          hookState.slots = homeSlots
          hookState.cursor = 0
          hookState.effects = []
          hookState.contextValue = {
            archive: { lines: [{ ...baseLine, favorite: liveFavorite }] },
            discovered: undefined,
            clearDiscovered: vi.fn(),
            reading: false,
            failed: false,
            choose: vi.fn(),
            importFiles: vi.fn(),
            refresh: vi.fn(async () => {}),
            forget: vi.fn(),
          }
          const tree = LineDetails({
            line: { ...baseLine, favorite: liveFavorite },
            text: enHome.lines,
            close: vi.fn(),
          })
          for (const eff of hookState.effects) eff()
          let favBtn: ReactElement<Record<string, unknown>> | undefined
          walkElements(tree, (el) => {
            if (
              el.type === 'button' &&
              (collectText(el) === '加入收藏' || collectText(el) === '取消收藏')
            ) {
              favBtn = el
            }
          })
          return {
            label: favBtn ? collectText(favBtn) : '',
            onClick: favBtn?.props?.onClick as (() => void) | undefined,
          }
        }

        // Step 1: Click in Home details (true -> false OR false -> true)
        const step1 = renderHomeDetails()
        expect(step1.label).toBe(initialFavorite ? '取消收藏' : '加入收藏')
        await Promise.resolve(step1.onClick?.())
        await new Promise((r) => setTimeout(r, 15))
        const afterStep1 = renderHomeDetails()
        expect(afterStep1.label).toBe(initialFavorite ? '加入收藏' : '取消收藏')

        // Step 2: While Home details stays mounted, Toolbox toggles Tokyo back to `initialFavorite`
        await bridge.toggleFavorite({ favorite: initialFavorite })
        await shared.pollOnce()

        // Step 3: Return to the STILL-MOUNTED Home details -> button MUST follow confirmed `initialFavorite`
        // (NOT resurrect the stale override!), and clicking MUST submit `!initialFavorite` again!
        const afterToolbox = renderHomeDetails()
        expect(afterToolbox.label).toBe(initialFavorite ? '取消收藏' : '加入收藏')
        await Promise.resolve(afterToolbox.onClick?.())
        await new Promise((r) => setTimeout(r, 15))

        expect(submittedFavorites).toEqual([
          !initialFavorite,
          initialFavorite,
          !initialFavorite,
        ])
      } finally {
        unregister()
        shared.dispose()
        if (prevWin === undefined) {
          delete (globalThis as { window?: unknown }).window
        } else {
          ;(globalThis as { window?: unknown }).window = prevWin
        }
      }
    }

    // Home unfavorite -> Toolbox re-favorite -> Home unfavorite (`false -> true -> false`)
    await runDualViewFlow(true)
    // Reverse: Home favorite -> Toolbox unfavorite -> Home favorite (`true -> false -> true`)
    await runDualViewFlow(false)
  })
})
