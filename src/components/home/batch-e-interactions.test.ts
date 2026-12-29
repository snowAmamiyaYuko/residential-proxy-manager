import type { ReactElement } from 'react'
import { describe, expect, it, vi } from 'vitest'

import type { useHomeChain } from '@/hooks/use-home-chain'
import zhHome from '@/locales/zh/home.json'
import type { Archive, LineRecord } from '@/services/line-archive'
import type {
  LineEngineBridge,
  LineEngineStatus,
} from '@/services/line-engine-bridge'

// Minimal stateful React hook driver (Node env, zero jsdom) to exercise real
// `EnginePanel` and `LineDashboard` interactive lifecycles across re-renders.
const hookState: {
  slots: unknown[]
  cursor: number
  contextValue: unknown
  effects: Array<{ fn: () => void | (() => void); deps?: unknown[]; prevDeps?: unknown[]; cleanup?: () => void }>
  effectCursor: number
} = {
  slots: [],
  cursor: 0,
  contextValue: undefined,
  effects: [],
  effectCursor: 0,
}

function resetHookState(contextValue?: unknown) {
  for (const eff of hookState.effects) {
    eff.cleanup?.()
  }
  hookState.slots = []
  hookState.cursor = 0
  hookState.contextValue = contextValue
  hookState.effects = []
  hookState.effectCursor = 0
}

function flushEffects() {
  for (const eff of hookState.effects) {
    const changed =
      !eff.deps ||
      !eff.prevDeps ||
      eff.deps.length !== eff.prevDeps.length ||
      eff.deps.some((d, i) => !Object.is(d, eff.prevDeps![i]))
    if (changed) {
      eff.cleanup?.()
      const res = eff.fn()
      eff.cleanup = typeof res === 'function' ? res : undefined
      eff.prevDeps = eff.deps ? [...eff.deps] : undefined
    }
  }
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
    useMemo: <T,>(fn: () => T) => fn(),
    useEffect: (fn: () => void | (() => void), deps?: unknown[]) => {
      const idx = hookState.effectCursor++
      if (!hookState.effects[idx]) {
        hookState.effects[idx] = { fn, deps }
      } else {
        hookState.effects[idx].fn = fn
        hookState.effects[idx].deps = deps
      }
    },
  }
})

let mockedBridge: LineEngineBridge | null = null
let mockedCoordinator: ReturnType<
  typeof import('@/services/line-engine-bridge').createLineEngineCoordinator
> | null = null

vi.mock('@/services/line-engine-bridge', async () => {
  const actual = await vi.importActual<
    typeof import('@/services/line-engine-bridge')
  >('@/services/line-engine-bridge')
  return {
    ...actual,
    getLineEngineBridge: () => mockedBridge,
    getSharedLineEngineCoordinator: () => mockedCoordinator,
  }
})

const { createLineEngineCoordinator } = await import(
  '@/services/line-engine-bridge'
)
const { EnginePanel } = await import('./archive-tools')
const { LineDashboard } = await import('./line-dashboard')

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
  if (Array.isArray(node)) return node.map(collectText).join('')
  if (node && typeof node === 'object' && 'props' in node) {
    return collectText((node as ReactElement<{ children?: unknown }>).props?.children)
  }
  return ''
}

function makeStatus(maxFraudScore: number): LineEngineStatus {
  return {
    overlay: { uid: 'u1', revision: 1, paused: false },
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
      maxFraudScore,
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
    counts: { favorites: 1, cachedProfiles: 3, frozenCooldowns: 0 },
  }
}

describe('Round 33 E3 · UI-05: EnginePanel slow-save draft guard (13 -> 27)', () => {
  it('preserves newer in-flight edit (27) when delayed save response for earlier draft (13) resolves', async () => {
    let savedRisk = 25
    let releaseSave!: (status: LineEngineStatus) => void
    const saveCalls: number[] = []

    mockedBridge = {
      status: vi.fn(async () => makeStatus(savedRisk)),
      startPatrol: vi.fn(),
      stopPatrol: vi.fn(),
      startScreen: vi.fn(),
      stopScreen: vi.fn(),
      toggleFavorite: vi.fn(),
      updateConditions: vi.fn(async (patch) => {
        saveCalls.push(Number(patch.maxFraudScore))
        return await new Promise<LineEngineStatus>((resolve) => {
          releaseSave = (st) => {
            savedRisk = st.conditions.maxFraudScore
            resolve(st)
          }
        })
      }),
    }
    mockedCoordinator = createLineEngineCoordinator(mockedBridge, {
      fastIntervalMs: 60000,
      idleIntervalMs: 60000,
    })
    await mockedCoordinator.pollOnce()

    resetHookState()
    const render = () => {
      hookState.cursor = 0
      hookState.effectCursor = 0
      const tree = EnginePanel({ onOpenRecent: vi.fn() })
      flushEffects()
      return tree
    }

    const findButton = (tree: unknown, text: string) => {
      let found: ReactElement<Record<string, unknown>> | null = null
      walkElements(tree, (el) => {
        if (el.type === 'button' && collectText(el.props.children).includes(text)) {
          found = el
        }
      })
      return found as ReactElement<Record<string, unknown>> | null
    }
    const findRiskInput = (tree: unknown) => {
      let found: ReactElement<Record<string, unknown>> | null = null
      walkElements(tree, (el) => {
        if (el.type === 'label' && collectText(el.props.children).includes('最高风险分')) {
          walkElements(el.props.children, (child) => {
            if (child.type === 'input') found = child
          })
        }
      })
      return found as ReactElement<Record<string, unknown>> | null
    }

    // 1. Open settings form
    let tree = render()
    const toggleBtn = findButton(tree, '引擎设置')
    expect(toggleBtn).not.toBeNull()
    ;(toggleBtn!.props.onClick as () => void)()
    tree = render()

    // 2. Edit risk threshold to 13 -> background poll must keep 13
    const riskInput1 = findRiskInput(tree)!
    expect(riskInput1.props.value).toBe(25)
    ;(riskInput1.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: '13' },
    })
    tree = render()
    expect(findRiskInput(tree)!.props.value).toBe(13)

    await mockedCoordinator.pollOnce()
    tree = render()
    expect(findRiskInput(tree)!.props.value).toBe(13)

    // 3. Click save (delayed response for 13)
    const saveBtn = findButton(tree, '保存引擎设置')!
    const savePromise = (saveBtn.props.onClick as () => Promise<void>)()
    tree = render()
    expect(saveCalls).toEqual([13])

    // 4. While save(13) is still in flight, user edits risk threshold to 27
    ;(findRiskInput(tree)!.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: '27' },
    })
    tree = render()
    expect(findRiskInput(tree)!.props.value).toBe(27)

    // 5. Delayed save response (13) finally returns -> draft MUST stay 27 (NOT revert to 13)
    //    and notice MUST warn that unsaved edits remain (NOT falsely report "引擎条件已保存")!
    releaseSave(makeStatus(13))
    await savePromise
    await new Promise((resolve) => setTimeout(resolve, 0))
    tree = render()
    expect(findRiskInput(tree)!.props.value).toBe(27)
    const textAfterSave = collectText(tree)
    expect(textAfterSave).toContain('当前还有未保存修改')
    expect(textAfterSave).not.toContain('引擎条件已保存')

    // 6. Subsequent background poll still preserves 27 (dirty stayed true)
    await mockedCoordinator.pollOnce()
    tree = render()
    expect(findRiskInput(tree)!.props.value).toBe(27)

    mockedCoordinator.dispose()
    resetHookState()
  })
})

describe('Round 33 E1 · UI-03: LineDashboard focus restoration after closing LineDetails', () => {
  function makeDashboardFixture(lines: LineRecord[]) {
    const archive: Archive = {
      lines,
      checks: lines.map((line, i) => ({
        at: 1798509600000 + i * 1000,
        key: line.key,
        endpoint: `openvpn|tcp|192.0.2.${10 + i}:1194`,
        state: 'ok',
        ip: line.ip,
        ms: 80 + i * 10,
      })),
      unreadable: 0,
      unmatched: 0,
      checking: false,
    }
    return archive
  }

  it('restores focus to the re-mounted favorite row, patrol row, or tab fallback if row disappeared', () => {
    const prevDocument = globalThis.document
    ;(globalThis as unknown as { document: unknown }).document = {
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      hidden: false,
    }
    try {
      const lineA: LineRecord = {
      key: 'k-tokyo',
      profileId: 'OVPN TCP 192.0.2.10:1194 AAAAAAAA',
      label: 'Tokyo',
      location: '日本 东京',
      ip: '198.51.100.10',
      protocol: 'TCP',
      risk: 5,
      speed: 45,
      delay: 90,
      measured: '2026-12-29T01:00:00Z',
      favorite: true,
    }
    const lineB: LineRecord = {
      key: 'k-osaka',
      profileId: 'OVPN TCP 192.0.2.11:1194 BBBBBBBB',
      label: 'Osaka',
      location: '日本 大阪',
      ip: '198.51.100.11',
      protocol: 'TCP',
      risk: 8,
      speed: 35,
      delay: 110,
      measured: '2026-12-29T01:00:00Z',
      favorite: true,
    }

    let currentArchive = makeDashboardFixture([lineA, lineB])
    const focusedTargets: string[] = []
    const makeFakeBoard = (tree: unknown) => {
      const buttons: Array<{
        attrs: Record<string, string>
        focus: () => void
      }> = []
      walkElements(tree, (el) => {
        if (el.type === 'button') {
          const attrs: Record<string, string> = {}
          for (const [k, v] of Object.entries(el.props)) {
            if (k.startsWith('data-') && typeof v === 'string') {
              attrs[k] = v
            }
          }
          const id =
            attrs['data-fav-key'] ||
            attrs['data-patrol-id'] ||
            `tab:${attrs['data-tab'] || 'other'}`
          buttons.push({
            attrs,
            focus: () => focusedTargets.push(id),
          })
        }
      })
      return {
        querySelectorAll: (sel: string) => {
          const matchAttr = /\[([a-z-]+)\]/i.exec(sel)?.[1]
          return buttons
            .filter((b) => (matchAttr ? matchAttr in b.attrs : true))
            .map((b) => ({
              getAttribute: (name: string) => b.attrs[name] ?? null,
              focus: b.focus,
            }))
        },
        querySelector: (sel: string) => {
          const m = /\[([a-z-]+)="([^"]+)"\]/i.exec(sel)
          if (!m) return null
          const found = buttons.find((b) => b.attrs[m[1]] === m[2])
          return found ? { focus: found.focus } : null
        },
      }
    }

    resetHookState()
    const renderDashboard = () => {
      hookState.contextValue = {
        archive: currentArchive,
        discovered: undefined,
        clearDiscovered: vi.fn(),
        reading: false,
        failed: false,
        choose: vi.fn(),
        importFiles: vi.fn(),
        refresh: vi.fn(),
        forget: vi.fn(),
      }
      hookState.cursor = 0
      hookState.effectCursor = 0
      const tree = LineDashboard({
        text: zhHome.lines,
        runtime: {
          chain: {
            front: 'HK-01',
            exit: undefined,
            groupName: 'Proxy',
            routeStatus: {
              targetCarriesDefaultTraffic: true,
              trail: ['Proxy'],
              matchPolicy: 'Proxy',
              targetGroup: 'Proxy',
            },
            enableDefaultRoute: vi.fn(),
            choices: [],
            blocked: undefined,
            pending: false,
            choose: vi.fn(),
            result: undefined,
            advanced: false,
            clearResult: vi.fn(),
            ips: ['198.51.100.1'],
            latency: 60,
          } as unknown as ReturnType<typeof useHomeChain>,
          proxy: true,
          tun: false,
          mode: 'rule',
          running: true,
          onManage: vi.fn(),
        },
      })
      // Attach the synthetic board ref from `<section className="line-board" ref={boardRef}>`
      walkElements(tree, (el) => {
        if (
          el.type === 'section' &&
          el.props.className === 'line-board' &&
          el.props.ref &&
          typeof el.props.ref === 'object'
        ) {
          ;(el.props.ref as { current: unknown }).current = makeFakeBoard(tree)
        }
      })
      flushEffects()
      return tree
    }

    const findEl = (
      tree: unknown,
      pred: (el: ReactElement<Record<string, unknown>>) => boolean,
    ) => {
      let found: ReactElement<Record<string, unknown>> | null = null
      walkElements(tree, (el) => {
        if (!found && pred(el)) found = el
      })
      return found as ReactElement<Record<string, unknown>> | null
    }

    // 1. Favorites tab: open detail via keyboard (`detail === 0`), then close -> focus returns to `k-osaka`!
    let tree = renderDashboard()
    const osakaBtn = findEl(
      tree,
      (el) => el.type === 'button' && el.props['data-fav-key'] === 'k-osaka',
    )!
    expect(osakaBtn).not.toBeNull()
    ;(osakaBtn.props.onClick as (e: { detail: number }) => void)({ detail: 0 })
    tree = renderDashboard()
    const detailsEl1 = findEl(tree, (el) => typeof el.type === 'function' && (el.type as { name?: string }).name === 'LineDetails')!
    expect(detailsEl1).not.toBeNull()
    ;(detailsEl1.props.close as () => void)()
    tree = renderDashboard()
    expect(focusedTargets).toEqual(['k-osaka'])

    // 2. Favorites tab: open `k-tokyo`, line gets unfavorited while detail is open, close -> falls back to `tab:favorites`!
    const tokyoBtn = findEl(
      tree,
      (el) => el.type === 'button' && el.props['data-fav-key'] === 'k-tokyo',
    )!
    ;(tokyoBtn.props.onClick as (e: { detail: number }) => void)({ detail: 0 })
    tree = renderDashboard()
    currentArchive = makeDashboardFixture([{ ...lineA, favorite: false }, lineB])
    const detailsEl2 = findEl(tree, (el) => typeof el.type === 'function' && (el.type as { name?: string }).name === 'LineDetails')!
    ;(detailsEl2.props.close as () => void)()
    tree = renderDashboard()
    expect(focusedTargets).toEqual(['k-osaka', 'tab:favorites'])

    // 3. Patrol tab: switch to patrol, open row detail, close -> focus returns to that exact patrol row!
    const patrolTab = findEl(
      tree,
      (el) => el.type === 'button' && el.props['data-tab'] === 'patrol',
    )!
    ;(patrolTab.props.onClick as () => void)()
    tree = renderDashboard()
    const patrolRowBtn = findEl(
      tree,
      (el) =>
        el.type === 'button' &&
        typeof el.props['data-patrol-id'] === 'string' &&
        el.props['data-patrol-id'].includes('k-osaka'),
    )!
    const expectedPatrolId = String(patrolRowBtn.props['data-patrol-id'])
    ;(patrolRowBtn.props.onClick as () => void)()
    tree = renderDashboard()
    const detailsEl3 = findEl(tree, (el) => typeof el.type === 'function' && (el.type as { name?: string }).name === 'LineDetails')!
    ;(detailsEl3.props.close as () => void)()
    renderDashboard()
      expect(focusedTargets).toEqual([
        'k-osaka',
        'tab:favorites',
        expectedPatrolId,
      ])

      resetHookState()
    } finally {
      ;(globalThis as unknown as { document: unknown }).document = prevDocument
    }
  })
})
