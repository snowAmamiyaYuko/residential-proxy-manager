import { createElement, type ReactElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'

import { buildHomeChainChoices, type useHomeChain } from '@/hooks/use-home-chain'
import { LineArchiveContext } from '@/hooks/use-line-archive'
import zhHome from '@/locales/zh/home.json'
import type { Archive, Check, LineRecord } from '@/services/line-archive'
import type {
  LineEngineBridge,
  LineEngineStatus,
} from '@/services/line-engine-bridge'
import type { ProxyViewV1 } from '@/types/proxy-view'

// Minimal stateful React hook driver (Node env, zero jsdom) to exercise real
// `ArchiveTools` (via its internal `EnginePanel`), `LineDashboard`, and
// `LineDetails` interactive lifecycles across multiple renders.
const hookState: {
  slots: unknown[]
  cursor: number
  contextValue: unknown
  effects: Array<{
    fn: () => void | (() => void)
    deps?: unknown[]
    prevDeps?: unknown[]
    cleanup?: () => void
  }>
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
const { ArchiveTools } = await import('./archive-tools')
const { LineDashboard } = await import('./line-dashboard')
const { LineDetails } = await import('./line-details')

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

function expandComponents(node: unknown): unknown {
  if (!node || typeof node !== 'object') return node
  if (Array.isArray(node)) return node.map(expandComponents)
  const el = node as ReactElement<Record<string, unknown>>
  if (typeof el.type === 'function') {
    return expandComponents(
      (el.type as (props: Record<string, unknown>) => unknown)(el.props),
    )
  }
  if ('props' in el && el.props && 'children' in el.props) {
    return {
      ...el,
      props: {
        ...el.props,
        children: expandComponents(el.props.children),
      },
    }
  }
  return el
}

function collectText(node: unknown): string {
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (Array.isArray(node)) return node.map(collectText).join('')
  if (node && typeof node === 'object' && 'props' in node) {
    return collectText(
      (node as ReactElement<{ children?: unknown }>).props?.children,
    )
  }
  return ''
}

function findEl(
  tree: unknown,
  pred: (el: ReactElement<Record<string, unknown>>) => boolean,
) {
  let found: ReactElement<Record<string, unknown>> | null = null
  walkElements(tree, (el) => {
    if (!found && pred(el)) found = el
  })
  return found as ReactElement<Record<string, unknown>> | null
}

function makeFakeBoard(tree: unknown, focusedTargets: string[]) {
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

describe('Round 33 E3 · UI-05: ArchiveTools slow-save draft guard (13 -> 27)', () => {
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

    resetHookState({
      archive: undefined,
      discovered: undefined,
      clearDiscovered: vi.fn(),
      reading: false,
      failed: false,
      choose: vi.fn(),
      importFiles: vi.fn(),
      refresh: vi.fn(),
      forget: vi.fn(),
    })
    const render = () => {
      hookState.cursor = 0
      hookState.effectCursor = 0
      const tree = expandComponents(
        ArchiveTools({
          text: zhHome.lines,
          library: false,
          openLibrary: vi.fn(),
        }),
      )
      flushEffects()
      return tree
    }

    const findButton = (tree: unknown, text: string) =>
      findEl(
        tree,
        (el) => el.type === 'button' && collectText(el.props.children).includes(text),
      )
    const findRiskInput = (tree: unknown) => {
      let found: ReactElement<Record<string, unknown>> | null = null
      walkElements(tree, (el) => {
        if (
          el.type === 'label' &&
          collectText(el.props.children).includes('最高风险分')
        ) {
          walkElements(el.props.children, (child) => {
            if (child.type === 'input') found = child
          })
        }
      })
      return found as ReactElement<Record<string, unknown>> | null
    }

    // 1. Open settings form through public ArchiveTools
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
    ;(
      findRiskInput(tree)!.props.onChange as (e: {
        target: { value: string }
      }) => void
    )({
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

describe('Round 34 E1 · UI-03: Patrol detail endpoint identity isolation & disappearing-row focus recovery', () => {
  it('isolates same-name patrol rows A (192.0.2.9) and F (192.0.2.8) across both check orders and reversed health states, blocking favorite commands on A', async () => {
    const prevDocument = globalThis.document
    ;(globalThis as unknown as { document: unknown }).document = {
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      hidden: false,
    }

    try {
      const favoriteF: LineRecord = {
        key: 'k-tokyo-shared',
        profileId: 'OVPN TCP 192.0.2.8:1194 FFFFFFFF',
        label: 'Tokyo',
        location: '日本 东京',
        ip: '198.51.100.8',
        protocol: 'TCP',
        risk: 6,
        speed: 48.5,
        delay: 75,
        measured: '2026-12-29T01:00:00Z',
        favorite: true,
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
        proxy_chains: {
          Proxy: { name: 'HK-01 -> Tokyo', nodes: ['HK-01', 'Tokyo'] },
        },
      } as unknown as IProfileItem

      const runtimeCfg = {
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

      const scenarios = [
        {
          name: 'F ok, A failed, order [F, A]',
          checkF: {
            at: 1798509601000,
            key: 'k-tokyo-shared',
            endpoint: 'openvpn|tcp||192.0.2.8:1194',
            state: 'ok' as const,
            ip: '198.51.100.8',
            ms: 75,
          },
          checkA: {
            at: 1798509602000,
            key: 'k-tokyo-shared',
            endpoint: 'openvpn|tcp||192.0.2.9:1194',
            state: 'failed' as const,
            ip: '',
          },
          order: 'FA' as const,
        },
        {
          name: 'F ok, A failed, order [A, F]',
          checkF: {
            at: 1798509601000,
            key: 'k-tokyo-shared',
            endpoint: 'openvpn|tcp||192.0.2.8:1194',
            state: 'ok' as const,
            ip: '198.51.100.8',
            ms: 75,
          },
          checkA: {
            at: 1798509602000,
            key: 'k-tokyo-shared',
            endpoint: 'openvpn|tcp||192.0.2.9:1194',
            state: 'failed' as const,
            ip: '',
          },
          order: 'AF' as const,
        },
        {
          name: 'F failed, A ok, order [F, A]',
          checkF: {
            at: 1798509601000,
            key: 'k-tokyo-shared',
            endpoint: 'openvpn|tcp||192.0.2.8:1194',
            state: 'failed' as const,
            ip: '',
          },
          checkA: {
            at: 1798509602000,
            key: 'k-tokyo-shared',
            endpoint: 'openvpn|tcp||192.0.2.9:1194',
            state: 'ok' as const,
            ip: '198.51.100.9',
            ms: 68,
          },
          order: 'FA' as const,
        },
        {
          name: 'F failed, A ok, order [A, F]',
          checkF: {
            at: 1798509601000,
            key: 'k-tokyo-shared',
            endpoint: 'openvpn|tcp||192.0.2.8:1194',
            state: 'failed' as const,
            ip: '',
          },
          checkA: {
            at: 1798509602000,
            key: 'k-tokyo-shared',
            endpoint: 'openvpn|tcp||192.0.2.9:1194',
            state: 'ok' as const,
            ip: '198.51.100.9',
            ms: 68,
          },
          order: 'AF' as const,
        },
      ]

      for (const sc of scenarios) {
        const toggleFavoriteCalls: Array<{
          key?: string
          label: string
          favorite: boolean
        }> = []
        mockedBridge = {
          status: vi.fn(async () => makeStatus(25)),
          startPatrol: vi.fn(),
          stopPatrol: vi.fn(),
          startScreen: vi.fn(),
          stopScreen: vi.fn(),
          updateConditions: vi.fn(),
          toggleFavorite: vi.fn(async (payload) => {
            toggleFavoriteCalls.push(payload)
            return {
              ok: true,
              favorite: payload.favorite,
              key: payload.key || 'k-tokyo-shared',
              synced: true,
            }
          }),
        }
        mockedCoordinator = null

        const checks: Check[] =
          sc.order === 'FA' ? [sc.checkF, sc.checkA] : [sc.checkA, sc.checkF]
        const archive: Archive = {
          lines: [favoriteF],
          checks,
          unreadable: 0,
          unmatched: 0,
          checking: false,
          checkedAt: 1798509602000,
        }
        const choices = buildHomeChainChoices({
          view,
          groupName: 'Proxy',
          profile,
          runtimeCfg,
          archive,
        })
        const focusedTargets: string[] = []
        const ctxValue = {
          archive,
          discovered: undefined,
          clearDiscovered: vi.fn(),
          reading: false,
          failed: false,
          choose: vi.fn(),
          importFiles: vi.fn(),
          refresh: vi.fn(async () => {}),
          forget: vi.fn(),
        }

        resetHookState(ctxValue)
        const renderDash = () => {
          hookState.cursor = 0
          hookState.effectCursor = 0
          const tree = LineDashboard({
            text: zhHome.lines,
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
                choices,
                blocked: undefined,
                pending: false,
                choose: vi.fn(),
                result: undefined,
                advanced: false,
                clearResult: vi.fn(),
                ips: ['198.51.100.1', sc.checkA.ip || ''],
                latency: sc.checkA.ms,
              } as unknown as ReturnType<typeof useHomeChain>,
              proxy: true,
              tun: false,
              mode: 'rule',
              running: true,
              onManage: vi.fn(),
            },
          })
          walkElements(tree, (el) => {
            if (
              el.type === 'section' &&
              el.props.className === 'line-board' &&
              el.props.ref &&
              typeof el.props.ref === 'object'
            ) {
              ;(el.props.ref as { current: unknown }).current = makeFakeBoard(
                tree,
                focusedTargets,
              )
            }
          })
          flushEffects()
          return tree
        }

        // Switch to patrol tab
        let tree = renderDash()
        const patrolTab = findEl(
          tree,
          (el) => el.type === 'button' && el.props['data-tab'] === 'patrol',
        )!
        ;(patrolTab.props.onClick as () => void)()
        tree = renderDash()

        // 1. Click runtime exit A's patrol row (192.0.2.9:1194)
        const rowABtn = findEl(
          tree,
          (el) =>
            el.type === 'button' &&
            typeof el.props['data-patrol-id'] === 'string' &&
            el.props['data-patrol-id'].includes('192.0.2.9:1194'),
        )!
        expect(rowABtn, sc.name).not.toBeNull()
        const rowAId = String(rowABtn.props['data-patrol-id'])
        ;(rowABtn.props.onClick as () => void)()
        tree = renderDash()

        const detailA = findEl(
          tree,
          (el) =>
            typeof el.type === 'function' &&
            (el.type as { name?: string }).name === 'LineDetails',
        )!
        expect(detailA, sc.name).not.toBeNull()
        expect(detailA.props.readOnly, sc.name).toBe(true)

        // Render LineDetails for A statically to verify visible IP, status, endpoint, and ABSENCE of favorite button
        const htmlA = renderToStaticMarkup(
          createElement(
            LineArchiveContext,
            { value: ctxValue },
            createElement(
              LineDetails,
              detailA.props as Parameters<typeof LineDetails>[0],
            ),
          ),
        )
        expect(htmlA, sc.name).toContain('192.0.2.9:1194')
        expect(htmlA, sc.name).not.toContain('198.51.100.8') // NEVER leaks F's IP!
        expect(htmlA, sc.name).not.toContain('取消收藏')
        expect(htmlA, sc.name).not.toContain('加入收藏')
        if (sc.checkA.state === 'failed') {
          expect(htmlA, sc.name).toContain(`${zhHome.lines.enabled} · ${zhHome.lines.offline}`)
        } else {
          expect(htmlA, sc.name).toContain('198.51.100.9')
          expect(htmlA, sc.name).toContain(`${zhHome.lines.enabled} · ${zhHome.lines.ok}`)
        }
        expect(toggleFavoriteCalls, sc.name).toHaveLength(0)

        // Close A detail -> focus returns to A's patrol row
        ;(detailA.props.close as () => void)()
        tree = renderDash()
        expect(focusedTargets.at(-1), sc.name).toBe(rowAId)

        // 2. Click favorite F's patrol row (192.0.2.8:1194) -> opens writable detail for F
        const rowFBtn = findEl(
          tree,
          (el) =>
            el.type === 'button' &&
            typeof el.props['data-patrol-id'] === 'string' &&
            el.props['data-patrol-id'].includes('192.0.2.8:1194'),
        )!
        expect(rowFBtn, sc.name).not.toBeNull()
        const rowFId = String(rowFBtn.props['data-patrol-id'])
        ;(rowFBtn.props.onClick as () => void)()
        tree = renderDash()

        const detailF = findEl(
          tree,
          (el) =>
            typeof el.type === 'function' &&
            (el.type as { name?: string }).name === 'LineDetails',
        )!
        expect(detailF, sc.name).not.toBeNull()
        expect(detailF.props.readOnly, sc.name).toBe(false)
        expect((detailF.props.line as LineRecord).key, sc.name).toBe(favoriteF.key)

        const htmlF = renderToStaticMarkup(
          createElement(
            LineArchiveContext,
            { value: ctxValue },
            createElement(
              LineDetails,
              detailF.props as Parameters<typeof LineDetails>[0],
            ),
          ),
        )
        expect(htmlF, sc.name).toContain('198.51.100.8')
        expect(htmlF, sc.name).not.toContain('198.51.100.9')
        expect(htmlF, sc.name).toContain('取消收藏')

        // Close F detail -> focus returns to F's patrol row
        ;(detailF.props.close as () => void)()
        renderDash()
        expect(focusedTargets.at(-1), sc.name).toBe(rowFId)

        // Also invoke LineDetails favorite button for F directly to assert command targets F (1 call)
        resetHookState(ctxValue)
        hookState.cursor = 0
        hookState.effectCursor = 0
        const detailFTree = LineDetails(
          detailF.props as Parameters<typeof LineDetails>[0],
        )
        const unfavBtn = findEl(
          detailFTree,
          (el) =>
            el.type === 'button' &&
            collectText(el.props.children).includes('取消收藏'),
        )!
        expect(unfavBtn, sc.name).not.toBeNull()
        ;(unfavBtn.props.onClick as () => void)()
        await new Promise((resolve) => setTimeout(resolve, 0))
        expect(toggleFavoriteCalls, sc.name).toEqual([
          { key: favoriteF.key, label: favoriteF.label, favorite: false },
        ])
      }

      resetHookState()
    } finally {
      ;(globalThis as unknown as { document: unknown }).document = prevDocument
    }
  })

  it('restores focus to re-mounted rows, tab fallback on favorite removal, and clears selection without auto-reopening when record completely vanishes from archive', async () => {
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

      const makeArchiveFixture = (lines: LineRecord[]): Archive => ({
        lines,
        checks: lines.map((line, i) => ({
          at: 1798509600000 + i * 1000,
          key: line.key,
          endpoint: `openvpn|tcp||192.0.2.${10 + i}:1194`,
          state: 'ok',
          ip: line.ip,
          ms: 80 + i * 10,
        })),
        unreadable: 0,
        unmatched: 0,
        checking: false,
      })

      let currentArchive = makeArchiveFixture([lineA, lineB])
      const focusedTargets: string[] = []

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
        walkElements(tree, (el) => {
          if (
            el.type === 'section' &&
            el.props.className === 'line-board' &&
            el.props.ref &&
            typeof el.props.ref === 'object'
          ) {
            ;(el.props.ref as { current: unknown }).current = makeFakeBoard(
              tree,
              focusedTargets,
            )
          }
        })
        flushEffects()
        return tree
      }

      // 1. Favorites tab: open detail via keyboard, close -> focus returns to `k-osaka`
      let tree = renderDashboard()
      const osakaBtn = findEl(
        tree,
        (el) => el.type === 'button' && el.props['data-fav-key'] === 'k-osaka',
      )!
      ;(osakaBtn.props.onClick as (e: { detail: number }) => void)({ detail: 0 })
      tree = renderDashboard()
      const detailsEl1 = findEl(
        tree,
        (el) =>
          typeof el.type === 'function' &&
          (el.type as { name?: string }).name === 'LineDetails',
      )!
      ;(detailsEl1.props.close as () => void)()
      tree = renderDashboard()
      expect(focusedTargets).toEqual(['k-osaka'])

      // 2. Archive refresh completely removes `lineA` from `archive.lines` while its detail is open:
      //    -> detail unmounts, focus immediately restores to `tab:favorites`,
      //    -> AND re-introducing `lineA` with the SAME key later keeps the list (does NOT auto-reopen detail)!
      const tokyoBtn = findEl(
        tree,
        (el) => el.type === 'button' && el.props['data-fav-key'] === 'k-tokyo',
      )!
      ;(tokyoBtn.props.onClick as (e: { detail: number }) => void)({ detail: 0 })
      tree = renderDashboard()
      expect(
        findEl(
          tree,
          (el) =>
            typeof el.type === 'function' &&
            (el.type as { name?: string }).name === 'LineDetails',
        ),
      ).not.toBeNull()

      // Line completely vanishes from `archive.lines`
      currentArchive = makeArchiveFixture([lineB])
      tree = renderDashboard()
      expect(
        findEl(
          tree,
          (el) =>
            typeof el.type === 'function' &&
            (el.type as { name?: string }).name === 'LineDetails',
        ),
      ).toBeNull()
      expect(focusedTargets).toEqual(['k-osaka', 'tab:favorites'])

      // Let queueMicrotask clear stale selection, then re-introduce `lineA` with same key
      await Promise.resolve()
      currentArchive = makeArchiveFixture([lineA, lineB])
      tree = renderDashboard()
      expect(
        findEl(
          tree,
          (el) =>
            typeof el.type === 'function' &&
            (el.type as { name?: string }).name === 'LineDetails',
        ),
      ).toBeNull()

      // 3. Patrol tab: open row detail, close -> focus returns to exact patrol row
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
      const detailsEl3 = findEl(
        tree,
        (el) =>
          typeof el.type === 'function' &&
          (el.type as { name?: string }).name === 'LineDetails',
      )!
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
