import { beforeEach, expect, it, vi } from 'vitest'

import {
  changeRoute,
  enableDefaultRouteForGroup,
  readRoute,
  traceEffectiveMatchPath,
} from './home-chain'
import {
  findDiscoveredLine,
  type Archive,
  type LineRecord,
} from './line-archive'

const mocks = vi.hoisted(() => ({
  delayProxyByName: vi.fn(),
  getProfiles: vi.fn(),
  getProxyView: vi.fn(),
  setProxyChain: vi.fn(),
  switchProxyNode: vi.fn(),
}))

vi.mock('tauri-plugin-mihomo-api', () => ({
  delayProxyByName: mocks.delayProxyByName,
}))
vi.mock('@/services/cmds', () => ({
  getProfiles: mocks.getProfiles,
  getProxyView: mocks.getProxyView,
  setProxyChain: mocks.setProxyChain,
  switchProxyNode: mocks.switchProxyNode,
}))
vi.mock('@/services/notice-service', () => ({
  showNotice: { error: vi.fn(), warning: vi.fn(), success: vi.fn() },
}))
vi.mock('@/services/query-client', () => ({
  revalidateQueries: vi.fn().mockResolvedValue(undefined),
}))

const makeLine = (overrides: Partial<LineRecord>): LineRecord => ({
  key: 'k1',
  label: 'OVPN JP Tokyo',
  location: '东京都港区',
  ip: '203.0.113.10',
  protocol: 'UDP',
  risk: 2,
  speed: 45.2,
  delay: 82,
  measured: '2026-12-19T08:00:00Z',
  favorite: false,
  ...overrides,
})

const makeArchive = (lines: LineRecord[]): Archive => ({
  lines,
  checks: [],
  unreadable: 0,
  unmatched: 0,
  checking: false,
})

beforeEach(() => {
  vi.clearAllMocks()
})

it('detects newly passed or re-measured lines without firing on initial load', () => {
  const existing = makeLine({ key: 'k1', measured: '2026-12-19T08:00:00Z' })
  const initial = makeArchive([existing])

  expect(findDiscoveredLine(undefined, initial)).toBeUndefined()
  expect(findDiscoveredLine(initial, initial)).toBeUndefined()

  const slowerNew = makeLine({
    key: 'k2',
    location: '大阪府大阪市',
    speed: 40.5,
    measured: '2026-12-19T10:00:00Z',
  })
  const fasterNew = makeLine({
    key: 'k3',
    location: '东京都港区',
    speed: 71.2,
    measured: '2026-12-19T10:00:00Z',
  })
  const unmeasuredFavorite = makeLine({
    key: 'k4',
    measured: '',
    favorite: true,
  })
  const next = makeArchive([existing, slowerNew, fasterNew, unmeasuredFavorite])

  expect(findDiscoveredLine(initial, next)).toBe(fasterNew)
})

it('deletes a newly created broken chain during rollback when none was saved before', async () => {
  let activeChain: { name: string; nodes: string[] } | undefined
  let currentNow = 'Front-A'

  const profileSnapshot = () =>
    ({
      current: 'p1',
      items: [
        {
          uid: 'p1',
          proxy_chains: activeChain ? { Proxies: activeChain } : {},
        },
      ],
    }) as unknown as IProfilesConfig

  const viewSnapshot = () =>
    ({
      groups: [
        {
          name: 'Proxies',
          type: 'Selector',
          now: currentNow,
          members: [],
        },
      ],
      records: {},
    }) as unknown as Parameters<typeof readRoute>[1] extends infer G
      ? { groups: G[]; records: Record<string, never> }
      : never

  mocks.getProfiles.mockImplementation(async () => profileSnapshot())
  mocks.getProxyView.mockImplementation(async () => viewSnapshot())
  mocks.setProxyChain.mockImplementation(
    async (_uid: string, _groups: string[], action: unknown) => {
      if (action === 'delete') {
        activeChain = undefined
        currentNow = 'Front-A'
        return ['Proxies']
      }
      if (
        typeof action === 'object' &&
        action !== null &&
        'connect' in action
      ) {
        const nodes = (action as { connect: string[] }).connect
        activeChain = { name: 'chain:Front-A->Bad-B', nodes }
        currentNow = activeChain.name
      }
      return []
    },
  )
  mocks.delayProxyByName.mockResolvedValue({ delay: 0 })

  const original = readRoute(
    profileSnapshot().items![0],
    viewSnapshot().groups[0],
  )
  const outcome = await changeRoute(original, ['Front-A', 'Bad-B'])

  expect(outcome).toBe('restored')
  expect(mocks.setProxyChain).toHaveBeenCalledWith('p1', ['Proxies'], 'delete')
  expect(mocks.switchProxyNode).not.toHaveBeenCalled()
})

it('B3 · P1-05 (Round 17): traces effective MATCH path vs editable target group and enables parent route only on explicit user action', async () => {
  const makeView = (groups: Array<{ name: string; now: string; members: string[] }>) =>
    ({
      groups: groups.map((g) => ({
        name: g.name,
        type: 'Selector',
        now: g.now,
        members: g.members.map((m) => ({ name: m, kind: 'node' })),
      })),
      records: {},
    }) as unknown as Parameters<typeof traceEffectiveMatchPath>[0]['view']

  // Case 1: MATCH,Alpha; Alpha.now=JP-01; target Beta configured -> inactive!
  const case1 = traceEffectiveMatchPath({
    view: makeView([
      { name: 'Alpha', now: 'JP-01', members: ['JP-01', 'DIRECT', 'Beta'] },
      { name: 'Beta', now: 'chain:HK-01->Tokyo', members: ['DIRECT', 'HK-01', 'Tokyo'] },
    ]),
    rules: ['MATCH,Alpha'],
    targetGroup: 'Beta',
    mode: 'rule',
  })
  expect(case1.targetCarriesDefaultTraffic).toBe(false)
  expect(case1.trail).toEqual(['Alpha', 'JP-01'])
  expect(case1.parentSwitch).toEqual({
    group: 'Alpha',
    nextHop: 'Beta',
    previousNow: 'JP-01',
  })

  // Case 2: MATCH,默认分流; 默认分流.now=Alpha; Alpha.now=JP-01; target Beta -> inactive!
  const case2 = traceEffectiveMatchPath({
    view: makeView([
      { name: '默认分流', now: 'Alpha', members: ['Alpha', 'Beta'] },
      { name: 'Alpha', now: 'JP-01', members: ['JP-01', 'DIRECT'] },
      { name: 'Beta', now: 'chain:HK-01->Tokyo', members: ['DIRECT', 'Alpha', 'HK-01', 'Tokyo'] },
    ]),
    rules: ['MATCH,默认分流'],
    targetGroup: 'Beta',
    mode: 'rule',
  })
  expect(case2.targetCarriesDefaultTraffic).toBe(false)
  expect(case2.trail).toEqual(['默认分流', 'Alpha', 'JP-01'])
  expect(case2.parentSwitch).toEqual({
    group: '默认分流',
    nextHop: 'Beta',
    previousNow: 'Alpha',
  })

  // Case 3: Control - Alpha already points to Beta -> active!
  const case3 = traceEffectiveMatchPath({
    view: makeView([
      { name: 'Alpha', now: 'Beta', members: ['JP-01', 'DIRECT', 'Beta'] },
      { name: 'Beta', now: 'chain:HK-01->Tokyo', members: ['DIRECT', 'HK-01', 'Tokyo'] },
    ]),
    rules: ['MATCH,Alpha'],
    targetGroup: 'Beta',
    mode: 'rule',
  })
  expect(case3.targetCarriesDefaultTraffic).toBe(true)
  expect(case3.trail).toEqual(['Alpha', 'Beta'])
  expect(case3.parentSwitch).toBeUndefined()

  // Case 4: Control - MATCH directly targets Proxies -> active!
  const case4 = traceEffectiveMatchPath({
    view: makeView([
      { name: 'Proxies', now: 'chain:HK-01->Tokyo', members: ['HK-01', 'Tokyo'] },
    ]),
    rules: ['MATCH,Proxies'],
    targetGroup: 'Proxies',
    mode: 'rule',
  })
  expect(case4.targetCarriesDefaultTraffic).toBe(true)
  expect(case4.trail).toEqual(['Proxies'])

  // Explicit user enableDefaultRouteForGroup switches Alpha -> Beta and verifies readback
  let alphaNow = 'JP-01'
  mocks.getProxyView.mockImplementation(async () =>
    makeView([
      { name: 'Alpha', now: alphaNow, members: ['JP-01', 'DIRECT', 'Beta'] },
      { name: 'Beta', now: 'chain:HK-01->Tokyo', members: ['DIRECT', 'HK-01', 'Tokyo'] },
    ]),
  )
  mocks.switchProxyNode.mockImplementation(
    async (_group: string, next: string) => {
      alphaNow = next
    },
  )
  const enabled = await enableDefaultRouteForGroup(case1.parentSwitch!)
  expect(enabled).toBe('enabledDefaultRoute')
  expect(mocks.switchProxyNode).toHaveBeenCalledWith('Alpha', 'Beta', false)

  // Rollback verification when switch fails to stick
  alphaNow = 'JP-01'
  mocks.switchProxyNode.mockImplementation(async () => {
    // Reject or no-op
    throw new Error('mihomo rejected')
  })
  const kept = await enableDefaultRouteForGroup(case1.parentSwitch!)
  expect(kept).toBe('kept')
})
