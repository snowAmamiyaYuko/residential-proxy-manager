import { beforeEach, expect, it, vi } from 'vitest'

import { changeRoute, readRoute } from './home-chain'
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
