import { delayProxyByName } from 'tauri-plugin-mihomo-api'

import {
  getProfiles,
  getProxyView,
  setProxyChain,
  switchProxyNode,
} from '@/services/cmds'
import { mutate } from '@/services/mutate'
import { revalidateQueries } from '@/services/query-client'
import {
  isChainActive,
  type ProxyGroupView,
  type ProxyViewV1,
} from '@/types/proxy-view'

interface RouteSelection {
  uid: string
  group: string
  now?: string
  fixed?: string
  kind: string
  nodes: string[]
  hadSaved: boolean
}

export function readRoute(
  profile: IProfileItem,
  group: ProxyGroupView,
): RouteSelection {
  const saved = profile.proxy_chains?.[group.name]
  const active = saved && isChainActive(group, saved)
  return {
    uid: profile.uid ?? '',
    group: group.name,
    kind: group.type,
    now: group.now,
    fixed: group.fixed,
    nodes: active ? saved.nodes : group.now ? [group.now] : [],
    hadSaved: Boolean(saved),
  }
}

/**
 * D2 · R-P1-03: Detects legacy saved `proxy_chains` groups that have no explicit
 * `profile.selected` record for THAT specific group (so another group having an
 * explicit selection never hides an ambiguous group). Returns only the ambiguous
 * group names without auto-activating any legacy chain.
 */
export function findAmbiguousLegacyChainGroups(
  profile: IProfileItem | undefined,
): string[] {
  const chains = profile?.proxy_chains
  if (!chains || typeof chains !== 'object') return []
  const selectedGroups = new Set<string>()
  if (Array.isArray(profile.selected)) {
    for (const sel of profile.selected) {
      if (sel && typeof sel.name === 'string' && sel.name) {
        selectedGroups.add(sel.name)
      }
    }
  }
  return Object.entries(chains)
    .filter(
      ([groupName, chain]) =>
        Boolean(groupName && chain && typeof chain.name === 'string') &&
        !selectedGroups.has(groupName),
    )
    .map(([groupName]) => groupName)
}

function findGroup(view: ProxyViewV1, name: string) {
  return view.global?.name === name
    ? view.global
    : view.groups.find((item) => item.name === name)
}

async function routeDelay(target: string) {
  for (const url of ['https://www.google.co.jp']) {
    try {
      const { delay } = await delayProxyByName(target, url, 12000)
      if (Number.isFinite(delay) && delay > 0 && delay < 12000) return delay
    } catch {
      // Test site may be temporarily unavailable.
    }
  }
  return null
}

export interface EffectiveMatchRouteStatus {
  matchPolicy: string
  trail: string[]
  targetCarriesDefaultTraffic: boolean
  targetGroup: string
  parentSwitch?: {
    group: string
    nextHop: string
    previousNow?: string
  }
}

/**
 * Traces the real active default-traffic path from `MATCH,<policy>` along live
 * group `now` selections so Home strictly separates "editable target group"
 * (e.g. `Beta`) from "actual active MATCH path" (e.g. `Alpha -> JP-01`).
 */
export function traceEffectiveMatchPath({
  view,
  rules,
  targetGroup,
  mode,
}: {
  view: ProxyViewV1 | undefined
  rules: readonly string[] | undefined
  targetGroup: string | undefined
  mode: string | undefined
}): EffectiveMatchRouteStatus {
  if (!targetGroup || !view) {
    return {
      matchPolicy: '',
      trail: targetGroup ? [targetGroup] : [],
      targetCarriesDefaultTraffic: true,
      targetGroup: targetGroup || '',
    }
  }
  if (mode === 'global') {
    return {
      matchPolicy: 'GLOBAL',
      trail: ['GLOBAL', targetGroup],
      targetCarriesDefaultTraffic: true,
      targetGroup,
    }
  }
  const matchRule = Array.isArray(rules)
    ? rules.find((r) => typeof r === 'string' && /^MATCH\s*,/i.test(r))
    : undefined
  const matchPolicy = matchRule ? (matchRule.split(',')[1] ?? '').trim() : ''
  if (!matchPolicy) {
    return {
      matchPolicy: '',
      trail: [targetGroup],
      targetCarriesDefaultTraffic: true,
      targetGroup,
    }
  }

  const groupByName = new Map(view.groups.map((item) => [item.name, item]))
  const trail: string[] = []
  const seen = new Set<string>()
  let cur: string | undefined = matchPolicy
  let reachesTarget = false
  while (cur && !seen.has(cur)) {
    seen.add(cur)
    trail.push(cur)
    if (cur === targetGroup) {
      reachesTarget = true
      break
    }
    const grp = groupByName.get(cur)
    if (!grp?.now) break
    cur = grp.now
  }

  let parentSwitch: EffectiveMatchRouteStatus['parentSwitch']
  if (!reachesTarget) {
    for (let i = trail.length - 1; i >= 0; i--) {
      const grp = groupByName.get(trail[i])
      if (!grp || !['Selector', 'URLTest'].includes(grp.type)) continue
      const hasDirectMember = grp.members.some(
        (m) => m.name === targetGroup,
      )
      if (hasDirectMember) {
        parentSwitch = {
          group: grp.name,
          nextHop: targetGroup,
          previousNow: grp.now,
        }
        break
      }
    }
  }

  return {
    matchPolicy,
    trail,
    targetCarriesDefaultTraffic: reachesTarget,
    targetGroup,
    ...(parentSwitch ? { parentSwitch } : {}),
  }
}

export async function enableDefaultRouteForGroup(
  parentSwitch: NonNullable<EffectiveMatchRouteStatus['parentSwitch']>,
) {
  const run = async () => {
    const before = await getProxyView()
    const liveBefore = findGroup(before, parentSwitch.group)
    if (!liveBefore) return 'unavailable' as const
    const prevNow = liveBefore.now
    if (prevNow === parentSwitch.nextHop) return 'unchanged' as const
    try {
      await switchProxyNode(parentSwitch.group, parentSwitch.nextHop, false)
      const after = await getProxyView()
      const liveAfter = findGroup(after, parentSwitch.group)
      if (liveAfter?.now === parentSwitch.nextHop) {
        return 'enabledDefaultRoute' as const
      }
    } catch {
      // Fall through to readback/restore below
    }
    const fresh = await getProxyView().catch(() => undefined)
    const liveFresh = fresh ? findGroup(fresh, parentSwitch.group) : undefined
    if (liveFresh?.now === prevNow) return 'kept' as const
    if (prevNow) {
      await switchProxyNode(parentSwitch.group, prevNow, false).catch(() => {})
      const restored = await getProxyView().catch(() => undefined)
      if (restored && findGroup(restored, parentSwitch.group)?.now === prevNow) {
        return 'restored' as const
      }
    }
    return 'switchFailed' as const
  }
  try {
    const res = await mutate(run, {
      id: 'enable-default-route:' + parentSwitch.group,
      errorNotice: false,
    })
    return res.value
  } catch {
    return 'switchFailed' as const
  } finally {
    await revalidateQueries([
      ['getProfiles'],
      ['getProxyView'],
      ['getRuntimeConfig'],
    ]).catch(() => {})
  }
}

export async function changeRoute(original: RouteSelection, nodes: string[]) {
  const { uid, group } = original
  const same = (a: string[], b: string[]) =>
    a.length === b.length && a.every((node, i) => node === b[i])
  const snapshot = async () => {
    const [config, view] = await Promise.all([getProfiles(), getProxyView()])
    const profile = config.items?.find((item) => item.uid === uid)
    const live = findGroup(view, group)
    if (config.current !== uid || !profile || !live) return
    return { route: readRoute(profile, live) }
  }
  const apply = (path: string[], unfix = false) =>
    path.length > 1
      ? setProxyChain(uid, [group], { connect: path })
      : switchProxyNode(group, path[0], unfix)
  const run = async () => {
    const before = await snapshot()
    if (
      !before ||
      !same(before.route.nodes, original.nodes) ||
      before.route.now !== original.now ||
      before.route.fixed !== original.fixed
    )
      return 'routeChanged' as const
    if (same(original.nodes, nodes)) return 'unchanged' as const
    try {
      await apply(nodes)
      const live = await snapshot()
      if (!live || !same(live.route.nodes, nodes) || !live.route.now)
        return 'routeChanged' as const
      const delay = await routeDelay(live.route.now)
      if (delay !== null) {
        const after = await snapshot()
        if (!after || !same(after.route.nodes, nodes))
          return 'routeChanged' as const
        return { delay }
      }
    } catch {
      // A rejected write can leave the previous selection active. Re-read before restoring.
    }
    const fresh = await snapshot()
    if (!fresh) return 'routeChanged' as const
    if (same(fresh.route.nodes, original.nodes)) return 'kept' as const
    if (!same(fresh.route.nodes, nodes)) return 'routeChanged' as const
    if (!original.nodes.length) return 'switchFailed' as const
    const automatic =
      original.kind === 'URLTest' &&
      !original.fixed &&
      original.nodes.length === 1
    // Delete a newly created broken chain instead of leaving it behind in proxy_chains.
    if (nodes.length > 1 && original.nodes.length === 1 && !original.hadSaved) {
      await setProxyChain(uid, [group], 'delete')
      const cleaned = await snapshot()
      if (
        cleaned &&
        (automatic
          ? !cleaned.route.fixed
          : same(cleaned.route.nodes, original.nodes))
      )
        return 'restored' as const
    }
    await apply(original.nodes, automatic)
    const restored = await snapshot()
    return restored &&
      (automatic
        ? !restored.route.fixed
        : same(restored.route.nodes, original.nodes))
      ? ('restored' as const)
      : ('switchFailed' as const)
  }
  try {
    const result = await mutate(run, {
      id: 'select-proxy-node:' + group,
      errorNotice: false,
    })
    return result.value
  } catch {
    return 'switchFailed' as const
  } finally {
    await revalidateQueries([
      ['getProfiles'],
      ['getProxyView'],
      ['getRuntimeConfig'],
    ]).catch(() => {})
  }
}
