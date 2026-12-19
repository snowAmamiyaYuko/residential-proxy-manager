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

function findGroup(view: ProxyViewV1, name: string) {
  return view.global?.name === name
    ? view.global
    : view.groups.find((item) => item.name === name)
}

async function routeDelay(target: string) {
  for (const url of [
    'https://cp.cloudflare.com/generate_204',
    'https://www.gstatic.com/generate_204',
  ]) {
    try {
      const { delay } = await delayProxyByName(target, url, 12000)
      if (Number.isFinite(delay) && delay > 0 && delay < 12000) return delay
    } catch {
      // A single test site may be unavailable.
    }
  }
  return null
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
