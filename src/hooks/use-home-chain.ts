import { use, useEffect, useMemo, useState } from 'react'

import { useRuntimeConfig } from '@/hooks/use-clash'
import { LineArchiveContext } from '@/hooks/use-line-archive'
import { measureLineExits } from '@/services/cmds'
import {
  changeRoute,
  enableDefaultRouteForGroup,
  readRoute,
  traceEffectiveMatchPath,
} from '@/services/home-chain'
import { classifyProxyRole } from '@/services/profile-composer'
import {
  isChainActive,
  selectChainMembers,
  type ProxyViewV1,
} from '@/types/proxy-view'

const nonHops = new Set([
  'direct',
  'reject',
  'reject-drop',
  'rejectdrop',
  'dns',
  'pass',
  'compatible',
  'chain',
])
type ChangeResult =
  | Extract<Awaited<ReturnType<typeof changeRoute>>, string>
  | 'noFront'
  | 'unavailable'
  | 'advanced'
  | 'direct'
  | 'configuredInactive'
  | 'enabledDefaultRoute'
type Measurement = { key: string; ips: string[] }

export function useHomeChain(
  profile: IProfileItem | undefined,
  view: ProxyViewV1 | undefined,
  mode: string | undefined,
  running: boolean | undefined,
) {
  const { archive } = use(LineArchiveContext)!
  const { data: config } = useRuntimeConfig()
  const [pending, setPending] = useState(false)
  const [result, setResult] = useState<ChangeResult>()
  useEffect(() => {
    if (!result) return
    const timer = setTimeout(() => setResult(undefined), 8000)
    return () => clearTimeout(timer)
  }, [result])
  const [measurement, setMeasurement] = useState<Measurement>()
  const [revision, setRevision] = useState(0)
  const [lastDelay, setLastDelay] = useState<{
    uid: string
    group: string
    nodes: string[]
    ms: number
  }>()
  const groups =
    mode === 'global'
      ? view?.global
        ? [view.global]
        : []
      : mode === 'rule'
        ? (view?.groups.filter(
            (g) => g.type === 'Selector' || g.type === 'URLTest',
          ) ?? [])
        : []
  const runtimeCfg = config as
    | (IConfigData & {
        proxies?: unknown
        rules?: string[]
        attachedExitNames?: string[]
        confirmedFrontNames?: string[]
        composedTargetGroup?: string
        composedCatchAllGroup?: string
      })
    | undefined
  const composedTargetGroup =
    (profile as (IProfileItem & { composedMeta?: { targetGroup?: string } }) | undefined)
      ?.composedMeta?.targetGroup || runtimeCfg?.composedTargetGroup
  const saved = profile?.proxy_chains
  const group =
    groups.find((g) => saved?.[g.name] && isChainActive(g, saved[g.name])) ??
    (composedTargetGroup
      ? groups.find((g) => g.name === composedTargetGroup)
      : undefined) ??
    groups.find((g) => g.name === 'Proxies') ??
    groups.find((g) => saved?.[g.name]) ??
    groups[0]
  const current = profile && group ? readRoute(profile, group) : undefined
  const groupName = group?.name
  const routeStatus = useMemo(
    () =>
      traceEffectiveMatchPath({
        view,
        rules: runtimeCfg?.rules,
        targetGroup: groupName,
        mode,
      }),
    [groupName, mode, runtimeCfg?.rules, view],
  )
  const choices = useMemo(() => {
    if (!view || !groupName || !profile) return []
    const proxies = runtimeCfg?.proxies
    const rawProxyByName = new Map<string, Record<string, unknown>>()
    const tls = new Set<string>()
    const vpn = new Set<string>()
    if (Array.isArray(proxies)) {
      for (const p of proxies) {
        if (p && typeof p === 'object' && typeof p.name === 'string') {
          rawProxyByName.set(p.name, p as Record<string, unknown>)
        }
        if (p?.tls === true && p?.type === 'http') tls.add(p.name)
        if (p?.type === 'openvpn') vpn.add(p.name)
      }
    }
    const known = new Map(archive?.lines.map((line) => [line.label, line]))
    const archiveLabels = new Set(known.keys())
    const attachedExitNames = new Set(
      Array.isArray(runtimeCfg?.attachedExitNames)
        ? runtimeCfg.attachedExitNames
        : [],
    )
    const confirmedFrontNames = new Set(
      Array.isArray(runtimeCfg?.confirmedFrontNames)
        ? runtimeCfg.confirmedFrontNames
        : [],
    )
    const chainExitNames = new Set<string>()
    const savedExit = profile.proxy_chains?.[groupName]?.nodes.at(-1)
    if (
      savedExit &&
      (profile.proxy_chains?.[groupName]?.nodes.length ?? 0) >= 2 &&
      !confirmedFrontNames.has(savedExit)
    ) {
      chainExitNames.add(savedExit)
    }
    const last = new Map(
      archive?.checks
        .slice()
        .reverse()
        .map((row) => [row.key, row]),
    )
    const seen = new Set<string>()
    return selectChainMembers(view, groupName, proxies).flatMap(
      ({ member }) => {
        if (member.kind !== 'node') return []
        const node = member.node
        const kind = node.type.toLowerCase()
        if (node.dialerProxy || nonHops.has(kind) || seen.has(node.name))
          return []
        seen.add(node.name)
        const line = known.get(node.name)
        const check = line ? last.get(line.key) : undefined
        const rawProxy = rawProxyByName.get(node.name)
        const role = rawProxy
          ? classifyProxyRole(rawProxy, {
              attachedExitNames,
              confirmedFrontNames,
              archiveLabels,
              chainExitNames,
            })
          : confirmedFrontNames.has(node.name)
            ? 'front'
            : kind === 'openvpn' ||
                vpn.has(node.name) ||
                attachedExitNames.has(node.name) ||
                archiveLabels.has(node.name) ||
                chainExitNames.has(node.name)
              ? 'exit'
              : 'front'
        if (role === 'none') return []
        const exit = role === 'exit'
        const latency = node.history.at(-1)?.delay
        const checking = Boolean(
          line && archive?.progress?.active?.includes(line.key),
        )
        return [
          {
            name: node.name,
            exit,
            line,
            check,
            checking,
            ip: check?.ip ?? line?.ip,
            delay:
              latency && latency > 0 && latency < 16000
                ? latency
                : (check?.ms ?? line?.delay ?? undefined),
            offline: check?.state === 'failed',
            type: tls.has(node.name) ? 'HTTPS' : node.type,
          },
        ]
      },
    )
  }, [archive, groupName, profile, runtimeCfg, view])
  const path = current?.nodes ?? []
  const advanced = path.length > 2
  const singleChoice =
    path.length === 1
      ? choices.find((node) => node.name === path[0])
      : undefined
  const front =
    path.length > 1
      ? path[0]
      : singleChoice && !singleChoice.exit
        ? singleChoice.name
        : undefined
  const exit =
    path.length > 1
      ? path.at(-1)
      : singleChoice?.exit
        ? singleChoice.name
        : undefined
  const uid = current?.uid
  const key = JSON.stringify([uid, groupName, front, exit, revision])
  useEffect(() => {
    const targets =
      front && exit ? [front, exit] : front ? [front] : exit ? [exit] : []
    if (!uid || !targets.length || !running || advanced || pending) return
    let stale = false
    const poll = async () => {
      const measured = await measureLineExits(uid, targets).catch(() => [])
      const ips = !front && exit ? ['', measured[0] ?? ''] : measured
      if (!stale) setMeasurement({ key, ips })
    }
    const timer = setTimeout(() => void poll(), 250)
    const periodic = setInterval(() => {
      if (!document.hidden) void poll()
    }, 300000)
    return () => {
      stale = true
      clearTimeout(timer)
      clearInterval(periodic)
    }
  }, [uid, front, exit, advanced, running, pending, key])

  const blocked: 'direct' | 'advanced' | 'unavailable' | undefined =
    mode === 'direct'
      ? 'direct'
      : advanced
        ? 'advanced'
        : !running || !current?.uid
          ? 'unavailable'
          : undefined
  const choose = async (side: 'front' | 'exit', name?: string) => {
    if (pending) return
    if (blocked || !current) {
      setResult(blocked ?? 'unavailable')
      return
    }
    const nextFront = side === 'front' ? name : front
    const nextExit = side === 'exit' ? name : exit
    if (!nextFront) {
      setResult('noFront')
      return
    }
    const validFront =
      nextFront === front ||
      choices.some((c) => c.name === nextFront && !c.exit)
    const validExit =
      !nextExit ||
      nextExit === exit ||
      choices.some((c) => c.name === nextExit && c.exit)
    if (!validFront || !validExit) {
      setResult('unavailable')
      return
    }
    setResult(undefined)
    setPending(true)
    try {
      const nodes = nextExit ? [nextFront, nextExit] : [nextFront]
      const update = await changeRoute(current, nodes)
      if (typeof update === 'string') setResult(update)
      else {
        setLastDelay({
          uid: current.uid,
          group: current.group,
          nodes,
          ms: update.delay,
        })
        if (!routeStatus.targetCarriesDefaultTraffic) {
          setResult('configuredInactive')
        }
      }
      setRevision((value) => value + 1)
    } finally {
      setPending(false)
    }
  }
  const enableDefaultRoute = async () => {
    if (pending || !routeStatus.parentSwitch) return
    setResult(undefined)
    setPending(true)
    try {
      const outcome = await enableDefaultRouteForGroup(routeStatus.parentSwitch)
      setResult(outcome)
      setRevision((value) => value + 1)
    } finally {
      setPending(false)
    }
  }
  const latency = current?.now
    ? Object.values(view?.records ?? {})
        .find((node) => node.name === current.now)
        ?.history.at(-1)?.delay
    : undefined
  return {
    front,
    exit,
    groupName,
    routeStatus,
    enableDefaultRoute,
    choices,
    blocked,
    pending,
    choose,
    result,
    advanced,
    clearResult: () => setResult(undefined),
    ips: running && !pending && measurement?.key === key ? measurement.ips : [],
    latency:
      lastDelay &&
      lastDelay.uid === uid &&
      lastDelay.group === groupName &&
      lastDelay.nodes.length === path.length &&
      lastDelay.nodes.every((v, i) => v === path[i])
        ? lastDelay.ms
        : latency && latency > 0 && latency < 16000
          ? latency
          : undefined,
  }
}
