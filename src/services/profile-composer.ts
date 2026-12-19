import { dump, load } from 'js-yaml'

const NON_CHAIN_TYPES = new Set([
  'openvpn',
  'direct',
  'reject',
  'reject-drop',
  'dns',
  'pass',
  'compatible',
])

const MAX_MERGE_DEPTH = 32

export interface ClashProxyNode {
  name: string
  type: string
  server?: string
  port?: number
  proto?: string
  tls?: boolean
  'dialer-proxy'?: string
  [key: string]: unknown
}

export interface ClashProxyGroup {
  name: string
  type: string
  proxies?: string[]
  'default-selected'?: string
  [key: string]: unknown
}

export interface ClashProxyProvider {
  type?: string
  url?: string
  path?: string
  payload?: unknown
  filter?: string
  'exclude-filter'?: string
  'exclude-type'?: string
  override?: Record<string, unknown>
  [key: string]: unknown
}

export interface ClashProfileDocument {
  proxies?: ClashProxyNode[]
  'proxy-groups'?: ClashProxyGroup[]
  'proxy-providers'?: Record<string, ClashProxyProvider>
  rules?: string[]
  dns?: Record<string, unknown>
  'x-openvpn-native-chain'?: unknown
  [key: string]: unknown
}

export interface ComposeChainProfileOptions {
  preferredGroup?: string
  providerNodes?: Record<string, ClashProxyNode[]>
}

export interface ComposedProfileResult {
  yaml: string
  profile: ClashProfileDocument
  group: string
  frontNodes: ClashProxyNode[]
  ordinary: ClashProxyNode | undefined
  published: ClashProxyNode[]
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function resolveYamlMerges(
  value: unknown,
  depth = 0,
  visiting = new WeakSet<object>(),
): unknown {
  if (depth > MAX_MERGE_DEPTH) {
    throw new Error('YAML merge nesting exceeds safety limit.')
  }
  if (Array.isArray(value)) {
    if (visiting.has(value)) return value
    visiting.add(value)
    const resolved = value.map((item) =>
      resolveYamlMerges(item, depth + 1, visiting),
    )
    visiting.delete(value)
    return resolved
  }
  if (!isPlainRecord(value)) return value
  if (visiting.has(value)) return value
  visiting.add(value)

  const merged: Record<string, unknown> = {}
  const mergeSource = value['<<']
  if (mergeSource !== undefined) {
    // Earlier mappings in a YAML merge sequence have higher priority.
    const sources = Array.isArray(mergeSource) ? mergeSource : [mergeSource]
    for (let i = sources.length - 1; i >= 0; i--) {
      const resolved = resolveYamlMerges(sources[i], depth + 1, visiting)
      if (isPlainRecord(resolved)) {
        Object.assign(merged, resolved)
      }
    }
  }
  for (const [key, entry] of Object.entries(value)) {
    if (key === '<<') continue
    merged[key] = resolveYamlMerges(entry, depth + 1, visiting)
  }

  visiting.delete(value)
  return merged
}

export function parseProfileYaml(text: string): ClashProfileDocument {
  let parsed: unknown
  try {
    parsed = load(text)
  } catch {
    throw new Error('Invalid Mihomo YAML syntax.')
  }
  const resolved = resolveYamlMerges(parsed)
  if (!isPlainRecord(resolved)) {
    throw new Error('Profile document must be a Mihomo YAML mapping.')
  }
  return resolved as ClashProfileDocument
}

export function parseExitNodesYaml(text: string): ClashProxyNode[] {
  if (!text.trim()) return []
  let parsed: unknown
  try {
    parsed = load(text)
  } catch {
    throw new Error('Invalid exit nodes YAML syntax.')
  }
  const resolved = resolveYamlMerges(parsed)
  const rawList = Array.isArray(resolved)
    ? resolved
    : isPlainRecord(resolved) && Array.isArray(resolved.proxies)
      ? resolved.proxies
      : null
  if (!rawList) {
    throw new Error('Exit YAML must be a proxy list or contain a proxies list.')
  }
  return rawList.filter(canUseAsExit)
}

export function canUseAsFront(node: unknown): node is ClashProxyNode {
  if (!isPlainRecord(node)) return false
  return (
    typeof node.name === 'string' &&
    node.name.length > 0 &&
    typeof node.type === 'string' &&
    node.type.length > 0 &&
    !NON_CHAIN_TYPES.has(node.type.toLowerCase()) &&
    !node['dialer-proxy']
  )
}

export function canUseAsExit(node: unknown): node is ClashProxyNode {
  if (!isPlainRecord(node)) return false
  if (
    typeof node.name !== 'string' ||
    node.name.length === 0 ||
    typeof node.type !== 'string' ||
    node['dialer-proxy']
  ) {
    return false
  }
  const server = node.server
  const port = Number(node.port)
  if (
    typeof server !== 'string' ||
    !server.trim() ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  ) {
    return false
  }
  const kind = node.type.toLowerCase()
  if (kind === 'openvpn') {
    const proto = typeof node.proto === 'string' ? node.proto.toLowerCase() : ''
    return proto === 'tcp' || proto === 'udp'
  }
  if (kind === 'http') {
    return node.tls === true
  }
  return false
}

export function expandProviderFrontNodes(
  base: ClashProfileDocument,
  providerNodes: Record<string, ClashProxyNode[]> = {},
): ClashProfileDocument {
  const profile = structuredClone(base)
  if (profile['x-openvpn-native-chain']) {
    throw new Error('Select a standard upstream subscription as the base.')
  }
  if (profile.proxies !== undefined && !Array.isArray(profile.proxies)) {
    throw new Error('Profile proxies field must be a list.')
  }
  profile.proxies ||= []
  const groups = Array.isArray(profile['proxy-groups'])
    ? profile['proxy-groups']
    : []
  const occupied = new Set<string>(
    [...profile.proxies, ...groups]
      .map((item) => item?.name)
      .filter((name): name is string => typeof name === 'string'),
  )

  // Keep original provider-backed rules while exposing concrete front A nodes for native chaining.
  const providers = isPlainRecord(profile['proxy-providers'])
    ? Object.entries(profile['proxy-providers'])
    : []

  for (const [providerName, provider] of providers) {
    if (!isPlainRecord(provider)) continue
    const rawNodes =
      providerNodes[providerName] ??
      (provider.type === 'inline' && Array.isArray(provider.payload)
        ? (provider.payload as ClashProxyNode[])
        : undefined)
    if (!Array.isArray(rawNodes)) continue

    const rawOverride = isPlainRecord(provider.override)
      ? { ...provider.override }
      : {}
    const prefix =
      typeof rawOverride['additional-prefix'] === 'string'
        ? rawOverride['additional-prefix']
        : ''
    const suffix =
      typeof rawOverride['additional-suffix'] === 'string'
        ? rawOverride['additional-suffix']
        : ''
    delete rawOverride['additional-prefix']
    delete rawOverride['additional-suffix']
    if (Array.isArray(rawOverride['proxy-name'])) {
      delete rawOverride['proxy-name']
    }

    const filter =
      typeof provider.filter === 'string' && provider.filter
        ? new RegExp(provider.filter)
        : undefined
    const exclude =
      typeof provider['exclude-filter'] === 'string' &&
      provider['exclude-filter']
        ? new RegExp(provider['exclude-filter'])
        : undefined
    const excludedTypes = String(provider['exclude-type'] ?? '')
      .toLowerCase()
      .split('|')
      .filter(Boolean)

    for (const node of rawNodes.filter(canUseAsFront)) {
      if (
        (filter && !filter.test(node.name)) ||
        (exclude && exclude.test(node.name)) ||
        excludedTypes.includes(node.type.toLowerCase())
      ) {
        continue
      }
      const alias = `A | ${providerName} | ${prefix}${node.name}${suffix}`
      const entry: ClashProxyNode = {
        ...node,
        ...rawOverride,
        name: alias,
      }
      if (!occupied.has(alias) && canUseAsFront(entry)) {
        profile.proxies.push(entry)
        occupied.add(alias)
      }
    }
  }

  return profile
}

export function composeChainProfile(
  base: ClashProfileDocument,
  exits: ClashProxyNode[],
  options: ComposeChainProfileOptions = {},
): ComposedProfileResult {
  const profile = expandProviderFrontNodes(base, options.providerNodes)
  const nodes = (profile.proxies ||= [])
  const groups = (profile['proxy-groups'] ||= [])
  const rules = (profile.rules ||= [])

  if (
    !Array.isArray(nodes) ||
    !Array.isArray(groups) ||
    !Array.isArray(rules)
  ) {
    throw new Error('proxies, proxy-groups, and rules must all be lists.')
  }

  const frontNodes = nodes.filter(canUseAsFront)
  if (!frontNodes.length) {
    throw new Error('Base profile has no standalone front A nodes.')
  }

  const matchIndex = rules.findIndex(
    (rule) => typeof rule === 'string' && /^MATCH\s*,/i.test(rule),
  )
  const matchPolicy =
    matchIndex === -1 ? '' : (rules[matchIndex].split(',')[1] ?? '').trim()

  const selectors = groups.filter((group) => group?.type === 'select')
  const byName = new Map(groups.map((item) => [item.name, item]))

  const routesTo = (
    name: string,
    target: string,
    seen = new Set<string>(),
  ): boolean => {
    if (name === target) return true
    if (seen.has(name)) return false
    seen.add(name)
    const members = byName.get(name)?.proxies
    return (
      Array.isArray(members) &&
      members.some((member) => routesTo(member, target, seen))
    )
  }

  const proxiesSelector = selectors.find((item) => item.name === 'Proxies')
  const preferredGroup = options.preferredGroup
  let group = preferredGroup
    ? selectors.find((item) => item.name === preferredGroup)
    : ((!matchPolicy || routesTo(matchPolicy, 'Proxies')) && proxiesSelector) ||
      selectors.find((item) => item.name === matchPolicy)

  const occupied = new Set<string>(
    [...nodes, ...groups]
      .map((item) => item?.name)
      .filter((name): name is string => typeof name === 'string'),
  )

  if (!group) {
    const name =
      preferredGroup || (occupied.has('Proxies') ? 'OpenVPN 链式' : 'Proxies')
    if (occupied.has(name) || name.includes(',')) {
      throw new Error(
        'Target selector group name conflicts or contains a comma.',
      )
    }
    group = {
      name,
      type: 'select',
      proxies: matchPolicy ? [matchPolicy] : [],
    }
    groups.push(group)
    occupied.add(name)
  }

  const original = group.proxies ?? []
  if (!Array.isArray(original)) {
    throw new Error('Target group proxies field must be a list.')
  }

  // Retain the original default catch-all when moving MATCH to this selector.
  const fallback =
    matchPolicy &&
    !routesTo(matchPolicy, group.name) &&
    !byName.has(matchPolicy)
      ? [matchPolicy]
      : []

  const published: ClashProxyNode[] = []
  for (const node of exits) {
    if (!canUseAsExit(node) || occupied.has(node.name)) continue
    const cleanExit = structuredClone(node)
    nodes.push(cleanExit)
    published.push(cleanExit)
    occupied.add(cleanExit.name)
  }

  group.proxies = [
    ...new Set([
      ...original,
      ...fallback,
      ...frontNodes.map((node) => node.name),
      ...published.map((node) => node.name),
    ]),
  ]

  const defaultSelected = group['default-selected']
  const ordinary =
    frontNodes.find((node) => node.name === defaultSelected) ??
    group.proxies
      .map((name) => frontNodes.find((node) => node.name === name))
      .find(Boolean)

  if (!matchPolicy) {
    rules.push(`MATCH,${group.name}`)
  } else if (!routesTo(matchPolicy, group.name)) {
    rules[matchIndex] = `MATCH,${group.name}`
  }

  return {
    yaml: dump(profile, { lineWidth: -1, noRefs: true }),
    profile,
    group: group.name,
    frontNodes,
    ordinary,
    published,
  }
}

export function extractEntryDns(
  profile: ClashProfileDocument,
): Record<string, unknown> | undefined {
  const dns = profile.dns
  if (!isPlainRecord(dns) || dns.enable !== true) return undefined

  const directResolvers = (values: unknown): string[] =>
    Array.isArray(values)
      ? values.filter(
          (value): value is string =>
            typeof value === 'string' &&
            value.trim().length > 0 &&
            !value.includes('#'),
        )
      : []

  const listenPort = Number(
    typeof dns.listen === 'string' ? /:(\d+)$/.exec(dns.listen)?.[1] : NaN,
  )

  const usesClashListener = (value: string): boolean => {
    if (!listenPort) return false
    const address = value.includes('://') ? value : `udp://${value}`
    let server: URL
    try {
      server = new URL(address)
    } catch {
      return false
    }
    return (
      ['udp:', 'tcp:'].includes(server.protocol) &&
      /^(?:127\.\d+\.\d+\.\d+|localhost|\[::1\])$/i.test(server.hostname) &&
      Number(server.port || '53') === listenPort
    )
  }

  const upstreams = directResolvers(dns.nameserver).filter(
    (value) => !usesClashListener(value),
  )
  const nodeResolvers = [
    ...new Set(
      directResolvers(dns['proxy-server-nameserver']).flatMap((value) =>
        usesClashListener(value) && upstreams.length ? upstreams : [value],
      ),
    ),
  ]
  if (!nodeResolvers.length) return undefined

  const entry: Record<string, unknown> = {
    enable: true,
    'respect-rules': false,
    nameserver: nodeResolvers,
    'proxy-server-nameserver': nodeResolvers,
  }
  for (const field of ['ipv6', 'use-system-hosts'] as const) {
    if (typeof dns[field] === 'boolean') entry[field] = dns[field]
  }
  const bootstrap = directResolvers(dns['default-nameserver']).filter(
    (value) => !usesClashListener(value),
  )
  if (bootstrap.length) entry['default-nameserver'] = bootstrap
  return entry
}

export function isRegionalFront(node: Pick<ClashProxyNode, 'name'>): boolean {
  const name = node.name.replace(/^A \| [^|]* \| /, '').normalize('NFKC')
  return (
    /香港|[台臺]灣|台湾|[台臺]北|高雄|🇭🇰|🇹🇼|hong[\s_-]*kong|taiwan|taipei|kaohsiung/i.test(
      name,
    ) || /(?:^|[^a-z0-9])(?:hk|hkg|tw|twn|tpe|khh)(?=$|[^a-z])/i.test(name)
  )
}
