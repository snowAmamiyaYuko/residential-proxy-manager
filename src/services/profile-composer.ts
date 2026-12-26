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

export type ProxyNodeRole = 'front' | 'exit' | 'none'

export interface ProxyRoleContext {
  source?: 'base' | 'exit'
  attachedExitNames?: ReadonlySet<string>
  confirmedFrontNames?: ReadonlySet<string>
  favoriteNames?: ReadonlySet<string>
  archiveLabels?: ReadonlySet<string>
  chainExitNames?: ReadonlySet<string>
}

export interface ComposedNodeProvenance {
  name: string
  endpoint: string
}

export interface ComposedProfileMeta {
  targetGroup: string
  catchAllGroup: string
  exits: ComposedNodeProvenance[]
  baseFronts: ComposedNodeProvenance[]
}

export interface ExternalProviderDescriptor {
  name: string
  type: 'file' | 'http'
  path?: string
}

export class ProfileComposeError extends Error {
  code: string
  details?: Record<string, unknown>

  constructor(
    code: string,
    message: string,
    details?: Record<string, unknown>,
  ) {
    super(message)
    this.name = 'ProfileComposeError'
    this.code = code
    this.details = details
  }
}

export type PreferredGroupMode = 'auto' | 'existing' | 'create'

export interface ComposeChainProfileOptions {
  preferredGroup?: string
  preferredGroupMode?: PreferredGroupMode
  providerNodes?: Record<string, ClashProxyNode[]>
  /**
   * Verified composed metadata from a previously saved profile being re-used as
   * the base subscription. Only nodes whose `(name, nodeEndpointSignature)` still
   * match an entry in `inheritedMeta.exits` (and pass `canUseAsExit`) retain their
   * exit role instead of being reclassified as base front A nodes (B3 · P1-05).
   */
  inheritedMeta?: ComposedProfileMeta
  /**
   * Provider names whose nodes were loaded from user-selected standalone files
   * (outside the host trusted directory) and should be materialized as
   * self-contained Mihomo `type: inline` providers so the saved YAML works
   * independently without requiring external disk files in coreHome.
   */
  materializeProviders?: ReadonlySet<string>
}

export interface ComposedProfileResult {
  yaml: string
  profile: ClashProfileDocument
  group: string
  catchAllGroup: string
  frontNodes: ClashProxyNode[]
  ordinary: ClashProxyNode | undefined
  published: ClashProxyNode[]
  meta: ComposedProfileMeta
  /** Remaining `type: file` providers that still reference external disk paths. */
  externalFileDependencies: string[]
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

export function parseProviderNodesYaml(text: string): ClashProxyNode[] {
  if (!text.trim()) return []
  let parsed: unknown
  try {
    parsed = load(text)
  } catch {
    throw new ProfileComposeError(
      'INVALID_PROVIDER_YAML',
      'Invalid proxy-provider YAML syntax.',
    )
  }
  const resolved = resolveYamlMerges(parsed)
  const rawList = Array.isArray(resolved)
    ? resolved
    : isPlainRecord(resolved) && Array.isArray(resolved.proxies)
      ? resolved.proxies
      : null
  if (!rawList) {
    throw new ProfileComposeError(
      'INVALID_PROVIDER_YAML',
      'Proxy-provider YAML must be a proxy list or contain a proxies list.',
    )
  }
  const nodes: ClashProxyNode[] = []
  for (const item of rawList) {
    if (
      isPlainRecord(item) &&
      typeof item.name === 'string' &&
      item.name.length > 0 &&
      typeof item.type === 'string' &&
      item.type.length > 0
    ) {
      nodes.push(item as ClashProxyNode)
    }
  }
  return nodes
}

export function listExternalProviders(
  base: ClashProfileDocument,
): ExternalProviderDescriptor[] {
  if (!isPlainRecord(base['proxy-providers'])) return []
  const list: ExternalProviderDescriptor[] = []
  for (const [name, provider] of Object.entries(base['proxy-providers'])) {
    if (!isPlainRecord(provider)) continue
    const kind =
      typeof provider.type === 'string' ? provider.type.toLowerCase() : ''
    if (kind === 'file' || kind === 'http') {
      list.push({
        name,
        type: kind,
        ...(typeof provider.path === 'string' && provider.path.trim()
          ? { path: provider.path.trim() }
          : {}),
      })
    }
  }
  return list
}

export function canUseAsFront(
  node: unknown,
  options?: { exitNames?: ReadonlySet<string> },
): node is ClashProxyNode {
  if (!isPlainRecord(node)) return false
  if (
    typeof node.name !== 'string' ||
    node.name.length === 0 ||
    typeof node.type !== 'string' ||
    node.type.length === 0 ||
    NON_CHAIN_TYPES.has(node.type.toLowerCase()) ||
    node['dialer-proxy']
  ) {
    return false
  }
  if (options?.exitNames?.has(node.name)) {
    return false
  }
  return true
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

export function nodeEndpointSignature(node: unknown): string {
  if (!isPlainRecord(node)) return ''
  const kind = typeof node.type === 'string' ? node.type.trim().toLowerCase() : ''
  const proto =
    typeof node.proto === 'string' ? node.proto.trim().toLowerCase() : ''
  const tls = node.tls === true ? 'tls' : ''
  const server =
    typeof node.server === 'string' ? node.server.trim().toLowerCase() : ''
  const port = Number(node.port)
  if (!kind || !server || !Number.isInteger(port) || port < 1 || port > 65535) {
    return ''
  }
  return `${kind}|${proto}|${tls}|${server}:${port}`
}

/**
 * Classifies a proxy node into a mutually exclusive chain role (`front` | `exit` | `none`)
 * using provenance/source and explicit verified role sets so a plain-name subscription TLS
 * proxy and an attached/favorited HTTPS exit never collide across preflight, picker, engine,
 * and restart (B3 · P1-05).
 */
export function classifyProxyRole(
  node: unknown,
  context: ProxyRoleContext = {},
): ProxyNodeRole {
  if (!isPlainRecord(node)) return 'none'
  if (
    typeof node.name !== 'string' ||
    node.name.length === 0 ||
    typeof node.type !== 'string' ||
    node.type.length === 0 ||
    node['dialer-proxy']
  ) {
    return 'none'
  }
  const kind = node.type.toLowerCase()
  if (kind === 'openvpn') {
    return canUseAsExit(node) ? 'exit' : 'none'
  }
  if (NON_CHAIN_TYPES.has(kind)) {
    return 'none'
  }
  if (context.source === 'exit') {
    return canUseAsExit(node) ? 'exit' : 'none'
  }
  if (context.source === 'base') {
    return canUseAsFront(node) ? 'front' : 'none'
  }
  // Explicit verified base-front provenance takes precedence over name-prefix heuristics
  // and unrelated global lists (e.g. a subscription TLS proxy literally named `HTTPS Tokyo`).
  if (context.confirmedFrontNames?.has(node.name)) {
    return canUseAsFront(node) ? 'front' : 'none'
  }
  const isTrackedExit = Boolean(
    context.attachedExitNames?.has(node.name) ||
      context.favoriteNames?.has(node.name) ||
      context.archiveLabels?.has(node.name) ||
      context.chainExitNames?.has(node.name),
  )
  if (isTrackedExit) {
    return canUseAsExit(node) ? 'exit' : 'none'
  }
  if (
    kind === 'http' &&
    node.tls === true &&
    /^(?:HTTPS|URnetwork)\b/i.test(node.name)
  ) {
    return canUseAsExit(node) ? 'exit' : 'none'
  }
  return canUseAsFront(node) ? 'front' : 'none'
}

interface ProviderExpansionInternal {
  profile: ClashProfileDocument
  providerRawNames: Map<string, string>
  providerAliasNames: Set<string>
  unresolvedFileProviders: string[]
  externalFileDependencies: string[]
}

function expandProviderFrontNodesInternal(
  base: ClashProfileDocument,
  providerNodes: Record<string, ClashProxyNode[]> = {},
  options: { materializeProviders?: ReadonlySet<string> } = {},
): ProviderExpansionInternal {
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
  const inlineProxyByName = new Map<string, ClashProxyNode>()
  for (const item of profile.proxies) {
    if (item && typeof item.name === 'string' && item.name) {
      inlineProxyByName.set(item.name, item)
    }
  }
  const inlineProxyNames = new Set<string>(inlineProxyByName.keys())
  const groupNames = new Set<string>(
    groups
      .map((item) => item?.name)
      .filter((name): name is string => typeof name === 'string'),
  )
  const occupied = new Set<string>([...inlineProxyNames, ...groupNames])
  const providerRawNames = new Map<string, string>()
  const providerAliasNames = new Set<string>()
  const unresolvedFileProviders: string[] = []
  const externalFileDependencies: string[] = []

  // Keep original provider-backed rules while exposing concrete front A nodes for native chaining.
  const providers = isPlainRecord(profile['proxy-providers'])
    ? Object.entries(profile['proxy-providers'])
    : []

  for (const [providerName, provider] of providers) {
    if (!isPlainRecord(provider)) continue
    const providerType =
      typeof provider.type === 'string' ? provider.type.toLowerCase() : ''
    const rawNodes =
      providerNodes[providerName] ??
      (providerType === 'inline' && Array.isArray(provider.payload)
        ? (provider.payload as ClashProxyNode[])
        : undefined)
    if (!Array.isArray(rawNodes)) {
      if (providerType === 'file' || providerType === 'http') {
        unresolvedFileProviders.push(providerName)
      }
      if (providerType === 'file') {
        externalFileDependencies.push(providerName)
      }
      continue
    }

    // Materialize user-selected standalone file providers into self-contained
    // Mihomo `type: inline` providers so saved YAML runs without disk files in coreHome.
    if (
      providerType === 'file' &&
      options.materializeProviders?.has(providerName)
    ) {
      const materialized: ClashProxyProvider = {
        ...structuredClone(provider),
        type: 'inline',
        payload: structuredClone(rawNodes),
      }
      delete materialized.path
      profile['proxy-providers']![providerName] = materialized
    } else if (providerType === 'file') {
      externalFileDependencies.push(providerName)
    }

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

    for (const node of rawNodes) {
      if (
        !isPlainRecord(node) ||
        typeof node.name !== 'string' ||
        !node.name ||
        typeof node.type !== 'string' ||
        !node.type
      ) {
        continue
      }
      if (
        (filter && !filter.test(node.name)) ||
        (exclude && exclude.test(node.name)) ||
        excludedTypes.includes(node.type.toLowerCase())
      ) {
        continue
      }
      const effectiveRawName = `${prefix}${node.name}${suffix}`
      const alias = `A | ${providerName} | ${effectiveRawName}`

      if (inlineProxyNames.has(effectiveRawName)) {
        throw new ProfileComposeError(
          'PROXY_NAME_CONFLICT',
          `Proxy name conflict: provider "${providerName}" node "${effectiveRawName}" collides with an inline base proxy.`,
          {
            name: effectiveRawName,
            provider: providerName,
            conflictWith: 'inline-proxy',
          },
        )
      }
      if (groupNames.has(effectiveRawName)) {
        throw new ProfileComposeError(
          'PROXY_NAME_CONFLICT',
          `Proxy name conflict: provider "${providerName}" node "${effectiveRawName}" collides with proxy-group "${effectiveRawName}".`,
          {
            name: effectiveRawName,
            provider: providerName,
            conflictWith: 'proxy-group',
          },
        )
      }
      const existingProvider = providerRawNames.get(effectiveRawName)
      if (existingProvider) {
        throw new ProfileComposeError(
          'PROXY_NAME_CONFLICT',
          `Proxy name conflict: provider "${providerName}" node "${effectiveRawName}" collides with provider "${existingProvider}".`,
          {
            name: effectiveRawName,
            provider: providerName,
            conflictWith: `provider:${existingProvider}`,
          },
        )
      }
      providerRawNames.set(effectiveRawName, providerName)

      if (!canUseAsFront(node)) {
        continue
      }

      const entry: ClashProxyNode = {
        ...node,
        ...rawOverride,
        name: alias,
      }
      if (!canUseAsFront(entry)) {
        continue
      }

      // B3 · P1-05: Support idempotent re-composition of an already-expanded
      // provider alias when the existing proxy has the exact same concrete endpoint
      // signature; still strictly block different-endpoint or group collisions!
      if (groupNames.has(alias) || providerAliasNames.has(alias)) {
        throw new ProfileComposeError(
          'PROXY_NAME_CONFLICT',
          `Proxy name conflict: expanded provider alias "${alias}" collides with an existing group or duplicate alias.`,
          {
            name: alias,
            provider: providerName,
            conflictWith: 'existing-alias',
          },
        )
      }
      const existingInlineAlias = inlineProxyByName.get(alias)
      if (existingInlineAlias) {
        const existingSig = nodeEndpointSignature(existingInlineAlias)
        const incomingSig = nodeEndpointSignature(entry)
        if (existingSig && incomingSig && existingSig === incomingSig) {
          providerAliasNames.add(alias)
          continue
        }
        throw new ProfileComposeError(
          'PROXY_NAME_CONFLICT',
          `Proxy name conflict: expanded provider alias "${alias}" already exists with a different endpoint.`,
          {
            name: alias,
            provider: providerName,
            conflictWith: 'existing-alias',
          },
        )
      }

      profile.proxies.push(entry)
      inlineProxyByName.set(alias, entry)
      inlineProxyNames.add(alias)
      occupied.add(alias)
      providerAliasNames.add(alias)
    }
  }

  return {
    profile,
    providerRawNames,
    providerAliasNames,
    unresolvedFileProviders,
    externalFileDependencies,
  }
}

export function expandProviderFrontNodes(
  base: ClashProfileDocument,
  providerNodes: Record<string, ClashProxyNode[]> = {},
  options: { materializeProviders?: ReadonlySet<string> } = {},
): ClashProfileDocument {
  return expandProviderFrontNodesInternal(base, providerNodes, options).profile
}

export function hasProxyGroupCycle(groups: ClashProxyGroup[]): boolean {
  const byName = new Map(groups.map((item) => [item.name, item]))
  const state = new Map<string, 0 | 1 | 2>()
  const dfs = (name: string): boolean => {
    const cur = state.get(name) ?? 0
    if (cur === 1) return true
    if (cur === 2) return false
    state.set(name, 1)
    const members = byName.get(name)?.proxies
    if (Array.isArray(members)) {
      for (const member of members) {
        if (byName.has(member) && dfs(member)) return true
      }
    }
    state.set(name, 2)
    return false
  }
  for (const g of groups) {
    if (g?.name && dfs(g.name)) return true
  }
  return false
}

function allocateUniqueGroupName(
  preferredBase: string,
  occupied: Set<string>,
): string {
  if (!occupied.has(preferredBase)) return preferredBase
  let i = 2
  while (occupied.has(`${preferredBase} ${i}`)) i += 1
  return `${preferredBase} ${i}`
}

export function composeChainProfile(
  base: ClashProfileDocument,
  exits: ClashProxyNode[],
  options: ComposeChainProfileOptions = {},
): ComposedProfileResult {
  const {
    profile,
    providerRawNames,
    providerAliasNames,
    unresolvedFileProviders,
    externalFileDependencies,
  } = expandProviderFrontNodesInternal(base, options.providerNodes, {
    materializeProviders: options.materializeProviders,
  })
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

  // Mihomo v1.19.x rejects Surge-style `FINAL,<policy>` rules (`format invalid`).
  const unsupportedFinalRule = rules.find(
    (rule) => typeof rule === 'string' && /^FINAL\s*,/i.test(rule),
  )
  if (unsupportedFinalRule) {
    throw new ProfileComposeError(
      'UNSUPPORTED_FINAL_RULE',
      'Mihomo does not support legacy FINAL rules; please replace FINAL with MATCH before composing.',
      { rule: unsupportedFinalRule },
    )
  }

  // Verify any inherited composed exits from a previously saved base profile by
  // exact `(name, nodeEndpointSignature)` + `canUseAsExit` so unchanged exits
  // stay in `exits` on re-compose while renamed/changed-endpoint nodes do not.
  const inheritedExitByName = new Map<string, string>()
  for (const prevExit of options.inheritedMeta?.exits ?? []) {
    if (prevExit?.name && prevExit?.endpoint) {
      inheritedExitByName.set(
        prevExit.name,
        prevExit.endpoint.trim().toLowerCase(),
      )
    }
  }
  const verifiedInheritedExits: ClashProxyNode[] = []
  const verifiedInheritedExitNames = new Set<string>()
  for (const node of nodes) {
    if (!node?.name) continue
    const expectedEp = inheritedExitByName.get(node.name)
    if (!expectedEp || !canUseAsExit(node)) continue
    if (nodeEndpointSignature(node) === expectedEp) {
      verifiedInheritedExits.push(node)
      verifiedInheritedExitNames.add(node.name)
    }
  }

  // Base subscription nodes (including base TLS proxies and expanded provider fronts),
  // excluding verified inherited exits, are classified strictly as front A candidates.
  const frontNodes = nodes.filter(
    (node) =>
      !verifiedInheritedExitNames.has(node.name) &&
      classifyProxyRole(node, { source: 'base' }) === 'front',
  )
  if (!frontNodes.length) {
    if (unresolvedFileProviders.length > 0) {
      throw new ProfileComposeError(
        'PROVIDER_FILES_REQUIRED',
        `Base profile has no inline front A nodes and requires provider files for: ${unresolvedFileProviders.join(', ')}.`,
        { unresolvedProviders: unresolvedFileProviders },
      )
    }
    throw new Error('Base profile has no standalone front A nodes.')
  }

  const matchIndex = rules.findIndex(
    (rule) => typeof rule === 'string' && /^MATCH\s*,/i.test(rule),
  )
  const matchParts = matchIndex === -1 ? [] : rules[matchIndex].split(',')
  const matchPolicy = (matchParts[1] ?? '').trim()
  const matchRuleTail =
    matchParts.length > 2 ? `,${matchParts.slice(2).join(',')}` : ''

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

  const occupied = new Set<string>(
    [...nodes, ...groups]
      .map((item) => item?.name)
      .filter((name): name is string => typeof name === 'string'),
  )

  const proxiesSelector = selectors.find((item) => item.name === 'Proxies')
  const preferredGroup = options.preferredGroup?.trim() || undefined
  const preferredGroupMode: PreferredGroupMode =
    options.preferredGroupMode ?? 'auto'

  if (preferredGroup?.includes(',')) {
    throw new ProfileComposeError(
      'INVALID_TARGET_GROUP',
      'Target selector group name must not contain a comma.',
    )
  }

  let group: ClashProxyGroup | undefined
  let groupCreated = false

  if (preferredGroupMode === 'existing') {
    if (!preferredGroup) {
      throw new ProfileComposeError(
        'TARGET_GROUP_NOT_FOUND',
        'Select an existing selector group before composing.',
      )
    }
    group = selectors.find((item) => item.name === preferredGroup)
    if (!group) {
      throw new ProfileComposeError(
        'TARGET_GROUP_NOT_FOUND',
        `Target selector group "${preferredGroup}" does not exist or is not a select group.`,
        { preferredGroup },
      )
    }
  } else if (preferredGroupMode === 'create') {
    if (!preferredGroup) {
      throw new ProfileComposeError(
        'INVALID_TARGET_GROUP',
        'Enter a new selector group name to create.',
      )
    }
    if (occupied.has(preferredGroup) || providerRawNames.has(preferredGroup)) {
      throw new ProfileComposeError(
        'TARGET_GROUP_CONFLICT',
        `Target selector group "${preferredGroup}" already exists.`,
        { preferredGroup },
      )
    }
    group = {
      name: preferredGroup,
      type: 'select',
      proxies: matchPolicy ? [matchPolicy] : [],
    }
    groups.push(group)
    byName.set(group.name, group)
    occupied.add(group.name)
    groupCreated = true
  } else if (preferredGroup) {
    group = selectors.find((item) => item.name === preferredGroup)
    if (!group) {
      if (
        occupied.has(preferredGroup) ||
        providerRawNames.has(preferredGroup)
      ) {
        throw new ProfileComposeError(
          'TARGET_GROUP_CONFLICT',
          `Target group "${preferredGroup}" conflicts with an existing proxy or non-select group.`,
          { preferredGroup },
        )
      }
      group = {
        name: preferredGroup,
        type: 'select',
        proxies: matchPolicy ? [matchPolicy] : [],
      }
      groups.push(group)
      byName.set(group.name, group)
      occupied.add(group.name)
      groupCreated = true
    }
  } else {
    group =
      ((!matchPolicy || routesTo(matchPolicy, 'Proxies')) && proxiesSelector) ||
      selectors.find((item) => item.name === matchPolicy)
    if (!group) {
      const name = allocateUniqueGroupName(
        occupied.has('Proxies') || providerRawNames.has('Proxies')
          ? 'OpenVPN 链式'
          : 'Proxies',
        new Set([...occupied, ...providerRawNames.keys()]),
      )
      group = {
        name,
        type: 'select',
        proxies: matchPolicy ? [matchPolicy] : [],
      }
      groups.push(group)
      byName.set(group.name, group)
      occupied.add(group.name)
      groupCreated = true
    }
  }

  const original = group.proxies ?? []
  if (!Array.isArray(original)) {
    throw new Error('Target group proxies field must be a list.')
  }

  // Validate and attach exits, explicitly rejecting name collisions with inline
  // proxies, proxy-groups, provider raw/alias names, or duplicate exits (B3 · P1-05).
  const published: ClashProxyNode[] = []
  const seenExits = new Set<string>()
  for (const node of exits) {
    if (classifyProxyRole(node, { source: 'exit' }) !== 'exit') continue
    if (seenExits.has(node.name)) {
      throw new ProfileComposeError(
        'PROXY_NAME_CONFLICT',
        `Proxy name conflict: duplicate attached exit "${node.name}".`,
        { name: node.name, conflictWith: 'duplicate-exit' },
      )
    }
    const collidingProvider = providerRawNames.get(node.name)
    if (collidingProvider) {
      throw new ProfileComposeError(
        'PROXY_NAME_CONFLICT',
        `Proxy name conflict: attached exit "${node.name}" collides with provider "${collidingProvider}" node "${node.name}".`,
        {
          name: node.name,
          conflictWith: `provider:${collidingProvider}`,
        },
      )
    }
    if (providerAliasNames.has(node.name)) {
      throw new ProfileComposeError(
        'PROXY_NAME_CONFLICT',
        `Proxy name conflict: attached exit "${node.name}" collides with expanded provider alias "${node.name}".`,
        { name: node.name, conflictWith: 'provider-alias' },
      )
    }
    if (occupied.has(node.name)) {
      const conflictWith = byName.has(node.name)
        ? 'proxy-group'
        : 'inline-proxy'
      throw new ProfileComposeError(
        'PROXY_NAME_CONFLICT',
        `Proxy name conflict: attached exit "${node.name}" collides with existing ${conflictWith} "${node.name}".`,
        { name: node.name, conflictWith },
      )
    }
    const cleanExit = structuredClone(node)
    nodes.push(cleanExit)
    published.push(cleanExit)
    occupied.add(cleanExit.name)
    seenExits.add(cleanExit.name)
  }

  group.proxies = [
    ...new Set([
      ...original,
      ...frontNodes.map((node) => node.name),
      ...published.map((node) => node.name),
    ]),
  ]

  // B1 · P1-04: Preserve catch-all reachability, default selection, original
  // group member order, and DAG acyclicity whenever MATCH does not yet route to `group`.
  let catchAllGroup = matchPolicy || group.name
  if (!matchPolicy) {
    rules.push(`MATCH,${group.name}`)
    catchAllGroup = group.name
  } else if (!routesTo(matchPolicy, group.name)) {
    if (groupCreated || group.proxies[0] === matchPolicy) {
      // Newly created group (with matchPolicy first) or existing group whose
      // first/default member is already matchPolicy preserves default traffic directly.
      rules[matchIndex] = `MATCH,${group.name}${matchRuleTail}`
      catchAllGroup = group.name
    } else {
      const matchGroup = byName.get(matchPolicy)
      const canSafelyAppendToMatchSelect = Boolean(
        matchGroup &&
          matchGroup.type === 'select' &&
          Array.isArray(matchGroup.proxies) &&
          matchGroup.proxies.length > 0 &&
          !routesTo(group.name, matchPolicy),
      )
      if (canSafelyAppendToMatchSelect && matchGroup) {
        // Append target group to the existing catch-all select group without
        // altering either group's first/default member or rewriting MATCH.
        matchGroup.proxies = [...new Set([...matchGroup.proxies!, group.name])]
        catchAllGroup = matchPolicy
      } else {
        // Non-select MATCH (e.g. url-test / DIRECT with non-DIRECT Beta[0]),
        // provider-only select MATCH, or Beta -> Alpha where appending Beta to Alpha
        // would form a cycle: wrap MATCH in a fresh DAG catch-all selector
        // `[matchPolicy, group.name]` so default traffic stays on `matchPolicy`
        // while `group` and all original member orders remain 100% intact.
        const wrapperName = allocateUniqueGroupName(
          '默认分流',
          new Set([...occupied, ...providerRawNames.keys()]),
        )
        const wrapperGroup: ClashProxyGroup = {
          name: wrapperName,
          type: 'select',
          proxies: [matchPolicy, group.name],
        }
        groups.push(wrapperGroup)
        byName.set(wrapperName, wrapperGroup)
        occupied.add(wrapperName)
        rules[matchIndex] = `MATCH,${wrapperName}${matchRuleTail}`
        catchAllGroup = wrapperName
      }
    }
  }

  const defaultSelected = group['default-selected']
  const ordinary =
    frontNodes.find((node) => node.name === defaultSelected) ??
    group.proxies
      .map((name) => frontNodes.find((node) => node.name === name))
      .find(Boolean)

  const exitMetaByName = new Map<string, ComposedNodeProvenance>()
  for (const node of [...verifiedInheritedExits, ...published]) {
    const ep = nodeEndpointSignature(node)
    if (ep && !exitMetaByName.has(node.name)) {
      exitMetaByName.set(node.name, { name: node.name, endpoint: ep })
    }
  }

  const meta: ComposedProfileMeta = {
    targetGroup: group.name,
    catchAllGroup,
    exits: [...exitMetaByName.values()],
    baseFronts: frontNodes
      .map((node) => ({
        name: node.name,
        endpoint: nodeEndpointSignature(node),
      }))
      .filter((item) => Boolean(item.endpoint)),
  }

  return {
    yaml: dump(profile, { lineWidth: -1, noRefs: true }),
    profile,
    group: group.name,
    catchAllGroup,
    frontNodes,
    ordinary,
    published,
    meta,
    externalFileDependencies,
  }
}

export function extractEntryDns(
  profile: ClashProfileDocument,
  options?: { hostsDnsPort?: number },
): Record<string, unknown> | undefined {
  const dns = profile.dns
  const hasHosts = Boolean(extractEntryHosts(profile))
  const hostsDnsPort =
    hasHosts &&
    Number.isInteger(options?.hostsDnsPort) &&
    Number(options?.hostsDnsPort) >= 1 &&
    Number(options?.hostsDnsPort) <= 65535
      ? Number(options?.hostsDnsPort)
      : undefined

  if (!isPlainRecord(dns) || dns.enable !== true) {
    if (!hostsDnsPort) return undefined
    return {
      enable: true,
      'respect-rules': false,
      listen: `127.0.0.1:${hostsDnsPort}`,
      'use-hosts': true,
      nameserver: ['223.5.5.5', '119.29.29.29'],
      'proxy-server-nameserver': [`udp://127.0.0.1:${hostsDnsPort}`],
    }
  }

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
  const effectiveUpstreams = nodeResolvers.length
    ? nodeResolvers
    : upstreams.length
      ? upstreams
      : hostsDnsPort
        ? ['223.5.5.5', '119.29.29.29']
        : []
  if (!effectiveUpstreams.length) return undefined

  const entry: Record<string, unknown> = {
    enable: true,
    'respect-rules': false,
    nameserver: effectiveUpstreams,
    'proxy-server-nameserver': hostsDnsPort
      ? [`udp://127.0.0.1:${hostsDnsPort}`]
      : effectiveUpstreams,
  }
  if (hostsDnsPort) {
    entry.listen = `127.0.0.1:${hostsDnsPort}`
    entry['use-hosts'] = true
  }
  for (const field of ['ipv6', 'use-hosts', 'use-system-hosts'] as const) {
    if (typeof dns[field] === 'boolean' && !(field === 'use-hosts' && hostsDnsPort)) {
      entry[field] = dns[field]
    }
  }
  const bootstrap = directResolvers(dns['default-nameserver']).filter(
    (value) => !usesClashListener(value),
  )
  if (bootstrap.length) entry['default-nameserver'] = bootstrap
  return entry
}

export function extractEntryHosts(
  profile: ClashProfileDocument,
): Record<string, unknown> | undefined {
  const hosts = profile.hosts
  if (!isPlainRecord(hosts)) return undefined
  const entries = Object.entries(hosts).filter(
    ([key, val]) =>
      key.trim().length > 0 &&
      (typeof val === 'string' ||
        (Array.isArray(val) && val.every((item) => typeof item === 'string'))),
  )
  if (!entries.length) return undefined
  return Object.fromEntries(
    entries.map(([key, val]) => [
      key,
      Array.isArray(val) ? [...val] : val,
    ]),
  )
}

export function isRegionalFront(node: Pick<ClashProxyNode, 'name'>): boolean {
  const name = node.name.replace(/^A \| [^|]* \| /, '').normalize('NFKC')
  return (
    /香港|[台臺]灣|台湾|[台臺]北|高雄|🇭🇰|🇹🇼|hong[\s_-]*kong|taiwan|taipei|kaohsiung/i.test(
      name,
    ) || /(?:^|[^a-z0-9])(?:hk|hkg|tw|twn|tpe|khh)(?=$|[^a-z])/i.test(name)
  )
}
