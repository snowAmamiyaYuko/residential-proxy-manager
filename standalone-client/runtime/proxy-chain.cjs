'use strict'

const CHAIN_PREFIX = '🔗\u2009'

function formatChainName(groupName, nodes) {
  return `${CHAIN_PREFIX}${nodes.join(' → ')} 〔${groupName}〕`
}

function isChainNodeName(name) {
  return typeof name === 'string' && name.startsWith(CHAIN_PREFIX)
}

function getSelectedMap(profileItem) {
  const map = new Map()
  if (Array.isArray(profileItem?.selected)) {
    for (const sel of profileItem.selected) {
      if (sel && typeof sel.name === 'string' && typeof sel.now === 'string') {
        map.set(sel.name, sel.now)
      }
    }
  }
  return map
}

function setSelectedInProfile(profileItem, groupName, targetNow) {
  const list = Array.isArray(profileItem.selected)
    ? profileItem.selected.filter((s) => s?.name !== groupName)
    : []
  if (typeof targetNow === 'string' && targetNow) {
    list.push({ name: groupName, now: targetNow })
  }
  profileItem.selected = list
}

/**
 * Returns only the chains that are BOTH saved in `profileItem.proxy_chains`
 * AND explicitly referenced by `profileItem.selected`.
 * Saved-but-inactive chains are never rendered into Mihomo.
 */
function getActiveSelectedChains(profileItem) {
  const active = new Map()
  const chains = profileItem?.proxy_chains
  if (!chains || typeof chains !== 'object') return active
  const selected = getSelectedMap(profileItem)
  for (const [groupName, chain] of Object.entries(chains)) {
    if (!chain || typeof chain.name !== 'string') continue
    if (selected.get(groupName) === chain.name) {
      active.set(groupName, chain)
    }
  }
  return active
}

/**
 * Builds full N-hop dialer-proxy copies for A -> B -> C -> D matching native
 * `src-tauri/src/enhance/proxy_chain.rs`.
 * Returns `null` if any hop is missing, duplicated, or invalid.
 */
function buildChainCopies(chain, originalsByName) {
  if (!chain || !Array.isArray(chain.nodes) || chain.nodes.length < 2) {
    return null
  }
  const seen = new Set()
  for (const node of chain.nodes) {
    if (typeof node !== 'string' || !node || isChainNodeName(node)) return null
    if (seen.has(node)) return null
    if (!originalsByName.has(node)) return null
    seen.add(node)
  }

  const [entry, ...hops] = chain.nodes
  let previous = entry
  const copies = []
  for (let index = 0; index < hops.length; index++) {
    const hopName = hops[index]
    const base = originalsByName.get(hopName)
    if (!base || typeof base !== 'object') return null
    const copyName =
      index + 1 === hops.length ? chain.name : `${chain.name} · ${index + 1}`
    const copy = structuredClone(base)
    copy.name = copyName
    copy['dialer-proxy'] = previous
    copies.push(copy)
    previous = copyName
  }
  return copies
}

/**
 * Detects legacy saved `proxy_chains` entries whose group has no explicit
 * `selected` record (R-P1-03, checked per-group so another group having a
 * selection does not hide an ambiguous group). Callers must NOT auto-activate
 * these chains; instead they should log/surface an explicit notice.
 */
function detectLegacyUnselectedChains(profileItem) {
  const chains = profileItem?.proxy_chains
  if (!chains || typeof chains !== 'object') return []
  const selected = getSelectedMap(profileItem)
  return Object.entries(chains)
    .filter(
      ([groupName, chain]) =>
        chain && typeof chain.name === 'string' && !selected.has(groupName),
    )
    .map(([groupName, chain]) => ({
      groupName,
      chainName: chain.name,
      nodes: Array.isArray(chain.nodes) ? [...chain.nodes] : [],
    }))
}

/**
 * Applies only actively selected proxy chains onto a cloned Mihomo config.
 * - Full N-hop rendering (2, 3, 4+ hops)
 * - Explicit GLOBAL group prevents intermediate hops from leaking into GLOBAL
 * - Negative lookahead filter protects include-all groups from chain copies
 * - Strips any colliding stale base/chain nodes with the same final or
 *   intermediate name so a broken chain ALWAYS becomes a `reject` adapter
 *   (never shadowed by a pre-existing HTTP/bare node — R-P1-04).
 * - R27-01 Mode A protected groups (`options.protectedGroups` / `options.protectionState`
 *   / `profileItem.protected_groups`): strictly constrains group members to
 *   `[verifiedChain, 'REJECT']` when verified, or `['REJECT']` when blocked/verifying/
 *   unverified/broken, stripping `use`, `include-all*`, `DIRECT`, bare fronts, bare
 *   exits, and nested fallback subgroups so business traffic is ALWAYS fail-closed
 *   before verification succeeds.
 */
function applyProxyChainsToConfig(cfg, profileItem, options = {}) {
  cfg.proxies = Array.isArray(cfg.proxies) ? cfg.proxies : []
  cfg['proxy-groups'] = Array.isArray(cfg['proxy-groups'])
    ? cfg['proxy-groups']
    : []

  const activeChains = getActiveSelectedChains(profileItem)
  const profileUid = String(profileItem?.uid || '').trim()
  const protectedGroupSet = new Set()
  const addProtectedNames = (list) => {
    if (!list) return
    const iter = list instanceof Set || Array.isArray(list) ? list : []
    for (const name of iter) {
      if (typeof name === 'string' && name.trim()) {
        protectedGroupSet.add(name.trim())
      }
    }
  }
  addProtectedNames(profileItem?.protected_groups)
  addProtectedNames(options?.protectedGroups)
  const protectionStateUid = String(options?.protectionState?.activeUid || '').trim()
  const stateMatchesProfile =
    !protectionStateUid || !profileUid || protectionStateUid === profileUid
  if (stateMatchesProfile) {
    addProtectedNames(options?.protectionState?.protectedGroups)
  }
  const protectionByGroup = stateMatchesProfile
    ? options?.protectionState?.byGroup || {}
    : {}
  const openingAuth = options?.openingAuthorization || null

  if (activeChains.size === 0 && protectedGroupSet.size === 0) {
    return { cfg, brokenChains: [], sealedProtectedGroups: [] }
  }

  const originals = new Map()
  for (const p of cfg.proxies) {
    if (p && typeof p.name === 'string' && !isChainNodeName(p.name)) {
      originals.set(p.name, p)
    }
  }

  // Reserve every final and intermediate name owned by active chains and strip
  // any pre-existing proxy with a colliding name so stale nodes cannot shadow
  // freshly generated hops or reject protection adapters (R-P1-04).
  const reservedNames = new Set()
  for (const chain of activeChains.values()) {
    if (typeof chain?.name === 'string' && chain.name) {
      reservedNames.add(chain.name)
      const hopCount = Array.isArray(chain.nodes) ? chain.nodes.length : 0
      for (let i = 1; i < Math.max(1, hopCount - 1); i++) {
        reservedNames.add(`${chain.name} · ${i}`)
      }
    }
  }
  cfg.proxies = cfg.proxies.filter(
    (p) => !(p && typeof p.name === 'string' && reservedNames.has(p.name)),
  )

  const groups = cfg['proxy-groups']
  if (!groups.some((g) => g?.name === 'GLOBAL')) {
    const globalMembers = [
      'DIRECT',
      'REJECT',
      ...cfg.proxies.map((p) => p?.name).filter(Boolean),
      ...groups.map((g) => g?.name).filter(Boolean),
    ]
    groups.push({
      name: 'GLOBAL',
      type: 'select',
      proxies: globalMembers,
    })
  }

  const generated = []
  const generatedNames = new Set(cfg.proxies.map((p) => p?.name).filter(Boolean))
  const brokenChains = []
  const sealedProtectedGroups = []

  for (const group of groups) {
    if (!group || typeof group !== 'object') continue
    const groupName = group.name
    const isProtected =
      typeof groupName === 'string' && protectedGroupSet.has(groupName)

    if (isProtected) {
      // R27-01: Strip dynamic provider / include-all fields from protected groups
      // so external/provider/bare proxies can NEVER leak into a protected group.
      delete group.use
      delete group['include-all']
      delete group['include-all-proxies']
      delete group['include-all-providers']
      delete group.filter
      delete group['exclude-filter']
      delete group['exclude-type']
      group.type = 'select'
    } else if (
      group['include-all'] === true ||
      group['include-all-proxies'] === true
    ) {
      const existing = typeof group.filter === 'string' ? group.filter : ''
      group.filter = existing
        .split('`')
        .map((pattern) => `^(?!${CHAIN_PREFIX}).*(?:${pattern})`)
        .join('`')
    }

    if (typeof groupName !== 'string') continue
    const chain = activeChains.get(groupName)

    if (isProtected) {
      const pState = protectionByGroup[groupName]
      const uidMatch =
        !pState?.uid || !profileUid || pState.uid === profileUid
      const isVerifiedForChain = Boolean(
        chain &&
          pState &&
          uidMatch &&
          pState.state === 'verified' &&
          pState.chainName === chain.name,
      )
      const isOpeningAuthorizedForChain = Boolean(
        chain &&
          openingAuth &&
          openingAuth.groupName === groupName &&
          openingAuth.chainName === chain.name &&
          (!openingAuth.uid || !profileUid || openingAuth.uid === profileUid),
      )

      if (isVerifiedForChain || isOpeningAuthorizedForChain) {
        const copies = buildChainCopies(chain, originals)
        if (copies) {
          for (const copy of copies) {
            if (!generatedNames.has(copy.name)) {
              generated.push(copy)
              generatedNames.add(copy.name)
            }
          }
          group.proxies = [chain.name, 'REJECT']
          sealedProtectedGroups.push({
            groupName,
            state: isVerifiedForChain ? 'verified' : 'opening',
            allowedMembers: [chain.name, 'REJECT'],
          })
          continue
        }
        // Verified/opening state pointed to a chain whose hops disappeared -> fail closed!
        brokenChains.push({ groupName, chainName: chain.name })
      } else if (chain) {
        const copies = buildChainCopies(chain, originals)
        if (!copies) {
          brokenChains.push({ groupName, chainName: chain.name })
        }
      }

      // Fail-closed: protected group allows ONLY REJECT until verified!
      group.proxies = ['REJECT']
      sealedProtectedGroups.push({
        groupName,
        state: pState?.state || 'blocked',
        allowedMembers: ['REJECT'],
      })
      continue
    }

    if (!chain) continue

    // Pin runtime group type to select while chain is active so url-test cannot
    // silently fall back to a bare exit node on transient errors.
    if (group.type !== 'select') {
      group.type = 'select'
    }

    const copies = buildChainCopies(chain, originals)
    if (copies) {
      for (const copy of copies) {
        if (!generatedNames.has(copy.name)) {
          generated.push(copy)
          generatedNames.add(copy.name)
        }
      }
    } else {
      brokenChains.push({ groupName, chainName: chain.name })
      if (!generatedNames.has(chain.name)) {
        generated.push({
          name: chain.name,
          type: 'reject',
        })
        generatedNames.add(chain.name)
      }
    }

    group.proxies = Array.isArray(group.proxies) ? group.proxies : []
    group.proxies = [
      chain.name,
      ...group.proxies.filter((member) => member !== chain.name),
    ]
  }

  if (generated.length > 0) {
    cfg.proxies.push(...generated)
  }

  return { cfg, brokenChains, sealedProtectedGroups }
}

/**
 * Converts live Mihomo `/proxies` + active runtime config + saved profile chains
 * into the frontend `ProxyViewV1` contract, preserving `dialerProxy` metadata
 * for every node and exposing saved-but-inactive chains as selectable entries.
 */
function transformProxiesToView(rawProxies, runtimeConfig, profileItem) {
  const entries = {}
  for (const [k, v] of Object.entries(rawProxies?.proxies || {})) {
    if (v && typeof v === 'object') {
      entries[k] = {
        ...v,
        all: Array.isArray(v.all) ? [...v.all] : undefined,
      }
    }
  }

  // Expose saved chains in selectable groups even when currently inactive
  const savedChains = profileItem?.proxy_chains || {}
  for (const [groupName, chain] of Object.entries(savedChains)) {
    const group = entries[groupName]
    if (
      group &&
      (group.type === 'Selector' || group.type === 'URLTest') &&
      Array.isArray(group.all) &&
      typeof chain?.name === 'string'
    ) {
      const idx = group.all.indexOf(chain.name)
      if (idx > 0) {
        group.all.splice(idx, 1)
        group.all.unshift(chain.name)
      } else if (idx === -1) {
        group.all.unshift(chain.name)
      }
      if (!entries[chain.name]) {
        entries[chain.name] = {
          name: chain.name,
          type: 'Chain',
          history: [],
          udp: false,
        }
      }
    }
  }

  const dialerByName = new Map()
  if (Array.isArray(runtimeConfig?.proxies)) {
    for (const p of runtimeConfig.proxies) {
      if (
        p &&
        typeof p.name === 'string' &&
        typeof p['dialer-proxy'] === 'string' &&
        p['dialer-proxy']
      ) {
        dialerByName.set(p.name, p['dialer-proxy'])
      }
    }
  }

  const groupTypes = new Set([
    'Selector',
    'URLTest',
    'Fallback',
    'LoadBalance',
    'Relay',
  ])
  const records = {}
  const groups = []
  let globalGroup = null
  const standalone = []

  for (const [name, item] of Object.entries(entries)) {
    if (!item || typeof item !== 'object') continue
    if (groupTypes.has(item.type)) {
      const members = (item.all || []).map((memberName) => {
        const target = entries[memberName]
        if (target && groupTypes.has(target.type)) {
          return { kind: 'group', name: memberName }
        }
        return { kind: 'node', recordId: `rec:${memberName}`, name: memberName }
      })
      const g = {
        name,
        type: item.type,
        members,
        history: Array.isArray(item.history) ? item.history : [],
        now: item.now || '',
        fixed: item.fixed || undefined,
      }
      if (name === 'GLOBAL') globalGroup = g
      else groups.push(g)
    } else {
      const recordId = `rec:${name}`
      const dialerProxy = dialerByName.get(name)
      records[recordId] = {
        recordId,
        name,
        type: item.type || 'Unknown',
        history: Array.isArray(item.history) ? item.history : [],
        source: { kind: 'core', proxyName: name },
        udp: Boolean(item.udp),
        ...(dialerProxy ? { dialerProxy } : {}),
      }
      if (
        !['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE'].includes(
          name,
        )
      ) {
        standalone.push(recordId)
      }
    }
  }

  return {
    schemaVersion: 1,
    groups,
    records,
    standalone,
    global: globalGroup,
    providers: [],
  }
}

module.exports = {
  CHAIN_PREFIX,
  formatChainName,
  isChainNodeName,
  getSelectedMap,
  setSelectedInProfile,
  getActiveSelectedChains,
  detectLegacyUnselectedChains,
  buildChainCopies,
  applyProxyChainsToConfig,
  transformProxiesToView,
}
