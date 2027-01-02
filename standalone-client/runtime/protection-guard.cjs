'use strict'

const { isChainNodeName } = require('./proxy-chain.cjs')

const PROTECTION_STATES = Object.freeze({
  BLOCKED: 'blocked',
  BLOCK_UNCONFIRMED: 'block_unconfirmed',
  VERIFYING: 'verifying',
  VERIFIED: 'verified',
})

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function normalizeNameSet(input) {
  const out = new Set()
  if (!input) return out
  const iter =
    input instanceof Set || Array.isArray(input)
      ? input
      : typeof input === 'string'
        ? [input]
        : []
  for (const item of iter) {
    if (typeof item === 'string' && item.trim()) {
      out.add(item.trim())
    }
  }
  return out
}

function isValidObservedExitIp(ip) {
  if (typeof ip !== 'string') return false
  const s = ip.trim()
  if (!s) return false
  // Basic IPv4 / IPv6 literal check (rejects empty/placeholder strings)
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/
  if (ipv4.test(s)) {
    return s.split('.').every((oct) => Number(oct) >= 0 && Number(oct) <= 255)
  }
  return s.includes(':') && /^[0-9a-fA-F:]+$/.test(s) && s.length >= 3
}

/**
 * Classifies whether a live Mihomo `/connections` entry belongs to the Mode A
 * protected domain.
 *
 * Strictly matches explicit protected group names or exact protected chain
 * adapter names (`🔗 ... 〔groupName〕`). NEVER matches `DIRECT` or ordinary
 * unrelated proxy groups — even if an unrelated group shares the same bare
 * front proxy node name as a hop inside a protected chain.
 */
function isConnectionInProtectedScope(
  conn,
  { protectedGroups, protectedChainNames } = {},
) {
  if (!conn || typeof conn !== 'object') return false
  const chains = Array.isArray(conn.chains)
    ? conn.chains.filter((c) => typeof c === 'string' && c)
    : []
  if (chains.length === 0) return false

  // Connections already handled by REJECT need no closing.
  if (chains.includes('REJECT')) return false

  const groupSet = normalizeNameSet(protectedGroups)
  const chainSet = normalizeNameSet(protectedChainNames)

  for (const hop of chains) {
    if (groupSet.has(hop)) return true
    if (chainSet.has(hop) && isChainNodeName(hop)) return true
  }
  return false
}

/**
 * Mode A exact scoped connection cut (R27-01):
 * 1. Switches every target protected group to `REJECT` FIRST (blocking all new
 *    protected business connections immediately) and verifies readback.
 * 2. Enumerates live connections via `GET /connections`.
 * 3. Closes ONLY connections belonging to `protectedGroups` / `protectedChainNames`
 *    individually via `DELETE /connections/:id`.
 * 4. Runs bounded re-scan passes to catch concurrent arrivals during the switch
 *    window and verifies final residual count is 0.
 *
 * NEVER calls global `DELETE /connections`, preserving `DIRECT` long-lived
 * connections and unrelated proxy group connections in the same Mihomo core.
 */
async function cutProtectedConnections({
  mihomoRequest,
  protectedGroups,
  protectedChainNames,
  switchToReject = true,
  rescanPasses = 2,
  rescanDelayMs = 30,
  waitFn = sleepMs,
}) {
  if (typeof mihomoRequest !== 'function') {
    throw new Error('cutProtectedConnections requires mihomoRequest(method, path, body)')
  }
  const groupSet = normalizeNameSet(protectedGroups)
  const chainSet = normalizeNameSet(protectedChainNames)
  const blockedGroups = []
  const failedRejectGroups = []
  const errors = []

  // Step 1: Flip every protected group to REJECT before closing old connections
  // so newly arriving business connections are blocked immediately.
  if (switchToReject) {
    for (const groupName of groupSet) {
      try {
        await mihomoRequest(
          'PUT',
          `/proxies/${encodeURIComponent(groupName)}`,
          { name: 'REJECT' },
        )
        const live = await mihomoRequest(
          'GET',
          `/proxies/${encodeURIComponent(groupName)}`,
        )
        if (live?.now === 'REJECT') {
          blockedGroups.push(groupName)
        } else {
          failedRejectGroups.push({
            group: groupName,
            actualNow: live?.now ?? null,
          })
          errors.push(
            `Protected group "${groupName}" did not confirm REJECT (now=${String(live?.now ?? '')})`,
          )
        }
      } catch (err) {
        failedRejectGroups.push({
          group: groupName,
          error: err?.message || String(err),
        })
        errors.push(
          `Failed to switch protected group "${groupName}" to REJECT: ${err?.message || err}`,
        )
      }
    }
  }

  const closedIds = new Set()
  const preservedIds = new Set()
  const totalPasses = Math.max(1, Number(rescanPasses || 0) + 1)
  let rescans = 0
  let lastRemainingProtectedIds = []
  let finalVerificationSucceeded = false

  for (let pass = 0; pass < totalPasses; pass++) {
    if (pass > 0) {
      rescans++
      if (rescanDelayMs > 0) {
        await waitFn(rescanDelayMs)
      }
    }

    let snapshot
    try {
      snapshot = await mihomoRequest('GET', '/connections')
    } catch (err) {
      errors.push(`GET /connections failed on pass ${pass}: ${err?.message || err}`)
      finalVerificationSucceeded = false
      break
    }

    const list = Array.isArray(snapshot?.connections) ? snapshot.connections : []
    const matchedThisPass = []
    for (const conn of list) {
      const id = typeof conn?.id === 'string' ? conn.id : ''
      if (!id) continue
      if (
        isConnectionInProtectedScope(conn, {
          protectedGroups: groupSet,
          protectedChainNames: chainSet,
        })
      ) {
        matchedThisPass.push(id)
      } else {
        preservedIds.add(id)
      }
    }

    let deleteErrorThisPass = false
    for (const id of matchedThisPass) {
      try {
        await mihomoRequest('DELETE', `/connections/${encodeURIComponent(id)}`)
        closedIds.add(id)
      } catch (err) {
        deleteErrorThisPass = true
        errors.push(`DELETE /connections/${id} failed: ${err?.message || err}`)
      }
    }

    // Track remaining protected IDs on the final pass (or clean early exit)
    if (pass === totalPasses - 1 || (matchedThisPass.length === 0 && pass >= 1 && !deleteErrorThisPass)) {
      try {
        const finalSnap = await mihomoRequest('GET', '/connections')
        const finalList = Array.isArray(finalSnap?.connections)
          ? finalSnap.connections
          : []
        lastRemainingProtectedIds = finalList
          .filter(
            (conn) =>
              typeof conn?.id === 'string' &&
              conn.id &&
              isConnectionInProtectedScope(conn, {
                protectedGroups: groupSet,
                protectedChainNames: chainSet,
              }),
          )
          .map((conn) => conn.id)
        finalVerificationSucceeded = true
        break
      } catch (err) {
        finalVerificationSucceeded = false
        errors.push(`Final GET /connections verification failed: ${err?.message || err}`)
        break
      }
    }
  }

  return {
    ok:
      finalVerificationSucceeded &&
      failedRejectGroups.length === 0 &&
      lastRemainingProtectedIds.length === 0 &&
      errors.length === 0,
    blockConfirmed:
      finalVerificationSucceeded &&
      failedRejectGroups.length === 0 &&
      lastRemainingProtectedIds.length === 0 &&
      errors.length === 0,
    blockedGroups,
    failedRejectGroups,
    closedIds: [...closedIds],
    preservedIds: [...preservedIds],
    rescans,
    remainingProtectedIds: lastRemainingProtectedIds,
    errors,
  }
}

/**
 * Returns honest, explicit protection scope boundaries across Core routing,
 * Windows System Proxy, TUN, and Runtime Mutual Exclusion (R27-01).
 */
function buildProtectionCapabilityMatrix({
  protectedGroups = [],
  verifiedGroups = [],
  blockedGroups = [],
  unconfirmedGroups = [],
  systemProxyEnabled = false,
  tunEnabled = false,
  isElevated = false,
  tunVerified = false,
  mutexStatus = null,
} = {}) {
  const groups = [...normalizeNameSet(protectedGroups)]
  const verified = [...normalizeNameSet(verifiedGroups)]
  const blocked = [...normalizeNameSet(blockedGroups)]
  const unconfirmed = [...normalizeNameSet(unconfirmedGroups)]

  return {
    mode: 'mode_a',
    coreRouting: {
      active: groups.length > 0,
      protectedGroups: groups,
      verifiedGroups: verified,
      blockedGroups: blocked,
      unconfirmedGroups: unconfirmed,
      failClosedPolicy: 'REJECT',
      scopedConnectionCut: true,
      directPreservedInSameCore: true,
      scope: 'mihomo_mixed_port_protected_groups_only',
      note: '仅覆盖进入本客户端 Mihomo 内核且命中受保护规则组的流量；断链或未核验时受保护组切至 REJECT 并按连接 ID 精确断开，不中断同内核 DIRECT 与其他普通策略组长连接。',
    },
    systemProxy: {
      enabled: Boolean(systemProxyEnabled),
      coversProxyAwareApps: Boolean(systemProxyEnabled),
      coversBypassApps: false,
      coversNativeUdp: false,
      note: '系统代理模式（免提权）仅覆盖遵循 Windows 系统代理的应用；不保护绕过系统代理的应用与原生 UDP 流量。',
    },
    tun: {
      enabled: Boolean(tunEnabled),
      elevated: Boolean(isElevated),
      verified: Boolean(tunEnabled && isElevated && tunVerified),
      wholeMachineClaimed: false,
      note: isElevated
        ? tunEnabled
          ? 'TUN 已启用，但整机覆盖仍需按实际路由表、IPv6、DNS 与 UDP 实测认定。'
          : '当前已提权但 TUN 未开启。'
        : '当前未提权（Sidecar 模式），TUN 已自动关闭，不宣称整机覆盖。',
    },
    runtimeMutex: mutexStatus || {
      conflict: false,
      status: 'unchecked',
    },
  }
}

/**
 * UID-scoped verify-before-open Mode A protection state controller (R27-01a/b).
 *
 * Key invariants:
 * - Strictly scoped to `activeUid`: switching from profile U (with protected `Home`)
 *   to profile V (without protected `Home`) NEVER seals V's `Home`!
 * - Hydrates `profileItem.protected_groups` BEFORE initial config write & Mihomo spawn
 *   so protected groups are fail-closed (`REJECT`) from the very first packet.
 * - Requires confirmed blocking (`blockConfirmed: true`) before entering `verifying`.
 * - Rejects empty/invalid `exitIp` when committing `verified`.
 * - Never marks `verified` before Mihomo reload + live readback confirm `[chain, REJECT]`;
 *   uses `getOpeningAuthorization` during the atomic reload step while still in `verifying`.
 */
function createModeAProtectionController({
  nowFn = () => Date.now(),
} = {}) {
  let epochCounter = 0
  let activeUid = ''
  // groupName -> { groupName, state, blockConfirmed, epoch, uid, chainName, nodes, reason, exitIp, verifiedAt, updatedAt, cutErrors, remainingProtectedIds }
  const byGroup = new Map()

  function nextEpoch() {
    epochCounter += 1
    return epochCounter
  }

  function ensureEligibleProfile(profileItem) {
    if (!profileItem || typeof profileItem !== 'object') {
      return { ok: false, reason: 'missing_profile' }
    }
    if (
      profileItem.uid === 'default-direct' ||
      profileItem.protectedEligible === false
    ) {
      return {
        ok: false,
        reason: 'default_direct_cannot_be_protected',
      }
    }
    return { ok: true }
  }

  /**
   * Synchronizes the active protection domain with `profileItem.protected_groups`.
   * Clears any groups belonging to a different profile UID (preventing cross-profile
   * same-name leakage such as U.Home -> V.Home) and registers declared groups as
   * fail-closed `blocked`.
   */
  function syncProtectedGroupsForProfile(
    profileItem,
    { reason = 'profile_sync_fail_closed' } = {},
  ) {
    const nextUid = String(profileItem?.uid || '').trim()
    const elig = ensureEligibleProfile(profileItem)
    const declared =
      elig.ok && Array.isArray(profileItem?.protected_groups)
        ? [
            ...new Set(
              profileItem.protected_groups
                .filter((g) => typeof g === 'string' && g.trim())
                .map((g) => g.trim()),
            ),
          ]
        : []

    activeUid = nextUid
    byGroup.clear()
    const entries = []
    for (const g of declared) {
      const entry = {
        groupName: g,
        state: PROTECTION_STATES.BLOCKED,
        blockConfirmed: true,
        epoch: nextEpoch(),
        uid: nextUid,
        chainName: '',
        nodes: [],
        reason,
        exitIp: '',
        verifiedAt: 0,
        updatedAt: nowFn(),
        cutErrors: [],
        remainingProtectedIds: [],
      }
      byGroup.set(g, entry)
      entries.push({ ...entry, nodes: [] })
    }
    return entries
  }

  function registerProtectedGroup(
    groupName,
    { uid = '', reason = 'init_fail_closed' } = {},
  ) {
    const g = String(groupName || '').trim()
    if (!g) throw new Error('Protected group name is required')
    const targetUid = String(uid || activeUid || '')
    if (targetUid && activeUid && targetUid !== activeUid) {
      activeUid = targetUid
      byGroup.clear()
    } else if (targetUid) {
      activeUid = targetUid
    }
    const epoch = nextEpoch()
    const entry = {
      groupName: g,
      state: PROTECTION_STATES.BLOCKED,
      blockConfirmed: true,
      epoch,
      uid: targetUid,
      chainName: '',
      nodes: [],
      reason,
      exitIp: '',
      verifiedAt: 0,
      updatedAt: nowFn(),
      cutErrors: [],
      remainingProtectedIds: [],
    }
    byGroup.set(g, entry)
    return { ...entry }
  }

  function removeProtectedGroup(groupName) {
    const g = String(groupName || '').trim()
    if (!g) return false
    return byGroup.delete(g)
  }

  function markBlocked(groupName, { uid, reason = 'fail_closed' } = {}) {
    const g = String(groupName || '').trim()
    if (!g) return null
    const prev = byGroup.get(g)
    const targetUid = uid !== undefined ? String(uid || '') : prev?.uid || activeUid
    const epoch = nextEpoch()
    const entry = {
      groupName: g,
      state: PROTECTION_STATES.BLOCKED,
      blockConfirmed: true,
      epoch,
      uid: targetUid,
      chainName: '',
      nodes: [],
      reason,
      exitIp: '',
      verifiedAt: 0,
      updatedAt: nowFn(),
      cutErrors: [],
      remainingProtectedIds: [],
    }
    byGroup.set(g, entry)
    return { ...entry }
  }

  function markBlockUnconfirmed(
    groupName,
    { uid, reason = 'block_unconfirmed', cutResult = null } = {},
  ) {
    const g = String(groupName || '').trim()
    if (!g) return null
    const prev = byGroup.get(g)
    const targetUid = uid !== undefined ? String(uid || '') : prev?.uid || activeUid
    const epoch = nextEpoch()
    const entry = {
      groupName: g,
      state: PROTECTION_STATES.BLOCK_UNCONFIRMED,
      blockConfirmed: false,
      epoch,
      uid: targetUid,
      chainName: '',
      nodes: [],
      reason,
      exitIp: '',
      verifiedAt: 0,
      updatedAt: nowFn(),
      cutErrors: Array.isArray(cutResult?.errors) ? [...cutResult.errors] : [],
      remainingProtectedIds: Array.isArray(cutResult?.remainingProtectedIds)
        ? [...cutResult.remainingProtectedIds]
        : [],
    }
    byGroup.set(g, entry)
    return { ...entry }
  }

  function blockAllForReload({ uid = '', reason = 'profile_reload_fail_closed' } = {}) {
    const targetUid = String(uid || '').trim()
    if (targetUid && activeUid && targetUid !== activeUid) {
      // Never carry over another profile's protected groups onto targetUid!
      return []
    }
    const updated = []
    for (const [groupName, entry] of byGroup.entries()) {
      if (targetUid && entry.uid && entry.uid !== targetUid) continue
      updated.push(markBlocked(groupName, { uid: targetUid || entry.uid, reason }))
    }
    return updated
  }

  function beginVerification({
    profileItem,
    groupName,
    chainName,
    nodes,
    blockConfirmed = true,
  }) {
    const elig = ensureEligibleProfile(profileItem)
    if (!elig.ok) {
      const err = new Error(
        '空白默认配置 (default-direct) 不可进入受保护模式，请先导入有效订阅并配置双跳链。',
      )
      err.code = 'PROTECTED_PROFILE_INELIGIBLE'
      throw err
    }
    if (!blockConfirmed) {
      const err = new Error(
        '阻断未确认（旧受保护连接未完全断开或 REJECT 切换失败），禁止进入核验与开放。',
      )
      err.code = 'PROTECTION_BLOCK_UNCONFIRMED'
      throw err
    }
    const g = String(groupName || '').trim()
    const c = String(chainName || '').trim()
    const cleanNodes = Array.isArray(nodes)
      ? nodes.filter((n) => typeof n === 'string' && n.trim())
      : []
    if (!g || !c || cleanNodes.length < 2) {
      const err = new Error('受保护核验需要有效的策略组与至少两跳节点')
      err.code = 'INVALID_PROTECTED_CHAIN'
      throw err
    }
    const targetUid = String(profileItem.uid || '')
    if (targetUid && activeUid && targetUid !== activeUid) {
      activeUid = targetUid
      byGroup.clear()
    } else if (targetUid) {
      activeUid = targetUid
    }
    const epoch = nextEpoch()
    const entry = {
      groupName: g,
      state: PROTECTION_STATES.VERIFYING,
      blockConfirmed: true,
      epoch,
      uid: targetUid,
      chainName: c,
      nodes: [...cleanNodes],
      reason: 'verifying_before_open',
      exitIp: '',
      verifiedAt: 0,
      updatedAt: nowFn(),
      cutErrors: [],
      remainingProtectedIds: [],
    }
    byGroup.set(g, entry)
    return { ...entry }
  }

  function validateVerificationMatch({
    groupName,
    epoch,
    uid,
    chainName,
    nodes,
  }) {
    const g = String(groupName || '').trim()
    const current = byGroup.get(g)
    if (!current) {
      return { ok: false, stale: true, reason: 'unregistered_group' }
    }
    if (current.epoch !== epoch) {
      return { ok: false, stale: true, reason: 'stale_epoch' }
    }
    if (
      current.state !== PROTECTION_STATES.VERIFYING ||
      current.uid !== String(uid || '') ||
      current.chainName !== String(chainName || '')
    ) {
      return { ok: false, stale: true, reason: 'state_or_target_mismatch' }
    }
    const cleanNodes = Array.isArray(nodes) ? nodes : []
    if (
      cleanNodes.length !== current.nodes.length ||
      cleanNodes.some((n, i) => n !== current.nodes[i])
    ) {
      return { ok: false, stale: true, reason: 'nodes_mismatch' }
    }
    return { ok: true, stale: false, current }
  }

  function commitVerification({
    groupName,
    epoch,
    uid,
    chainName,
    nodes,
    exitIp = '',
    ok,
    reason = '',
  }) {
    const check = validateVerificationMatch({
      groupName,
      epoch,
      uid,
      chainName,
      nodes,
    })
    if (!check.ok) {
      return { applied: false, stale: check.stale, reason: check.reason }
    }
    const g = String(groupName || '').trim()
    const current = check.current
    const now = nowFn()

    if (!ok) {
      const blocked = {
        ...current,
        state: PROTECTION_STATES.BLOCKED,
        blockConfirmed: true,
        epoch: nextEpoch(),
        chainName: '',
        nodes: [],
        reason: reason || 'verification_failed',
        exitIp: '',
        verifiedAt: 0,
        updatedAt: now,
      }
      byGroup.set(g, blocked)
      return { applied: true, stale: false, entry: { ...blocked } }
    }

    // R27-01b: Never allow empty/placeholder exitIp to open a protected group!
    if (!isValidObservedExitIp(exitIp)) {
      const blocked = {
        ...current,
        state: PROTECTION_STATES.BLOCKED,
        blockConfirmed: true,
        epoch: nextEpoch(),
        chainName: '',
        nodes: [],
        reason: 'missing_verified_exit_ip',
        exitIp: '',
        verifiedAt: 0,
        updatedAt: now,
      }
      byGroup.set(g, blocked)
      return {
        applied: false,
        stale: false,
        reason: 'missing_verified_exit_ip',
        entry: { ...blocked },
      }
    }

    const verified = {
      ...current,
      state: PROTECTION_STATES.VERIFIED,
      blockConfirmed: true,
      reason: reason || 'verified',
      exitIp: String(exitIp).trim(),
      verifiedAt: now,
      updatedAt: now,
    }
    byGroup.set(g, verified)
    return { applied: true, stale: false, entry: { ...verified } }
  }

  function getGroupState(groupName) {
    const e = byGroup.get(String(groupName || '').trim())
    return e ? { ...e, nodes: [...e.nodes] } : null
  }

  function getProtectedGroupNames() {
    return [...byGroup.keys()]
  }

  function getSnapshot(uidFilter = '') {
    const filterUid = String(uidFilter || '').trim()
    const groupsObj = {}
    const protectedGroups = []
    const verifiedGroups = []
    const blockedGroups = []
    const unconfirmedGroups = []
    for (const [g, e] of byGroup.entries()) {
      if (filterUid && e.uid && e.uid !== filterUid) continue
      groupsObj[g] = {
        ...e,
        nodes: [...e.nodes],
        cutErrors: [...(e.cutErrors || [])],
        remainingProtectedIds: [...(e.remainingProtectedIds || [])],
      }
      protectedGroups.push(g)
      if (e.state === PROTECTION_STATES.VERIFIED) verifiedGroups.push(g)
      else if (e.state === PROTECTION_STATES.BLOCK_UNCONFIRMED) {
        unconfirmedGroups.push(g)
      } else {
        blockedGroups.push(g)
      }
    }
    return {
      activeUid,
      byGroup: groupsObj,
      protectedGroups,
      verifiedGroups,
      blockedGroups,
      unconfirmedGroups,
    }
  }

  return {
    syncProtectedGroupsForProfile,
    registerProtectedGroup,
    removeProtectedGroup,
    markBlocked,
    markBlockUnconfirmed,
    blockAllForReload,
    beginVerification,
    validateVerificationMatch,
    commitVerification,
    getGroupState,
    getProtectedGroupNames,
    getActiveUid: () => activeUid,
    getSnapshot,
    ensureEligibleProfile,
  }
}

module.exports = {
  PROTECTION_STATES,
  isValidObservedExitIp,
  isConnectionInProtectedScope,
  cutProtectedConnections,
  buildProtectionCapabilityMatrix,
  createModeAProtectionController,
}
