import type { JsonValue } from '@/services/bindings'
import { lineEngineCall } from '@/services/cmds'
import type { MountedArchive } from '@/services/line-archive'

export interface EngineConditions {
  maxFraudScore: number
  requireResidential: boolean
  minMbps: number
  maxDelayMs: number
  publishMode: 'combined' | 'tested' | 'favorites'
  favoriteMode: 'manual' | 'auto'
  publishLimit: number
  parallel: number
  speedTestMiB: number
  patrolIntervalMinutes: number
  screenIntervalHours: number
}

export interface EngineOverlayStatus {
  uid: string
  revision: number
  updatedAt?: number | null
  paused: boolean
  pauseReason?: string
}

export interface LineEngineStatus {
  overlay?: EngineOverlayStatus
  patrol: {
    running: boolean
    stage: string
    done: number
    total: number
    lastAt: number | null
    lastAttemptAt?: number | null
    lastFinishedAt?: number | null
    lastSuccessAt?: number | null
    lastOutcome?: string | null
    lastIssue: string
  }
  screen: {
    running: boolean
    stage: string
    cancellable?: boolean
    done: number
    total: number
    preProbeDone?: number
    preProbeTotal?: number
    preProbeDropped?: number
    preProbeUnknown?: number
    preProbeFrontDegraded?: boolean
    totalTested?: number
    passed: number
    pruned: number
    published: number
    publishSkipped?: string | null
    passedKeys?: string[]
    lastAt: number | null
    lastAttemptAt?: number | null
    lastFinishedAt?: number | null
    lastSuccessAt?: number | null
    lastOutcome?: string | null
    lastStatus?: string | null
    lastReportRound?: string | null
    downloadFailed?: boolean
    downloadError?: string
    lastPassedRound?: string | null
    lastPassedAt?: number | null
    lastPassedCount?: number
    lastPassedKeys?: string[]
    lastError: string
  }
  cancelAccepted?: boolean
  cancelRejectedReason?: string
  conditions: EngineConditions
  primaries?: string[]
  counts: {
    favorites: number
    primaries?: number
    cachedProfiles: number
    frozenCooldowns?: number
  }
}

export interface TogglePrimaryResult {
  ok: boolean
  key: string
  primary: boolean
  primaryKeys: string[]
}

export interface ToggleFavoriteResult {
  ok: boolean
  favorite: boolean
  key: string
  synced?: boolean
  keptForActiveChain?: boolean
  overlay?: EngineOverlayStatus | null
  skipped?: string
  syncError?: string
}

export interface FavoriteFeedback {
  tone: 'success' | 'info' | 'warning' | 'error'
  text: string
}

/**
 * Shared D1 formatter for favorite / unfavorite outcomes.
 * Explicitly distinguishes saved+synced, quality-rejected, active-exit protection,
 * cross-profile switch skip, and true sync errors — never claiming "已保存到收藏"
 * on an unfavorite failure.
 */
export function formatFavoriteToggleFeedback(
  result: ToggleFavoriteResult,
  requestedFavorite: boolean,
): FavoriteFeedback {
  if (requestedFavorite) {
    if (result.skipped === 'quality_rejected') {
      return {
        tone: 'info',
        text: '已保存到收藏，但因当前质量未达标暂不发布到运行配置',
      }
    }
    if (result.skipped === 'profile_switched') {
      return {
        tone: 'warning',
        text: '已保存到收藏；因操作期间切换了订阅，已跳过旧订阅同步（新订阅未改动）',
      }
    }
    if (result.skipped === 'no_active_profile') {
      return {
        tone: 'info',
        text: '已保存到收藏（当前无激活订阅，尚未同步到运行配置）',
      }
    }
    if (result.synced === false) {
      return {
        tone: 'error',
        text: `已保存到收藏，但同步到运行配置失败：${result.syncError || '请稍后重试'}`,
      }
    }
    return {
      tone: 'success',
      text: '已保存到收藏并同步到当前订阅',
    }
  }

  if (result.keptForActiveChain) {
    return {
      tone: 'info',
      text: '已取消收藏，但该出口当前正在使用，已保留至换线后自动清理',
    }
  }
  if (result.skipped === 'profile_switched') {
    return {
      tone: 'warning',
      text: '已取消收藏；因操作期间切换了订阅，已跳过旧订阅同步（新订阅未改动）',
    }
  }
  if (result.synced === false) {
    return {
      tone: 'error',
      text: `已取消收藏标记，但从运行配置移除失败：${result.syncError || '请稍后重试'}`,
    }
  }
  return {
    tone: 'success',
    text: '已取消收藏并从当前订阅移除',
  }
}

export interface LineEngineBridge {
  status: () => Promise<LineEngineStatus>
  startPatrol: () => Promise<LineEngineStatus>
  stopPatrol: () => Promise<LineEngineStatus>
  startScreen: (opts?: { skipDownload?: boolean }) => Promise<LineEngineStatus>
  stopScreen: () => Promise<LineEngineStatus>
  updateConditions: (
    patch: Partial<EngineConditions>,
  ) => Promise<LineEngineStatus>
  toggleFavorite: (payload: {
    key?: string
    label: string
    favorite: boolean
  }) => Promise<ToggleFavoriteResult>
  togglePrimary?: (payload: {
    key?: string
    label?: string
    primary: boolean
  }) => Promise<TogglePrimaryResult>
}

export interface EngineActionOutcome {
  accepted: boolean
  response: LineEngineStatus
  latest: LineEngineStatus | null
}

export type EngineRefreshKind = 'publish' | 'archive_only'

export interface EngineSyncOutcome {
  accepted: boolean
  publishAdvanced: boolean
  deferredToNextPoll?: boolean
  refreshCompleted?: boolean
  status: LineEngineStatus | null
}

export interface LineEngineCoordinator {
  getSnapshot: () => LineEngineStatus | null
  subscribe: (listener: (status: LineEngineStatus) => void) => () => void
  onPublishAdvance: (
    listener: (info: { uid: string; revision: number }) => void,
  ) => () => void
  registerRefreshHandler: (
    handler: (kind: EngineRefreshKind) => Promise<void>,
  ) => () => void
  pollOnce: () => Promise<LineEngineStatus | null>
  syncAfterMutation: () => Promise<EngineSyncOutcome>
  awaitMutationSync: (options: {
    baseUid?: string
    baseRevision?: number
    targetOverlay?: EngineOverlayStatus | null
    synced: boolean
  }) => Promise<EngineSyncOutcome>
  runAction: (
    action: (bridge: LineEngineBridge) => Promise<LineEngineStatus>,
  ) => Promise<EngineActionOutcome>
  dispose: () => void
}

/**
 * Shared monotonic engine-status coordinator (D1 · P1-10 / UI-01):
 * - Single non-overlapping poll loop shared across Home and Toolbox (keeps running
 *   when Toolbox is closed so background auto-publish triggers one coordinated
 *   query refresh immediately upon confirmed `(uid, revision)` advance).
 * - Monotonic `seq` guard prevents late-arriving status polls or slow actions from
 *   overwriting newer accepted snapshots.
 * - Single-flight `(uid, revision)` refresh promise registry: whether observed first
 *   by periodic polling, by manual mutation sync, or during an overlapping race,
 *   each confirmed `(uid, revision)` schedules AT MOST ONE archive read + query
 *   revalidation batch and lets callers await that exact completion promise.
 */
export function createLineEngineCoordinator(
  bridge: LineEngineBridge,
  options: {
    fastIntervalMs?: number
    idleIntervalMs?: number
    isHidden?: () => boolean
  } = {},
): LineEngineCoordinator {
  const fastIntervalMs = options.fastIntervalMs ?? 1500
  const idleIntervalMs = options.idleIntervalMs ?? 4000
  const isHidden =
    options.isHidden ??
    (() => typeof document !== 'undefined' && Boolean(document.hidden))

  let latest: LineEngineStatus | null = null
  let latestSeq = 0
  let appliedSeq = 0
  let pollInFlight = false
  let timer: ReturnType<typeof setTimeout> | null = null
  let disposed = false
  const seenRevisionByUid = new Map<string, number>()
  const revisionRefreshByKey = new Map<string, Promise<void>>()
  let refreshHandler: ((kind: EngineRefreshKind) => Promise<void>) | null = null
  let pendingArchiveRefreshAfterTransientFailure = false

  const statusListeners = new Set<(status: LineEngineStatus) => void>()
  const publishListeners = new Set<
    (info: { uid: string; revision: number }) => void
  >()

  const revisionKey = (uid: string, revision: number) => `${uid}#${revision}`

  const ensureRevisionRefresh = (uid: string, revision: number): Promise<void> => {
    const key = revisionKey(uid, revision)
    const existing = revisionRefreshByKey.get(key)
    if (existing) return existing

    for (const fn of publishListeners) {
      try {
        fn({ uid, revision })
      } catch {}
    }

    const p = (async () => {
      if (refreshHandler) {
        await refreshHandler('publish')
      }
    })().catch(() => {})

    revisionRefreshByKey.set(key, p)
    if (revisionRefreshByKey.size > 32) {
      const oldestKey = revisionRefreshByKey.keys().next().value
      if (oldestKey !== undefined) revisionRefreshByKey.delete(oldestKey)
    }
    return p
  }

  const applyStatus = (
    seq: number,
    next: LineEngineStatus,
  ): {
    accepted: boolean
    publishAdvanced: boolean
    refreshPromise: Promise<void> | null
  } => {
    if (disposed || seq < appliedSeq) {
      return { accepted: false, publishAdvanced: false, refreshPromise: null }
    }
    appliedSeq = seq
    latest = next
    let publishAdvanced = false
    let refreshPromise: Promise<void> | null = null
    const overlay = next.overlay
    if (overlay && overlay.uid) {
      const prevRev = seenRevisionByUid.get(overlay.uid)
      seenRevisionByUid.set(overlay.uid, overlay.revision)
      if (prevRev !== undefined && overlay.revision > prevRev) {
        pendingArchiveRefreshAfterTransientFailure = false
        publishAdvanced = true
        refreshPromise = ensureRevisionRefresh(overlay.uid, overlay.revision)
      } else if (pendingArchiveRefreshAfterTransientFailure) {
        pendingArchiveRefreshAfterTransientFailure = false
        refreshPromise = refreshHandler
          ? refreshHandler('archive_only').catch(() => {})
          : null
      }
    } else if (pendingArchiveRefreshAfterTransientFailure) {
      pendingArchiveRefreshAfterTransientFailure = false
      refreshPromise = refreshHandler
        ? refreshHandler('archive_only').catch(() => {})
        : null
    }
    for (const fn of statusListeners) {
      try {
        fn(next)
      } catch {}
    }
    return { accepted: true, publishAdvanced, refreshPromise }
  }

  const hasSubscribers = () =>
    statusListeners.size > 0 ||
    publishListeners.size > 0 ||
    refreshHandler !== null

  const scheduleNext = () => {
    if (disposed || timer || !hasSubscribers()) return
    const active = Boolean(
      latest?.patrol?.running || latest?.screen?.running || statusListeners.size > 0,
    )
    const delay = active ? fastIntervalMs : idleIntervalMs
    timer = setTimeout(() => {
      timer = null
      if (!disposed && hasSubscribers()) {
        if (isHidden()) {
          scheduleNext()
        } else {
          void pollOnce().finally(() => scheduleNext())
        }
      }
    }, delay)
  }

  const stopTimerIfIdle = () => {
    if (!hasSubscribers() && timer) {
      clearTimeout(timer)
      timer = null
    }
  }

  async function pollOnce(): Promise<LineEngineStatus | null> {
    if (disposed || pollInFlight) return latest
    pollInFlight = true
    const seq = ++latestSeq
    try {
      const next = await bridge.status()
      applyStatus(seq, next)
      return latest
    } catch {
      return null
    } finally {
      pollInFlight = false
    }
  }

  async function awaitMutationSync(options: {
    baseUid?: string
    baseRevision?: number
    targetOverlay?: EngineOverlayStatus | null
    synced: boolean
  }): Promise<EngineSyncOutcome> {
    if (disposed) {
      return {
        accepted: false,
        publishAdvanced: false,
        refreshCompleted: false,
        status: latest,
      }
    }

    if (!options.synced) {
      if (refreshHandler) {
        await refreshHandler('archive_only').catch(() => {})
      }
      return {
        accepted: true,
        publishAdvanced: false,
        refreshCompleted: Boolean(refreshHandler),
        status: latest,
      }
    }

    const findAdvancedRefreshPromise = (): Promise<void> | null => {
      const cur = latest?.overlay
      if (!cur?.uid) return null
      const target = options.targetOverlay
      if (target?.uid) {
        // When the mutation returned the exact committed `(uid, revision)`,
        // only satisfy the wait once `latest.overlay` has reached at least
        // that revision — preventing an interleaved unrelated `v1` publish from
        // short-circuiting a `v2` wait during a transient `status()` failure.
        const targetAdvanced =
          options.baseUid === undefined ||
          options.baseRevision === undefined ||
          target.uid !== options.baseUid ||
          target.revision > options.baseRevision
        if (!targetAdvanced) return null
        if (cur.uid === target.uid && cur.revision >= target.revision) {
          return ensureRevisionRefresh(cur.uid, cur.revision)
        }
        return null
      }
      if (
        options.baseUid &&
        cur.uid === options.baseUid &&
        options.baseRevision !== undefined &&
        cur.revision > options.baseRevision
      ) {
        return ensureRevisionRefresh(cur.uid, cur.revision)
      }
      if (
        options.baseUid &&
        cur.uid !== options.baseUid &&
        revisionRefreshByKey.has(revisionKey(cur.uid, cur.revision))
      ) {
        return revisionRefreshByKey.get(revisionKey(cur.uid, cur.revision))!
      }
      return null
    }

    // Always re-confirm current host status after `toggleFavorite` returns so
    // an interleaved unrelated publish (v0 -> v1 elsewhere -> v2 mine) never
    // short-circuits on v1, while still reusing the exact single-flight promise
    // when a concurrent poll already observed our same target revision.
    const seq = ++latestSeq
    try {
      const next = await bridge.status()
      const { accepted, publishAdvanced, refreshPromise } = applyStatus(
        seq,
        next,
      )
      if (publishAdvanced && refreshPromise) {
        await refreshPromise
        return {
          accepted: true,
          publishAdvanced: true,
          refreshCompleted: true,
          status: latest,
        }
      }
      // Case 2 & Case 3: A periodic poll already observed this same target
      // revision (either before our mutation returned or racing ahead of our
      // status read) — reuse and await that exact single-flight refresh promise.
      const racedRefresh = findAdvancedRefreshPromise()
      if (racedRefresh) {
        await racedRefresh
        return {
          accepted,
          publishAdvanced: true,
          refreshCompleted: true,
          status: latest,
        }
      }
      // Baseline had not been established before the mutation completed.
      const targetOverlay = accepted ? next.overlay : latest?.overlay
      if (options.baseRevision === undefined && targetOverlay?.uid) {
        await ensureRevisionRefresh(targetOverlay.uid, targetOverlay.revision)
        return {
          accepted,
          publishAdvanced: true,
          refreshCompleted: true,
          status: latest,
        }
      }
      // Same revision despite `synced: true` (e.g. active-chain keep without overlay bump).
      if (accepted && refreshHandler) {
        await refreshHandler('archive_only').catch(() => {})
      }
      return {
        accepted,
        publishAdvanced: false,
        refreshCompleted: Boolean(refreshHandler),
        status: latest,
      }
    } catch {
      // Case 4: Transient status read failure right after a synced mutation.
      // Check if a concurrent poll already observed the new revision; otherwise
      // defer the versioned refresh to the next recovered poll instead of
      // firing a duplicate unversioned full refresh right now.
      const racedRefresh = findAdvancedRefreshPromise()
      if (racedRefresh) {
        await racedRefresh
        return {
          accepted: false,
          publishAdvanced: true,
          refreshCompleted: true,
          status: latest,
        }
      }
      pendingArchiveRefreshAfterTransientFailure = true
      return {
        accepted: false,
        publishAdvanced: false,
        deferredToNextPoll: true,
        refreshCompleted: false,
        status: latest,
      }
    }
  }

  async function syncAfterMutation(): Promise<EngineSyncOutcome> {
    const baseOverlay = latest?.overlay
    return awaitMutationSync({
      baseUid: baseOverlay?.uid,
      baseRevision: baseOverlay?.revision,
      synced: true,
    })
  }

  async function runAction(
    action: (b: LineEngineBridge) => Promise<LineEngineStatus>,
  ): Promise<EngineActionOutcome> {
    const seq = ++latestSeq
    const response = await action(bridge)
    const { accepted } = applyStatus(seq, response)
    return { accepted, response, latest }
  }

  return {
    getSnapshot: () => latest,
    subscribe(listener) {
      statusListeners.add(listener)
      if (latest) listener(latest)
      if (!pollInFlight) void pollOnce().finally(() => scheduleNext())
      else scheduleNext()
      return () => {
        statusListeners.delete(listener)
        stopTimerIfIdle()
      }
    },
    onPublishAdvance(listener) {
      publishListeners.add(listener)
      if (!pollInFlight) void pollOnce().finally(() => scheduleNext())
      else scheduleNext()
      return () => {
        publishListeners.delete(listener)
        stopTimerIfIdle()
      }
    },
    registerRefreshHandler(handler) {
      refreshHandler = handler
      if (!pollInFlight) void pollOnce().finally(() => scheduleNext())
      else scheduleNext()
      return () => {
        if (refreshHandler === handler) {
          refreshHandler = null
        }
        stopTimerIfIdle()
      }
    },
    pollOnce,
    syncAfterMutation,
    awaitMutationSync,
    runAction,
    dispose() {
      disposed = true
      if (timer) {
        clearTimeout(timer)
        timer = null
      }
      refreshHandler = null
      statusListeners.clear()
      publishListeners.clear()
      revisionRefreshByKey.clear()
    },
  }
}

type EngineWindow = Window & {
  __VFC_LINE_ENGINE__?: LineEngineBridge
  __TAURI_INTERNALS__?: unknown
}

let cachedTauriBridge: LineEngineBridge | undefined
let cachedTauriArchiveMount: MountedArchive | undefined
let sharedCoordinator: LineEngineCoordinator | undefined
let sharedCoordinatorBridge: LineEngineBridge | undefined

async function callEngine<T>(action: string, payload?: unknown): Promise<T> {
  const result = await lineEngineCall(
    action,
    payload === undefined ? null : (payload as JsonValue),
  )
  return result as unknown as T
}

function getTauriLineEngineBridge(): LineEngineBridge {
  if (!cachedTauriBridge) {
    cachedTauriBridge = {
      status: () => callEngine<LineEngineStatus>('status'),
      startPatrol: () => callEngine<LineEngineStatus>('startPatrol'),
      stopPatrol: () => callEngine<LineEngineStatus>('stopPatrol'),
      startScreen: (opts) =>
        callEngine<LineEngineStatus>('startScreen', opts ?? {}),
      stopScreen: () => callEngine<LineEngineStatus>('stopScreen'),
      updateConditions: (patch) =>
        callEngine<LineEngineStatus>('updateConditions', patch),
      toggleFavorite: (payload) =>
        callEngine<ToggleFavoriteResult>('toggleFavorite', payload),
      togglePrimary: (payload) =>
        callEngine<TogglePrimaryResult>('togglePrimary', payload),
    }
  }
  return cachedTauriBridge
}

export function getTauriArchiveMount(): MountedArchive | undefined {
  if (typeof window === 'undefined') return undefined
  const win = window as EngineWindow
  if (!win.__TAURI_INTERNALS__) return undefined
  if (!cachedTauriArchiveMount) {
    cachedTauriArchiveMount = {
      stamp: async () => {
        const res = await callEngine<{ stamp?: string } | null>('archiveStamp')
        return typeof res?.stamp === 'string' ? res.stamp : ''
      },
      read: async () => {
        const res = await callEngine<{ files?: Record<string, string> } | null>(
          'archiveBundle',
        )
        const files = new Map<string, () => Promise<string>>()
        const rawFiles = res?.files ?? {}
        for (const [relPath, content] of Object.entries(rawFiles)) {
          const text = typeof content === 'string' ? content : ''
          files.set(relPath, async () => text)
        }
        return files
      },
    }
  }
  return cachedTauriArchiveMount
}

export function getLineEngineBridge(): LineEngineBridge | undefined {
  if (typeof window === 'undefined') return undefined
  const win = window as EngineWindow
  const bridge = win.__VFC_LINE_ENGINE__
  if (bridge && typeof bridge.status === 'function') return bridge
  if (win.__TAURI_INTERNALS__) return getTauriLineEngineBridge()
  return undefined
}

export function getSharedLineEngineCoordinator():
  | LineEngineCoordinator
  | undefined {
  const bridge = getLineEngineBridge()
  if (!bridge) return undefined
  if (!sharedCoordinator || sharedCoordinatorBridge !== bridge) {
    sharedCoordinator?.dispose()
    sharedCoordinatorBridge = bridge
    sharedCoordinator = createLineEngineCoordinator(bridge)
  }
  return sharedCoordinator
}
