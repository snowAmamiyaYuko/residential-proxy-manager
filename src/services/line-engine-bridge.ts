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

export interface LineEngineStatus {
  patrol: {
    running: boolean
    stage: string
    done: number
    total: number
    lastAt: number | null
    lastIssue: string
  }
  screen: {
    running: boolean
    stage: string
    cancellable?: boolean
    done: number
    total: number
    passed: number
    pruned: number
    published: number
    publishSkipped?: string | null
    passedKeys?: string[]
    lastAt: number | null
    lastError: string
  }
  cancelAccepted?: boolean
  cancelRejectedReason?: string
  conditions: EngineConditions
  counts: {
    favorites: number
    cachedProfiles: number
    frozenCooldowns?: number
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
  }) => Promise<{
    ok: boolean
    favorite: boolean
    key: string
    synced?: boolean
    syncError?: string
  }>
}

type EngineWindow = Window & {
  __VFC_LINE_ENGINE__?: LineEngineBridge
}

export function getLineEngineBridge(): LineEngineBridge | undefined {
  if (typeof window === 'undefined') return undefined
  const bridge = (window as EngineWindow).__VFC_LINE_ENGINE__
  return bridge && typeof bridge.status === 'function' ? bridge : undefined
}
