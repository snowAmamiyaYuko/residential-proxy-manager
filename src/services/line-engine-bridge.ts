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
  __TAURI_INTERNALS__?: unknown
}

let cachedTauriBridge: LineEngineBridge | undefined
let cachedTauriArchiveMount: MountedArchive | undefined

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
        callEngine<{
          ok: boolean
          favorite: boolean
          key: string
          synced?: boolean
          syncError?: string
        }>('toggleFavorite', payload),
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
