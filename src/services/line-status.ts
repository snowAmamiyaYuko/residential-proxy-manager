import type { Check, LineRecord } from './line-archive'

export type LineHealth = 'up' | 'down' | 'uncertain' | 'untested'
export type OrbTone = 'checking' | 'up' | 'down' | 'uncertain' | ''

export interface LineStatusLabels {
  enabled: string
  checking: string
  changed: string
  offline: string
  untested: string
  ok: string
  recovered: string
  failed: string
  pending: string
  noIp: string
  unknown: string
}

export interface LineStatusInput {
  isCurrent: boolean
  line?: Pick<
    LineRecord,
    'key' | 'profileId' | 'label' | 'ip' | 'delay' | 'speed' | 'risk' | 'measured' | 'favorite'
  >
  check?: Check
  checking?: boolean
  offline?: boolean
  /** Live Mihomo or active-route latency observed for this node/route. */
  liveDelay?: number | null
  /** Live observed exit IP for this active route (if freshly measured). */
  observedIp?: string
}

export interface ResolvedLineStatus {
  isCurrent: boolean
  health: LineHealth
  checking: boolean
  ipChanged: boolean
  qualityValid: boolean
  orbTone: OrbTone
  orbLabel: string
  healthLabel: string
  effectiveDelay: number | null
  effectiveSpeed: number | null
  effectiveRisk: number | null
  displayIp: string
  historicalIp: string
  historicalMeasured: string
}

export function normalizeDelayMs(ms: number | null | undefined): number | null {
  if (typeof ms !== 'number' || !Number.isFinite(ms)) return null
  if (ms <= 0 || ms >= 16000) return null
  return Math.round(ms)
}

export function latencyTier(
  ms: number | null | undefined,
): 'fast' | 'good' | 'slow' | 'bad' | undefined {
  const valid = normalizeDelayMs(ms)
  if (valid == null) return undefined
  if (valid < 100) return 'fast'
  if (valid < 200) return 'good'
  if (valid <= 500) return 'slow'
  return 'bad'
}

function checkHealth(state: Check['state'] | undefined): LineHealth {
  switch (state) {
    case 'failed':
      return 'down'
    case 'ok':
    case 'recovered':
      return 'up'
    case 'noIp':
    case 'pending':
    case 'unknown':
      return 'uncertain'
    default:
      return 'untested'
  }
}

/**
 * Shared E1 · UI-03 line status resolver used by Home Dashboard, LinePicker,
 * and LineDetails.
 * - Keeps active ring (`isCurrent`) completely independent from health color
 *   (`orbTone`), so an abnormal active exit preserves red/orange/blue orb color
 *   with a clear label like "使用中 · IP 已变化".
 * - Computes one unified `effectiveDelay` for BOTH display and sorting, and
 *   marks `qualityValid = false` whenever IP changed or the line is offline so
 *   stale scores never participate in ranking or get stitched to a new IP.
 */
export function resolveLineStatus(
  input: LineStatusInput,
  labels: LineStatusLabels,
): ResolvedLineStatus {
  const { isCurrent, line, check, checking = false, offline = false } = input
  const lineIp = line?.ip?.trim() || ''
  const patrolIp = check?.ip?.trim() || ''
  const observedIp = input.observedIp?.trim() || ''
  const currentIp = observedIp || patrolIp
  const ipChanged = Boolean(currentIp && lineIp && currentIp !== lineIp)

  const checkBasedHealth = checkHealth(check?.state)
  const liveDelay = normalizeDelayMs(input.liveDelay)
  const patrolDelay = normalizeDelayMs(check?.ms)
  const screenedDelay = normalizeDelayMs(line?.delay)

  let health: LineHealth
  if (ipChanged) {
    health = 'uncertain'
  } else if (offline || checkBasedHealth === 'down') {
    health = 'down'
  } else if (checkBasedHealth === 'up') {
    health = 'up'
  } else if (checkBasedHealth === 'uncertain') {
    health = 'uncertain'
  } else if (isCurrent && liveDelay != null) {
    health = 'up'
  } else {
    health = 'untested'
  }

  const orbTone: OrbTone = checking
    ? 'checking'
    : health === 'up'
      ? 'up'
      : health === 'down'
        ? 'down'
        : health === 'uncertain'
          ? 'uncertain'
          : ''

  const healthLabel = checking
    ? labels.checking
    : ipChanged
      ? labels.changed
      : health === 'down'
        ? labels.offline
        : check
          ? labels[check.state]
          : health === 'up'
            ? labels.ok
            : labels.untested

  const orbLabel = isCurrent
    ? `${labels.enabled} · ${healthLabel}`
    : healthLabel

  const qualityValid = !ipChanged && health !== 'down'

  // Freshness-ordered single effective delay used for BOTH display and sorting:
  // live route/node measurement > latest valid patrol > screened baseline.
  // Invalidated scores (`!qualityValid`) never enter current ranking.
  const effectiveDelay = qualityValid
    ? (liveDelay ??
      (check && check.state !== 'failed' ? patrolDelay : null) ??
      screenedDelay)
    : null

  const effectiveSpeed =
    qualityValid && typeof line?.speed === 'number' && Number.isFinite(line.speed)
      ? line.speed
      : null
  const effectiveRisk =
    qualityValid && typeof line?.risk === 'number' && Number.isFinite(line.risk)
      ? line.risk
      : null

  return {
    isCurrent,
    health,
    checking,
    ipChanged,
    qualityValid,
    orbTone,
    orbLabel,
    healthLabel,
    effectiveDelay,
    effectiveSpeed,
    effectiveRisk,
    displayIp: currentIp || lineIp,
    historicalIp: ipChanged ? lineIp : '',
    historicalMeasured: line?.measured || '',
  }
}

export interface SortableExitEntry {
  status: ResolvedLineStatus
  favorite: boolean
  /** Deterministic stable tie-breaker (e.g. `line.key ?? line.profileId ?? name`). */
  stableId: string
}

function healthSortGroup(status: ResolvedLineStatus): number {
  if (status.orbTone === 'up') return 0
  if (status.orbTone === 'checking') return 1
  if (status.orbTone === 'down') return 3
  return 2
}

/**
 * Shared E1 · UI-03 comparator for BOTH Home favorites list and LinePicker exits:
 * 1. Current active exit pinned to top of its list (health changes do not move it).
 * 2. Health group: up < checking < uncertain/untested < down/offline.
 * 3. Optional favorite weight within same health group (`preferFavorites: true` in
 *    picker default mode; `false` when picker switches to delay sort).
 * 4. Effective delay ascending (unknown/invalid last).
 * 5. Valid speed descending (unknown/invalid last).
 * 6. Valid fraud risk ascending (unknown/invalid last).
 * 7. Stable deterministic identity (`stableId`).
 */
export function compareExitLines(
  a: SortableExitEntry,
  b: SortableExitEntry,
  options: { preferFavorites?: boolean } = {},
): number {
  const preferFavorites = options.preferFavorites ?? false
  const currentDiff = Number(b.status.isCurrent) - Number(a.status.isCurrent)
  if (currentDiff !== 0) return currentDiff

  const groupDiff = healthSortGroup(a.status) - healthSortGroup(b.status)
  if (groupDiff !== 0) return groupDiff

  if (preferFavorites) {
    const favDiff = Number(b.favorite) - Number(a.favorite)
    if (favDiff !== 0) return favDiff
  }

  const delayA = a.status.effectiveDelay ?? Infinity
  const delayB = b.status.effectiveDelay ?? Infinity
  if (delayA !== delayB) return delayA - delayB

  const speedA = a.status.effectiveSpeed ?? -1
  const speedB = b.status.effectiveSpeed ?? -1
  if (speedA !== speedB) return speedB - speedA

  const riskA = a.status.effectiveRisk ?? Infinity
  const riskB = b.status.effectiveRisk ?? Infinity
  if (riskA !== riskB) return riskA - riskB

  return a.stableId.localeCompare(b.stableId)
}
