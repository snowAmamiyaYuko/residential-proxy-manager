import type { Archive, Check } from './line-archive'
import type { ClashProxyNode } from './profile-composer'

export type ExitProtocol = 'openvpn' | 'https'

export type PublishMode = 'combined' | 'tested' | 'favorites'

export type LiveNodeStatus =
  | 'online'
  | 'offline'
  | 'pending'
  | 'recheck_needed'
  | 'unknown'

export type QualityStatus =
  | 'passed'
  | 'rejected'
  | 'unverified'
  | 'invalidated_by_ip_change'

export interface ScreeningConditions {
  maxFraudScore: number
  requireResidential: boolean
  minMbps: number
  maxDelayMs: number
  publishMode: PublishMode
  publishLimit: number
  retestCooldownMs: number
}

export interface ExitIpObservation {
  ip: string
  location?: string
  firstSeenAt: number
  lastSeenAt: number
}

export interface QualityAssessment {
  status: QualityStatus
  exitIp?: string
  fraudScore?: number
  residential?: boolean
  speedMbps?: number | null
  delayMs?: number | null
  measuredAt?: number
}

export interface QualityNodeEntry {
  identity: string
  protocol: ExitProtocol
  displayName: string
  source: string
  favorite: boolean
  liveStatus: LiveNodeStatus
  lastCheckedAt?: number
  lastLatencyMs?: number | null
  currentExitIp?: string
  exitHistory: ExitIpObservation[]
  quality: QualityAssessment
  cooldownUntil?: number
}

export interface ScreeningMeasurement {
  exitIp?: string | null
  location?: string
  fraudScore?: number | string | null
  residential?: boolean | string | null
  speedMbps?: number | null
  delayMs?: number | null
}

export interface QualityVerdict {
  verdict: 'passed' | 'rejected' | 'below_threshold' | 'incomplete'
  pruneEligible: boolean
  reasons: string[]
}

export interface PatrolOutcome {
  state: 'ok' | 'offline' | 'timeout' | 'error' | 'no_ip'
  ip?: string
  location?: string
  latencyMs?: number | null
}

const DEFAULT_COOLDOWN_MS = 30 * 24 * 60 * 60 * 1000

const IPV4_PART = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)'
const IPV4_RE = new RegExp(`^${IPV4_PART}(?:\\.${IPV4_PART}){3}$`)
const IPV6_RE =
  /^(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}$|^(?:[0-9a-f]{1,4}:){1,7}:$|^(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}$|^::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4}$|^::$/i

export function createDefaultScreeningConditions(): ScreeningConditions {
  return {
    maxFraudScore: 7,
    requireResidential: true,
    minMbps: 0,
    maxDelayMs: 0,
    publishMode: 'combined',
    publishLimit: 12,
    retestCooldownMs: DEFAULT_COOLDOWN_MS,
  }
}

export function isValidIp(value: unknown): value is string {
  if (typeof value !== 'string') return false
  const trimmed = value.trim()
  if (!trimmed) return false
  return IPV4_RE.test(trimmed) || IPV6_RE.test(trimmed)
}

export function formatOpenVpnIdentity(
  proto: string,
  server: string,
  port: number | string,
  digest: string,
): string | undefined {
  const normalizedProto = proto.toUpperCase()
  const numericPort = Number(port)
  const normalizedDigest = digest.toUpperCase()
  if (
    !['TCP', 'UDP'].includes(normalizedProto) ||
    !IPV4_RE.test(server) ||
    !Number.isInteger(numericPort) ||
    numericPort < 1 ||
    numericPort > 65535 ||
    !/^[A-F0-9]{8}$/.test(normalizedDigest)
  ) {
    return undefined
  }
  return `OVPN ${normalizedProto} ${server}:${numericPort} ${normalizedDigest}`
}

export function formatHttpsIdentity(
  server: string,
  port: number | string,
  digest: string,
): string | undefined {
  const host = server.trim().toLowerCase()
  const numericPort = Number(port)
  const normalizedDigest = digest.toUpperCase()
  if (
    !host ||
    /\s/.test(host) ||
    !Number.isInteger(numericPort) ||
    numericPort < 1 ||
    numericPort > 65535 ||
    !/^[A-F0-9]{8}$/.test(normalizedDigest)
  ) {
    return undefined
  }
  return `HTTPS ${host}:${numericPort} ${normalizedDigest}`
}

export function extractNodeIdentity(
  node: ClashProxyNode,
): { identity: string; protocol: ExitProtocol } | undefined {
  if (!node || typeof node.name !== 'string' || typeof node.type !== 'string') {
    return undefined
  }
  const kind = node.type.toLowerCase()
  const digest =
    /(?: \| |^(?:OVPN (?:TCP|UDP)|HTTPS) \S+ )([a-f0-9]{8})$/i.exec(
      node.name,
    )?.[1]
  if (!digest || typeof node.server !== 'string' || node.port === undefined) {
    return undefined
  }
  if (kind === 'openvpn' && typeof node.proto === 'string') {
    const identity = formatOpenVpnIdentity(
      node.proto,
      node.server,
      node.port,
      digest,
    )
    return identity ? { identity, protocol: 'openvpn' } : undefined
  }
  if (kind === 'http' && node.tls === true) {
    const identity = formatHttpsIdentity(node.server, node.port, digest)
    return identity ? { identity, protocol: 'https' } : undefined
  }
  return undefined
}

function parseFraudScore(value: number | string | null | undefined): number {
  if (value === null || value === undefined) return Number.NaN
  if (typeof value === 'string' && !value.trim()) return Number.NaN
  return Number(value)
}

function parseResidentialFlag(
  value: boolean | string | null | undefined,
): boolean | undefined {
  if (typeof value === 'boolean') return value
  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase()
    if (normalized === 'true') return true
    if (normalized === 'false') return false
  }
  return undefined
}

export function evaluateCoreQuality(
  measurement: ScreeningMeasurement,
  conditions: ScreeningConditions,
): QualityVerdict {
  const reasons: string[] = []
  const exitIp = isValidIp(measurement.exitIp) ? measurement.exitIp.trim() : ''
  const score = parseFraudScore(measurement.fraudScore)
  const residential = parseResidentialFlag(measurement.residential)

  // Missing, unreadable, or out-of-range measurements are never grounds for pruning.
  if (!exitIp) reasons.push('missing_exit_ip')
  if (!Number.isFinite(score) || score < 0 || score > 100) {
    reasons.push('invalid_fraud_score')
  }
  if (residential === undefined) reasons.push('missing_residential_flag')
  if (reasons.length > 0) {
    return { verdict: 'incomplete', pruneEligible: false, reasons }
  }

  const coreFailures: string[] = []
  if (score > conditions.maxFraudScore) {
    coreFailures.push('fraud_score_exceeded')
  }
  if (conditions.requireResidential && residential === false) {
    coreFailures.push('non_residential_ip')
  }
  if (coreFailures.length > 0) {
    return {
      verdict: 'rejected',
      pruneEligible: true,
      reasons: coreFailures,
    }
  }

  const thresholdMisses: string[] = []
  const speed = measurement.speedMbps
  const delay = measurement.delayMs
  if (
    conditions.minMbps > 0 &&
    (typeof speed !== 'number' ||
      !Number.isFinite(speed) ||
      speed < conditions.minMbps)
  ) {
    thresholdMisses.push('speed_below_minimum')
  }
  if (
    conditions.maxDelayMs > 0 &&
    (typeof delay !== 'number' ||
      !Number.isFinite(delay) ||
      delay <= 0 ||
      delay > conditions.maxDelayMs)
  ) {
    thresholdMisses.push('delay_above_maximum')
  }
  if (thresholdMisses.length > 0) {
    return {
      verdict: 'below_threshold',
      pruneEligible: false,
      reasons: thresholdMisses,
    }
  }

  return { verdict: 'passed', pruneEligible: false, reasons: [] }
}

function recordExitObservation(
  history: ExitIpObservation[],
  ip: string | undefined,
  location: string | undefined,
  now: number,
): ExitIpObservation[] {
  if (!isValidIp(ip)) return history
  const normalized = ip.trim()
  const next = history.map((item) => ({ ...item }))
  const existing = next.find((item) => item.ip === normalized)
  if (existing) {
    existing.lastSeenAt = Math.max(existing.lastSeenAt, now)
    if (location) existing.location = location
    return next
  }
  next.push({
    ip: normalized,
    location,
    firstSeenAt: now,
    lastSeenAt: now,
  })
  return next
}

export function createQualityEntry(params: {
  identity: string
  protocol: ExitProtocol
  displayName: string
  source: string
  favorite?: boolean
}): QualityNodeEntry {
  return {
    identity: params.identity,
    protocol: params.protocol,
    displayName: params.displayName,
    source: params.source,
    favorite: Boolean(params.favorite),
    liveStatus: 'unknown',
    exitHistory: [],
    quality: { status: 'unverified' },
  }
}

export function recordPatrolOutcome(
  entry: QualityNodeEntry,
  outcome: PatrolOutcome,
  now: number,
): QualityNodeEntry {
  const next: QualityNodeEntry = {
    ...entry,
    lastCheckedAt: now,
    exitHistory: entry.exitHistory.map((item) => ({ ...item })),
    quality: { ...entry.quality },
  }

  if (outcome.state !== 'ok') {
    // Transient outage, timeout, or query failure never deletes or rejects a node.
    next.liveStatus = outcome.state === 'offline' ? 'offline' : 'recheck_needed'
    next.lastLatencyMs = null
    return next
  }

  const observedIp = isValidIp(outcome.ip) ? outcome.ip.trim() : undefined
  if (observedIp) {
    next.currentExitIp = observedIp
    next.exitHistory = recordExitObservation(
      next.exitHistory,
      observedIp,
      outcome.location,
      now,
    )
  }
  next.lastLatencyMs =
    typeof outcome.latencyMs === 'number' && Number.isFinite(outcome.latencyMs)
      ? outcome.latencyMs
      : next.lastLatencyMs

  const ipChanged = Boolean(
    observedIp &&
      entry.quality.exitIp &&
      observedIp !== entry.quality.exitIp &&
      entry.quality.status === 'passed',
  )

  if (ipChanged) {
    // A changed exit IP invalidates the prior quality score until full re-screening.
    next.quality = {
      ...next.quality,
      status: 'invalidated_by_ip_change',
    }
    next.cooldownUntil = undefined
    next.liveStatus = 'recheck_needed'
    return next
  }

  if (entry.liveStatus === 'offline') {
    // Recovering from offline requires a full re-screen before trusting old status.
    next.liveStatus = 'recheck_needed'
    next.cooldownUntil = undefined
    return next
  }

  next.liveStatus = 'online'
  return next
}

export function applyScreeningResult(
  entry: QualityNodeEntry,
  measurement: ScreeningMeasurement,
  conditions: ScreeningConditions,
  now: number,
): { entry: QualityNodeEntry; verdict: QualityVerdict } {
  const verdict = evaluateCoreQuality(measurement, conditions)
  const observedIp = isValidIp(measurement.exitIp)
    ? measurement.exitIp.trim()
    : undefined

  const next: QualityNodeEntry = {
    ...entry,
    lastCheckedAt: now,
    exitHistory: recordExitObservation(
      entry.exitHistory,
      observedIp,
      measurement.location,
      now,
    ),
    quality: { ...entry.quality },
  }
  if (observedIp) next.currentExitIp = observedIp

  if (verdict.verdict === 'incomplete') {
    next.liveStatus = 'recheck_needed'
    return { entry: next, verdict }
  }

  const score = parseFraudScore(measurement.fraudScore)
  const residential = parseResidentialFlag(measurement.residential)

  if (verdict.verdict === 'rejected') {
    next.quality = {
      status: 'rejected',
      exitIp: observedIp,
      fraudScore: score,
      residential,
      speedMbps: measurement.speedMbps ?? null,
      delayMs: measurement.delayMs ?? null,
      measuredAt: now,
    }
    next.cooldownUntil = undefined
    next.liveStatus = 'online'
    return { entry: next, verdict }
  }

  if (verdict.verdict === 'below_threshold') {
    next.liveStatus = 'online'
    next.lastLatencyMs = measurement.delayMs ?? next.lastLatencyMs
    next.quality = {
      status: 'unverified',
      exitIp: observedIp,
      fraudScore: score,
      residential,
      speedMbps: measurement.speedMbps ?? null,
      delayMs: measurement.delayMs ?? null,
      measuredAt: now,
    }
    next.cooldownUntil = undefined
    return { entry: next, verdict }
  }

  next.liveStatus = 'online'
  next.lastLatencyMs = measurement.delayMs ?? next.lastLatencyMs
  next.quality = {
    status: 'passed',
    exitIp: observedIp,
    fraudScore: score,
    residential,
    speedMbps: measurement.speedMbps ?? null,
    delayMs: measurement.delayMs ?? null,
    measuredAt: now,
  }
  next.cooldownUntil = entry.favorite
    ? undefined
    : now + conditions.retestCooldownMs
  return { entry: next, verdict }
}

export function shouldSkipForCooldown(
  entry: QualityNodeEntry,
  now: number,
): boolean {
  if (entry.favorite) return false
  return (
    entry.quality.status === 'passed' &&
    typeof entry.cooldownUntil === 'number' &&
    entry.cooldownUntil > now
  )
}

export function planConfirmedQualityPrune(
  entries: QualityNodeEntry[],
  conditions: ScreeningConditions,
): QualityNodeEntry[] {
  return entries.filter((entry) => {
    if (entry.quality.status !== 'rejected') return false
    const recheck = evaluateCoreQuality(
      {
        exitIp: entry.quality.exitIp,
        fraudScore: entry.quality.fraudScore,
        residential: entry.quality.residential,
      },
      conditions,
    )
    return recheck.pruneEligible
  })
}

export function selectPublishableEntries(
  entries: QualityNodeEntry[],
  conditions: ScreeningConditions,
): QualityNodeEntry[] {
  const limit = Math.max(1, Math.min(100, Math.floor(conditions.publishLimit)))
  const nonRejected = entries.filter(
    (entry) => entry.quality.status !== 'rejected',
  )

  const favorites = nonRejected.filter((entry) => entry.favorite)
  const testedPassed = nonRejected.filter(
    (entry) => !entry.favorite && entry.quality.status === 'passed',
  )

  const rank = (a: QualityNodeEntry, b: QualityNodeEntry) => {
    const onlineRank = (item: QualityNodeEntry) =>
      item.liveStatus === 'online' ? 0 : item.liveStatus === 'offline' ? 2 : 1
    return (
      onlineRank(a) - onlineRank(b) ||
      (a.quality.fraudScore ?? 101) - (b.quality.fraudScore ?? 101) ||
      (b.quality.speedMbps ?? -1) - (a.quality.speedMbps ?? -1) ||
      (a.quality.delayMs ?? Number.MAX_SAFE_INTEGER) -
        (b.quality.delayMs ?? Number.MAX_SAFE_INTEGER)
    )
  }

  favorites.sort(rank)
  testedPassed.sort(rank)

  if (conditions.publishMode === 'favorites') {
    // Offline favorites stay published so the user's pinned nodes remain selectable/inspectable.
    return favorites.slice(0, limit)
  }
  if (conditions.publishMode === 'tested') {
    return nonRejected
      .filter((entry) => entry.quality.status === 'passed')
      .sort(rank)
      .slice(0, limit)
  }
  // Combined mode keeps favorites first (including offline favorites) and fills remaining slots with passed nodes.
  return [...favorites, ...testedPassed].slice(0, limit)
}

function mapArchivePatrolState(state: Check['state']): PatrolOutcome['state'] {
  if (state === 'ok' || state === 'recovered') return 'ok'
  if (state === 'failed') return 'offline'
  if (state === 'noIp') return 'no_ip'
  return 'error'
}

export function entriesFromArchive(
  archive: Archive,
  conditions: ScreeningConditions,
  now = Date.now(),
): QualityNodeEntry[] {
  const latestCheckByKey = new Map<string, Check>()
  for (const check of archive.checks) {
    const existing = latestCheckByKey.get(check.key)
    if (!existing || check.at > existing.at) {
      latestCheckByKey.set(check.key, check)
    }
  }

  return archive.lines.map((line) => {
    const protocol: ExitProtocol = line.protocol.toUpperCase().includes('HTTPS')
      ? 'https'
      : 'openvpn'
    let entry = createQualityEntry({
      identity: line.key,
      protocol,
      displayName: line.label,
      source: protocol === 'https' ? 'urnetwork' : 'archive',
      favorite: line.favorite,
    })

    const measuredAt = line.measured ? Date.parse(line.measured) : Number.NaN
    if (line.ip || line.risk !== null) {
      const screened = applyScreeningResult(
        entry,
        {
          exitIp: line.ip || null,
          location: line.location !== '—' ? line.location : undefined,
          fraudScore: line.risk,
          residential: line.measured ? true : null,
          speedMbps: line.speed,
          delayMs: line.delay,
        },
        conditions,
        Number.isFinite(measuredAt) ? measuredAt : now,
      )
      entry = screened.entry
    }

    const latestCheck = latestCheckByKey.get(line.key)
    if (latestCheck && latestCheck.state !== 'pending') {
      entry = recordPatrolOutcome(
        entry,
        {
          state: mapArchivePatrolState(latestCheck.state),
          ip: latestCheck.ip,
          latencyMs: latestCheck.ms ?? null,
        },
        latestCheck.at,
      )
    }

    return entry
  })
}
