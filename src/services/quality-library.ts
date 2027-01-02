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

export type RecheckReason =
  | 'ip_changed'
  | 'recovered_from_offline'
  | 'incomplete_measurement'
  | 'patrol_uncertain'

export type SourceQualificationStatus =
  | 'eligible'
  | 'disqualified'
  | 'invalid_meta'
  | 'missing_meta'
  | 'fingerprint_mismatch'
  | 'expired'

export interface SourceMetaRecord {
  source: string
  profileId: string
  configHash: string
  proxyFingerprint?: string
  country: string
  advertisedBps: number | null
  speedUnit: string
  totalUsers: number | null
  qualification: 'eligible' | 'disqualified' | 'invalid_meta'
  reason?: string
  observedAt: number
  qualifiedSince?: number
  lastRevokedAt?: number
}

export interface ScreeningConditions {
  maxFraudScore: number
  requireResidential: boolean
  minMbps: number
  maxDelayMs: number
  publishMode: PublishMode
  publishLimit: number
  retestCooldownMs: number
  /** Optional real-exit country ISO-2 whitelist (e.g. `['JP']`). */
  targetCountries?: string[]
  /** Engine alias for `targetCountries` (R27-02c unified normalization). */
  countries?: string[]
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
  country?: string
  fraudScore?: number
  residential?: boolean | null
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
  /** User-designated manual primary flag (R27-02); only valid when `favorite === true`. */
  primary?: boolean
  liveStatus: LiveNodeStatus
  recheckReason?: RecheckReason
  inLatestRound?: boolean
  lastCheckedAt?: number
  /** Latest timestamp when `currentExitIp` was observed (patrol or screening). */
  ipObservedAt?: number
  /** Latest timestamp when `liveStatus` / connectivity state was observed. */
  liveObservedAt?: number
  lastLatencyMs?: number | null
  currentExitIp?: string
  exitHistory: ExitIpObservation[]
  quality: QualityAssessment
  lastPassed?: QualityAssessment
  /** Last decisive core quality verdict (`passed` | `rejected`), retained across IP invalidation. */
  lastDecisiveStatus?: 'passed' | 'rejected'
  cooldownUntil?: number
}

export interface ScreeningMeasurement {
  exitIp?: string | null
  /** Real exit ISO-2 country code (e.g. `'JP'`). Display `location` never vetoes. */
  countryCode?: string | null
  location?: string
  fraudScore?: number | string | null
  residential?: boolean | string | null
  speedMbps?: number | null
  delayMs?: number | null
  /**
   * True when the screening workflow failed/aborted (e.g. `Status === 'Failed'`,
   * speed-test timeout, or partial IPPure error). Failed attempts may contribute
   * an IP observation and invalidate an older IP's score, but can NEVER create a
   * new `passed` verdict or cooldown.
   */
  stepFailed?: boolean
  /**
   * Timestamp when `exitIp` was actually observed (e.g. when IPPure responded),
   * which may precede task completion time `now` (e.g. after a slow download).
   * Defaults to `now` when omitted.
   */
  ipObservedAt?: number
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

export interface PublishSelectionInput {
  entries: QualityNodeEntry[]
  conditions: Pick<ScreeningConditions, 'publishMode' | 'publishLimit'>
  /** Identities passed in the current screening round (for `tested` and `combined` new quota). */
  currentRoundPassedIds?: ReadonlySet<string> | readonly string[]
  /** Identities currently active in Mihomo / proxy chains (protected from eviction). */
  activeProtectedIds?: ReadonlySet<string> | readonly string[]
  /** Optional set of identities that have resolvable source files on disk. */
  availableSourceIds?: ReadonlySet<string> | readonly string[]
}

export interface PublishPlan {
  /** Eligible entries in canonical order before source availability filtering. */
  eligible: QualityNodeEntry[]
  /** Entries to publish (eligible & source available). */
  selected: QualityNodeEntry[]
  /** Eligible favorites included in `selected`. */
  favorites: QualityNodeEntry[]
  /** Newly passed entries included in `selected` (under `publishLimit`). */
  testedAdded: QualityNodeEntry[]
  /** Active protected entries kept outside the eligible set (e.g., active confirmed-bad favorite). */
  activeProtectedExtras: QualityNodeEntry[]
  /** Eligible entries missing persisted source files on disk. */
  missingSource: QualityNodeEntry[]
  /** Confirmed-bad favorites excluded under Option 1 (favorite mark & history preserved). */
  excludedRejectedFavorites: QualityNodeEntry[]
  counts: {
    favorites: number
    testedAdded: number
    totalEligible: number
    totalSelected: number
    activeProtectedExtras: number
    missingSource: number
    excludedRejectedFavorites: number
  }
}

const DEFAULT_COOLDOWN_MS = 30 * 24 * 60 * 60 * 1000

const IPV4_PART = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)'
const IPV4_RE = new RegExp(`^${IPV4_PART}(?:\\.${IPV4_PART}){3}$`)
const HEX_GROUP_RE = /^[0-9a-f]{1,4}$/i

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

function parseIpv4Bytes(input: string): number[] | undefined {
  if (!IPV4_RE.test(input)) return undefined
  const parts = input.split('.').map((p) => Number(p))
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return undefined
  }
  return parts
}

function formatCanonicalIpv6(groups: number[]): string {
  // RFC 5952 canonical lowercase shortest form: compress the longest run of >=2 zero groups.
  let bestStart = -1
  let bestLen = 0
  let curStart = -1
  let curLen = 0
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i
      curLen++
      if (curLen > bestLen) {
        bestStart = curStart
        bestLen = curLen
      }
    } else {
      curStart = -1
      curLen = 0
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(':')
  }
  const left = groups
    .slice(0, bestStart)
    .map((g) => g.toString(16))
    .join(':')
  const right = groups
    .slice(bestStart + bestLen)
    .map((g) => g.toString(16))
    .join(':')
  return `${left}::${right}`
}

function parseAndNormalizeIpv6(input: string): string | undefined {
  if (!input.includes(':') || input.includes('%') || /\s/.test(input)) {
    return undefined
  }
  const doubleColonParts = input.split('::')
  if (doubleColonParts.length > 2) return undefined

  const parseSide = (side: string, allowEmbeddedIpv4: boolean): number[] | undefined => {
    if (!side) return []
    const tokens = side.split(':')
    const out: number[] = []
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]
      if (!token) return undefined
      if (allowEmbeddedIpv4 && i === tokens.length - 1 && token.includes('.')) {
        const v4 = parseIpv4Bytes(token)
        if (!v4) return undefined
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3])
      } else {
        if (!HEX_GROUP_RE.test(token)) return undefined
        out.push(Number.parseInt(token, 16))
      }
    }
    return out
  }

  if (doubleColonParts.length === 1) {
    const groups = parseSide(doubleColonParts[0], true)
    if (!groups || groups.length !== 8) return undefined
    return formatCanonicalIpv6(groups)
  }

  const left = parseSide(doubleColonParts[0], false)
  const right = parseSide(doubleColonParts[1], true)
  if (!left || !right) return undefined
  const missing = 8 - (left.length + right.length)
  if (missing < 1) return undefined
  return formatCanonicalIpv6([...left, ...new Array<number>(missing).fill(0), ...right])
}

/**
 * Validates and canonicalizes IPv4 or IPv6 addresses (RFC 5952 lowercase
 * compressed form for IPv6, including embedded IPv4 such as `::ffff:192.0.2.1`)
 * so equivalent textual representations are never misclassified as IP drift.
 */
export function normalizeIp(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  if (!trimmed) return undefined
  if (IPV4_RE.test(trimmed)) return trimmed
  return parseAndNormalizeIpv6(trimmed)
}

export function isValidIp(value: unknown): value is string {
  return normalizeIp(value) !== undefined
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
  const exitIp = normalizeIp(measurement.exitIp) ?? ''
  const score = parseFraudScore(measurement.fraudScore)
  const residential = parseResidentialFlag(measurement.residential)

  if (measurement.stepFailed) {
    reasons.push('screening_step_failed')
  }
  // Missing, unreadable, or out-of-range measurements are never grounds for pruning.
  if (!exitIp) reasons.push('missing_exit_ip')
  if (!Number.isFinite(score) || score < 0 || score > 100) {
    reasons.push('invalid_fraud_score')
  }
  if (residential === undefined) reasons.push('missing_residential_flag')
  const rawCountries =
    Array.isArray(conditions.targetCountries) &&
    conditions.targetCountries.length > 0
      ? conditions.targetCountries
      : Array.isArray(conditions.countries) && conditions.countries.length > 0
        ? conditions.countries
        : []
  const targetCountries = rawCountries
    .map((c) => String(c || '').trim().toUpperCase())
    .filter(Boolean)
  const measuredCountry =
    typeof measurement.countryCode === 'string'
      ? measurement.countryCode.trim().toUpperCase()
      : ''
  if (targetCountries.length > 0 && !measuredCountry) {
    reasons.push('missing_exit_country')
  }
  if (reasons.length > 0) {
    return { verdict: 'incomplete', pruneEligible: false, reasons }
  }

  const coreFailures: string[] = []
  if (
    targetCountries.length > 0 &&
    measuredCountry &&
    !targetCountries.includes(measuredCountry)
  ) {
    coreFailures.push('exit_country_mismatch')
  }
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
  const normalized = normalizeIp(ip)
  if (!normalized) return history
  const next = history.map((item) => ({ ...item }))
  const existing = next.find((item) => normalizeIp(item.ip) === normalized)
  if (existing) {
    existing.ip = normalized
    existing.firstSeenAt = Math.min(existing.firstSeenAt, now)
    existing.lastSeenAt = Math.max(existing.lastSeenAt, now)
    if (location && now >= existing.lastSeenAt) existing.location = location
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

function latestAuthoritativeTimestamp(entry: QualityNodeEntry): number {
  return Math.max(
    typeof entry.lastCheckedAt === 'number' ? entry.lastCheckedAt : -Infinity,
    typeof entry.ipObservedAt === 'number' ? entry.ipObservedAt : -Infinity,
    typeof entry.liveObservedAt === 'number' ? entry.liveObservedAt : -Infinity,
    typeof entry.quality.measuredAt === 'number'
      ? entry.quality.measuredAt
      : -Infinity,
  )
}

function effectiveIpTimestamp(entry: QualityNodeEntry): number {
  if (typeof entry.ipObservedAt === 'number') return entry.ipObservedAt
  return typeof entry.quality.measuredAt === 'number'
    ? entry.quality.measuredAt
    : -Infinity
}

function effectiveLiveTimestamp(entry: QualityNodeEntry): number {
  return Math.max(
    typeof entry.liveObservedAt === 'number' ? entry.liveObservedAt : -Infinity,
    typeof entry.lastCheckedAt === 'number' ? entry.lastCheckedAt : -Infinity,
    typeof entry.quality.measuredAt === 'number'
      ? entry.quality.measuredAt
      : -Infinity,
  )
}

function inferLastDecisiveStatus(
  entry: QualityNodeEntry,
): 'passed' | 'rejected' | undefined {
  if (entry.quality.status === 'passed') return 'passed'
  if (entry.quality.status === 'rejected') return 'rejected'
  return entry.lastDecisiveStatus
}

/**
 * Option 1 unified publish-eligibility check (A3-1):
 * A node is excluded as confirmed-bad if its current quality status is
 * `rejected` OR if its last decisive core quality verdict was `rejected` and
 * it has not yet passed a complete re-screening (patrol IP drift, incomplete
 * probes, or speed/delay threshold misses can NEVER rehabilitate a confirmed
 * core-quality rejection).
 */
export function isRejectedForPublish(entry: QualityNodeEntry): boolean {
  if (entry.quality.status === 'rejected') return true
  return entry.lastDecisiveStatus === 'rejected'
}

export function recordPatrolOutcome(
  entry: QualityNodeEntry,
  outcome: PatrolOutcome,
  now: number,
): QualityNodeEntry {
  const observedIp = normalizeIp(outcome.ip)
  const prevIpTs = effectiveIpTimestamp(entry)
  const prevLiveTs = effectiveLiveTimestamp(entry)
  const next: QualityNodeEntry = {
    ...entry,
    exitHistory: entry.exitHistory.map((item) => ({ ...item })),
    quality: { ...entry.quality },
    ...(entry.lastPassed ? { lastPassed: { ...entry.lastPassed } } : {}),
  }

  // Record historical IP observation even if this patrol arrived late.
  if (observedIp) {
    next.exitHistory = recordExitObservation(
      next.exitHistory,
      observedIp,
      outcome.location,
      now,
    )
  }

  // A2-2 (P1-07): Check whether this patrol observed a NEWER exit IP than the
  // entry's recorded `ipObservedAt` (e.g. IPPure read IP1 at t2, patrol read
  // IP2 at t3, and download finished at t4 without re-checking IP!).
  const qualityIp = normalizeIp(entry.quality.exitIp)
  const newerIpDriftAfterScreening = Boolean(
    outcome.state === 'ok' &&
      observedIp &&
      now > prevIpTs &&
      qualityIp &&
      observedIp !== qualityIp,
  )

  if (newerIpDriftAfterScreening && now < prevLiveTs) {
    next.currentExitIp = observedIp
    next.ipObservedAt = now
    next.lastDecisiveStatus = inferLastDecisiveStatus(entry)
    next.quality = {
      ...next.quality,
      status: 'invalidated_by_ip_change',
    }
    next.cooldownUntil = undefined
    next.liveStatus = 'recheck_needed'
    next.recheckReason = 'ip_changed'
    return next
  }

  // Stale/late patrol data must NEVER overwrite a newer screening or newer
  // patrol observation. On an exact same-millisecond tie with a full screening
  // (`quality.measuredAt === now`), the full screening remains authoritative.
  if (now < prevLiveTs || now < prevIpTs || entry.quality.measuredAt === now) {
    return next
  }

  next.lastCheckedAt = Math.max(next.lastCheckedAt ?? -Infinity, now)
  next.liveObservedAt = now

  if (outcome.state !== 'ok') {
    // Transient outage, timeout, or query failure never deletes or rejects a node.
    next.liveStatus = outcome.state === 'offline' ? 'offline' : 'recheck_needed'
    if (outcome.state !== 'offline') {
      next.recheckReason = next.recheckReason ?? 'patrol_uncertain'
    }
    next.lastLatencyMs = null
    return next
  }

  if (observedIp) {
    next.currentExitIp = observedIp
    next.ipObservedAt = now
  }
  next.lastLatencyMs =
    typeof outcome.latencyMs === 'number' && Number.isFinite(outcome.latencyMs)
      ? outcome.latencyMs
      : next.lastLatencyMs

  const ipChanged = Boolean(
    observedIp && qualityIp && observedIp !== qualityIp,
  )

  if (ipChanged) {
    // A changed exit IP immediately invalidates any prior score until full re-screening,
    // while preserving `lastDecisiveStatus` so rejected nodes cannot launder back via patrol.
    next.lastDecisiveStatus = inferLastDecisiveStatus(entry)
    next.quality = {
      ...next.quality,
      status: 'invalidated_by_ip_change',
    }
    next.cooldownUntil = undefined
    next.liveStatus = 'recheck_needed'
    next.recheckReason = 'ip_changed'
    return next
  }

  if (entry.liveStatus === 'offline') {
    // Recovering from offline marks connectivity restored, NOT full quality passed.
    next.liveStatus = 'recheck_needed'
    next.recheckReason = 'recovered_from_offline'
    next.cooldownUntil = undefined
    return next
  }

  if (
    entry.liveStatus === 'recheck_needed' ||
    entry.recheckReason !== undefined ||
    entry.quality.status === 'invalidated_by_ip_change'
  ) {
    // A2 (P1-07): Consecutive plain patrol successes can NEVER clear a pending
    // quality re-screen; only a complete `applyScreeningResult` restores trust.
    next.liveStatus = 'recheck_needed'
    next.recheckReason =
      entry.recheckReason ??
      (entry.quality.status === 'invalidated_by_ip_change'
        ? 'ip_changed'
        : 'recovered_from_offline')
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
  const observedIp = normalizeIp(measurement.exitIp)
  const ipObsTs =
    typeof measurement.ipObservedAt === 'number' &&
    Number.isFinite(measurement.ipObservedAt)
      ? Math.min(measurement.ipObservedAt, now)
      : now

  const next: QualityNodeEntry = {
    ...entry,
    exitHistory: recordExitObservation(
      entry.exitHistory,
      observedIp,
      measurement.location,
      ipObsTs,
    ),
    quality: { ...entry.quality },
    ...(entry.lastPassed ? { lastPassed: { ...entry.lastPassed } } : {}),
  }

  const prevMeasuredAt = entry.quality.measuredAt
  const prevIpTs = effectiveIpTimestamp(entry)
  const prevLiveTs = effectiveLiveTimestamp(entry)
  const score = parseFraudScore(measurement.fraudScore)
  const residential = parseResidentialFlag(measurement.residential)
  const measuredCountry =
    typeof measurement.countryCode === 'string' &&
    measurement.countryCode.trim()
      ? measurement.countryCode.trim().toUpperCase()
      : undefined

  // A2-2 (P1-07): Late screening data OR a screening whose IPPure observation
  // (`ipObsTs`) preceded a newer patrol IP-change/offline/incomplete observation
  // (`prevIpTs` / `prevLiveTs`) MUST NOT overwrite the newer state!
  const staleVsQuality =
    typeof prevMeasuredAt === 'number' &&
    (now < prevMeasuredAt ||
      ipObsTs < prevMeasuredAt ||
      (now === prevMeasuredAt &&
        verdict.verdict === 'incomplete' &&
        entry.quality.status !== 'unverified'))
  const staleVsIp = now < prevIpTs || ipObsTs < prevIpTs
  const staleVsLive = now < prevLiveTs || ipObsTs < prevLiveTs

  if (staleVsQuality || staleVsIp || staleVsLive) {
    // Still preserve dated `lastPassed` history if this older passed screening is
    // newer than any recorded `lastPassed`, without mutating current IP, liveStatus,
    // quality status, recheckReason, or cooldown!
    if (
      verdict.verdict === 'passed' &&
      ipObsTs > (entry.lastPassed?.measuredAt ?? -Infinity)
    ) {
      next.lastPassed = {
        status: 'passed',
        exitIp: observedIp,
        ...(measuredCountry ? { country: measuredCountry } : {}),
        fraudScore: score,
        residential: residential ?? null,
        speedMbps: measurement.speedMbps ?? null,
        delayMs: measurement.delayMs ?? null,
        measuredAt: ipObsTs,
      }
    }
    return { entry: next, verdict }
  }

  next.lastCheckedAt = Math.max(next.lastCheckedAt ?? -Infinity, now)
  next.liveObservedAt = now
  if (observedIp) {
    next.currentExitIp = observedIp
    next.ipObservedAt = ipObsTs
  }

  const qualityIp = normalizeIp(entry.quality.exitIp)
  const ipChanged = Boolean(observedIp && qualityIp && observedIp !== qualityIp)

  if (verdict.verdict === 'incomplete') {
    // A2-1 / A2-2: Even when quality fields are incomplete or the screening step
    // failed (e.g. speed-test timeout), a NEW verified exit IP immediately
    // invalidates the old IP's score & cooldown while preserving `lastDecisiveStatus`.
    if (ipChanged) {
      next.lastDecisiveStatus = inferLastDecisiveStatus(entry)
      next.quality = {
        ...entry.quality,
        status: 'invalidated_by_ip_change',
      }
      next.cooldownUntil = undefined
      next.liveStatus = 'recheck_needed'
      next.recheckReason = 'ip_changed'
      return { entry: next, verdict }
    }
    // Never create a new `passed` verdict or cooldown from a failed/incomplete run;
    // clear cooldown so the incomplete/failed attempt can be re-screened.
    next.cooldownUntil = undefined
    next.liveStatus = 'recheck_needed'
    next.recheckReason = entry.recheckReason ?? 'incomplete_measurement'
    return { entry: next, verdict }
  }

  if (verdict.verdict === 'rejected') {
    next.quality = {
      status: 'rejected',
      exitIp: observedIp,
      ...(measuredCountry ? { country: measuredCountry } : {}),
      fraudScore: score,
      residential: residential ?? null,
      speedMbps: measurement.speedMbps ?? null,
      delayMs: measurement.delayMs ?? null,
      measuredAt: now,
    }
    next.lastDecisiveStatus = 'rejected'
    next.cooldownUntil = undefined
    next.recheckReason = undefined
    next.liveStatus = 'online'
    return { entry: next, verdict }
  }

  if (verdict.verdict === 'below_threshold') {
    next.liveStatus = 'online'
    next.recheckReason = undefined
    next.lastLatencyMs = measurement.delayMs ?? next.lastLatencyMs
    next.quality = {
      status: 'unverified',
      exitIp: observedIp,
      ...(measuredCountry ? { country: measuredCountry } : {}),
      fraudScore: score,
      residential: residential ?? null,
      speedMbps: measurement.speedMbps ?? null,
      delayMs: measurement.delayMs ?? null,
      measuredAt: now,
    }
    next.cooldownUntil = undefined
    return { entry: next, verdict }
  }

  next.liveStatus = 'online'
  next.recheckReason = undefined
  next.lastLatencyMs = measurement.delayMs ?? next.lastLatencyMs
  const passedAssessment: QualityAssessment = {
    status: 'passed',
    exitIp: observedIp,
    ...(measuredCountry ? { country: measuredCountry } : {}),
    fraudScore: score,
    residential: residential ?? null,
    speedMbps: measurement.speedMbps ?? null,
    delayMs: measurement.delayMs ?? null,
    measuredAt: now,
  }
  next.quality = passedAssessment
  next.lastPassed = { ...passedAssessment }
  next.lastDecisiveStatus = 'passed'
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
  if (entry.quality.status !== 'passed') return false
  if (entry.liveStatus === 'recheck_needed' || entry.recheckReason) return false
  const curIp = normalizeIp(entry.currentExitIp)
  const scoredIp = normalizeIp(entry.quality.exitIp)
  if (curIp && scoredIp && curIp !== scoredIp) return false
  return typeof entry.cooldownUntil === 'number' && entry.cooldownUntil > now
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

export function comparePublishCandidates(
  a: QualityNodeEntry,
  b: QualityNodeEntry,
): number {
  const onlineRank = (item: QualityNodeEntry) =>
    item.liveStatus === 'online' ? 0 : item.liveStatus === 'offline' ? 2 : 1
  return (
    onlineRank(a) - onlineRank(b) ||
    (a.quality.fraudScore ?? 101) - (b.quality.fraudScore ?? 101) ||
    (b.quality.speedMbps ?? -1) - (a.quality.speedMbps ?? -1) ||
    (a.quality.delayMs ?? Number.MAX_SAFE_INTEGER) -
      (b.quality.delayMs ?? Number.MAX_SAFE_INTEGER) ||
    a.identity.trim().toUpperCase().localeCompare(b.identity.trim().toUpperCase())
  )
}

function toUpperIdSet(
  ids?: ReadonlySet<string> | readonly string[],
): Set<string> | undefined {
  if (!ids) return undefined
  const out = new Set<string>()
  for (const id of ids) {
    if (typeof id === 'string' && id.trim()) out.add(id.trim().toUpperCase())
  }
  return out
}

function deduplicateByIdentity(entries: QualityNodeEntry[]): QualityNodeEntry[] {
  const byId = new Map<string, QualityNodeEntry>()
  for (const entry of entries) {
    const id = entry.identity.trim().toUpperCase()
    if (!id) continue
    const prev = byId.get(id)
    if (!prev) {
      byId.set(id, entry)
      continue
    }
    const prevTs = latestAuthoritativeTimestamp(prev)
    const curTs = latestAuthoritativeTimestamp(entry)
    const newer = curTs >= prevTs ? entry : prev
    const older = curTs >= prevTs ? prev : entry
    byId.set(id, {
      ...newer,
      favorite: prev.favorite || entry.favorite,
      inLatestRound: Boolean(prev.inLatestRound || entry.inLatestRound),
      lastPassed: newer.lastPassed ?? older.lastPassed,
    })
  }
  return [...byId.values()]
}

/**
 * Shared side-effect-free publish planner used by BOTH frontend preview and
 * background Node engine (A3 / P1-08):
 * - Deduplicates by stable identity and ranks with `comparePublishCandidates`.
 * - Option 1 (user-approved): Confirmed-bad (`quality.status === 'rejected'`)
 *   entries — including non-active favorites — are excluded from the eligible
 *   publish set while preserving the user's favorite file & history.
 * - Independent favorite quota:
 *   - `favorites`: ALL eligible favorites (including offline favorites; NEVER truncated by `publishLimit`).
 *   - `tested`: ONLY current-round passed entries up to `publishLimit` (historical entries never backfill).
 *   - `combined`: ALL eligible favorites FIRST + up to `publishLimit` non-duplicate current-round passes.
 * - Active exits outside `selected` (e.g. an active confirmed-bad favorite) are
 *   returned in `activeProtectedExtras` so traffic is never silently disrupted.
 */
export function selectPublishPlan(input: PublishSelectionInput): PublishPlan {
  const limit = Math.max(
    1,
    Math.min(100, Math.floor(input.conditions.publishLimit || 12)),
  )
  const deduped = deduplicateByIdentity(input.entries)
  const activeSet = toUpperIdSet(input.activeProtectedIds) ?? new Set<string>()
  const sourceSet = toUpperIdSet(input.availableSourceIds)

  const explicitRoundIds = toUpperIdSet(input.currentRoundPassedIds)
  const roundPassedIds =
    explicitRoundIds ??
    new Set(
      deduped
        .filter((e) => e.inLatestRound === true)
        .map((e) => e.identity.trim().toUpperCase()),
    )

  const excludedRejectedFavorites = deduped
    .filter((entry) => entry.favorite && isRejectedForPublish(entry))
    .sort(comparePublishCandidates)

  const eligibleFavorites = deduped
    .filter((entry) => entry.favorite && !isRejectedForPublish(entry))
    .sort(comparePublishCandidates)

  const currentRoundPassed = deduped
    .filter(
      (entry) =>
        entry.quality.status === 'passed' &&
        roundPassedIds.has(entry.identity.trim().toUpperCase()),
    )
    .sort(comparePublishCandidates)

  const hasSource = (entry: QualityNodeEntry) =>
    !sourceSet || sourceSet.has(entry.identity.trim().toUpperCase())

  const eligible: QualityNodeEntry[] = []
  const favorites: QualityNodeEntry[] = []
  const testedAdded: QualityNodeEntry[] = []
  const missingSource: QualityNodeEntry[] = []

  if (
    input.conditions.publishMode === 'favorites' ||
    input.conditions.publishMode === 'combined'
  ) {
    for (const entry of eligibleFavorites) {
      eligible.push(entry)
      if (hasSource(entry)) favorites.push(entry)
      else missingSource.push(entry)
    }
  }

  if (
    input.conditions.publishMode === 'tested' ||
    input.conditions.publishMode === 'combined'
  ) {
    const includedFavIds = new Set(
      eligibleFavorites.map((entry) => entry.identity.trim().toUpperCase()),
    )
    for (const entry of currentRoundPassed) {
      if (testedAdded.length >= limit) break
      const id = entry.identity.trim().toUpperCase()
      if (
        input.conditions.publishMode === 'combined' &&
        includedFavIds.has(id)
      ) {
        continue
      }
      eligible.push(entry)
      if (hasSource(entry)) testedAdded.push(entry)
      else missingSource.push(entry)
    }
  }

  const selected = [...favorites, ...testedAdded]

  const selectedIdSet = new Set(
    selected.map((entry) => entry.identity.trim().toUpperCase()),
  )
  const activeProtectedExtras = deduped
    .filter(
      (entry) =>
        activeSet.has(entry.identity.trim().toUpperCase()) &&
        !selectedIdSet.has(entry.identity.trim().toUpperCase()),
    )
    .sort(comparePublishCandidates)

  return {
    eligible,
    selected,
    favorites,
    testedAdded,
    activeProtectedExtras,
    missingSource,
    excludedRejectedFavorites,
    counts: {
      favorites: favorites.length,
      testedAdded: testedAdded.length,
      totalEligible: eligible.length,
      totalSelected: selected.length,
      activeProtectedExtras: activeProtectedExtras.length,
      missingSource: missingSource.length,
      excludedRejectedFavorites: excludedRejectedFavorites.length,
    },
  }
}

export function selectPublishableEntries(
  entries: QualityNodeEntry[],
  conditions: ScreeningConditions,
  options?: Omit<PublishSelectionInput, 'entries' | 'conditions'>,
): QualityNodeEntry[] {
  return selectPublishPlan({
    entries,
    conditions,
    ...options,
  }).selected
}

export interface AutoFailoverCandidate {
  entry: QualityNodeEntry
  tier: 'primary' | 'backup'
}

export interface AutoFailoverExclusion {
  identity: string
  reason: string
}

export interface AutoFailoverSelection {
  primaries: QualityNodeEntry[]
  backups: QualityNodeEntry[]
  ordered: AutoFailoverCandidate[]
  excluded: AutoFailoverExclusion[]
}

export interface AutoFailoverSelectionInput {
  entries: QualityNodeEntry[]
  conditions: ScreeningConditions
  /**
   * Explicit set of user-designated primary identities (uppercase).
   * Combined with `entry.primary === true`; unfavorited entries are NEVER promoted.
   */
  primaryIds?: ReadonlySet<string> | readonly string[]
  /**
   * Authoritative per-identity source qualification status (R27-02).
   * Only entries explicitly marked `'eligible'` may take over automatically;
   * missing/revoked/expired/fingerprint-mismatched entries are excluded.
   */
  sourceEligibilityById: ReadonlyMap<string, SourceQualificationStatus> | Record<string, SourceQualificationStatus>
  /**
   * Optional per-identity minimum `quality.measuredAt` timestamp required after
   * a source revocation / invalid / expiry gap (R27-02a). Quality assessments
   * predating `minQualityMeasuredAt` cannot authorize automatic failover.
   */
  minQualityMeasuredAtById?: ReadonlyMap<string, number> | Record<string, number>
  /** Maximum age in ms for quality evidence to be considered fresh (default 7 days). */
  maxQualityAgeMs?: number
  now?: number
}

const DEFAULT_AUTO_FAILOVER_QUALITY_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000

/**
 * R27-02 automatic failover candidate classifier (shared domain truth):
 * - Tier 1 (`primary`): user-designated primary favorites that are online,
 *   hold fresh core-quality `passed` verdicts matching current `conditions`,
 *   AND pass current `sourceEligibilityById === 'eligible'`.
 * - Tier 2 (`backup`): other online favorites meeting the exact same quality
 *   and source eligibility gates.
 * - Unfavorited candidates, offline lines, patrol-only-ok lines without passed
 *   quality, recheck_needed / IP-changed / rejected / expired lines, and
 *   missing/revoked/tampered source entries are strictly excluded (never auto-takeover).
 */
export function selectAutoFailoverCandidates(
  input: AutoFailoverSelectionInput,
): AutoFailoverSelection {
  const deduped = deduplicateByIdentity(input.entries)
  const primarySet = toUpperIdSet(input.primaryIds) ?? new Set<string>()
  const now =
    typeof input.now === 'number' && Number.isFinite(input.now)
      ? input.now
      : Date.now()
  const maxQualityAgeMs =
    typeof input.maxQualityAgeMs === 'number' &&
    Number.isFinite(input.maxQualityAgeMs) &&
    input.maxQualityAgeMs > 0
      ? input.maxQualityAgeMs
      : DEFAULT_AUTO_FAILOVER_QUALITY_MAX_AGE_MS

  const lookupSourceStatus = (id: string): SourceQualificationStatus => {
    if (input.sourceEligibilityById instanceof Map) {
      return input.sourceEligibilityById.get(id) ?? 'missing_meta'
    }
    return (
      (input.sourceEligibilityById as Record<string, SourceQualificationStatus>)[
        id
      ] ?? 'missing_meta'
    )
  }

  const lookupMinQualityMeasuredAt = (id: string): number => {
    const m = input.minQualityMeasuredAtById
    if (!m) return 0
    const raw =
      m instanceof Map
        ? m.get(id)
        : (m as Record<string, number>)[id]
    return typeof raw === 'number' && Number.isFinite(raw) && raw > 0 ? raw : 0
  }

  const primaries: QualityNodeEntry[] = []
  const backups: QualityNodeEntry[] = []
  const excluded: AutoFailoverExclusion[] = []

  for (const entry of deduped) {
    const id = entry.identity.trim().toUpperCase()
    if (!entry.favorite) {
      excluded.push({ identity: id, reason: 'not_favorite' })
      continue
    }
    const sourceStatus = lookupSourceStatus(id)
    if (sourceStatus !== 'eligible') {
      excluded.push({ identity: id, reason: `source_${sourceStatus}` })
      continue
    }
    if (entry.liveStatus !== 'online') {
      excluded.push({ identity: id, reason: `live_${entry.liveStatus}` })
      continue
    }
    if (entry.recheckReason) {
      excluded.push({ identity: id, reason: `recheck_${entry.recheckReason}` })
      continue
    }
    if (isRejectedForPublish(entry) || entry.quality.status !== 'passed') {
      excluded.push({ identity: id, reason: `quality_${entry.quality.status}` })
      continue
    }
    const currentIp = normalizeIp(entry.currentExitIp)
    const qualityIp = normalizeIp(entry.quality.exitIp)
    if (!qualityIp || (currentIp && currentIp !== qualityIp)) {
      excluded.push({ identity: id, reason: 'exit_ip_unverified_or_changed' })
      continue
    }
    const measuredAt = entry.quality.measuredAt
    if (
      typeof measuredAt !== 'number' ||
      !Number.isFinite(measuredAt) ||
      now - measuredAt > maxQualityAgeMs
    ) {
      excluded.push({ identity: id, reason: 'quality_expired' })
      continue
    }
    const minMeasuredAt = lookupMinQualityMeasuredAt(id)
    if (minMeasuredAt > 0 && measuredAt < minMeasuredAt) {
      excluded.push({
        identity: id,
        reason: 'quality_predates_source_requalification',
      })
      continue
    }
    const verdict = evaluateCoreQuality(
      {
        exitIp: entry.quality.exitIp,
        countryCode: entry.quality.country,
        fraudScore: entry.quality.fraudScore,
        residential: entry.quality.residential,
        speedMbps: entry.quality.speedMbps,
        delayMs: entry.quality.delayMs,
      },
      input.conditions,
    )
    if (verdict.verdict !== 'passed') {
      excluded.push({
        identity: id,
        reason: `conditions_${verdict.reasons.join('+') || verdict.verdict}`,
      })
      continue
    }

    const isPrimary = Boolean(entry.primary) || primarySet.has(id)
    if (isPrimary) primaries.push({ ...entry, primary: true })
    else backups.push({ ...entry, primary: false })
  }

  primaries.sort(comparePublishCandidates)
  backups.sort(comparePublishCandidates)
  const ordered: AutoFailoverCandidate[] = [
    ...primaries.map((entry) => ({ entry, tier: 'primary' as const })),
    ...backups.map((entry) => ({ entry, tier: 'backup' as const })),
  ]
  return { primaries, backups, ordered, excluded }
}

function mapArchivePatrolState(state: Check['state']): PatrolOutcome['state'] {
  if (state === 'ok' || state === 'recovered') return 'ok'
  if (state === 'failed') return 'offline'
  if (state === 'noIp') return 'no_ip'
  return 'error'
}

export function endpointFromProfileIdentity(
  identity: string | undefined,
): string | undefined {
  if (typeof identity !== 'string') return undefined
  const trimmed = identity.trim()
  if (!trimmed) return undefined
  const ovpn = /^OVPN (TCP|UDP) ([^:\s]+):(\d+) [a-f0-9]{8}$/i.exec(trimmed)
  if (ovpn) {
    const proto = ovpn[1].toLowerCase()
    const rawHost = ovpn[2].trim().replace(/^\[|\]$/g, '').replace(/\.$/, '')
    const host = (normalizeIp(rawHost) ?? rawHost).toLowerCase()
    const port = Number(ovpn[3])
    if (host && Number.isInteger(port) && port >= 1 && port <= 65535) {
      return `openvpn|${proto}||${host}:${port}`
    }
  }
  const https = /^HTTPS ([^:\s]+):(\d+) [a-f0-9]{8}$/i.exec(trimmed)
  if (https) {
    const rawHost = https[1].trim().replace(/^\[|\]$/g, '').replace(/\.$/, '')
    const host = (normalizeIp(rawHost) ?? rawHost).toLowerCase()
    const port = Number(https[2])
    if (host && Number.isInteger(port) && port >= 1 && port <= 65535) {
      return `http||tls|${host}:${port}`
    }
  }
  return undefined
}

function normalizeEndpointTag(endpoint: string | undefined): string {
  return typeof endpoint === 'string' ? endpoint.trim().toLowerCase() : ''
}

/**
 * Single shared patrol-check matcher (C1 · P1-09) used by both preflight
 * (`entriesFromArchive`) and Home chain selection (`buildHomeChainChoices`):
 * - When `target.endpoint` is known and checks carry endpoints, matches ONLY
 *   the exact same endpoint (order-independent; never borrows another endpoint's
 *   status or IP).
 * - Falls back to legacy endpoint-less checks when no check carries an endpoint.
 * - When `target.endpoint` is unknown and multiple distinct endpoints exist
 *   under the same display-name key, fails closed (returns `[]`) to prevent
 *   cross-endpoint misattribution.
 */
export function matchPatrolChecksForTarget(
  checks: readonly Check[],
  target: { key?: string; endpoint?: string },
): Check[] {
  const targetEp = normalizeEndpointTag(target.endpoint)
  const targetKey = typeof target.key === 'string' ? target.key : ''

  const sameKey = targetKey
    ? checks.filter((c) => c.key === targetKey)
    : []

  if (sameKey.length > 0) {
    const withEp = sameKey.filter((c) => Boolean(normalizeEndpointTag(c.endpoint)))
    if (withEp.length > 0) {
      if (targetEp) {
        return withEp.filter((c) => normalizeEndpointTag(c.endpoint) === targetEp)
      }
      const distinctEps = new Set(withEp.map((c) => normalizeEndpointTag(c.endpoint)))
      return distinctEps.size === 1 ? sameKey : []
    }
    return sameKey
  }

  if (targetEp) {
    return checks.filter((c) => normalizeEndpointTag(c.endpoint) === targetEp)
  }
  return []
}

export function findLatestPatrolCheckForTarget(
  checks: readonly Check[],
  target: { key?: string; endpoint?: string },
): Check | undefined {
  const matched = matchPatrolChecksForTarget(checks, target)
  let best: Check | undefined
  for (const row of matched) {
    if (!best || row.at > best.at) {
      best = row
    }
  }
  return best
}

export function entriesFromArchive(
  archive: Archive,
  conditions: ScreeningConditions,
  now = Date.now(),
): QualityNodeEntry[] {
  const nonPendingChecks = archive.checks.filter((c) => c.state !== 'pending')

  return archive.lines.map((line) => {
    const protocol: ExitProtocol = line.protocol.toUpperCase().includes('HTTPS')
      ? 'https'
      : 'openvpn'
    const identity = line.profileId ? line.profileId.trim().toUpperCase() : line.key
    let entry = createQualityEntry({
      identity,
      protocol,
      displayName: line.label,
      source: protocol === 'https' ? 'urnetwork' : 'archive',
      favorite: line.favorite,
    })
    entry.inLatestRound =
      line.inLatestTaskRound !== undefined
        ? Boolean(line.inLatestTaskRound)
        : Boolean(line.inLatestRound)

    const location = line.location !== '—' ? line.location : undefined
    const targetEndpoint = endpointFromProfileIdentity(line.profileId)
    const checks = matchPatrolChecksForTarget(nonPendingChecks, {
      key: line.key,
      endpoint: targetEndpoint,
    }).sort((a, b) => a.at - b.at)

    // Build chronological event stream merging bounded screening events and patrol
    // checks so interleaved IP drift, core rejections, slow-threshold Filtered
    // rows, and timeouts replay in exact real-time order (A1-1 + A2-2).
    type TimelineItem =
      | { kind: 'screen'; at: number; order: number; ev: NonNullable<typeof line.qualityEvents>[number] }
      | { kind: 'patrol'; at: number; order: number; check: Check }

    const timeline: TimelineItem[] = []
    if (Array.isArray(line.qualityEvents) && line.qualityEvents.length > 0) {
      line.qualityEvents.forEach((ev, idx) => {
        const parsed = ev.measured ? Date.parse(ev.measured) : Number.NaN
        timeline.push({
          kind: 'screen',
          at: Number.isFinite(parsed) ? parsed : now,
          order: idx,
          ev,
        })
      })
    } else {
      const measuredAt = line.measured ? Date.parse(line.measured) : Number.NaN
      if (line.ip || line.risk !== null) {
        timeline.push({
          kind: 'screen',
          at: Number.isFinite(measuredAt) ? measuredAt : now,
          order: 0,
          ev: {
            status: 'Passed',
            ip: line.ip || '',
            ...(line.country ? { country: line.country } : {}),
            risk: line.risk,
            residential: line.residential ?? null,
            speed: line.speed,
            delay: line.delay,
            measured: line.measured,
          },
        })
      }
      if (line.latestDecisiveEvidence) {
        const decAt = line.latestDecisiveEvidence.measured
          ? Date.parse(line.latestDecisiveEvidence.measured)
          : Number.NaN
        if (!Number.isFinite(measuredAt) || !Number.isFinite(decAt) || decAt >= measuredAt) {
          timeline.push({
            kind: 'screen',
            at: Number.isFinite(decAt) ? decAt : now,
            order: 1,
            ev: line.latestDecisiveEvidence,
          })
        }
      }
      if (line.latestEvidence) {
        const evAt = line.latestEvidence.measured
          ? Date.parse(line.latestEvidence.measured)
          : Number.NaN
        const isDistinctLater =
          !Number.isFinite(measuredAt) ||
          !Number.isFinite(evAt) ||
          evAt > measuredAt ||
          (evAt === measuredAt && line.latestEvidence.status !== 'Passed')
        if (isDistinctLater) {
          timeline.push({
            kind: 'screen',
            at: Number.isFinite(evAt) ? evAt : now,
            order: 2,
            ev: line.latestEvidence,
          })
        }
      }
    }

    checks.forEach((check, idx) => {
      timeline.push({
        kind: 'patrol',
        at: check.at,
        order: idx,
        check,
      })
    })

    timeline.sort((a, b) => {
      if (a.at !== b.at) return a.at - b.at
      // Exact same-millisecond tie: patrol first so decisive screening remains authoritative.
      if (a.kind !== b.kind) return a.kind === 'patrol' ? -1 : 1
      return a.order - b.order
    })

    for (const item of timeline) {
      if (item.kind === 'screen') {
        const ev = item.ev
        const ipObs = ev.ipObservedAt ? Date.parse(ev.ipObservedAt) : Number.NaN
        entry = applyScreeningResult(
          entry,
          {
            exitIp: ev.ip || null,
            countryCode: ev.country ?? null,
            location,
            fraudScore: ev.risk,
            residential: ev.residential,
            speedMbps: ev.speed,
            delayMs: ev.delay,
            stepFailed: ev.status === 'Failed',
            ...(Number.isFinite(ipObs) ? { ipObservedAt: ipObs } : {}),
          },
          conditions,
          item.at,
        ).entry
      } else {
        entry = recordPatrolOutcome(
          entry,
          {
            state: mapArchivePatrolState(item.check.state),
            ip: item.check.ip,
            latencyMs: item.check.ms ?? null,
          },
          item.at,
        )
      }
    }

    return entry
  })
}
