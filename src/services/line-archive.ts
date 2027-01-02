import { lineLocation } from '@/utils/line-location'

import { isValidIp, type SourceMetaRecord } from './quality-library'

type TextFiles = Map<string, () => Promise<string>>
type ReadArchive = () => Promise<TextFiles>

export interface QualityEvidence {
  status: string
  ip: string
  /** Authoritative real exit country code (e.g. `'JP'`); never inferred from display location. */
  country?: string
  risk: number | null
  residential: boolean | null
  speed: number | null
  delay: number | null
  measured: string
  ipObservedAt?: string
  detail?: string
}

export interface LastScreenSummary {
  version?: number
  taskId?: string | null
  reportRound?: string | null
  lastAt: number
  lastSuccessAt?: number | null
  status?: string
  total?: number
  passed: number
  pruned?: number
  published?: number
  publishSkipped?: string | null
  passedIds?: string[]
  passedKeys?: string[]
  downloadFailed?: boolean
  downloadError?: string
  error?: string
  lastPassedHistoryState?: 'known' | 'none' | 'legacy_unknown'
  lastPassedRound?: string | null
  lastPassedAt?: number | null
  lastPassedCount?: number
  lastPassedIds?: string[]
  lastPassedKeys?: string[]
}

export type TaskRoundSource =
  | 'settled'
  | 'settled_partial_report'
  | 'settled_without_report'
  | 'report_estimate'
  | 'unreadable'
  | 'none'

interface ArchiveReportMetaEntry {
  round: string
  readable: boolean
  reason?: string
  mtimeMs?: number
}

interface ArchiveMetaSnapshot {
  newestReportRound?: string | null
  reports: ArchiveReportMetaEntry[]
}

export interface LineRecord {
  key: string
  profileId?: string
  label: string
  location: string
  /** Authoritative real exit country code (e.g. `'JP'`), distinct from display `location`. */
  country?: string
  ip: string
  protocol: string
  risk: number | null
  residential?: boolean | null
  speed: number | null
  delay: number | null
  measured: string
  favorite: boolean
  /** User-designated manual primary flag (R27-02), only true when `favorite === true`. */
  primary?: boolean
  /** Non-sensitive source metadata observed from feed (R27-02). */
  sourceMeta?: SourceMetaRecord
  inLatestRound?: boolean
  inLatestTaskRound?: boolean
  latestEvidence?: QualityEvidence
  latestDecisiveEvidence?: QualityEvidence
  qualityEvents?: QualityEvidence[]
}
export interface Check {
  key: string
  endpoint?: string
  state: 'ok' | 'recovered' | 'failed' | 'pending' | 'noIp' | 'unknown'
  at: number
  ip?: string
  ms?: number
}

export interface Archive {
  lines: LineRecord[]
  checks: Check[]
  unreadable: number
  unmatched: number
  checking: boolean
  progress?: { done: number; total: number; active: string[] }
  checkedAt?: number
  latestRound?: string
  /** Most recent report round with > 0 passed records (same as `latestRound`). */
  latestPassedRound?: string
  /** Which round's passed set is currently displayed in the history view. */
  displayRound?: string
  /** True when the latest screening task produced 0 passes / failed / cancelled and UI falls back to displaying an older passed round. */
  showingHistoricalFallback?: boolean
  latestTaskRound?: string
  latestTaskRoundUnreadable?: boolean
  taskRoundSource?: TaskRoundSource
  /** Settled current-round passed identities recorded by `last-screen.json` (when available). */
  settledPassedIds?: string[]
  /** Count of settled current-round passed identities whose current-round metrics are missing because the report CSV is unreadable/missing. */
  missingCurrentRoundEvidenceCount?: number
  lastScreen?: LastScreenSummary
  archivedReports?: number
}

const report =
  /^reports\/\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d_[a-f0-9]{6}\/results\.csv$/
const favorite = /^favorites\/([a-f0-9]{64})\.json$/
const allowed = new Set([
  'stable-labels.json',
  'patrol-status.json',
  'patrol-history.json',
  'last-screen.json',
  'primary-lines.json',
  'source-meta.json',
  'archive-meta.json',
])

// The filename of a favorite is the SHA-256 of its stable label. Never load its contents.
function collect(files: TextFiles, path: string, read: () => Promise<File>) {
  if (favorite.test(path)) files.set(path, async () => '')
  else if (allowed.has(path) || report.test(path)) {
    files.set(path, async () => {
      const file = await read()
      if (file.size > 12 * 1024 * 1024)
        throw new Error('Archive file too large')
      return (await file.text()).replace(/^\uFEFF/, '')
    })
  }
}

export function selectedFiles(input: FileList): ReadArchive {
  const files: TextFiles = new Map()
  for (const file of input) {
    const path = file.webkitRelativePath.split('/').slice(1).join('/')
    collect(files, path, async () => file)
  }
  return async () => files
}

type PickerWindow = Window & {
  showDirectoryPicker?: (options: {
    mode: 'read'
  }) => Promise<FileSystemDirectoryHandle>
  __VFC_ARCHIVE_MOUNT__?: MountedArchive
}

export interface MountedArchive {
  read: ReadArchive
  stamp: () => Promise<string>
}

export function getMountedArchive(): MountedArchive | undefined {
  if (typeof window === 'undefined') return undefined
  const mount = (window as PickerWindow).__VFC_ARCHIVE_MOUNT__
  return mount &&
    typeof mount.read === 'function' &&
    typeof mount.stamp === 'function'
    ? mount
    : undefined
}

export function mountForDirectory(
  folder: FileSystemDirectoryHandle,
): MountedArchive {
  return {
    read: sourceForDirectory(folder),
    stamp: () => patrolStamp(folder),
  }
}

export function selectDirectory() {
  const picker = window as PickerWindow
  return picker.showDirectoryPicker?.({ mode: 'read' })
}

export function sourceForDirectory(
  root: FileSystemDirectoryHandle,
): ReadArchive {
  return async () => {
    const files: TextFiles = new Map()
    async function visit(folder: FileSystemDirectoryHandle, prefix: string) {
      for await (const [name, entry] of folder.entries()) {
        const path = prefix + name
        if (entry.kind === 'file') {
          collect(files, path, () => (entry as FileSystemFileHandle).getFile())
        } else if (
          path === 'favorites' ||
          path === 'reports' ||
          report.test(path + '/results.csv')
        ) {
          await visit(entry as FileSystemDirectoryHandle, path + '/')
        }
      }
    }
    await visit(root, '')
    return files
  }
}

export async function patrolStamp(folder: FileSystemDirectoryHandle) {
  const stamps = await Promise.all(
    [
      'patrol-status.json',
      'patrol-history.json',
      'stable-labels.json',
      'last-screen.json',
      'primary-lines.json',
      'source-meta.json',
    ].map(
      async (name) => {
        try {
          const handle = await folder.getFileHandle(name)
          const file = await handle.getFile()
          return [file.lastModified, file.size]
        } catch (error) {
          if (error instanceof DOMException && error.name === 'NotFoundError')
            return null
          throw error
        }
      },
    ),
  )
  let latestReport: [string, number, number] | [string, null] | null = null
  try {
    const reports = await folder.getDirectoryHandle('reports')
    let newest = ''
    let newestDir: FileSystemDirectoryHandle | undefined
    for await (const [name, entry] of reports.entries()) {
      if (
        entry.kind === 'directory' &&
        report.test(`reports/${name}/results.csv`) &&
        name > newest
      ) {
        newest = name
        newestDir = entry as FileSystemDirectoryHandle
      }
    }
    if (newestDir) {
      try {
        const csv = await (
          await newestDir.getFileHandle('results.csv')
        ).getFile()
        latestReport = [newest, csv.lastModified, csv.size]
      } catch (error) {
        if (error instanceof DOMException && error.name === 'NotFoundError')
          latestReport = [newest, null]
        else throw error
      }
    }
  } catch (error) {
    if (!(error instanceof DOMException && error.name === 'NotFoundError'))
      throw error
  }
  return JSON.stringify([...stamps, latestReport])
}

export function findDiscoveredLine(
  previous: Archive | undefined,
  next: Archive,
): LineRecord | undefined {
  if (!previous) return undefined
  if (next.showingHistoricalFallback) return undefined
  const prior = new Map(previous.lines.map((line) => [line.key, line.measured]))
  let best: LineRecord | undefined
  for (const line of next.lines) {
    if (!line.measured) continue
    const before = prior.get(line.key)
    const isNew = before === undefined || line.measured > before
    if (!isNew) continue
    if (
      !best ||
      line.measured > best.measured ||
      (line.measured === best.measured &&
        ((line.speed ?? -1) > (best.speed ?? -1) ||
          ((line.speed ?? -1) === (best.speed ?? -1) &&
            (line.risk ?? 101) < (best.risk ?? 101))))
    )
      best = line
  }
  return best
}

async function labelKey(label: string) {
  const hash = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(label),
  )
  return Array.from(new Uint8Array(hash), (b) =>
    b.toString(16).padStart(2, '0'),
  ).join('')
}

// The service quotes every CSV field, including failure details that span lines.
function* csvRows(csv: string) {
  let row: string[] = []
  let offset = 0
  const field = /"((?:""|[^"])*)"(,|\r?\n|$)/y
  while (offset < csv.length) {
    field.lastIndex = offset
    const match = field.exec(csv)
    if (!match) throw new Error('Invalid report')
    row.push(match[1].replaceAll('""', '"'))
    offset = field.lastIndex
    if (match[2] !== ',') {
      yield row
      row = []
    }
  }
  if (row.length) throw new Error('Truncated row')
}

const metric = (value?: string) =>
  value?.trim() && Number.isFinite(Number(value)) ? Number(value) : null

export function parseResidentialTriState(value?: string): boolean | null {
  if (typeof value !== 'string') return null
  const normalized = value.trim().toLowerCase()
  if (normalized === 'true') return true
  if (normalized === 'false') return false
  return null
}

function parseCheckedAtMs(value?: string): number {
  if (!value) return Number.NaN
  const parsed = Date.parse(value)
  return Number.isFinite(parsed) ? parsed : Number.NaN
}

function isCompleteQualityRow(row: Record<string, string>): boolean {
  const hasIp = isValidIp(row.ExitIP)
  const score = metric(row.FraudScore)
  const hasValidScore = score !== null && score >= 0 && score <= 100
  const res = parseResidentialTriState(row.Residential)
  return hasIp && hasValidScore && res !== null
}

function isDecisiveReportRow(row: Record<string, string>): boolean {
  if (row.Status === 'Failed') return false
  return isCompleteQualityRow(row)
}

function isNewerReportRow(
  candidate: Record<string, string>,
  existing: Record<string, string> | undefined,
): boolean {
  if (!existing) return true
  const candTs = parseCheckedAtMs(candidate.CheckedAt)
  const prevTs = parseCheckedAtMs(existing.CheckedAt)
  if (Number.isFinite(candTs) && Number.isFinite(prevTs)) {
    if (candTs !== prevTs) return candTs > prevTs
    return isDecisiveReportRow(candidate) && !isDecisiveReportRow(existing)
  }
  if (Number.isFinite(candTs) && !Number.isFinite(prevTs)) return true
  return false
}

function toQualityEvidence(row: Record<string, string>): QualityEvidence {
  const country = row.Country?.trim().toUpperCase() || ''
  return {
    status: row.Status || '',
    ip: row.ExitIP?.trim() || '',
    ...(country ? { country } : {}),
    risk: metric(row.FraudScore),
    residential: parseResidentialTriState(row.Residential),
    speed: metric(row.Mbps),
    delay: metric(row.DelayMs),
    measured: row.CheckedAt || '',
    ...(row.IpObservedAt?.trim() ? { ipObservedAt: row.IpObservedAt.trim() } : {}),
    ...(row.Detail ? { detail: row.Detail } : {}),
  }
}

function parseReportRoundTimestampMs(roundName?: string): number {
  if (!roundName) return Number.NaN
  const m = /^(\d{4})-(\d\d)-(\d\d)_(\d\d)-(\d\d)-(\d\d)_[a-f0-9]{6}$/.exec(
    roundName,
  )
  if (!m) return Number.NaN
  return new Date(
    Number(m[1]),
    Number(m[2]) - 1,
    Number(m[3]),
    Number(m[4]),
    Number(m[5]),
    Number(m[6]),
  ).getTime()
}

function parseLastScreenSummary(text: string): LastScreenSummary | undefined {
  const raw = JSON.parse(text)
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined
  if (!Number.isFinite(raw.lastAt)) return undefined
  const passedIds = Array.isArray(raw.passedIds)
    ? raw.passedIds
        .filter((v: unknown): v is string => typeof v === 'string' && v.trim().length > 0)
        .map((v: string) => v.trim().toUpperCase())
    : undefined
  const passedKeys = Array.isArray(raw.passedKeys)
    ? raw.passedKeys.filter((v: unknown): v is string => typeof v === 'string')
    : undefined
  const lastPassedIds = Array.isArray(raw.lastPassedIds)
    ? raw.lastPassedIds
        .filter((v: unknown): v is string => typeof v === 'string' && v.trim().length > 0)
        .map((v: string) => v.trim().toUpperCase())
    : undefined
  const lastPassedKeys = Array.isArray(raw.lastPassedKeys)
    ? raw.lastPassedKeys.filter((v: unknown): v is string => typeof v === 'string')
    : undefined
  const lastPassedHistoryState =
    raw.lastPassedHistoryState === 'known' ||
    raw.lastPassedHistoryState === 'none' ||
    raw.lastPassedHistoryState === 'legacy_unknown'
      ? raw.lastPassedHistoryState
      : undefined
  const hasLastPassedRoundField = Object.prototype.hasOwnProperty.call(
    raw,
    'lastPassedRound',
  )
  return {
    ...(Number.isFinite(raw.version) ? { version: Number(raw.version) } : {}),
    taskId: typeof raw.taskId === 'string' ? raw.taskId : null,
    reportRound: typeof raw.reportRound === 'string' ? raw.reportRound : null,
    lastAt: Number(raw.lastAt),
    ...(Number.isFinite(raw.lastSuccessAt)
      ? { lastSuccessAt: Number(raw.lastSuccessAt) }
      : {}),
    status: typeof raw.status === 'string' ? raw.status : undefined,
    total: Number.isFinite(raw.total) ? Number(raw.total) : undefined,
    passed: Number.isFinite(raw.passed) ? Number(raw.passed) : 0,
    pruned: Number.isFinite(raw.pruned) ? Number(raw.pruned) : undefined,
    published: Number.isFinite(raw.published) ? Number(raw.published) : undefined,
    publishSkipped:
      typeof raw.publishSkipped === 'string' ? raw.publishSkipped : null,
    passedIds,
    passedKeys,
    ...(typeof raw.downloadFailed === 'boolean'
      ? { downloadFailed: raw.downloadFailed }
      : {}),
    ...(typeof raw.downloadError === 'string' && raw.downloadError
      ? { downloadError: raw.downloadError }
      : {}),
    ...(typeof raw.error === 'string' && raw.error ? { error: raw.error } : {}),
    ...(lastPassedHistoryState ? { lastPassedHistoryState } : {}),
    ...(hasLastPassedRoundField
      ? {
          lastPassedRound:
            typeof raw.lastPassedRound === 'string' && raw.lastPassedRound
              ? raw.lastPassedRound
              : null,
        }
      : {}),
    ...(Number.isFinite(raw.lastPassedAt)
      ? { lastPassedAt: Number(raw.lastPassedAt) }
      : {}),
    ...(Number.isFinite(raw.lastPassedCount)
      ? { lastPassedCount: Number(raw.lastPassedCount) }
      : {}),
    ...(lastPassedIds ? { lastPassedIds } : {}),
    ...(lastPassedKeys ? { lastPassedKeys } : {}),
  }
}

function parseArchiveMeta(text: string): ArchiveMetaSnapshot | undefined {
  const raw = JSON.parse(text)
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined
  const reports: ArchiveReportMetaEntry[] = []
  if (Array.isArray(raw.reports)) {
    for (const item of raw.reports) {
      if (!item || typeof item !== 'object' || typeof item.round !== 'string') {
        continue
      }
      reports.push({
        round: item.round,
        readable: Boolean(item.readable),
        ...(typeof item.reason === 'string' ? { reason: item.reason } : {}),
        ...(Number.isFinite(item.mtimeMs)
          ? { mtimeMs: Number(item.mtimeMs) }
          : {}),
      })
    }
  }
  return {
    newestReportRound:
      typeof raw.newestReportRound === 'string' ? raw.newestReportRound : null,
    reports,
  }
}

function parseReport(csv: string) {
  const rows = csvRows(csv)
  const fields: string[] = rows.next().value ?? []
  if (
    !['Status', 'Profile', 'ExitIP', 'CheckedAt'].every((field) =>
      fields.includes(field),
    )
  )
    throw new Error('Missing fields')
  const passed = new Map<string, Record<string, string>>()
  const completePassedIds = new Set<string>()
  const decisive = new Map<string, Record<string, string>>()
  const allRows = new Map<string, Record<string, string>>()
  const eventsById = new Map<string, QualityEvidence[]>()
  for (const row of rows) {
    if (row.length !== fields.length) throw new Error('Incomplete report')
    const entry = Object.fromEntries(fields.map((field, i) => [field, row[i]]))
    const id = entry.Profile?.trim().toUpperCase()
    if (!id) continue
    const list = eventsById.get(id) ?? []
    list.push(toQualityEvidence(entry))
    eventsById.set(id, list)
    if (isNewerReportRow(entry, allRows.get(id))) {
      allRows.set(id, entry)
    }
    if (isDecisiveReportRow(entry) && isNewerReportRow(entry, decisive.get(id))) {
      decisive.set(id, entry)
    }
    if (entry.Status === 'Passed' && isValidIp(entry.ExitIP)) {
      if (isNewerReportRow(entry, passed.get(id))) {
        passed.set(id, entry)
      }
      if (isCompleteQualityRow(entry)) {
        completePassedIds.add(id)
      }
    }
  }
  return { passed, completePassedIds, decisive, allRows, eventsById }
}

function parseHistory(text: string) {
  const checks: Check[] = []
  const { history } = JSON.parse(text)
  if (!Array.isArray(history)) throw new Error('Invalid patrol history')
  for (const round of history.slice(0, 48)) {
    if (!Number.isFinite(round?.at) || !Array.isArray(round.rows)) continue
    for (const row of round.rows) {
      if (
        typeof row?.key !== 'string' ||
        !['ok', 'recovered', 'failed', 'pending', 'noIp', 'unknown'].includes(
          row.state,
        )
      )
        continue
      checks.push({
        key: row.key,
        endpoint:
          typeof row.endpoint === 'string' && row.endpoint
            ? row.endpoint
            : undefined,
        state: row.state,
        at: Number.isFinite(row.at) ? (row.at as number) : round.at,
        ip: typeof row.ip === 'string' ? row.ip : undefined,
        ms: Number.isFinite(row.ms) ? row.ms : undefined,
      })
    }
  }
  return {
    checks,
    checkedAt: Number.isFinite(history[0]?.at)
      ? (history[0].at as number)
      : undefined,
  }
}

export async function loadArchive(
  read: ReadArchive,
  options?: { allowEmpty?: boolean },
): Promise<Archive> {
  const files = await read()
  const labels = files.get('stable-labels.json')
  if (!labels) {
    if (options?.allowEmpty) {
      return {
        lines: [],
        checks: [],
        unreadable: 0,
        unmatched: 0,
        checking: false,
        archivedReports: 0,
      }
    }
    throw new Error('Select the state folder')
  }
  const names = JSON.parse(await labels())
  if (!names || Array.isArray(names) || typeof names !== 'object')
    throw new Error('Invalid labels')
  const favorites = new Set<string>()
  for (const path of files.keys()) {
    const match = favorite.exec(path)
    if (match) favorites.add(match[1])
  }
  const latest = new Map<string, Record<string, string>>()
  const latestDecisive = new Map<string, Record<string, string>>()
  const latestAny = new Map<string, Record<string, string>>()
  const eventsByProfile = new Map<string, QualityEvidence[]>()
  const csvLatestRoundProfiles = new Set<string>()
  let latestRoundProfiles: Set<string>
  let latestTaskPassedProfiles = new Set<string>()
  let csvLatestRound: string | undefined
  let latestRound: string | undefined
  let latestTaskRound: string | undefined
  let latestTaskRoundUnreadable = false
  let unreadable = 0
  const reportPaths = [...files.keys()]
    .filter((name) => report.test(name))
    .sort()
    .reverse()
    .slice(0, 100)

  let archiveMeta: ArchiveMetaSnapshot | undefined
  const archiveMetaReader = files.get('archive-meta.json')
  if (archiveMetaReader) {
    try {
      archiveMeta = parseArchiveMeta(await archiveMetaReader())
    } catch {}
  }

  interface ParsedRoundInfo {
    round: string
    readable: boolean
    passedIds: Set<string>
    completePassedIds: Set<string>
    maxCheckedAt: number
    metaMtimeMs?: number
  }
  const parsedRounds = new Map<string, ParsedRoundInfo>()
  const metaByRound = new Map<string, ArchiveReportMetaEntry>()
  for (const item of archiveMeta?.reports ?? []) {
    metaByRound.set(item.round, item)
  }

  for (const reportPath of reportPaths) {
    const roundName = reportPath.split('/')[1]
    const meta = metaByRound.get(roundName)
    try {
      const text = await files.get(reportPath)!()
      const {
        passed: roundPasses,
        completePassedIds,
        decisive: roundDecisive,
        allRows,
        eventsById,
      } = parseReport(text)
      let roundMaxCheckedAt = Number.NaN
      for (const row of allRows.values()) {
        const ts = parseCheckedAtMs(row.CheckedAt)
        if (
          Number.isFinite(ts) &&
          (!Number.isFinite(roundMaxCheckedAt) || ts > roundMaxCheckedAt)
        ) {
          roundMaxCheckedAt = ts
        }
      }
      parsedRounds.set(roundName, {
        round: roundName,
        readable: true,
        passedIds: new Set(roundPasses.keys()),
        completePassedIds,
        maxCheckedAt: roundMaxCheckedAt,
        metaMtimeMs: meta?.mtimeMs,
      })
      if (!csvLatestRound && roundPasses.size > 0) {
        csvLatestRound = roundName
        for (const id of roundPasses.keys()) csvLatestRoundProfiles.add(id)
      }
      for (const [id, pass] of roundPasses) {
        if (isNewerReportRow(pass, latest.get(id))) latest.set(id, pass)
      }
      for (const [id, dec] of roundDecisive) {
        if (isNewerReportRow(dec, latestDecisive.get(id))) {
          latestDecisive.set(id, dec)
        }
      }
      for (const [id, row] of allRows) {
        if (isNewerReportRow(row, latestAny.get(id))) latestAny.set(id, row)
      }
      for (const [id, evs] of eventsById) {
        const list = eventsByProfile.get(id) ?? []
        list.push(...evs)
        eventsByProfile.set(id, list)
      }
    } catch {
      unreadable++
      parsedRounds.set(roundName, {
        round: roundName,
        readable: false,
        passedIds: new Set(),
        completePassedIds: new Set(),
        maxCheckedAt: Number.NaN,
        metaMtimeMs: meta?.mtimeMs,
      })
    }
  }

  // Include unreadable/missing/oversized rounds reported by desktop snapshot metadata
  for (const meta of archiveMeta?.reports ?? []) {
    if (!parsedRounds.has(meta.round)) {
      parsedRounds.set(meta.round, {
        round: meta.round,
        readable: false,
        passedIds: new Set(),
        completePassedIds: new Set(),
        maxCheckedAt: Number.NaN,
        metaMtimeMs: meta.mtimeMs,
      })
    }
  }

  const effectiveRoundTs = (info: ParsedRoundInfo): number => {
    if (Number.isFinite(info.maxCheckedAt)) return info.maxCheckedAt
    if (Number.isFinite(info.metaMtimeMs)) return info.metaMtimeMs as number
    return parseReportRoundTimestampMs(info.round)
  }

  const sameSecondKey = (roundName: string): string => roundName.slice(0, 19)

  // Shared top-round resolver (A3-2): used by BOTH no-summary AND stale-summary
  // (`newerOtherRound`) branches so same-second exact-ms ties or missing-mtimeMs
  // unreadable reports never depend on random directory suffixes!
  const resolveTopReportRound = (
    candidates: ParsedRoundInfo[],
  ): { round: string; readable: boolean; passedIds: Set<string> } | undefined => {
    if (candidates.length === 0) return undefined
    const sorted = [...candidates].sort((a, b) => {
      const ta = effectiveRoundTs(a)
      const tb = effectiveRoundTs(b)
      if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) {
        return tb - ta
      }
      return b.round.localeCompare(a.round)
    })
    const top = sorted[0]
    if (!top.readable) {
      return { round: top.round, readable: false, passedIds: new Set() }
    }
    const topTs = effectiveRoundTs(top)
    const ambiguousUnreadable = sorted.find((other) => {
      if (other.round === top.round || other.readable) return false
      if (sameSecondKey(other.round) !== sameSecondKey(top.round)) return false
      // Strictly proven earlier ONLY when `other` has a real mtimeMs < topTs.
      if (
        Number.isFinite(other.metaMtimeMs) &&
        Number.isFinite(topTs) &&
        (other.metaMtimeMs as number) < topTs
      ) {
        return false
      }
      return true
    })
    if (ambiguousUnreadable) {
      return {
        round: ambiguousUnreadable.round,
        readable: false,
        passedIds: new Set(),
      }
    }
    return {
      round: top.round,
      readable: true,
      passedIds: new Set(top.completePassedIds),
    }
  }

  const allKnownRounds = [...parsedRounds.values()]

  let lastScreen: LastScreenSummary | undefined
  const lastScreenReader = files.get('last-screen.json')
  if (lastScreenReader) {
    try {
      lastScreen = parseLastScreenSummary(await lastScreenReader())
    } catch {
      unreadable++
    }
  }

  // A3-2: Reconcile settled `last-screen.json` summary against all visible reports
  // & snapshot metadata so missing/oversized/truncated/partial CSVs, same-second
  // exact-ms ties, and 0-candidate tasks never leak prior-round scores!
  let taskRoundSource: TaskRoundSource = 'none'
  let settledPassedIds: string[] | undefined
  let missingCurrentRoundEvidenceCount = 0
  let summarySupersededByNewerCsv = false

  if (lastScreen && Array.isArray(lastScreen.passedIds)) {
    // Collect ALL other report rounds strictly newer than `lastScreen.lastAt`,
    // plus any same-second sibling rounds (so an unreadable same-second sibling
    // without `mtimeMs` is always evaluated by `resolveTopReportRound` too).
    const newerBase = allKnownRounds.filter((info) => {
      if (lastScreen.reportRound && info.round === lastScreen.reportRound) {
        return false
      }
      const otherTs = effectiveRoundTs(info)
      return Number.isFinite(otherTs) && otherTs > lastScreen.lastAt
    })
    const newerSecondKeys = new Set(
      newerBase.map((info) => sameSecondKey(info.round)),
    )
    const newerOtherRounds = allKnownRounds.filter(
      (info) =>
        !(lastScreen.reportRound && info.round === lastScreen.reportRound) &&
        (newerBase.includes(info) ||
          newerSecondKeys.has(sameSecondKey(info.round))),
    )
    const topNewerOther = resolveTopReportRound(newerOtherRounds)

    if (topNewerOther) {
      summarySupersededByNewerCsv = true
      // A genuinely newer CSV exists after an older `last-screen.json`
      latestTaskRound = topNewerOther.round
      if (topNewerOther.readable) {
        latestTaskRoundUnreadable = false
        taskRoundSource = 'report_estimate'
        latestTaskPassedProfiles = new Set(topNewerOther.passedIds)
      } else {
        latestTaskRoundUnreadable = true
        taskRoundSource = 'unreadable'
        latestTaskPassedProfiles = new Set()
      }
    } else if (lastScreen.reportRound) {
      // `lastScreen` is the authoritative latest task with an explicit reportRound!
      latestTaskRound = lastScreen.reportRound
      settledPassedIds = [...lastScreen.passedIds]
      const matchedRound = parsedRounds.get(lastScreen.reportRound)
      const reportReadable = Boolean(matchedRound?.readable)
      if (reportReadable && matchedRound) {
        // Per-item evidence verification (A3-2): only identities that actually
        // have a complete current-round Passed row in THIS report enter
        // `latestTaskPassedProfiles` for threshold re-evaluation!
        const verifiedIds = new Set<string>()
        let missingCount = 0
        for (const id of lastScreen.passedIds) {
          if (matchedRound.completePassedIds.has(id)) {
            verifiedIds.add(id)
          } else {
            missingCount++
          }
        }
        latestTaskPassedProfiles = verifiedIds
        missingCurrentRoundEvidenceCount = missingCount
        if (missingCount === 0) {
          latestTaskRoundUnreadable = false
          taskRoundSource = 'settled'
        } else if (verifiedIds.size === 0) {
          latestTaskRoundUnreadable = true
          taskRoundSource = 'settled_without_report'
        } else {
          latestTaskRoundUnreadable = true
          taskRoundSource = 'settled_partial_report'
        }
      } else {
        // Missing, oversized (>12 MiB), or truncated CSV for this settled round:
        latestTaskRoundUnreadable = true
        if (lastScreen.passedIds.length === 0) {
          taskRoundSource = 'settled'
          latestTaskPassedProfiles = new Set()
        } else {
          taskRoundSource = 'settled_without_report'
          latestTaskPassedProfiles = new Set()
          missingCurrentRoundEvidenceCount = lastScreen.passedIds.length
        }
      }
    } else {
      // Authoritative no-report task (e.g. `no_candidates` with `reportRound: null`)
      latestTaskRound = lastScreen.taskId || undefined
      latestTaskRoundUnreadable = false
      taskRoundSource = 'settled'
      settledPassedIds = [...lastScreen.passedIds]
      latestTaskPassedProfiles = new Set(lastScreen.passedIds)
    }
  } else {
    const topRound = resolveTopReportRound(allKnownRounds)
    if (topRound) {
      latestTaskRound = topRound.round
      if (topRound.readable) {
        latestTaskRoundUnreadable = false
        taskRoundSource = 'report_estimate'
        latestTaskPassedProfiles = new Set(topRound.passedIds)
      } else {
        latestTaskRoundUnreadable = true
        taskRoundSource = 'unreadable'
        latestTaskPassedProfiles = new Set()
      }
    }
  }

  // D3 · P2-05: Resolve default history round with three explicit states:
  // 1) `lastPassedRound` known (not superseded): intersect report `passedIds`
  //    with settled `lastPassedIds` (or `lastPassedKeys`) so stale raw `Passed`
  //    rows in a mixed historical round never resurface on later 0-pass rounds.
  // 2) `lastPassedHistoryState === 'none'` (confirmed truly never passed): empty.
  // 3) `'legacy_unknown'` or legacy v1/v2 or pre-migration v3 without explicit
  //    `'none'`: recover from the newest readable prior CSV (excluding any
  //    currently settled 0-pass `reportRound` so `all_stale` cannot hijack).
  let authoritativeLastPassedKeySet: Set<string> | undefined
  let intersectKeyWithProfileSet = false
  const findCsvFallbackRound = (excludeRound?: string | null) => {
    for (const reportPath of reportPaths) {
      const roundName = reportPath.split('/')[1]
      if (excludeRound && roundName === excludeRound) continue
      const info = parsedRounds.get(roundName)
      if (info && info.readable && info.passedIds.size > 0) {
        return { round: roundName, passedIds: new Set(info.passedIds) }
      }
    }
    return undefined
  }
  if (lastScreen && !summarySupersededByNewerCsv) {
    if (lastScreen.lastPassedRound) {
      latestRound = lastScreen.lastPassedRound
      const matched = parsedRounds.get(lastScreen.lastPassedRound)
      if (matched && matched.readable && matched.passedIds.size > 0) {
        const hasAuthoritativeLastPassedIds =
          Array.isArray(lastScreen.lastPassedIds) &&
          !(
            lastScreen.lastPassedIds.length === 0 &&
            (lastScreen.lastPassedCount ?? 0) > 0 &&
            Array.isArray(lastScreen.lastPassedKeys) &&
            lastScreen.lastPassedKeys.length > 0
          )
        if (
          lastScreen.lastPassedRound === lastScreen.reportRound &&
          settledPassedIds !== undefined
        ) {
          latestRoundProfiles = new Set(latestTaskPassedProfiles)
        } else if (hasAuthoritativeLastPassedIds && lastScreen.lastPassedIds) {
          const settledSet = new Set(lastScreen.lastPassedIds)
          latestRoundProfiles = new Set(
            [...matched.passedIds].filter((id) => settledSet.has(id)),
          )
        } else if (
          Array.isArray(lastScreen.lastPassedKeys) &&
          lastScreen.lastPassedKeys.length > 0
        ) {
          latestRoundProfiles = new Set(matched.passedIds)
          authoritativeLastPassedKeySet = new Set(lastScreen.lastPassedKeys)
          intersectKeyWithProfileSet = true
        } else {
          latestRoundProfiles = new Set(matched.passedIds)
        }
      } else if (
        Array.isArray(lastScreen.lastPassedKeys) &&
        lastScreen.lastPassedKeys.length > 0
      ) {
        authoritativeLastPassedKeySet = new Set(lastScreen.lastPassedKeys)
        latestRoundProfiles = new Set()
      } else {
        latestRoundProfiles = new Set()
      }
    } else if (lastScreen.lastPassedHistoryState === 'none') {
      latestRound = undefined
      latestRoundProfiles = new Set()
    } else {
      const excludeRound =
        lastScreen.passed === 0 ? lastScreen.reportRound : null
      const fallback = findCsvFallbackRound(excludeRound)
      latestRound = fallback?.round
      latestRoundProfiles = fallback ? fallback.passedIds : new Set()
    }
  } else {
    latestRound = csvLatestRound
    latestRoundProfiles = new Set(csvLatestRoundProfiles)
  }

  const primaryKeys = new Set<string>()
  const readPrimaries = files.get('primary-lines.json')
  if (readPrimaries) {
    try {
      const parsed = JSON.parse(await readPrimaries())
      if (Array.isArray(parsed?.keys)) {
        for (const k of parsed.keys) {
          if (typeof k === 'string' && /^[a-f0-9]{64}$/.test(k)) {
            primaryKeys.add(k)
          }
        }
      }
    } catch {
      unreadable++
    }
  }

  const sourceMetaById = new Map<string, SourceMetaRecord>()
  const readSourceMeta = files.get('source-meta.json')
  if (readSourceMeta) {
    try {
      const parsed = JSON.parse(await readSourceMeta())
      if (parsed && typeof parsed.entries === 'object' && parsed.entries) {
        for (const [id, raw] of Object.entries(parsed.entries)) {
          if (!raw || typeof raw !== 'object') continue
          const rec = raw as Record<string, unknown>
          const qual =
            rec.qualification === 'eligible' ||
            rec.qualification === 'disqualified' ||
            rec.qualification === 'invalid_meta'
              ? rec.qualification
              : 'invalid_meta'
          sourceMetaById.set(id.trim().toUpperCase(), {
            source: typeof rec.source === 'string' ? rec.source : 'vpngate',
            profileId:
              typeof rec.profileId === 'string'
                ? rec.profileId.trim().toUpperCase()
                : id.trim().toUpperCase(),
            configHash:
              typeof rec.configHash === 'string'
                ? rec.configHash.trim().toUpperCase()
                : '',
            ...(typeof rec.proxyFingerprint === 'string' && rec.proxyFingerprint
              ? { proxyFingerprint: rec.proxyFingerprint.trim().toUpperCase() }
              : {}),
            country:
              typeof rec.country === 'string'
                ? rec.country.trim().toUpperCase()
                : '',
            advertisedBps:
              typeof rec.advertisedBps === 'number' &&
              Number.isFinite(rec.advertisedBps)
                ? rec.advertisedBps
                : null,
            speedUnit: typeof rec.speedUnit === 'string' ? rec.speedUnit : 'bps',
            totalUsers:
              typeof rec.totalUsers === 'number' &&
              Number.isFinite(rec.totalUsers)
                ? rec.totalUsers
                : null,
            qualification: qual,
            ...(typeof rec.reason === 'string' ? { reason: rec.reason } : {}),
            observedAt:
              typeof rec.observedAt === 'number' &&
              Number.isFinite(rec.observedAt)
                ? rec.observedAt
                : 0,
          })
        }
      }
    } catch {
      unreadable++
    }
  }

  const lines: LineRecord[] = []
  const matched = new Set<string>()
  const labelsById = new Map<string, string>()
  for (const [profile, label] of Object.entries(names)) {
    if (typeof label === 'string' && label.startsWith('OVPN '))
      labelsById.set(profile.toUpperCase(), label)
  }
  // Unpublished passes have no stable label, but still belong in test history.
  for (const profile of new Set([
    ...labelsById.keys(),
    ...latest.keys(),
    ...latestDecisive.keys(),
    ...latestAny.keys(),
  ])) {
    const label = labelsById.get(profile) ?? profile
    const key = await labelKey(label)
    const pinned = favorites.has(key)
    const row = latest.get(profile)
    const decisiveRow = latestDecisive.get(profile)
    const recentRow = latestAny.get(profile)
    if (!row && !pinned) continue
    if (pinned) matched.add(key)
    const location = row
      ? lineLocation(row.Country || '', row.Region || '', row.City || '')
      : decisiveRow
        ? lineLocation(
            decisiveRow.Country || '',
            decisiveRow.Region || '',
            decisiveRow.City || '',
          )
        : recentRow
          ? lineLocation(
              recentRow.Country || '',
              recentRow.Region || '',
              recentRow.City || '',
            )
          : '—'
    const latestEvidence = recentRow ? toQualityEvidence(recentRow) : undefined
    const latestDecisiveEvidence = decisiveRow
      ? toQualityEvidence(decisiveRow)
      : undefined
    // A1-1: Preserve bounded chronological event sequence across loaded reports
    // so intermediate core rejections (before later slow-Filtered or Failed rows)
    // and intermediate IP changes (before later no-IP Failed rows) are never lost.
    const rawEvents: QualityEvidence[] = []
    for (const ev of eventsByProfile.get(profile) ?? []) {
      const dup = rawEvents.some(
        (existing) =>
          existing.measured === ev.measured &&
          existing.status === ev.status &&
          existing.ip === ev.ip &&
          existing.risk === ev.risk &&
          existing.residential === ev.residential &&
          existing.speed === ev.speed &&
          existing.delay === ev.delay,
      )
      if (!dup) rawEvents.push(ev)
    }
    rawEvents.sort((a, b) => {
      const ta = parseCheckedAtMs(a.measured)
      const tb = parseCheckedAtMs(b.measured)
      const diff = (Number.isFinite(ta) ? ta : 0) - (Number.isFinite(tb) ? tb : 0)
      if (diff !== 0) return diff
      const aDec = a.status === 'Passed' || a.status === 'Filtered' ? 1 : 0
      const bDec = b.status === 'Passed' || b.status === 'Filtered' ? 1 : 0
      return aDec - bDec
    })
    const rowCountry =
      row?.Country?.trim().toUpperCase() ||
      decisiveRow?.Country?.trim().toUpperCase() ||
      recentRow?.Country?.trim().toUpperCase() ||
      ''
    lines.push({
      key,
      profileId: profile,
      label,
      location,
      ...(rowCountry ? { country: rowCountry } : {}),
      ip: row?.ExitIP?.trim() || '',
      protocol: profile.split(' ')[1] || '',
      risk: metric(row?.FraudScore),
      residential: row ? parseResidentialTriState(row.Residential) : null,
      speed: metric(row?.Mbps),
      delay: metric(row?.DelayMs),
      measured: row?.CheckedAt || '',
      favorite: pinned,
      primary: pinned && primaryKeys.has(key),
      ...(sourceMetaById.has(profile)
        ? { sourceMeta: sourceMetaById.get(profile) }
        : {}),
      inLatestRound: authoritativeLastPassedKeySet
        ? intersectKeyWithProfileSet
          ? latestRoundProfiles.has(profile) &&
            authoritativeLastPassedKeySet.has(key)
          : authoritativeLastPassedKeySet.has(key)
        : latestRoundProfiles.has(profile),
      inLatestTaskRound: latestTaskPassedProfiles.has(profile),
      ...(latestEvidence ? { latestEvidence } : {}),
      ...(latestDecisiveEvidence ? { latestDecisiveEvidence } : {}),
      ...(rawEvents.length > 0 ? { qualityEvents: rawEvents } : {}),
    })
  }
  const history = files.get('patrol-history.json')
  let patrol: Pick<Archive, 'checks' | 'checkedAt'> = { checks: [] }
  if (history) {
    try {
      patrol = parseHistory(await history())
    } catch {
      unreadable++
    }
  }
  const readStatus = files.get('patrol-status.json')
  let checking = false
  let progress: Archive['progress']
  if (readStatus) {
    try {
      const status = JSON.parse(await readStatus())
      checking = ['starting', 'primary', 'secondary'].includes(status.stage)
      if (
        checking &&
        Number.isInteger(status.completed) &&
        Number.isInteger(status.total) &&
        status.total > 0 &&
        status.completed >= 0 &&
        status.completed <= status.total
      ) {
        const active = Array.isArray(status.active)
          ? status.active
              .filter(
                (key: unknown) =>
                  typeof key === 'string' && /^[a-f0-9]{64}$/.test(key),
              )
              .slice(0, 2)
          : []
        progress = { done: status.completed, total: status.total, active }
      }
    } catch {
      unreadable++
    }
  }
  lines.sort(
    (a, b) =>
      (a.risk ?? 101) - (b.risk ?? 101) || (b.speed ?? 0) - (a.speed ?? 0),
  )
  const latestPassedRound = latestRound
  const latestTaskHadZeroPasses = summarySupersededByNewerCsv
    ? latestTaskPassedProfiles.size === 0
    : Boolean(
        lastScreen &&
          (lastScreen.passed === 0 ||
            lastScreen.status === 'zero_passed' ||
            lastScreen.status === 'no_candidates' ||
            lastScreen.status === 'failed' ||
            lastScreen.status === 'cancelled'),
      )
  const showingHistoricalFallback = Boolean(
    latestPassedRound &&
      ((latestTaskRound && latestTaskRound !== latestPassedRound) ||
        latestTaskHadZeroPasses),
  )
  const displayRound = latestPassedRound ?? latestTaskRound
  return {
    lines,
    ...patrol,
    checking,
    progress,
    unreadable,
    unmatched: favorites.size - matched.size,
    latestRound,
    ...(latestPassedRound ? { latestPassedRound } : {}),
    ...(displayRound ? { displayRound } : {}),
    ...(showingHistoricalFallback ? { showingHistoricalFallback: true } : {}),
    latestTaskRound,
    ...(latestTaskRoundUnreadable ? { latestTaskRoundUnreadable: true } : {}),
    taskRoundSource,
    ...(settledPassedIds ? { settledPassedIds } : {}),
    ...(missingCurrentRoundEvidenceCount > 0
      ? { missingCurrentRoundEvidenceCount }
      : {}),
    ...(lastScreen ? { lastScreen } : {}),
    archivedReports: reportPaths.length,
  }
}
