import { use, useState, useEffect, useRef } from 'react'

import type { useHomeChain } from '@/hooks/use-home-chain'
import { LineArchiveContext } from '@/hooks/use-line-archive'
import type { Check, LineRecord } from '@/services/line-archive'
import {
  compareExitLines,
  latencyTier,
  resolveLineStatus,
} from '@/services/line-status'
import {
  endpointFromProfileIdentity,
  findLatestPatrolCheckForTarget,
} from '@/services/quality-library'
import { hopName, timeOf } from '@/utils/line-location'

import { LineDetails } from './line-details'
import { resolveLineLabels, type HomeLineLabels } from './line-labels'
import { LinePicker } from './line-picker'

import './line-dashboard.scss'

type Labels = HomeLineLabels
const poses = [
  'onlineFace',
  'scanFace',
  'foundFace',
  'lostFace',
  'backFace',
  'sleepFace',
] as const
interface Props {
  text: Labels
  runtime?: {
    profileUid?: string
    ambiguousLegacyGroups?: string[]
    chain: ReturnType<typeof useHomeChain>
    running: boolean | undefined
    mode: string
    proxy: boolean
    tun: boolean | undefined
    tunUnavailableReason?: string
    onToggleProxy?: () => Promise<void> | void
    onToggleTun?: () => Promise<void> | void
    onCycleMode?: () => Promise<void> | void
    onManage: () => void
  }
}

function tone(state: Check['state'] | undefined) {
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
      return ''
  }
}

type ReturnFocusTarget =
  | { kind: 'element'; el: HTMLElement }
  | { kind: 'favorite'; key: string }
  | { kind: 'patrol'; id: string; key: string }

type DetailSelection =
  | { kind: 'favorite'; key: string }
  | {
      kind: 'patrol'
      id: string
      key: string
      at: number
      endpoint?: string
    }

function normalizeEndpointSig(ep: string | undefined): string {
  return typeof ep === 'string' ? ep.trim().toLowerCase() : ''
}

function shortEndpointLabel(ep: string | undefined): string {
  const norm = normalizeEndpointSig(ep)
  if (!norm) return ''
  const parts = norm.split('|')
  return parts.at(-1) || norm
}

function patrolRowId(check: Pick<Check, 'at' | 'key' | 'endpoint'>): string {
  return `${check.at}:${check.key}:${normalizeEndpointSig(check.endpoint)}`
}

/**
 * E1 · UI-03: Matches an archived line record for a specific patrol check using
 * verified `(key + endpoint)` so a patrol record for runtime exit A never
 * binds to a same-name favorite F pointing at a different server.
 */
function matchLineForPatrolCheck(
  check: Check,
  candidates: readonly LineRecord[],
): LineRecord | undefined {
  const checkEp = normalizeEndpointSig(check.endpoint)
  if (checkEp) {
    return candidates.find((candidate) => {
      const candEp = normalizeEndpointSig(
        endpointFromProfileIdentity(candidate.profileId),
      )
      return Boolean(candEp && candEp === checkEp)
    })
  }
  return candidates.length === 1 ? candidates[0] : undefined
}

export function LineDashboard({ text: rawText, runtime }: Props) {
  const t = resolveLineLabels(rawText)
  const [tab, setTab] = useState<'favorites' | 'patrol'>('favorites')
  const [picker, setPicker] = useState<'front' | 'exit'>()
  const detailTimerRef = useRef<ReturnType<typeof setTimeout> | undefined>(
    undefined,
  )
  const boardRef = useRef<HTMLElement | null>(null)
  const returnFocusRef = useRef<ReturnFocusTarget | null>(null)
  useEffect(() => () => clearTimeout(detailTimerRef.current), [])
  const [selection, setSelection] = useState<DetailSelection | null>(null)
  const restorePickerFocus = () => {
    const target = returnFocusRef.current
    if (target?.kind !== 'element') return
    returnFocusRef.current = null
    if (target.el.isConnected) {
      if (typeof requestAnimationFrame === 'function') {
        requestAnimationFrame(() => {
          if (target.el.isConnected) target.el.focus?.()
        })
      } else {
        target.el.focus?.()
      }
    }
  }
  const [preview, setPreview] = useState<number | null>(null)
  const [barBusy, setBarBusy] = useState(false)
  const ambiguousGroups = runtime?.ambiguousLegacyGroups ?? []
  const legacyAckKey =
    runtime?.profileUid && ambiguousGroups.length > 0
      ? `vfc-legacy-chain-ack:${runtime.profileUid}:${[...ambiguousGroups].sort().join(',')}`
      : ''
  const [ackedLegacyKeys, setAckedLegacyKeys] = useState<string[]>([])
  const legacyDismissed = Boolean(
    legacyAckKey &&
      (ackedLegacyKeys.includes(legacyAckKey) ||
        (() => {
          if (typeof localStorage === 'undefined') return false
          try {
            return localStorage.getItem(legacyAckKey) === '1'
          } catch {
            return false
          }
        })()),
  )
  const acknowledgeLegacyChains = () => {
    if (!legacyAckKey) return
    setAckedLegacyKeys((prev) =>
      prev.includes(legacyAckKey) ? prev : [...prev, legacyAckKey],
    )
    if (typeof localStorage === 'undefined') return
    try {
      localStorage.setItem(legacyAckKey, '1')
    } catch {}
  }
  const runBarAction = async (action?: () => Promise<void> | void) => {
    if (!action || barBusy) return
    setBarBusy(true)
    try {
      await action()
    } finally {
      setBarBusy(false)
    }
  }
  const { archive, discovered, clearDiscovered, reading, failed } =
    use(LineArchiveContext)!
  useEffect(() => {
    if (!discovered) return
    const timer = setTimeout(clearDiscovered, 60000)
    return () => clearTimeout(timer)
  }, [discovered, clearDiscovered])
  const lines = archive?.lines ?? []
  const byKey = new Map(lines.map((line) => [line.key, line]))
  const linesByKey = new Map<string, LineRecord[]>()
  for (const line of lines) {
    const bucket = linesByKey.get(line.key) ?? []
    bucket.push(line)
    linesByKey.set(line.key, bucket)
  }
  const byName = new Map(lines.map((line) => [line.label, line]))
  const favorites = lines.filter((line) => line.favorite)
  const chain = runtime?.chain
  const choiceByEndpoint = new Map(
    (chain?.choices ?? [])
      .filter((c) => c.exit && c.endpoint)
      .map((c) => [normalizeEndpointSig(c.endpoint), c]),
  )
  const checks = (archive?.checks ?? []).filter(
    (item) =>
      linesByKey.has(item.key) ||
      Boolean(item.endpoint && choiceByEndpoint.has(normalizeEndpointSig(item.endpoint))),
  )
  // E1 · UI-03: Bind patrol checks using verified (key + endpoint) and latest `at`
  // so check array order or same-name different-endpoint nodes never cross-contaminate.
  const latest = new Map<string, Check>()
  for (const line of lines) {
    const matched = findLatestPatrolCheckForTarget(checks, {
      key: line.key,
      endpoint: endpointFromProfileIdentity(line.profileId) || undefined,
    })
    if (matched) latest.set(line.key, matched)
  }
  const front = chain?.front
  const exit = chain?.exit
  const routeInactive = Boolean(
    chain?.routeStatus && !chain.routeStatus.targetCarriesDefaultTraffic,
  )
  const exitChoice = exit
    ? chain?.choices.find((c) => c.exit && c.name === exit)
    : undefined
  // E1 · UI-03: When the active runtime profile contains a concrete exit choice
  // whose verified endpoint does not match any archived line (`exitChoice.line === undefined`),
  // NEVER fall back to `byName.get(exit)` and falsely label a different-endpoint favorite as active.
  const active =
    exit && !routeInactive
      ? exitChoice
        ? exitChoice.line
        : byName.get(exit)
      : undefined
  const activeCheck = active
    ? latest.get(active.key)
    : !routeInactive
      ? exitChoice?.check
      : undefined
  const current =
    activeCheck?.at === archive?.checkedAt ? activeCheck : undefined
  const checking = !!archive?.checking
  const checkingKeys = new Set(archive?.progress?.active ?? [])
  const checkedNames = [...checkingKeys]
    .map((key) => byKey.get(key)?.location)
    .filter(Boolean)
    .join('、')
  const frontName = front
    ? hopName(front, byName.get(front)?.location)
    : t.pickFront
  const exitName = exit
    ? hopName(exit, active?.location)
    : front
      ? t.noExit
      : t.pickExit
  const where = exit ? exitName : frontName
  const lastIp = current?.ip ?? active?.ip
  const observedIp = chain?.ips[exit ? 1 : 0]
  const change = !!observedIp && !!lastIp && observedIp !== lastIp
  const delay =
    chain?.latency ??
    (!change && current?.state !== 'failed'
      ? (current?.ms ?? active?.delay)
      : undefined)
  const recentPass = lines.reduce<typeof active>(
    (winner, item) =>
      item.measured > (winner?.measured ?? '') ? item : winner,
    undefined,
  )
  const choiceByLineKey = new Map(
    (chain?.choices ?? [])
      .filter((c) => c.exit && c.line?.key)
      .map((c) => [c.line!.key, c]),
  )
  const statusForLine = (line: (typeof lines)[number]) => {
    const isCurrent = line === active
    const matchedChoice = choiceByLineKey.get(line.key)
    return resolveLineStatus(
      {
        isCurrent,
        line,
        check: latest.get(line.key),
        checking: checkingKeys.has(line.key),
        offline: matchedChoice?.offline,
        liveDelay: isCurrent
          ? (chain?.latency ?? matchedChoice?.liveDelay)
          : matchedChoice?.liveDelay,
        observedIp: isCurrent ? observedIp : undefined,
      },
      t,
    )
  }
  const visibleEntries = favorites
    .map((line) => ({
      line,
      status: statusForLine(line),
      favorite: true,
      stableId: line.key || line.profileId || line.label,
    }))
    .sort((a, b) => compareExitLines(a, b, { preferFavorites: false }))
  const visibleStatusByKey = new Map(
    visibleEntries.map((entry) => [entry.line.key, entry.status]),
  )
  const resolvePatrolRowTitle = (check: Check, matchedLine?: LineRecord) => {
    if (matchedLine) return matchedLine.location
    const matchedChoice = choiceByEndpoint.get(
      normalizeEndpointSig(check.endpoint),
    )
    const baseName =
      matchedChoice?.name ??
      byKey.get(check.key)?.label ??
      shortEndpointLabel(check.endpoint) ??
      check.key.slice(0, 8)
    const ep = shortEndpointLabel(check.endpoint)
    return ep && !baseName.includes(ep) ? `${baseName} (${ep})` : baseName
  }
  const resolvedDetail = (() => {
    if (!selection) return null
    if (selection.kind === 'favorite') {
      const line = byKey.get(selection.key)
      if (!line) return null
      return {
        line,
        check: latest.get(line.key),
        status: visibleStatusByKey.get(line.key) ?? statusForLine(line),
        observedIp: line === active ? observedIp : undefined,
        readOnly: false as const,
        readOnlyNote: undefined,
        endpointLabel: undefined,
      }
    }
    const patrolCheck = checks.find((c) => patrolRowId(c) === selection.id)
    if (!patrolCheck) return null
    const matchedLine = matchLineForPatrolCheck(
      patrolCheck,
      linesByKey.get(patrolCheck.key) ?? [],
    )
    if (matchedLine) {
      const isCurrent = matchedLine === active
      const matchedChoice = choiceByLineKey.get(matchedLine.key)
      return {
        line: matchedLine,
        check: patrolCheck,
        status: resolveLineStatus(
          {
            isCurrent,
            line: matchedLine,
            check: patrolCheck,
            checking: checkingKeys.has(matchedLine.key),
            offline: patrolCheck.state === 'failed',
            liveDelay: isCurrent
              ? (chain?.latency ?? matchedChoice?.liveDelay)
              : matchedChoice?.liveDelay,
            observedIp: isCurrent ? observedIp : undefined,
          },
          t,
        ),
        observedIp: isCurrent ? observedIp : undefined,
        readOnly: false as const,
        readOnlyNote: undefined,
        endpointLabel: undefined,
      }
    }
    // E1 · UI-03: Patrol check belongs to an unarchived or same-name conflicting
    // endpoint (e.g. runtime exit A vs favorite F). Render read-only patrol detail
    // scoped strictly to this check's endpoint/IP/status and disable favorite actions.
    const checkEp = normalizeEndpointSig(patrolCheck.endpoint)
    const matchedChoice = checkEp ? choiceByEndpoint.get(checkEp) : undefined
    const epShort = shortEndpointLabel(patrolCheck.endpoint)
    const isCurrentRuntime = Boolean(
      matchedChoice && !routeInactive && exit === matchedChoice.name,
    )
    const syntheticLine: LineRecord = {
      key: `patrol-readonly:${selection.id}`,
      label: matchedChoice?.name || epShort || patrolCheck.key,
      location: resolvePatrolRowTitle(patrolCheck, undefined),
      ip: '',
      protocol: matchedChoice?.type || 'OpenVPN',
      risk: null,
      speed: null,
      delay: null,
      measured: '',
      favorite: false,
    }
    return {
      line: syntheticLine,
      check: patrolCheck,
      status: resolveLineStatus(
        {
          isCurrent: isCurrentRuntime,
          check: patrolCheck,
          offline: patrolCheck.state === 'failed',
          liveDelay: isCurrentRuntime
            ? (chain?.latency ?? matchedChoice?.liveDelay)
            : matchedChoice?.liveDelay,
          observedIp: isCurrentRuntime ? observedIp : undefined,
        },
        t,
      ),
      observedIp: isCurrentRuntime ? observedIp : undefined,
      readOnly: true as const,
      readOnlyNote: epShort
        ? `当前巡检记录的端点（${epShort}）与已归档收藏不匹配，仅展示本次巡检只读详情，不支持收藏操作。`
        : '当前巡检记录未匹配到已归档线路，仅展示本次巡检只读详情，不支持收藏操作。',
      endpointLabel: epShort || undefined,
    }
  })()
  useEffect(() => {
    const board = boardRef.current
    // 1. Selected record vanished from archive on a refresh: clear selection
    //    so a future reappearance of the same key will NOT auto-reopen old detail,
    //    and immediately restore focus to the originating tab instead of BODY.
    if (selection && !resolvedDetail) {
      const fallbackTab =
        selection.kind === 'favorite' ? 'favorites' : 'patrol'
      returnFocusRef.current = null
      board
        ?.querySelector<HTMLButtonElement>(`button[data-tab="${fallbackTab}"]`)
        ?.focus?.()
      const staleSelection = selection
      queueMicrotask(() => {
        setSelection((cur) => (cur === staleSelection ? null : cur))
      })
      return
    }
    // 2. Normal manual close of LineDetails: focus re-mounted row button or tab fallback.
    if (selection) return
    const target = returnFocusRef.current
    if (!target || target.kind === 'element') return
    returnFocusRef.current = null
    if (!board) return
    const attrName =
      target.kind === 'favorite' ? 'data-fav-key' : 'data-patrol-id'
    const attrValue = target.kind === 'favorite' ? target.key : target.id
    const buttons = board.querySelectorAll<HTMLButtonElement>(
      `button[${attrName}]`,
    )
    let match: HTMLButtonElement | null = null
    for (const btn of buttons) {
      if (btn.getAttribute(attrName) === attrValue) {
        match = btn
        break
      }
    }
    if (!match) {
      const fallbackTab = target.kind === 'favorite' ? 'favorites' : 'patrol'
      match = board.querySelector<HTMLButtonElement>(
        `button[data-tab="${fallbackTab}"]`,
      )
    }
    match?.focus?.()
  }, [selection, resolvedDetail, tab])
  const recent = checks
  const state = !runtime
    ? t.readOnly
    : runtime.running === undefined
      ? '—'
      : runtime.running
        ? t.coreRunning
        : t.coreStopped
  const [restingIp, setRestingIp] = useState<string>()
  const resting = !!observedIp && restingIp === observedIp
  useEffect(() => {
    if (!observedIp) return
    const sleep = () => setRestingIp(observedIp)
    let timeout = setTimeout(sleep, 900000)
    const wake = () => {
      clearTimeout(timeout)
      setRestingIp(undefined)
      timeout = setTimeout(sleep, 900000)
    }
    document.addEventListener('pointerdown', wake)
    document.addEventListener('keydown', wake)
    return () => {
      clearTimeout(timeout)
      document.removeEventListener('pointerdown', wake)
      document.removeEventListener('keydown', wake)
    }
  }, [observedIp])
  const connected = Boolean(front || exit)
  const broken =
    runtime?.running === false || (current?.state === 'failed' && !observedIp)
  function autoPose() {
    if (broken) return 3
    if (checking || chain?.pending || reading) return 1
    if (current?.state === 'recovered') return 4
    if (discovered) return 2
    if (resting && observedIp) return 5
    if (connected) return 0
    return 5
  }
  const activity = autoPose()
  const face = preview ?? activity
  const status = chain?.pending
    ? t.switching
    : runtime?.running === false
      ? t.coreStopped
      : broken
        ? t.lost
        : routeInactive
          ? t.notDefaultRoute
          : checking
            ? t.checking
            : current?.state === 'recovered'
              ? t.restoredStatus
              : discovered
                ? t.foundFace
                : connected
                  ? t.active
                  : archive
                    ? t.history
                    : t.idle
  const tip = (message: string, place: string) =>
    message.replace('{location}', () => place)
  const inactiveRouteNote = () =>
    t.defaultRouteElsewhere
      .replace('{group}', () => chain?.groupName || '')
      .replace('{activePath}', () =>
        (chain?.routeStatus?.trail ?? []).join(' → '),
      )
  function message() {
    if (failed) return t.failedRead
    if (reading) return t.loading
    if (chain?.pending) return t.switching
    if (chain?.result === 'configuredInactive') return inactiveRouteNote()
    if (chain?.result && chain.result !== 'unchanged') return t[chain.result]
    if (chain?.blocked === 'direct') return t.direct
    if (routeInactive && preview === null) return inactiveRouteNote()
    if (preview !== null) {
      const sampleName = exit ? exitName : (recentPass?.location ?? t.line)
      switch (preview) {
        case 0:
          return tip(t.connected, sampleName)
        case 1:
          return tip(t.inspectHealthy, checkedNames || sampleName)
        case 2:
          return recentPass?.speed != null
            ? tip(t.found, recentPass.location).replace(
                '{speed}',
                recentPass.speed.toFixed(1),
              )
            : t.foundFace
        case 3:
          return tip(t.warning, sampleName)
        case 4:
          return tip(t.back, sampleName)
        case 5:
          return t.resting
      }
    }
    if (runtime?.running === false) return t.coreStopped
    if (activity === 3) return tip(t.warning, where)
    if (checking) {
      if (!checkedNames) return t.checkingNote
      return tip(observedIp ? t.inspectHealthy : t.inspect, checkedNames)
    }
    if (change) return t.changed
    if (activity === 4)
      return tip(
        observedIp && observedIp === active?.ip ? t.back : t.backUnknown,
        where,
      )
    if (activity === 2 && discovered)
      return discovered.speed != null
        ? tip(t.found, discovered.location).replace(
            '{speed}',
            discovered.speed.toFixed(1),
          )
        : t.foundFace
    if (resting && observedIp) return t.resting
    if (connected && observedIp) return tip(t.connected, where)
    if (!archive) return t.welcome
    if (connected) return t.measuring
    if (!runtime) return t.pastNote
    return t.rest
  }
  const tabs = ['favorites', 'patrol'] as const
  const itemCount = tab === 'patrol' ? recent.length : visibleEntries.length
  const offline = visibleEntries.filter(
    ({ status: lineStatus }) => lineStatus.health === 'down',
  ).length
  function openPicker(side: 'front' | 'exit') {
    if (!chain || chain.pending) return
    if (chain.advanced) {
      runtime?.onManage()
      return
    }
    if (
      typeof document !== 'undefined' &&
      document.activeElement instanceof HTMLElement
    ) {
      returnFocusRef.current = { kind: 'element', el: document.activeElement }
    }
    chain.clearResult()
    clearDiscovered()
    setPreview(null)
    setPicker(side)
  }
  function resetView() {
    clearTimeout(detailTimerRef.current)
    clearDiscovered()
    setSelection(null)

    setPreview(null)
  }
  return (
    <div className="line-home">
      <div className="line-work">
        <div className="line-bar">
          <span>{state}</span>
          {runtime ? (
            <>
              {runtime.onToggleProxy ? (
                <button
                  type="button"
                  className="bar-action"
                  aria-pressed={runtime.proxy}
                  disabled={barBusy}
                  onClick={() => void runBarAction(runtime.onToggleProxy)}
                >
                  {t.system}{' '}
                  <b data-on={runtime.proxy}>{runtime.proxy ? t.on : t.off}</b>
                </button>
              ) : (
                <span>
                  {t.system}{' '}
                  <b data-on={runtime.proxy}>{runtime.proxy ? t.on : t.off}</b>
                </span>
              )}
              {runtime.onToggleTun ? (
                <button
                  type="button"
                  className="bar-action"
                  aria-pressed={Boolean(runtime.tun)}
                  disabled={barBusy}
                  onClick={() => void runBarAction(runtime.onToggleTun)}
                >
                  TUN{' '}
                  <b data-on={runtime.tun}>
                    {runtime.tun === undefined
                      ? '—'
                      : runtime.tun
                        ? t.on
                        : t.off}
                  </b>
                </button>
              ) : (
                <span title={runtime.tunUnavailableReason}>
                  TUN{' '}
                  <b data-on={runtime.tun}>
                    {runtime.tun === undefined
                      ? '—'
                      : runtime.tun
                        ? t.on
                        : t.off}
                  </b>
                </span>
              )}
              {runtime.onCycleMode ? (
                <button
                  type="button"
                  className="bar-action"
                  disabled={barBusy}
                  onClick={() => void runBarAction(runtime.onCycleMode)}
                >
                  {runtime.mode}
                </button>
              ) : (
                <span>{runtime.mode}</span>
              )}
            </>
          ) : (
            <span>OpenVPN Portable</span>
          )}
        </div>
        <section className="line-live">
          <button
            className="line-character"
            type="button"
            aria-label={t.preview + ' · ' + t[poses[face]]}
            title={t.preview}
            onClick={() => setPreview((face + 1) % poses.length)}
          >
            <span
              style={{
                backgroundPosition:
                  (face % 3) * 50 + '% ' + (face >= 3 ? 100 : 0) + '%',
              }}
            />
          </button>
          <div className="line-info" aria-live="polite">
            <div
              className="line-state"
              data-tone={
                broken
                  ? 'down'
                  : routeInactive
                    ? 'uncertain'
                    : checking
                      ? 'checking'
                      : activity === 2
                        ? 'uncertain'
                        : connected
                          ? 'up'
                          : ''
              }
            >
              {preview !== null
                ? t.previewing + ' · ' + t[poses[preview]]
                : status}
              {preview === null && (activity === 2 || activity === 4) && (
                <span className="line-progress">{t.rechecked}</span>
              )}
              {activity === 5 && observedIp && preview === null && (
                <span className="line-progress">{t.idleMinutes}</span>
              )}
              {preview === null && checking && archive?.progress && (
                <span className="line-progress">
                  {t.completed} {archive.progress.done} /{' '}
                  {archive.progress.total}
                </span>
              )}
            </div>
            {chain ? (
              <div className="hop-path" aria-label={t.chains}>
                <button
                  className="hop-select"
                  type="button"
                  aria-label={t.pickFront + ' · ' + frontName}
                  disabled={chain.pending}
                  onClick={() => openPicker('front')}
                >
                  <strong>{frontName}</strong>
                  <small>{front ? chain.ips[0] || '—' : '—'}</small>
                </button>
                <span className="hop-arrow" aria-hidden="true">
                  →
                </span>
                <button
                  className="hop-select"
                  type="button"
                  aria-label={t.pickExit + ' · ' + exitName}
                  disabled={chain.pending}
                  onClick={() => openPicker('exit')}
                >
                  <strong>{exitName}</strong>
                  <small>{exit ? chain.ips[1] || '—' : '—'}</small>
                </button>
                <span className="hop-delay" data-latency={latencyTier(delay)}>
                  {delay != null ? delay + ' ms' : '—'}
                </span>
              </div>
            ) : (
              <>
                <h2>{t.archive}</h2>
                <div className="line-meta">
                  {archive
                    ? t.favorites +
                      ' ' +
                      favorites.length +
                      ' · ' +
                      t.tested +
                      ' ' +
                      lines.length
                    : t.safe}
                </div>
              </>
            )}
            {picker && chain && (
              <LinePicker
                chain={chain}
                text={t}
                side={picker}
                close={() => {
                  setPicker(undefined)
                  restorePickerFocus()
                }}
              />
            )}

            <div className="line-speech">
              {message()}
              {routeInactive &&
                chain?.routeStatus?.parentSwitch &&
                preview === null && (
                  <>
                    {' '}
                    <button
                      type="button"
                      className="bar-action"
                      disabled={chain.pending}
                      onClick={() => void chain.enableDefaultRoute()}
                    >
                      {t.enableDefaultRoute.replace(
                        '{group}',
                        () => chain.groupName || '',
                      )}
                    </button>
                  </>
                )}
            </div>
            {preview !== null && (
              <button
                className="line-reset"
                type="button"
                onClick={() => setPreview(null)}
              >
                {t.auto}
              </button>
            )}
            {ambiguousGroups.length > 0 && !legacyDismissed && runtime && (
              <div className="line-speech" role="status">
                历史代理链分组（{ambiguousGroups.join('、')}
                ）缺少显式启用记录，已保留定义但未自动激活。{' '}
                <button
                  type="button"
                  className="bar-action"
                  onClick={() => {
                    acknowledgeLegacyChains()
                    runtime.onManage()
                  }}
                >
                  管理代理链
                </button>{' '}
                <button
                  type="button"
                  className="bar-action"
                  onClick={acknowledgeLegacyChains}
                >
                  知道了
                </button>
              </div>
            )}
          </div>
        </section>
        <section className="line-board" ref={boardRef}>
          <div className="line-tabs">
            {tabs.map((key) => (
              <button
                type="button"
                key={key}
                data-tab={key}
                aria-pressed={tab === key}
                onClick={() => {
                  setTab(key)
                  resetView()
                }}
              >
                {t[key]}
              </button>
            ))}
            <span>
              {tab === 'favorites'
                ? itemCount +
                  ' ' +
                  t.linesCount +
                  ' · ' +
                  offline +
                  ' ' +
                  t.offlineCount
                : itemCount}
            </span>
          </div>
          {resolvedDetail ? (
            <LineDetails
              line={resolvedDetail.line}
              text={t}
              check={resolvedDetail.check}
              status={resolvedDetail.status}
              observedIp={resolvedDetail.observedIp}
              readOnly={resolvedDetail.readOnly}
              readOnlyNote={resolvedDetail.readOnlyNote}
              endpointLabel={resolvedDetail.endpointLabel}
              close={() => {
                setSelection(null)
              }}
            />
          ) : !archive ? (
            <div className="line-empty">
              <p>
                {failed ? t.failedRead : reading ? t.loading : t.selectState}
              </p>
            </div>
          ) : (
            <>
              {!itemCount ? (
                <div className="line-empty">
                  {tab === 'patrol' ? t.noPatrol : t.noLines}
                </div>
              ) : (
                <div className="line-scroll">
                  {tab === 'patrol' ? (
                    <table>
                      <thead>
                        <tr>
                          <th>{t.time}</th>
                          <th>{t.area}</th>
                          <th className="col-status">{t.status}</th>
                          <th>{t.ip}</th>
                          <th>{t.elapsed}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {recent.map((check) => {
                          const patrolId = patrolRowId(check)
                          const matchedLine = matchLineForPatrolCheck(
                            check,
                            linesByKey.get(check.key) ?? [],
                          )
                          return (
                            <tr key={patrolId}>
                              <td>{timeOf(check.at)}</td>
                              <td>
                                <button
                                  type="button"
                                  data-patrol-id={patrolId}
                                  onClick={() => {
                                    returnFocusRef.current = {
                                      kind: 'patrol',
                                      id: patrolId,
                                      key: check.key,
                                    }
                                    setSelection({
                                      kind: 'patrol',
                                      id: patrolId,
                                      key: check.key,
                                      at: check.at,
                                      endpoint: check.endpoint,
                                    })
                                  }}
                                >
                                  {resolvePatrolRowTitle(check, matchedLine)}
                                </button>
                              </td>
                              <td className="col-status">
                                <span
                                  className="line-dot"
                                  tabIndex={0}
                                  role="img"
                                  aria-label={t[check.state]}
                                  data-tip={t[check.state]}
                                  data-tone={tone(check.state)}
                                />
                              </td>
                              <td>{check.ip || '—'}</td>
                              <td data-latency={latencyTier(check.ms)}>
                                {check.ms == null ? '—' : check.ms + ' ms'}
                              </td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  ) : (
                    <table>
                      <thead>
                        <tr>
                          <th className="col-status">{t.status}</th>
                          <th>{t.area}</th>

                          <th>{t.speed} Mbps</th>
                          <th>{t.delay}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visibleEntries.map(({ line, status: lineStatus }) => {
                          return (
                            <tr
                              key={line.key}
                              data-active={lineStatus.isCurrent}
                              onDoubleClick={
                                chain
                                  ? () => {
                                      clearTimeout(detailTimerRef.current)
                                      if (chain.pending) return
                                      resetView()
                                      void chain.choose('exit', line.label, {
                                        key: line.key,
                                        profileId: line.profileId,
                                        label: line.label,
                                      })
                                    }
                                  : undefined
                              }
                            >
                              <td className="col-status">
                                <span
                                  className="line-dot"
                                  tabIndex={0}
                                  role="img"
                                  aria-label={lineStatus.orbLabel}
                                  title={lineStatus.orbLabel}
                                  data-tip={lineStatus.orbLabel}
                                  data-current={lineStatus.isCurrent || undefined}
                                  data-tone={lineStatus.orbTone}
                                />
                              </td>
                              <td>
                                <button
                                  type="button"
                                  data-fav-key={line.key}
                                  onClick={(event) => {
                                    clearTimeout(detailTimerRef.current)
                                    if (!chain || event.detail === 0) {
                                      returnFocusRef.current = {
                                        kind: 'favorite',
                                        key: line.key,
                                      }
                                      setSelection({
                                        kind: 'favorite',
                                        key: line.key,
                                      })
                                    } else if (event.detail === 1) {
                                      detailTimerRef.current = setTimeout(() => {
                                        returnFocusRef.current = {
                                          kind: 'favorite',
                                          key: line.key,
                                        }
                                        setSelection({
                                          kind: 'favorite',
                                          key: line.key,
                                        })
                                      }, 360)
                                    }
                                  }}
                                >
                                  {line.location}
                                  {line.primary ? ' · 主力' : ''}
                                </button>
                              </td>

                              <td>
                                {lineStatus.effectiveSpeed != null
                                  ? lineStatus.effectiveSpeed.toFixed(1)
                                  : '—'}
                              </td>
                              <td
                                data-latency={latencyTier(
                                  lineStatus.effectiveDelay,
                                )}
                              >
                                {lineStatus.effectiveDelay != null
                                  ? lineStatus.effectiveDelay + ' ms'
                                  : '—'}
                              </td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  )}
                </div>
              )}
            </>
          )}
        </section>
      </div>
    </div>
  )
}
