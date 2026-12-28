import { use, useState, useEffect, useRef } from 'react'

import type { useHomeChain } from '@/hooks/use-home-chain'
import { LineArchiveContext } from '@/hooks/use-line-archive'
import type { Check } from '@/services/line-archive'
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

function latencyTier(ms: number | null | undefined) {
  if (ms == null) return undefined
  if (ms < 100) return 'fast'
  if (ms < 200) return 'good'
  if (ms <= 500) return 'slow'
  return 'bad'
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

function orbRank(orbTone: string, isCurrent: boolean) {
  if (isCurrent && orbTone === 'up') return 0
  if (orbTone === 'up') return 1
  if (orbTone === 'checking') return 2
  if (orbTone === 'down') return 4
  return 3
}

export function LineDashboard({ text: rawText, runtime }: Props) {
  const t = resolveLineLabels(rawText)
  const [tab, setTab] = useState<'favorites' | 'patrol'>('favorites')
  const [picker, setPicker] = useState<'front' | 'exit'>()
  const detailTimerRef = useRef<ReturnType<typeof setTimeout> | undefined>(
    undefined,
  )
  useEffect(() => () => clearTimeout(detailTimerRef.current), [])
  const [focusKey, setFocusKey] = useState('')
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
  const byName = new Map(lines.map((line) => [line.label, line]))
  const favorites = lines.filter((line) => line.favorite)
  const checks = (archive?.checks ?? []).filter((item) => byKey.has(item.key))
  const latest = new Map<string, Check>()
  for (const check of checks)
    if (!latest.has(check.key)) latest.set(check.key, check)
  const selected = byKey.get(focusKey)
  const chain = runtime?.chain
  const front = chain?.front
  const exit = chain?.exit
  const routeInactive = Boolean(
    chain?.routeStatus && !chain.routeStatus.targetCarriesDefaultTraffic,
  )
  const active = exit && !routeInactive ? byName.get(exit) : undefined
  const activeCheck = active ? latest.get(active.key) : undefined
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
  const orbToneFor = (line: (typeof lines)[number]) => {
    const check = latest.get(line.key)
    const changed = Boolean(check?.ip && line.ip && check.ip !== line.ip)
    if (checkingKeys.has(line.key)) return 'checking'
    if (changed) return 'uncertain'
    if (check?.state === 'failed') return 'down'
    if (line === active) return 'up'
    return tone(check?.state)
  }
  const visible = [...favorites].sort((a, b) => {
    const rankDiff =
      orbRank(orbToneFor(a), a === active) -
      orbRank(orbToneFor(b), b === active)
    if (rankDiff !== 0) return rankDiff
    const delayA = latest.get(a.key)?.ms ?? a.delay ?? Infinity
    const delayB = latest.get(b.key)?.ms ?? b.delay ?? Infinity
    return (
      delayA - delayB ||
      (b.speed ?? -1) - (a.speed ?? -1) ||
      (a.risk ?? 101) - (b.risk ?? 101)
    )
  })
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
  const itemCount = tab === 'patrol' ? recent.length : visible.length
  const offline = visible.filter(
    (line) => latest.get(line.key)?.state === 'failed',
  ).length
  function openPicker(side: 'front' | 'exit') {
    if (!chain || chain.pending) return
    if (chain.advanced) {
      runtime?.onManage()
      return
    }
    chain.clearResult()
    clearDiscovered()
    setPreview(null)
    setPicker(side)
  }
  function resetView() {
    clearTimeout(detailTimerRef.current)
    clearDiscovered()
    setFocusKey('')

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
                close={() => setPicker(undefined)}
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
        <section className="line-board">
          <div className="line-tabs">
            {tabs.map((key) => (
              <button
                type="button"
                key={key}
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
          {selected ? (
            <LineDetails
              line={selected}
              text={t}
              check={latest.get(selected.key)}
              close={() => setFocusKey('')}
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
                        {recent.map((check) => (
                          <tr key={check.at + check.key}>
                            <td>{timeOf(check.at)}</td>
                            <td>
                              <button
                                type="button"
                                onClick={() => setFocusKey(check.key)}
                              >
                                {byKey.get(check.key)?.location}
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
                        ))}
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
                        {visible.map((line) => {
                          const check = latest.get(line.key)
                          const changed =
                            check?.ip && line.ip && check.ip !== line.ip
                          const inspecting = checkingKeys.has(line.key)
                          const label = inspecting
                            ? t.checking
                            : changed
                              ? t.changed
                              : check?.state === 'failed'
                                ? t.offline
                                : line === active
                                  ? t.enabled
                                  : check
                                    ? t[check.state]
                                    : t.untested
                          return (
                            <tr
                              key={line.key}
                              data-active={line === active}
                              onDoubleClick={
                                chain
                                  ? () => {
                                      if (chain.pending) return
                                      resetView()
                                      void chain.choose('exit', line.label)
                                    }
                                  : undefined
                              }
                            >
                              <td className="col-status">
                                <span
                                  className="line-dot"
                                  tabIndex={0}
                                  role="img"
                                  aria-label={label}
                                  data-tip={label}
                                  data-current={line === active || undefined}
                                  data-tone={
                                    inspecting
                                      ? 'checking'
                                      : changed
                                        ? 'uncertain'
                                        : check?.state === 'failed'
                                          ? 'down'
                                          : line === active
                                            ? 'up'
                                            : tone(check?.state)
                                  }
                                />
                              </td>
                              <td>
                                <button
                                  type="button"
                                  onClick={(event) => {
                                    clearTimeout(detailTimerRef.current)
                                    if (!chain || event.detail === 0)
                                      setFocusKey(line.key)
                                    else if (event.detail === 1)
                                      detailTimerRef.current = setTimeout(
                                        () => setFocusKey(line.key),
                                        360,
                                      )
                                  }}
                                >
                                  {line.location}
                                </button>
                              </td>

                              <td>
                                {changed || check?.state === 'failed'
                                  ? '—'
                                  : (line.speed?.toFixed(1) ?? '—')}
                              </td>
                              <td
                                data-latency={
                                  changed || check?.state === 'failed'
                                    ? undefined
                                    : latencyTier(check?.ms ?? line.delay)
                                }
                              >
                                {changed ||
                                check?.state === 'failed' ||
                                (check?.ms ?? line.delay) === null
                                  ? '—'
                                  : (check?.ms ?? line.delay) + ' ms'}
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
