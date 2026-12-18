import { use, useState } from 'react'

import { LineArchiveContext } from '@/hooks/use-line-archive'
import type { lines as LineStrings } from '@/locales/en/home.json'
import type { Check } from '@/services/line-archive'
import { lineLocation, timeOf } from '@/utils/line-location'

import { LineDetails } from './line-details'

import './line-dashboard.scss'

type Labels = typeof LineStrings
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
    showChain: boolean
    running: boolean | undefined
    mode: string
    proxy: boolean
    tun: boolean | undefined
    chains: { group: string; nodes: string[]; enabled: boolean }[]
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

export function LineDashboard({ text: t, runtime }: Props) {
  const [tab, setTab] = useState<'favorites' | 'patrol' | 'chains'>(
    runtime?.showChain ? 'chains' : 'favorites',
  )
  const [focusKey, setFocusKey] = useState('')
  const [preview, setPreview] = useState<number | null>(null)
  const { archive, reading, failed } = use(LineArchiveContext)!
  const lines = archive?.lines ?? []
  const byKey = new Map(lines.map((line) => [line.key, line]))
  const byName = new Map(lines.map((line) => [line.label, line]))
  const favorites = lines.filter((line) => line.favorite)
  const checks = (archive?.checks ?? []).filter((item) => byKey.has(item.key))
  const latest = new Map<string, Check>()
  for (const check of checks)
    if (!latest.has(check.key)) latest.set(check.key, check)
  const selected = byKey.get(focusKey)
  const chosen = runtime?.chains.find((chain) => chain.enabled)
  const exit = chosen?.nodes.at(-1)
  const active = exit ? byName.get(exit) : undefined
  const activeCheck = active ? latest.get(active.key) : undefined
  const current =
    activeCheck?.at === archive?.checkedAt ? activeCheck : undefined
  const checking = archive?.checking || reading
  const change = !!current?.ip && !!active?.ip && current.ip !== active.ip
  const visible = favorites
  const recent = checks
  const state = !runtime
    ? t.readOnly
    : runtime.running === undefined
      ? '—'
      : runtime.running
        ? t.coreRunning
        : t.coreStopped
  const broken = runtime?.running === false || current?.state === 'failed'
  function autoPose() {
    if (broken) return 3
    if (checking) return 1
    if (current?.state === 'recovered') return 4
    if (chosen) return 0
    if (archive && favorites.length) return 2
    return 5
  }
  const activity = autoPose()
  const face = preview ?? activity
  const status = broken
    ? runtime?.running === false
      ? t.coreStopped
      : t.failed
    : checking
      ? t.checking
      : chosen
        ? t.active
        : archive
          ? t.history
          : t.idle
  function message() {
    if (failed) return t.failedRead
    if (reading) return t.loading
    if (current?.state === 'failed') return t.warning
    if (checking) return t.checkingNote
    if (activity === 4) return t.back
    if (!archive) return t.welcome
    if (!checks.length || (chosen && !current)) return t.pastNote
    if (runtime && !chosen) return t.rest
    return t.checked
  }
  const tabs = runtime
    ? (['favorites', 'patrol', 'chains'] as const)
    : (['favorites', 'patrol'] as const)
  const itemCount =
    tab === 'patrol'
      ? recent.length
      : tab === 'chains'
        ? runtime?.chains.length
        : visible.length
  const chainName = (name: string) => {
    const location = byName.get(name)?.location
    if (location && location !== '—') return location
    const region = name.startsWith('OVPN ')
      ? name.split(' | ').find((field) => field.startsWith('JP '))
      : undefined
    return region ? lineLocation('JP', region.slice(3), '') : name
  }
  const offline = visible.filter(
    (line) => latest.get(line.key)?.state === 'failed',
  ).length
  const note = active
    ? [
        current?.ip || active.ip,
        'OpenVPN',
        active.delay === null || change ? '' : active.delay + ' ms',
      ]
        .filter(Boolean)
        .join('　·　')
    : archive
      ? [
          t.favorites + ' ' + favorites.length,
          t.tested + ' ' + lines.length,
          t.patrol + ' ' + checks.length,
        ].join('　·　')
      : t.safe
  function resetView() {
    setFocusKey('')

    setPreview(null)
  }
  return (
    <div className="line-home">
      <div className="line-work">
        <div className="line-bar">
          <span
            className="line-state"
            data-tone={
              runtime?.running === false ? 'down' : runtime?.running ? 'up' : ''
            }
          >
            {state}
          </span>
          {runtime ? (
            <>
              <span>
                {t.system} <b>{runtime.proxy ? t.on : t.off}</b>
              </span>
              <span>
                TUN{' '}
                <b>
                  {runtime.tun === undefined ? '—' : runtime.tun ? t.on : t.off}
                </b>
              </span>
              <span>{runtime.mode}</span>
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
                broken ? 'down' : checking ? 'checking' : chosen ? 'up' : ''
              }
            >
              {status}
              {checking && archive?.progress && (
                <span className="line-progress">
                  {t.completed} {archive.progress.done} /{' '}
                  {archive.progress.total}
                </span>
              )}
            </div>
            <h2>
              {chosen
                ? chosen.nodes.map((item, index) => (
                    <span key={item}>
                      {index > 0 && <span className="line-arrow">→</span>}
                      {chainName(item)}
                    </span>
                  ))
                : t.archive}
            </h2>
            <div className="line-meta">{note}</div>
            <div className="line-speech">
              {change ? t.changed + ' · ' : ''}
              {message()}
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
          ) : tab === 'chains' ? (
            <div className="line-chains">
              {runtime && (
                <button type="button" onClick={runtime.onManage}>
                  {t.proxies} →
                </button>
              )}

              {runtime?.chains.length ? (
                runtime.chains.map((chain) => (
                  <div key={chain.group}>
                    <strong>{chain.group}</strong> ·{' '}
                    {chain.enabled ? t.enabled : t.saved}
                    <p>{chain.nodes.map(chainName).join(' → ')}</p>
                  </div>
                ))
              ) : (
                <p className="line-empty">{t.noChain}</p>
              )}
            </div>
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
                          <th>{t.status}</th>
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
                            <td>
                              <span
                                className="line-state"
                                data-tone={tone(check.state)}
                              >
                                {t[check.state]}
                              </span>
                            </td>
                            <td>{check.ip || '—'}</td>
                            <td>{check.ms == null ? '—' : check.ms + ' ms'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  ) : (
                    <table>
                      <thead>
                        <tr>
                          <th>{t.status}</th>
                          <th>{t.area}</th>

                          <th>{t.protocol}</th>

                          <th>{t.speed} Mbps</th>
                          <th>{t.delay}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visible.map((line) => {
                          const check = latest.get(line.key)
                          const changed =
                            check?.ip && line.ip && check.ip !== line.ip
                          const label = changed
                            ? t.changed
                            : check?.state === 'failed'
                              ? t.offline
                              : line === active
                                ? t.enabled
                                : check
                                  ? t[check.state]
                                  : t.untested
                          return (
                            <tr key={line.key} data-active={line === active}>
                              <td>
                                <span
                                  className="line-state"
                                  data-tone={
                                    changed ? 'uncertain' : tone(check?.state)
                                  }
                                >
                                  {label}
                                </span>
                              </td>
                              <td>
                                <button
                                  type="button"
                                  onClick={() => setFocusKey(line.key)}
                                >
                                  {line.location}
                                </button>
                              </td>

                              <td>OpenVPN</td>

                              <td>
                                {changed || check?.state === 'failed'
                                  ? '—'
                                  : (line.speed?.toFixed(1) ?? '—')}
                              </td>
                              <td>
                                {changed ||
                                check?.state === 'failed' ||
                                line.delay === null
                                  ? '—'
                                  : line.delay + ' ms'}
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
