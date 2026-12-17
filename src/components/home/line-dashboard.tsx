import { useRef, useState } from 'react'

import flowersFaces from '@/assets/image/line-home/flowers-faces.webp'
import flowers from '@/assets/image/line-home/flowers.webp'
import starsFaces from '@/assets/image/line-home/stars-faces.webp'
import stars from '@/assets/image/line-home/stars.webp'
import { useLineArchive } from '@/hooks/use-line-archive'
import { useLocalStorage } from '@/hooks/use-local-storage'
import type { lines as LineStrings } from '@/locales/en/home.json'
import type { Check, LineRecord } from '@/services/line-archive'

import './line-dashboard.scss'

type Labels = typeof LineStrings
const skins = [
  { id: 'sun', art: flowers, faces: flowersFaces },
  { id: 'moon', art: stars, faces: starsFaces },
] as const
const poses = [
  'onlineFace',
  'scanFace',
  'foundFace',
  'lostFace',
  'backFace',
  'sleepFace',
] as const
const timeOf = (stamp: string | number | undefined) => {
  if (!stamp) return '—'
  const date = new Date(stamp)
  return Number.isFinite(date.valueOf()) ? date.toLocaleString() : '—'
}

interface Props {
  text: Labels
  runtime?: {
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

function LineDetails({
  line,
  text,
  check,
  close,
}: {
  line: LineRecord
  text: Labels
  check?: Check
  close: () => void
}) {
  const rows = [
    [text.area, line.location],
    [text.cachedIp, line.ip || '—'],
    [text.protocol, 'OpenVPN · ' + line.protocol],
    [text.measured, timeOf(line.measured)],
    [text.risk, line.risk ?? '—'],
    [text.speed, line.speed === null ? '—' : line.speed + ' Mbps'],
    [text.delay, line.delay === null ? '—' : line.delay + ' ms'],
    [text.currentCheck, timeOf(check?.at)],
    [text.checkedIp, check?.ip || '—'],
    [text.status, check ? text[check.state] : text.untested],
  ]
  return (
    <div className="line-detail">
      <div>
        <strong>{text.detail}</strong>
        <button type="button" onClick={close}>
          {text.close}
        </button>
      </div>
      <dl>
        {rows.map(([name, value]) => (
          <div key={name}>
            <dt>{name}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
    </div>
  )
}

export function LineDashboard({ text: t, runtime }: Props) {
  const [skinId, setSkin] = useLocalStorage<string>('line-home-skin', 'sun')
  const [opacity, setOpacity] = useLocalStorage<number>('line-home-opacity', 0)
  const [tab, setTab] = useState<'favorites' | 'tested' | 'patrol' | 'chains'>(
    'favorites',
  )
  const [query, setQuery] = useState('')
  const [focusKey, setFocusKey] = useState('')
  const [preview, setPreview] = useState<number | null>(null)
  const { archive, reading, failed, choose, importFiles, refresh, forget } =
    useLineArchive()
  const fileRef = useRef<HTMLInputElement>(null)
  const skin = skins.find((item) => item.id === skinId) ?? skins[0]
  const shade = Number.isFinite(opacity)
    ? Math.min(100, Math.max(0, opacity))
    : 0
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
  const search = query.trim().toLowerCase()
  const match = (line: LineRecord) =>
    [line.location, line.ip, line.protocol, latest.get(line.key)?.ip].some(
      (value) => value?.toLowerCase().includes(search),
    )
  const visible = (tab === 'favorites' ? favorites : lines).filter(match)
  const recent = checks.filter(
    (check) => match(byKey.get(check.key)!) || check.ip?.includes(search),
  )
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
    ? (['favorites', 'tested', 'patrol', 'chains'] as const)
    : (['favorites', 'tested', 'patrol'] as const)
  const itemCount =
    tab === 'patrol'
      ? recent.length
      : tab === 'chains'
        ? runtime?.chains.length
        : visible.length
  const chainName = (name: string) => byName.get(name)?.location || name
  const note = active
    ? [
        current?.ip || active.ip,
        'OpenVPN',
        current ? timeOf(current.at) : timeOf(active.measured),
      ]
        .filter(Boolean)
        .join(' · ')
    : archive
      ? [
          t.favorites + ' ' + favorites.length,
          t.tested + ' ' + lines.length,
          t.patrol + ' ' + checks.length,
        ].join('　·　')
      : t.safe
  function resetView() {
    setFocusKey('')
    setQuery('')
    setPreview(null)
  }
  const pick = () => {
    resetView()
    void choose(fileRef.current)
  }
  return (
    <div className="line-home" data-skin={skin.id}>
      <div className="line-toolbar">
        <strong>{t.title}</strong>
        <div className="line-tools">
          <label className="line-skin">
            <span aria-hidden="true">{skin.id === 'sun' ? '☼' : '☾'}</span>
            <select
              aria-label={t.skin}
              value={skin.id}
              onChange={(e) => setSkin(e.target.value)}
            >
              {skins.map((item) => (
                <option key={item.id} value={item.id}>
                  {t[item.id]}
                </option>
              ))}
            </select>
          </label>
          <label className="line-fade">
            <span>{t.shade}</span>
            <input
              type="range"
              min={0}
              max={100}
              step={1}
              value={shade}
              onChange={(e) => setOpacity(e.target.valueAsNumber)}
            />
            <output>{shade}%</output>
          </label>
        </div>
      </div>
      <div className="line-page">
        <div
          className="line-landscape"
          style={{ backgroundImage: 'url(' + skin.art + ')' }}
        />
        <div className="line-tint" style={{ opacity: shade / 100 }} />
        <div
          className="line-art"
          style={{ backgroundImage: 'url(' + skin.art + ')' }}
        />
        <div className="line-work">
          <div className="line-bar">
            <span
              className="line-state"
              data-tone={
                runtime?.running === false
                  ? 'down'
                  : runtime?.running
                    ? 'up'
                    : ''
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
                    {runtime.tun === undefined
                      ? '—'
                      : runtime.tun
                        ? t.on
                        : t.off}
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
                  backgroundImage: 'url(' + skin.faces + ')',
                  backgroundPosition:
                    (face % 3) * 50 + '% ' + (face >= 3 ? 100 : 0) + '%',
                }}
              />
            </button>
            <div className="line-info" aria-live="polite">
              <div
                className="line-state"
                data-tone={
                  broken ? 'down' : checking ? 'uncertain' : chosen ? 'up' : ''
                }
              >
                {status}
              </div>
              <h2>
                {chosen ? chosen.nodes.map(chainName).join(' → ') : t.archive}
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
          <div className="line-actions">
            <input
              ref={fileRef}
              hidden
              type="file"
              multiple
              onChange={(event) => {
                const input = event.currentTarget
                if (input.files?.length) void importFiles(input.files)
                input.value = ''
              }}
              onClick={(event) => {
                event.currentTarget.webkitdirectory = true
              }}
            />
            <button
              type="button"
              className="line-primary"
              onClick={pick}
              disabled={reading}
            >
              {archive ? t.change : t.choose}
            </button>
            {refresh && (
              <button
                type="button"
                onClick={() => void refresh()}
                disabled={reading}
              >
                {t.refresh}
              </button>
            )}
            {archive && (
              <button
                type="button"
                onClick={() => {
                  resetView()
                  forget()
                }}
                disabled={reading}
              >
                {t.disconnect}
              </button>
            )}
            {runtime && (
              <button type="button" onClick={runtime.onManage}>
                {t.proxies} →
              </button>
            )}
          </div>
          {archive && (archive.unreadable > 0 || archive.unmatched > 0) && (
            <div role="alert">
              {t.badFiles} {archive.unreadable} · {t.partial}{' '}
              {archive.unmatched}
            </div>
          )}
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
              <span>{itemCount}</span>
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
                {failed ? t.failedRead : reading ? t.loading : t.selectState}
              </div>
            ) : (
              <>
                <div className="line-search">
                  <input
                    type="search"
                    placeholder={t.locate}
                    aria-label={t.locate}
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                  />
                  <span>
                    {tab === 'patrol'
                      ? t.currentCheck + ' ' + timeOf(archive.checkedAt)
                      : t.history}
                  </span>
                </div>
                {!itemCount ? (
                  <div className="line-empty">
                    {tab === 'patrol' && !search ? t.noPatrol : t.noLines}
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
                              <td>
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
                            <th>{t.currentCheck}</th>
                            <th>{t.area}</th>
                            <th>{t.ip}</th>
                            <th>{t.risk}</th>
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
                              : check
                                ? t[check.state]
                                : line.favorite
                                  ? t.untested
                                  : t.past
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
                                <td>{line.ip || '—'}</td>
                                <td>{line.risk ?? '—'}</td>
                                <td>{line.speed?.toFixed(1) ?? '—'}</td>
                                <td>
                                  {line.delay === null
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
    </div>
  )
}
