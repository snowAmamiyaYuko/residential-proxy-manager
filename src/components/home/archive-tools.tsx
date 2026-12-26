import { use, useEffect, useRef, useState } from 'react'

import { LineArchiveContext } from '@/hooks/use-line-archive'
import type { lines as LineStrings } from '@/locales/en/home.json'
import {
  getLineEngineBridge,
  type EngineConditions,
  type LineEngineStatus,
} from '@/services/line-engine-bridge'

import { LineDetails } from './line-details'

const SCREEN_STAGES: Record<string, string> = {
  entry: '准备前置入口',
  fetching: '拉取 VPN Gate 候选',
  screening: '并发筛选与测速',
  publishing: '准备发布并等待配置锁',
  committing: '提交中（已进入不可取消提交阶段）',
}

function EnginePanel({
  onOpenRecent,
}: {
  onOpenRecent: (keys: string[]) => void
}) {
  const bridge = getLineEngineBridge()
  const [status, setStatus] = useState<LineEngineStatus | null>(null)
  const [showSettings, setShowSettings] = useState(false)
  const [draft, setDraft] = useState<EngineConditions | null>(null)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')

  useEffect(() => {
    if (!bridge) return
    let cancelled = false
    const sync = async () => {
      try {
        const next = await bridge.status()
        if (cancelled) return
        setStatus(next)
        setDraft((prev) => prev ?? next.conditions)
      } catch {
        // Ignore transient bridge read failures while Toolbox is open.
      }
    }
    void sync()
    const timer = setInterval(() => void sync(), 1500)
    return () => {
      cancelled = true
      clearInterval(timer)
    }
  }, [bridge])

  if (!bridge || !status) return null

  const runAction = async (fn: () => Promise<LineEngineStatus>, okMsg = '') => {
    setBusy(true)
    setNotice('')
    try {
      const next = await fn()
      setStatus(next)
      setDraft(next.conditions)
      if (next.cancelAccepted === false) {
        setNotice('已进入提交阶段，无法取消，正在等待提交完成。')
      } else if (okMsg) {
        setNotice(okMsg)
      }
    } catch (err) {
      setNotice(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="tools-engine">
      <div className="tools-engine-actions">
        <button
          type="button"
          disabled={busy}
          onClick={() =>
            void runAction(() =>
              status.patrol.running
                ? bridge.stopPatrol()
                : bridge.startPatrol(),
            )
          }
        >
          {status.patrol.running
            ? `停止巡检 (${status.patrol.done}/${status.patrol.total})`
            : '立即巡检'}
        </button>
        <button
          type="button"
          disabled={
            busy ||
            (status.screen.running &&
              (status.screen.stage === 'committing' ||
                status.screen.cancellable === false))
          }
          onClick={() =>
            void runAction(() =>
              status.screen.running
                ? bridge.stopScreen()
                : bridge.startScreen(),
            )
          }
        >
          {status.screen.running
            ? status.screen.stage === 'committing' ||
              status.screen.cancellable === false
              ? '提交中（无法取消）'
              : `停止筛选 (${status.screen.done}/${status.screen.total})`
            : '拉取并筛选新线路'}
        </button>
        <button
          type="button"
          onClick={() => {
            setDraft(status.conditions)
            setShowSettings((v) => !v)
          }}
        >
          {showSettings ? '收起引擎设置' : '引擎设置'}
        </button>
      </div>

      <p className="tools-engine-meta">
        内置引擎 · 缓存候选 {status.counts.cachedProfiles} · 冻结冷却{' '}
        {status.counts.frozenCooldowns ?? 0} · 收藏模式{' '}
        {status.conditions.favoriteMode === 'auto' ? '自动追加' : '手动解冻'} ·
        定时巡检{' '}
        {status.conditions.patrolIntervalMinutes
          ? `${status.conditions.patrolIntervalMinutes} 分钟`
          : '关'}
        {status.screen.running && (
          <>
            {' · '}
            {SCREEN_STAGES[status.screen.stage] || status.screen.stage} (
            {status.screen.done}/{status.screen.total}，通过{' '}
            {status.screen.passed})
          </>
        )}
        {!status.screen.running && status.screen.lastAt && (
          <>
            {' · 上次筛选通过 '}
            {status.screen.passed}（发布 {status.screen.published}，清理劣质{' '}
            {status.screen.pruned}
            {status.screen.publishSkipped
              ? `，已跳过自动发布：${
                  status.screen.publishSkipped === 'profile_switched'
                    ? '筛选期间已切换订阅'
                    : status.screen.publishSkipped === 'base_profile_modified'
                      ? '筛选期间基础订阅已修改'
                      : status.screen.publishSkipped
                }`
              : ''}
            ）
            {status.screen.passed > 0 && (
              <>
                {' '}
                <button
                  type="button"
                  onClick={() => onOpenRecent(status.screen.passedKeys ?? [])}
                >
                  查看本轮通过
                </button>
              </>
            )}
          </>
        )}
      </p>

      {(notice || status.patrol.lastIssue || status.screen.lastError) && (
        <p role="status" className="tools-engine-notice">
          {notice || status.screen.lastError || status.patrol.lastIssue}
        </p>
      )}

      {showSettings && draft && (
        <div className="tools-engine-form">
          <label>
            <span>收藏模式</span>
            <select
              value={draft.favoriteMode || 'manual'}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  favoriteMode: e.target.value as 'manual' | 'auto',
                })
              }
            >
              <option value="manual">手动（冻结30天）</option>
              <option value="auto">自动追加收藏</option>
            </select>
          </label>
          <label>
            <span>定时巡检</span>
            <select
              value={draft.patrolIntervalMinutes}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  patrolIntervalMinutes: Number(e.target.value),
                })
              }
            >
              <option value={0}>关闭</option>
              <option value={30}>30 分钟</option>
              <option value={60}>60 分钟</option>
              <option value={120}>2 小时</option>
              <option value={360}>6 小时</option>
            </select>
          </label>
          <label>
            <span>自动筛选</span>
            <select
              value={draft.screenIntervalHours}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  screenIntervalHours: Number(e.target.value),
                })
              }
            >
              <option value={0}>仅手动</option>
              <option value={2}>2 小时</option>
              <option value={5}>5 小时</option>
              <option value={7}>7 小时</option>
              <option value={10}>10 小时</option>
              <option value={14}>14 小时</option>
              <option value={17}>17 小时</option>
            </select>
          </label>
          <label>
            <span>最高风险分</span>
            <input
              type="number"
              min={0}
              max={100}
              value={draft.maxFraudScore}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  maxFraudScore: Math.max(
                    0,
                    Math.min(100, Number(e.target.value) || 0),
                  ),
                })
              }
            />
          </label>
          <label>
            <span>最低 Mbps</span>
            <input
              type="number"
              min={0}
              max={10000}
              value={draft.minMbps}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  minMbps: Math.max(0, Number(e.target.value) || 0),
                })
              }
            />
          </label>
          <label>
            <span>最高延迟 ms</span>
            <input
              type="number"
              min={0}
              max={16000}
              value={draft.maxDelayMs}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  maxDelayMs: Math.max(0, Number(e.target.value) || 0),
                })
              }
            />
          </label>
          <label>
            <span>发布上限</span>
            <input
              type="number"
              min={1}
              max={100}
              value={draft.publishLimit}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  publishLimit: Math.max(
                    1,
                    Math.min(100, Number(e.target.value) || 1),
                  ),
                })
              }
            />
          </label>
          <label>
            <span>并发数</span>
            <input
              type="number"
              min={1}
              max={8}
              value={draft.parallel}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  parallel: Math.max(
                    1,
                    Math.min(8, Number(e.target.value) || 1),
                  ),
                })
              }
            />
          </label>
          <label className="tools-engine-check">
            <input
              type="checkbox"
              checked={draft.requireResidential}
              onChange={(e) =>
                setDraft({ ...draft, requireResidential: e.target.checked })
              }
            />
            <span>仅保留住宅 IP</span>
          </label>
          <div className="tools-engine-save">
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                void runAction(
                  () => bridge.updateConditions(draft),
                  '引擎条件已保存',
                )
              }
            >
              保存引擎设置
            </button>
          </div>
        </div>
      )}
    </div>
  )
}

export function ArchiveTools({
  text: t,
  library,
  openLibrary,
}: {
  text: typeof LineStrings
  library: boolean
  openLibrary: () => void
}) {
  const { archive, reading, failed, choose, importFiles, refresh, forget } =
    use(LineArchiveContext)!
  const fileRef = useRef<HTMLInputElement>(null)
  const [query, setQuery] = useState('')
  const [selected, setSelected] = useState('')
  const [sortByLatest, setSortByLatest] = useState(false)
  const [onlyUnfavorited, setOnlyUnfavorited] = useState(false)
  const [roundKeys, setRoundKeys] = useState<string[] | null>(null)
  const search = query.trim().toLowerCase()
  const lines = archive?.lines ?? []
  const latestRoundLines = lines.filter((line) => line.inLatestRound)
  const displayPool = latestRoundLines.length > 0 ? latestRoundLines : lines
  const current = lines.find((line) => line.key === selected)
  if (library) {
    const roundSet = roundKeys?.length ? new Set(roundKeys) : null
    const sourceLines = roundSet
      ? lines.filter((line) => roundSet.has(line.key))
      : displayPool
    const results = sourceLines
      .filter(
        (line) =>
          (!onlyUnfavorited || !line.favorite) &&
          [line.location, line.ip, line.protocol].some((value) =>
            value.toLowerCase().includes(search),
          ),
      )
      .sort((a, b) =>
        sortByLatest
          ? (b.measured || '').localeCompare(a.measured || '') ||
            (a.risk ?? 101) - (b.risk ?? 101) ||
            (b.speed ?? -1) - (a.speed ?? -1)
          : (a.risk ?? 101) - (b.risk ?? 101) ||
            (b.speed ?? -1) - (a.speed ?? -1) ||
            (a.delay ?? Infinity) - (b.delay ?? Infinity),
      )
    return (
      <div className="line-home tool-history">
        {current ? (
          <LineDetails
            line={current}
            text={t}
            check={archive?.checks.find((check) => check.key === selected)}
            close={() => setSelected('')}
          />
        ) : (
          <>
            <div className="line-search">
              <input
                type="search"
                aria-label={t.locate}
                placeholder={t.locate}
                value={query}
                onChange={(event) => setQuery(event.target.value)}
              />
              <button type="button" onClick={() => setSortByLatest((v) => !v)}>
                {sortByLatest ? '最新通过优先' : 'IP 纯净度优先'}
              </button>
              <button
                type="button"
                aria-pressed={onlyUnfavorited}
                onClick={() => setOnlyUnfavorited((v) => !v)}
              >
                {onlyUnfavorited ? '✓ 仅看未收藏' : '仅看未收藏'}
              </button>
              {roundSet && (
                <button type="button" onClick={() => setRoundKeys(null)}>
                  返回最近一轮
                </button>
              )}
              <span>
                {results.length} / {sourceLines.length}
              </span>
            </div>
            {archive?.archivedReports ? (
              <p className="tools-engine-meta">
                仅显示最近一轮通过记录（全部 {archive.archivedReports}{' '}
                轮历史报告已按 CSV
                文件保存；手动模式下点地名「加入收藏」即可解冻）
              </p>
            ) : null}
            {results.length ? (
              <div className="line-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>{t.area}</th>
                      <th>{t.cachedIp}</th>
                      <th>{t.risk}</th>
                      <th>{t.speed} Mbps</th>
                      <th>{t.delay}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {results.map((line) => (
                      <tr key={line.key}>
                        <td>
                          <button
                            type="button"
                            onClick={() => setSelected(line.key)}
                          >
                            {line.favorite ? '★ ' : ''}
                            {line.location}
                          </button>
                        </td>
                        <td>{line.ip || '—'}</td>
                        <td>{line.risk ?? '—'}</td>
                        <td>{line.speed?.toFixed(1) ?? '—'}</td>
                        <td>
                          {line.delay === null ? '—' : line.delay + ' ms'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p>{t.noLines}</p>
            )}
          </>
        )}
      </div>
    )
  }
  return (
    <section className="tools-archive">
      <strong>{t.archive}</strong>
      <p>
        {archive
          ? t.favorites +
            ' · ' +
            lines.filter((line) => line.favorite).length +
            '　最近通过 · ' +
            latestRoundLines.length +
            (archive.archivedReports
              ? `（历史报告文件 ${archive.archivedReports} 份）`
              : '')
          : t.selectState}
      </p>
      <input
        ref={fileRef}
        hidden
        type="file"
        multiple
        onClick={(e) => {
          e.currentTarget.webkitdirectory = true
        }}
        onChange={(e) => {
          const input = e.currentTarget
          if (input.files?.length) void importFiles(input.files)
          input.value = ''
        }}
      />
      <div>
        <button
          type="button"
          disabled={reading}
          onClick={() => void choose(fileRef.current)}
        >
          {archive ? t.change : t.choose}
        </button>
        {refresh && (
          <button
            type="button"
            disabled={reading}
            onClick={() => void refresh()}
          >
            {t.refresh}
          </button>
        )}
        {archive && (
          <>
            <button
              type="button"
              onClick={() => {
                setSelected('')
                setQuery('')
                setRoundKeys(null)
                openLibrary()
              }}
            >
              最近通过 · {t.locate}
            </button>
            <button type="button" disabled={reading} onClick={forget}>
              {t.disconnect}
            </button>
          </>
        )}
      </div>
      <EnginePanel
        onOpenRecent={(keys) => {
          setSelected('')
          setQuery('')
          setSortByLatest(false)
          setRoundKeys(keys.length ? keys : null)
          openLibrary()
        }}
      />
      {reading && <p role="status">{t.loading}</p>}
      {failed && <p role="alert">{t.failedRead}</p>}
      {archive && (archive.unmatched > 0 || archive.unreadable > 0) && (
        <p role="alert">
          {t.badFiles} {archive.unreadable} · {t.partial} {archive.unmatched}
        </p>
      )}
    </section>
  )
}
