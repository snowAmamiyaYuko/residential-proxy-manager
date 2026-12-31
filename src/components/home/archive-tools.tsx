import { use, useEffect, useRef, useState } from 'react'

import { LineArchiveContext } from '@/hooks/use-line-archive'
import type { lines as LineStrings } from '@/locales/en/home.json'
import {
  getLineEngineBridge,
  getSharedLineEngineCoordinator,
  type EngineConditions,
  type LineEngineStatus,
} from '@/services/line-engine-bridge'
import { timeOf } from '@/utils/line-location'

import { LineDetails } from './line-details'

const SCREEN_STAGES: Record<string, string> = {
  entry: '准备前置入口',
  fetching: '拉取 VPN Gate 候选',
  preprobing: '预筛端口探活',
  screening: '并发筛选与测速',
  publishing: '准备发布并等待配置锁',
  committing: '提交中（已进入不可取消提交阶段）',
}

function formatRoundTimeLabel(round?: string | null, at?: number | null) {
  if (typeof at === 'number' && Number.isFinite(at)) {
    const d = new Date(at)
    const pad = (n: number) => String(n).padStart(2, '0')
    return `${pad(d.getHours())}:${pad(d.getMinutes())}`
  }
  if (round) {
    const m = /^\d{4}-\d\d-\d\d_(\d\d)-(\d\d)-/.exec(round)
    if (m) return `${m[1]}:${m[2]}`
  }
  return ''
}

function describeDownloadFallback(
  downloadFailed?: boolean,
  totalTested?: number,
  outcome?: string | null,
): string {
  if (!downloadFailed) return ''
  const usedCachedCandidates =
    typeof totalTested === 'number' &&
    Number.isFinite(totalTested) &&
    totalTested > 0 &&
    outcome !== 'no_candidates'
  return usedCachedCandidates
    ? '（拉取失败，已复用缓存候选）'
    : '（拉取失败，无可用缓存候选）'
}

function describeScreenOutcome(
  screen: LineEngineStatus['screen'],
): string {
  const when = formatRoundTimeLabel(screen.lastReportRound, screen.lastAt)
  const prefix = when ? `最近筛选 ${when}` : '最近筛选'
  const outcome = screen.lastStatus || screen.lastOutcome
  const dlNote = describeDownloadFallback(
    screen.downloadFailed,
    screen.totalTested,
    outcome,
  )
  if (outcome === 'cancelled') {
    return `${prefix}已取消${dlNote}`
  }
  if (outcome === 'failed') {
    return `${prefix}执行失败${dlNote}${screen.lastError ? `：${screen.lastError}` : ''}`
  }
  if (outcome === 'no_candidates') {
    if (
      typeof screen.preProbeDropped === 'number' &&
      screen.preProbeDropped > 0
    ) {
      return `${prefix}${dlNote}：预筛跳过 ${screen.preProbeDropped} 个明确拒绝端口，无剩余候选可测`
    }
    return `${prefix}无可测候选${dlNote}`
  }
  const preNotes: string[] = []
  if (
    typeof screen.preProbeDropped === 'number' &&
    screen.preProbeDropped > 0
  ) {
    preNotes.push(`预筛跳过 ${screen.preProbeDropped} 个不可达端口`)
  }
  if (screen.preProbeFrontDegraded) {
    preNotes.push('前置探活降级已保底保留全部候选')
  }
  const preDropped = preNotes.length ? `${preNotes.join('、')}、` : ''
  const tested = Number.isFinite(screen.totalTested)
    ? `测 ${screen.totalTested} 条、`
    : ''
  const skipText = screen.publishSkipped
    ? `，已跳过自动发布：${
        screen.publishSkipped === 'profile_switched'
          ? '筛选期间已切换订阅'
          : screen.publishSkipped === 'base_profile_modified'
            ? '筛选期间基础订阅已修改'
            : screen.publishSkipped
      }`
    : ''
  return `${prefix}${dlNote}：${preDropped}${tested}通过 ${screen.passed}（发布 ${screen.published}，清理劣质 ${screen.pruned}${skipText}）`
}

function EnginePanel({
  onOpenRecent,
}: {
  onOpenRecent: (keys?: string[]) => void
}) {
  const bridge = getLineEngineBridge()
  const coordinator = getSharedLineEngineCoordinator()
  const [status, setStatus] = useState<LineEngineStatus | null>(
    () => coordinator?.getSnapshot() ?? null,
  )
  const [showSettings, setShowSettings] = useState(false)
  const [draft, setDraft] = useState<EngineConditions | null>(
    () => coordinator?.getSnapshot()?.conditions ?? null,
  )
  const draftDirtyRef = useRef(false)
  // E3 · UI-05: Monotonic draft generation so a slow save response for an
  // earlier draft (e.g. risk=13) NEVER overwrites newer in-flight edits (e.g. 27)
  // or falsely clears the dirty state.
  const draftVersionRef = useRef(0)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')

  useEffect(() => {
    if (!coordinator) return
    return coordinator.subscribe((next) => {
      setStatus(next)
      if (!draftDirtyRef.current) {
        setDraft((prev) => prev ?? next.conditions)
      }
    })
  }, [coordinator])

  if (!bridge || !coordinator || !status) return null

  const updateDraftField = (patch: Partial<EngineConditions>) => {
    draftVersionRef.current += 1
    draftDirtyRef.current = true
    setDraft((prev) => (prev ? { ...prev, ...patch } : prev))
  }

  const runAction = async (
    fn: (b: NonNullable<typeof bridge>) => Promise<LineEngineStatus>,
    { okMsg = '', resetDraft = false } = {},
  ) => {
    const submittedDraftVersion = draftVersionRef.current
    setBusy(true)
    setNotice('')
    try {
      // D1 · P1-10: Adopt only the coordinator's monotonically accepted `latest`
      // snapshot (never overwrite panel state with a rejected late action response).
      const outcome = await coordinator.runAction(fn)
      const draftChangedDuringSave =
        resetDraft && draftVersionRef.current !== submittedDraftVersion
      if (outcome.latest) {
        setStatus(outcome.latest)
        if (resetDraft) {
          if (!draftChangedDuringSave) {
            draftDirtyRef.current = false
            setDraft(outcome.latest.conditions)
          }
        } else if (!draftDirtyRef.current) {
          setDraft(outcome.latest.conditions)
        }
      }
      if (outcome.response.cancelAccepted === false) {
        setNotice('已进入提交阶段，无法取消，正在等待提交完成。')
      } else if (draftChangedDuringSave) {
        setNotice('已保存上一版本，当前还有未保存修改，请再次点击保存。')
      } else if (okMsg) {
        setNotice(okMsg)
      }
    } catch (err) {
      setNotice(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  const hasCurrentRoundPasses =
    status.screen.passed > 0 && (status.screen.passedKeys?.length ?? 0) > 0

  return (
    <div className="tools-engine">
      <div className="tools-engine-actions">
        <button
          type="button"
          disabled={busy}
          onClick={() =>
            void runAction((b) =>
              status.patrol.running ? b.stopPatrol() : b.startPatrol(),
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
            void runAction((b) =>
              status.screen.running ? b.stopScreen() : b.startScreen(),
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
            if (!showSettings && !draftDirtyRef.current) {
              setDraft(status.conditions)
            }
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
            {status.screen.done}/{status.screen.total}
            {status.screen.stage === 'preprobing'
              ? `，已筛除 ${status.screen.preProbeDropped ?? 0} 个死端口`
              : `，通过 ${status.screen.passed}${
                  (status.screen.preProbeDropped ?? 0) > 0
                    ? `，预筛剔除 ${status.screen.preProbeDropped}`
                    : ''
                }`}
            )
          </>
        )}
        {!status.screen.running && status.screen.lastAt && (
          <>
            {' · '}
            {describeScreenOutcome(status.screen)}
            {hasCurrentRoundPasses && (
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

      {status.overlay?.paused && (
        <p role="alert" className="tools-engine-notice">
          恢复未确认，自动发布已暂停：
          {status.overlay.pauseReason || '请核对运行配置或重启后重试'}
        </p>
      )}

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
                updateDraftField({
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
                updateDraftField({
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
                updateDraftField({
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
                updateDraftField({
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
                updateDraftField({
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
                updateDraftField({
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
                updateDraftField({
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
                updateDraftField({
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
                updateDraftField({ requireResidential: e.target.checked })
              }
            />
            <span>仅保留住宅 IP</span>
          </label>
          <div className="tools-engine-save">
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                void runAction((b) => b.updateConditions(draft), {
                  okMsg: '引擎条件已保存',
                  resetDraft: true,
                })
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
  const [viewMode, setViewMode] = useState<'history' | 'current_round'>(
    'history',
  )
  const search = query.trim().toLowerCase()
  const lines = archive?.lines ?? []
  const latestRoundLines = lines.filter((line) => line.inLatestRound)
  // D3 · P2-05: Never fall back to unpassed star-only favorites when no round has passed.
  const displayPool = latestRoundLines
  const current = lines.find((line) => line.key === selected)
  if (library) {
    // D3 · P2-05: Live current-round filter — recomputes strictly from the
    // latest settled archive on every round change (8 -> 0 -> new 1) and NEVER
    // coerces an empty current round into a historical fallback. When a newer
    // CSV supersedes an older `last-screen.json` (`report_estimate`/`unreadable`),
    // row set, timestamp, and copy all follow the newer report rather than the stale summary.
    const isCurrentRoundView = viewMode === 'current_round'
    const lastScreen = archive?.lastScreen
    const summaryIsStale =
      archive?.taskRoundSource === 'report_estimate' ||
      archive?.taskRoundSource === 'unreadable'
    const currentRoundLines = (() => {
      if (!archive) return []
      if (
        !summaryIsStale &&
        archive.settledPassedIds === undefined &&
        Array.isArray(lastScreen?.passedKeys)
      ) {
        const keySet = new Set(lastScreen.passedKeys)
        return lines.filter((line) => keySet.has(line.key))
      }
      return lines.filter((line) => line.inLatestTaskRound)
    })()
    const sourceLines = isCurrentRoundView ? currentRoundLines : displayPool
    const latestTaskTime = formatRoundTimeLabel(
      archive?.latestTaskRound,
      summaryIsStale ? null : lastScreen?.lastAt,
    )
    const displayRoundMatchesSummary = Boolean(
      !summaryIsStale &&
        archive?.latestPassedRound &&
        archive.latestPassedRound === lastScreen?.lastPassedRound,
    )
    const displayRoundTime = formatRoundTimeLabel(
      archive?.latestPassedRound,
      displayRoundMatchesSummary ? lastScreen?.lastPassedAt : null,
    )
    const latestTaskStatusLabel =
      archive?.taskRoundSource === 'unreadable'
        ? '最新报告不可读（结果未知）'
        : archive?.taskRoundSource === 'report_estimate'
          ? `报告估算通过 ${currentRoundLines.length} 条`
          : lastScreen?.status === 'cancelled'
            ? '已取消'
            : lastScreen?.status === 'failed'
              ? '执行失败'
              : lastScreen?.status === 'no_candidates'
                ? '无可测候选'
                : `通过 ${lastScreen?.passed ?? currentRoundLines.length} 条`
    const dlFallbackNote = summaryIsStale
      ? ''
      : describeDownloadFallback(
          lastScreen?.downloadFailed,
          lastScreen?.total,
          lastScreen?.status,
        )
    const historyHeaderText = isCurrentRoundView
      ? archive?.taskRoundSource === 'unreadable'
        ? `最新报告${latestTaskTime ? `（${latestTaskTime}）` : ''}不可读，本轮结果未知（不会反向混入旧历史）`
        : archive?.taskRoundSource === 'report_estimate'
          ? sourceLines.length > 0
            ? `本轮通过记录（报告估算${latestTaskTime ? ` · ${latestTaskTime}` : ''}，共 ${sourceLines.length} 条；不会反向混入旧历史）`
            : `本轮${latestTaskTime ? ` ${latestTaskTime}` : ''} 报告估算通过 0 条（不会反向混入旧历史）`
          : sourceLines.length > 0
            ? `本轮通过记录${latestTaskTime ? `（${latestTaskTime}）` : ''}${dlFallbackNote}（共 ${sourceLines.length} 条；不会反向混入旧历史）`
            : `本轮${latestTaskTime ? ` ${latestTaskTime}` : ''} ${latestTaskStatusLabel}${dlFallbackNote}（本轮共 0 条通过；不会反向混入旧历史）`
      : archive?.showingHistoricalFallback
        ? `本轮${latestTaskTime ? ` ${latestTaskTime}` : ''} ${latestTaskStatusLabel}${dlFallbackNote}，当前展示${displayRoundTime ? ` ${displayRoundTime}` : '上次'}的最近通过记录（全部 ${archive.archivedReports ?? 0} 轮历史报告已按 CSV 保存；手动模式下点地名「加入收藏」即可解冻）`
        : archive?.latestPassedRound
          ? `展示最近一轮通过记录${displayRoundTime ? `（${displayRoundTime}）` : ''}${dlFallbackNote}（全部 ${archive.archivedReports ?? 0} 轮历史报告已按 CSV 文件保存；手动模式下点地名「加入收藏」即可解冻）`
          : lastScreen && !summaryIsStale
            ? `最近任务${latestTaskTime ? ` ${latestTaskTime}` : ''}：${latestTaskStatusLabel}${dlFallbackNote}（暂无历史通过记录）`
            : archive?.archivedReports
              ? `已读取 ${archive.archivedReports} 份历史报告，暂无通过记录`
              : ''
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
              {isCurrentRoundView && (
                <button type="button" onClick={() => setViewMode('history')}>
                  返回最近通过
                </button>
              )}
              <span>
                {results.length} / {sourceLines.length}
              </span>
            </div>
            {historyHeaderText ? (
              <p className="tools-engine-meta">{historyHeaderText}</p>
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
                      <th>{t.measured}</th>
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
                        <td>{timeOf(line.measured)}</td>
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
                setViewMode('history')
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
        onOpenRecent={() => {
          setSelected('')
          setQuery('')
          setSortByLatest(false)
          setViewMode('current_round')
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
