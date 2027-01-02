import { use, useRef, useState } from 'react'

import { LineArchiveContext } from '@/hooks/use-line-archive'
import type { lines as LineStrings } from '@/locales/en/home.json'
import type { Archive, Check, LineRecord } from '@/services/line-archive'
import {
  formatFavoriteToggleFeedback,
  getLineEngineBridge,
  getSharedLineEngineCoordinator,
  type FavoriteFeedback,
} from '@/services/line-engine-bridge'
import { resolveLineStatus, type ResolvedLineStatus } from '@/services/line-status'
import { revalidateQueries } from '@/services/query-client'
import { timeOf } from '@/utils/line-location'

type Labels = typeof LineStrings
export function LineDetails({
  line,
  text,
  check,
  status,
  observedIp,
  readOnly = false,
  readOnlyNote,
  endpointLabel,
  close,
}: {
  line: LineRecord
  text: Labels
  check?: Check
  status?: ResolvedLineStatus
  observedIp?: string
  readOnly?: boolean
  readOnlyNote?: string
  endpointLabel?: string
  close: () => void
}) {
  const archiveCtx = use(LineArchiveContext)
  const bridge = getLineEngineBridge()
  const [busy, setBusy] = useState(false)
  const [feedback, setFeedback] = useState<FavoriteFeedback | null>(null)
  // D1 · P1-10: Scoped strictly to an in-flight or transient-deferred toggle
  // on this line; cleared as soon as the confirmed archive refresh completes
  // (or any newer archive snapshot / line switch arrives) so a stale override
  // can NEVER resurrect after another view toggles the same line back.
  const [favoriteOverride, setFavoriteOverride] = useState<{
    key: string
    favorite: boolean
    pendingArchive: Archive | undefined
    deferred: boolean
  } | null>(null)
  const [primaryOverride, setPrimaryOverride] = useState<{
    key: string
    primary: boolean
  } | null>(null)
  const opSeqRef = useRef(0)

  const overrideActive = Boolean(
    favoriteOverride &&
      favoriteOverride.key === line.key &&
      (!favoriteOverride.deferred ||
        favoriteOverride.pendingArchive === archiveCtx?.archive),
  )

  const effectiveFavorite = overrideActive
    ? favoriteOverride!.favorite
    : line.favorite

  const effectivePrimary =
    effectiveFavorite &&
    (primaryOverride && primaryOverride.key === line.key
      ? primaryOverride.primary
      : Boolean(line.primary))

  const handleTogglePrimary = async () => {
    if (!bridge?.togglePrimary || busy || readOnly || !effectiveFavorite) return
    const nextPrimary = !effectivePrimary
    const seq = ++opSeqRef.current
    setBusy(true)
    setFeedback(null)
    try {
      const res = await bridge.togglePrimary({
        key: line.key,
        label: line.label,
        primary: nextPrimary,
      })
      if (seq === opSeqRef.current && res.ok) {
        setPrimaryOverride({ key: line.key, primary: res.primary })
      }
      await archiveCtx?.refresh?.()
      if (seq === opSeqRef.current) {
        setPrimaryOverride(null)
        setFeedback({
          tone: 'success',
          text: res.primary
            ? '已手动设为主力线路（不改动节点名称与当前链路）'
            : '已取消主力标记（仍保留在收藏备用中）',
        })
      }
    } catch (err) {
      if (seq === opSeqRef.current) {
        setPrimaryOverride(null)
        setFeedback({
          tone: 'error',
          text: err instanceof Error ? err.message : String(err),
        })
      }
    } finally {
      if (seq === opSeqRef.current) setBusy(false)
    }
  }

  const handleToggleFavorite = async () => {
    if (!bridge?.toggleFavorite || busy || readOnly) return
    const nextFavorite = !effectiveFavorite
    const seq = ++opSeqRef.current
    const coordinator = getSharedLineEngineCoordinator()
    const baseOverlay = coordinator?.getSnapshot()?.overlay
    const pendingArchive = archiveCtx?.archive
    setBusy(true)
    setFeedback(null)
    try {
      const res = await bridge.toggleFavorite({
        key: line.key,
        label: line.label,
        favorite: nextFavorite,
      })
      if (seq === opSeqRef.current && res.ok) {
        setFavoriteOverride({
          key: line.key,
          favorite: res.favorite,
          pendingArchive,
          deferred: false,
        })
        if (!res.favorite) {
          setPrimaryOverride(null)
        }
      }
      // D1 · P1-10: Hand off completion signaling to the shared coordinator's
      // single-flight per-`(uid, revision)` refresh promise so concurrent polls
      // and manual toggles never schedule duplicate refreshes, and `busy` stays
      // held until the archive refresh for that revision actually finishes.
      let deferredToNextPoll = false
      if (coordinator) {
        const sync = await coordinator.awaitMutationSync({
          baseUid: baseOverlay?.uid,
          baseRevision: baseOverlay?.revision,
          targetOverlay: res.overlay,
          synced: Boolean(res.synced),
        })
        deferredToNextPoll = Boolean(sync.deferredToNextPoll)
        if (!sync.refreshCompleted && !sync.deferredToNextPoll) {
          await archiveCtx?.refresh?.()
          if (res.synced) {
            await revalidateQueries([
              ['getProfiles'],
              ['getProxyView'],
              ['getRuntimeConfig'],
            ])
          }
        }
      } else {
        await archiveCtx?.refresh?.()
        if (res.synced) {
          await revalidateQueries([
            ['getProfiles'],
            ['getProxyView'],
            ['getRuntimeConfig'],
          ])
        }
      }
      if (seq === opSeqRef.current) {
        if (deferredToNextPoll && res.ok) {
          setFavoriteOverride({
            key: line.key,
            favorite: res.favorite,
            pendingArchive,
            deferred: true,
          })
        } else {
          setFavoriteOverride(null)
        }
        setFeedback(formatFavoriteToggleFeedback(res, nextFavorite))
      }
    } catch (err) {
      if (seq === opSeqRef.current) {
        setFavoriteOverride(null)
        setFeedback({
          tone: 'error',
          text: err instanceof Error ? err.message : String(err),
        })
      }
    } finally {
      if (seq === opSeqRef.current) setBusy(false)
    }
  }

  const resolvedStatus =
    status ??
    resolveLineStatus(
      {
        isCurrent: false,
        line,
        check,
      },
      text,
    )
  const historySuffix =
    resolvedStatus.ipChanged && resolvedStatus.historicalIp
      ? `（历史成绩 · 旧 IP ${resolvedStatus.historicalIp}${line.measured ? ` @ ${timeOf(line.measured)}` : ''}）`
      : ''

  const liveObservedIp = observedIp?.trim() || ''
  const sourceMetaLabel = (() => {
    const sm = line.sourceMeta
    if (!sm) return effectiveFavorite ? '无来源证据（仅可手选）' : ''
    const speedStr =
      sm.advertisedBps != null
        ? `${Math.round(sm.advertisedBps / 1_000_000)} Mbps`
        : '标称未知'
    const usersStr =
      sm.totalUsers != null
        ? `累计 ${sm.totalUsers.toLocaleString()} 人`
        : '人数未知'
    const expired =
      sm.observedAt > 0 && Date.now() - sm.observedAt > 7 * 24 * 60 * 60 * 1000
    const statusStr =
      sm.qualification === 'eligible'
        ? expired
          ? '来源已过期（仅可手选）'
          : '来源合格'
        : sm.qualification === 'disqualified'
          ? '来源已越线（仅可手选）'
          : '来源资料不足（仅可手选）'
    return `${sm.source.toUpperCase()} · ${speedStr} · ${usersStr} · ${statusStr}`
  })()
  // Round 34 E1 memo: Keep clicked patrol check IP strictly bound to `check?.ip`
  // and render any live active-route observation separately as "当前实测 IP".
  const rows = readOnly
    ? [
        [text.area, line.location],
        ...(endpointLabel ? [['节点端点', endpointLabel]] : []),
        [text.currentCheck, timeOf(check?.at)],
        [text.checkedIp, check?.ip || '—'],
        ...(liveObservedIp ? [['当前实测 IP', liveObservedIp]] : []),
        [text.elapsed, check?.ms != null ? `${check.ms} ms` : '—'],
        [text.status, resolvedStatus.orbLabel],
      ]
    : [
        [text.area, line.location],
        ...(effectivePrimary ? [['路线角色', '手动主力']] : []),
        ...(sourceMetaLabel ? [['来源与标称', sourceMetaLabel]] : []),
        [text.cachedIp, line.ip || '—'],
        [text.protocol, 'OpenVPN · ' + line.protocol],
        [text.measured, timeOf(line.measured)],
        [text.risk, line.risk == null ? '—' : `${line.risk}${historySuffix}`],
        [
          text.speed,
          line.speed === null
            ? '—'
            : `${line.speed.toFixed(1)} Mbps${historySuffix}`,
        ],
        [
          text.delay,
          resolvedStatus.effectiveDelay !== null
            ? `${resolvedStatus.effectiveDelay} ms`
            : line.delay === null
              ? '—'
              : `${line.delay} ms${historySuffix}`,
        ],
        [text.currentCheck, timeOf(check?.at)],
        [text.checkedIp, check?.ip || '—'],
        ...(liveObservedIp ? [['当前实测 IP', liveObservedIp]] : []),
        [text.status, resolvedStatus.orbLabel],
      ]
  return (
    <div className="line-detail">
      <div>
        <strong>{text.detail}</strong>
        <span className="line-detail-actions">
          {!readOnly && effectiveFavorite && bridge?.togglePrimary && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleTogglePrimary()}
            >
              {effectivePrimary ? '取消主力' : '设为主力'}
            </button>
          )}
          {!readOnly && bridge?.toggleFavorite && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleToggleFavorite()}
            >
              {effectiveFavorite ? '取消收藏' : '加入收藏'}
            </button>
          )}
          <button type="button" onClick={close}>
            {text.close}
          </button>
        </span>
      </div>
      {readOnly && readOnlyNote && <p role="status">{readOnlyNote}</p>}
      {feedback && (
        <p role={feedback.tone === 'error' ? 'alert' : 'status'}>
          {feedback.text}
        </p>
      )}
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
