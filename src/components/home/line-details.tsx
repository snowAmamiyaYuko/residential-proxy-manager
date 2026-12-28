import { use, useRef, useState } from 'react'

import { LineArchiveContext } from '@/hooks/use-line-archive'
import type { lines as LineStrings } from '@/locales/en/home.json'
import type { Check, LineRecord } from '@/services/line-archive'
import {
  formatFavoriteToggleFeedback,
  getLineEngineBridge,
  getSharedLineEngineCoordinator,
  type FavoriteFeedback,
} from '@/services/line-engine-bridge'
import { revalidateQueries } from '@/services/query-client'
import { timeOf } from '@/utils/line-location'

type Labels = typeof LineStrings
export function LineDetails({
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
  const archiveCtx = use(LineArchiveContext)
  const bridge = getLineEngineBridge()
  const [busy, setBusy] = useState(false)
  const [feedback, setFeedback] = useState<FavoriteFeedback | null>(null)
  const [favoriteOverride, setFavoriteOverride] = useState<{
    key: string
    baseFavorite: boolean
    favorite: boolean
  } | null>(null)
  const opSeqRef = useRef(0)

  const effectiveFavorite =
    favoriteOverride &&
    favoriteOverride.key === line.key &&
    favoriteOverride.baseFavorite === line.favorite
      ? favoriteOverride.favorite
      : line.favorite

  const handleToggleFavorite = async () => {
    if (!bridge?.toggleFavorite || busy) return
    const baseFavorite = line.favorite
    const nextFavorite = !effectiveFavorite
    const seq = ++opSeqRef.current
    const coordinator = getSharedLineEngineCoordinator()
    const baseOverlay = coordinator?.getSnapshot()?.overlay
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
          baseFavorite,
          favorite: res.favorite,
        })
      }
      // D1 · P1-10: Hand off completion signaling to the shared coordinator's
      // single-flight per-`(uid, revision)` refresh promise so concurrent polls
      // and manual toggles never schedule duplicate refreshes, and `busy` stays
      // held until the archive refresh for that revision actually finishes.
      if (coordinator) {
        const sync = await coordinator.awaitMutationSync({
          baseUid: baseOverlay?.uid,
          baseRevision: baseOverlay?.revision,
          synced: Boolean(res.synced),
        })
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
        setFeedback(formatFavoriteToggleFeedback(res, nextFavorite))
      }
    } catch (err) {
      if (seq === opSeqRef.current) {
        setFeedback({
          tone: 'error',
          text: err instanceof Error ? err.message : String(err),
        })
      }
    } finally {
      if (seq === opSeqRef.current) setBusy(false)
    }
  }

  const rows = [
    [text.area, line.location],
    [text.cachedIp, line.ip || '—'],
    [text.protocol, 'OpenVPN · ' + line.protocol],
    [text.measured, timeOf(line.measured)],
    [text.risk, line.risk ?? '—'],
    [text.speed, line.speed === null ? '—' : line.speed.toFixed(1) + ' Mbps'],
    [text.delay, line.delay === null ? '—' : line.delay + ' ms'],
    [text.currentCheck, timeOf(check?.at)],
    [text.checkedIp, check?.ip || '—'],
    [text.status, check ? text[check.state] : text.untested],
  ]
  return (
    <div className="line-detail">
      <div>
        <strong>{text.detail}</strong>
        <span className="line-detail-actions">
          {bridge?.toggleFavorite && (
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
