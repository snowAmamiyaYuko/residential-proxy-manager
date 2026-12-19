import { use, useState } from 'react'

import { LineArchiveContext } from '@/hooks/use-line-archive'
import type { lines as LineStrings } from '@/locales/en/home.json'
import type { Check, LineRecord } from '@/services/line-archive'
import { getLineEngineBridge } from '@/services/line-engine-bridge'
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
  const [errorMsg, setErrorMsg] = useState('')

  const handleToggleFavorite = async () => {
    if (!bridge?.toggleFavorite || busy) return
    setBusy(true)
    setErrorMsg('')
    try {
      const res = await bridge.toggleFavorite({
        key: line.key,
        label: line.label,
        favorite: !line.favorite,
      })
      await archiveCtx?.refresh?.()
      await revalidateQueries([
        ['getProfiles'],
        ['getProxyView'],
        ['getRuntimeConfig'],
      ])
      if (res.synced === false) {
        setErrorMsg(
          `已保存到收藏，但同步到运行配置失败：${res.syncError || '请稍后重试'}`,
        )
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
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
              {line.favorite ? '取消收藏' : '加入收藏'}
            </button>
          )}
          <button type="button" onClick={close}>
            {text.close}
          </button>
        </span>
      </div>
      {errorMsg && <p role="alert">{errorMsg}</p>}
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
