import type { lines as LineStrings } from '@/locales/en/home.json'
import type { Check, LineRecord } from '@/services/line-archive'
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
