import { useEffect, useRef, useState } from 'react'

import type { useHomeChain } from '@/hooks/use-home-chain'
import type { lines as Labels } from '@/locales/en/home.json'
import type { Check } from '@/services/line-archive'
import { hopName } from '@/utils/line-location'

interface Props {
  chain: ReturnType<typeof useHomeChain>
  text: typeof Labels
  side: 'front' | 'exit'
  close: () => void
}

function checkTone(state: Check['state'] | undefined) {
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

export function LinePicker({ chain, text: t, side, close }: Props) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const [search, setSearch] = useState('')
  const [sort, setSort] = useState(false)
  const front = side === 'front'
  const title = front ? t.pickFront : t.pickExit
  const selected = front ? chain.front : chain.exit
  const list = chain.choices.filter(
    (c) =>
      c.exit !== front &&
      [c.name, c.line?.location, c.ip, c.type].some((word) =>
        word?.toLowerCase().includes(search.trim().toLowerCase()),
      ),
  )

  const orbMeta = (item: (typeof list)[number]) => {
    const isCurrent = item.name === selected
    const changed = Boolean(
      item.check?.ip && item.line?.ip && item.check.ip !== item.line.ip,
    )
    const orbTone = item.checking
      ? 'checking'
      : changed
        ? 'uncertain'
        : item.offline
          ? 'down'
          : isCurrent
            ? 'up'
            : checkTone(item.check?.state)
    const orbLabel = item.checking
      ? t.checking
      : changed
        ? t.changed
        : item.offline
          ? t.offline
          : isCurrent
            ? t.enabled
            : item.check
              ? t[item.check.state]
              : t.untested
    return { isCurrent, orbTone, orbLabel }
  }

  list.sort((a, b) => {
    if (!front) {
      const ma = orbMeta(a)
      const mb = orbMeta(b)
      const rankDiff =
        orbRank(ma.orbTone, ma.isCurrent) - orbRank(mb.orbTone, mb.isCurrent)
      if (rankDiff !== 0) return rankDiff
    }
    return (
      Number(a.offline) - Number(b.offline) ||
      (!sort ? Number(!!b.line?.favorite) - Number(!!a.line?.favorite) : 0) ||
      (front && !sort ? 0 : (a.delay ?? Infinity) - (b.delay ?? Infinity))
    )
  })

  function choose(name?: string) {
    close()
    void chain.choose(side, name)
  }
  useEffect(() => {
    const dialog = dialogRef.current!
    dialog.showModal()
    return () => dialog.close()
  }, [])
  return (
    <dialog
      className="client-toolbox hop-dialog"
      aria-label={title}
      ref={dialogRef}
      onCancel={close}
      onClick={(e) => {
        if (e.target === dialogRef.current) close()
      }}
    >
      <div className="tools-content">
        <div className="tools-heading">
          <strong>{title}</strong>
          <button
            type="button"
            className="tools-close"
            onClick={close}
            aria-label={t.close}
          >
            ×
          </button>
        </div>
        {chain.blocked ? (
          <p role="status">{t[chain.blocked]}</p>
        ) : (
          <>
            <div className="hop-find">
              <input
                type="search"
                aria-label={t.searchHop}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t.searchHop}
              />
              <button
                type="button"
                aria-pressed={sort}
                onClick={() => setSort(!sort)}
              >
                {front ? t.delay : sort ? t.delaySort : t.favoriteSort}{' '}
                {sort ? '↑' : '↕'}
              </button>
            </div>
            <div className="hop-results">
              {!front && (
                <button
                  type="button"
                  aria-pressed={!selected}
                  onClick={() => choose()}
                >
                  {t.noExit}
                  <span>{!selected ? '✓' : ''}</span>
                </button>
              )}
              {list.map((item) => {
                const { isCurrent, orbTone, orbLabel } = orbMeta(item)
                return (
                  <button
                    type="button"
                    key={item.name}
                    title={item.name}
                    data-offline={item.offline}
                    aria-pressed={isCurrent}
                    onClick={() => choose(item.name)}
                  >
                    <span>
                      <strong className="hop-row-title">
                        {!front && (
                          <span
                            className="line-dot"
                            role="img"
                            aria-label={orbLabel}
                            data-tip={orbLabel}
                            data-current={isCurrent || undefined}
                            data-tone={orbTone}
                          />
                        )}
                        {hopName(item.name, item.line?.location)}
                      </strong>
                      <small>
                        {[
                          item.type,
                          item.ip,
                          item.line?.risk != null
                            ? t.risk + ' ' + item.line.risk
                            : '',
                          item.line?.speed != null
                            ? item.line.speed.toFixed(1) + ' Mbps'
                            : '',
                        ]
                          .filter(Boolean)
                          .join(' · ')}
                      </small>
                    </span>
                    <span>
                      {item.offline
                        ? t.offline
                        : item.delay
                          ? item.delay + ' ms'
                          : '—'}{' '}
                      {isCurrent ? '✓' : ''}
                    </span>
                  </button>
                )
              })}
              {!list.length && <p>{search ? t.noMatches : t.noMembers}</p>}
            </div>
          </>
        )}
      </div>
    </dialog>
  )
}
