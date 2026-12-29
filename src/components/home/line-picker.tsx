import { useEffect, useRef, useState } from 'react'

import type { useHomeChain } from '@/hooks/use-home-chain'
import type { lines as Labels } from '@/locales/en/home.json'
import {
  compareExitLines,
  latencyTier,
  resolveLineStatus,
} from '@/services/line-status'
import { hopName, timeOf } from '@/utils/line-location'

interface Props {
  chain: ReturnType<typeof useHomeChain>
  text: typeof Labels
  side: 'front' | 'exit'
  close: () => void
}

export function LinePicker({ chain, text: t, side, close }: Props) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const [search, setSearch] = useState('')
  const [sort, setSort] = useState(false)
  const front = side === 'front'
  const title = front ? t.pickFront : t.pickExit
  const selected = front ? chain.front : chain.exit
  const routeInactive = Boolean(
    chain.routeStatus && !chain.routeStatus.targetCarriesDefaultTraffic,
  )
  const activeObservedIp = front ? chain.ips[0] : chain.ips[1]

  const filtered = chain.choices
    .filter(
      (c) =>
        c.exit !== front &&
        [c.name, c.line?.location, c.ip, c.type].some((word) =>
          word?.toLowerCase().includes(search.trim().toLowerCase()),
        ),
    )
    .map((item) => {
      const isGroupSelected = item.name === selected
      // E1 · UI-03: Separate "selected in target group" from "actually carrying
      // default traffic" (`isCurrent`) so when `targetCarriesDefaultTraffic=false`,
      // Home Dashboard and LinePicker agree on active ring, pinning, and ordering.
      const isCurrent = !routeInactive && isGroupSelected
      const status = resolveLineStatus(
        {
          isCurrent,
          line: item.line,
          check: item.check,
          checking: item.checking,
          offline: item.offline,
          liveDelay: isCurrent ? (chain.latency ?? item.liveDelay) : item.liveDelay,
          observedIp: isCurrent ? activeObservedIp : undefined,
        },
        t,
      )
      return {
        item,
        status,
        isGroupSelected,
        favorite: Boolean(item.line?.favorite),
        stableId: item.line?.key ?? item.line?.profileId ?? item.name,
      }
    })

  if (front) {
    filtered.sort(
      (a, b) =>
        Number(b.status.isCurrent) - Number(a.status.isCurrent) ||
        Number(a.item.offline) - Number(b.item.offline) ||
        (!sort
          ? 0
          : (a.status.effectiveDelay ?? Infinity) -
            (b.status.effectiveDelay ?? Infinity)) ||
        a.stableId.localeCompare(b.stableId),
    )
  } else {
    // E1 · UI-03: Shared comparator with Home Dashboard (default: favorite weight
    // within same health group; delay sort removes favorite weight).
    filtered.sort((a, b) =>
      compareExitLines(a, b, { preferFavorites: !sort }),
    )
  }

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
              {filtered.map(({ item, status, isGroupSelected }) => {
                // E1 · UI-03: When IP changed, NEVER stitch new IP with stale risk/speed
                // as a single current measurement; explicitly attribute historical scores.
                const metaParts = status.ipChanged
                  ? [
                      item.type,
                      status.displayIp,
                      t.changed,
                      status.historicalIp
                        ? `旧 IP ${status.historicalIp}${status.historicalMeasured ? ` @ ${timeOf(status.historicalMeasured)}` : ''}`
                        : '',
                    ]
                  : [
                      item.type,
                      status.displayIp,
                      status.effectiveRisk != null
                        ? t.risk + ' ' + status.effectiveRisk
                        : '',
                      status.effectiveSpeed != null
                        ? status.effectiveSpeed.toFixed(1) + ' Mbps'
                        : '',
                    ]
                const selectionMark = status.isCurrent
                  ? '✓'
                  : isGroupSelected
                    ? `(${t.groupSelected})`
                    : ''
                return (
                  <button
                    type="button"
                    key={item.name}
                    title={`${item.name} (${status.orbLabel}${!status.isCurrent && isGroupSelected ? ` · ${t.groupSelected}` : ''})`}
                    data-offline={status.health === 'down'}
                    aria-pressed={isGroupSelected}
                    onClick={() => choose(item.name)}
                  >
                    <span>
                      <strong className="hop-row-title">
                        {!front && (
                          <span
                            className="line-dot"
                            role="img"
                            aria-label={status.orbLabel}
                            title={status.orbLabel}
                            data-tip={status.orbLabel}
                            data-current={status.isCurrent || undefined}
                            data-tone={status.orbTone}
                          />
                        )}
                        {hopName(item.name, item.line?.location)}
                      </strong>
                      <small>{metaParts.filter(Boolean).join(' · ')}</small>
                    </span>
                    <span data-latency={latencyTier(status.effectiveDelay)}>
                      {status.health === 'down'
                        ? t.offline
                        : status.ipChanged
                          ? t.changed
                          : status.effectiveDelay != null
                            ? status.effectiveDelay + ' ms'
                            : '—'}{' '}
                      {selectionMark}
                    </span>
                  </button>
                )
              })}
              {!filtered.length && <p>{search ? t.noMatches : t.noMembers}</p>}
            </div>
          </>
        )}
      </div>
    </dialog>
  )
}
