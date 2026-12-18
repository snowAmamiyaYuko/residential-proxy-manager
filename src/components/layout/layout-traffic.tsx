import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'

import { useConnectionSummaryData } from '@/hooks/use-connection-data'
import { useMemoryData } from '@/hooks/use-memory-data'
import { useSystemState } from '@/hooks/use-system-state'
import { useTrafficData } from '@/hooks/use-traffic-data'
import { useVerge } from '@/hooks/use-verge'
import { useVisibility } from '@/hooks/use-visibility'
import parseTraffic from '@/utils/parse-traffic'

import { TrafficGraph, type TrafficRef } from './traffic-graph'

export function ClientFoot() {
  const { t } = useTranslation()
  const { runningMode, isLoading } = useSystemState()
  const visible = useVisibility()
  const enabled = visible && !isLoading && runningMode !== 'NotRunning'
  const {
    received: trafficReady,
    response: { data: traffic },
  } = useTrafficData({ enabled })
  const {
    received: countReady,
    response: {
      data: { activeConnectionCount },
    },
  } = useConnectionSummaryData({ enabled })
  const rate = (value?: number) =>
    enabled && trafficReady && value != null
      ? parseTraffic(value).join(' ') + '/s'
      : '—'
  return (
    <>
      <span title={t('home.components.traffic.metrics.downloadSpeed')}>
        <b>↓</b> {rate(traffic?.down)}
      </span>
      <span title={t('home.components.traffic.metrics.uploadSpeed')}>
        <b>↑</b> {rate(traffic?.up)}
      </span>
      <span>
        {enabled && countReady ? activeConnectionCount : '—'}{' '}
        {t('connections.page.title')}
      </span>
    </>
  )
}

export function TrafficDetails() {
  const { t } = useTranslation()
  const { verge } = useVerge()
  const enabled = useVisibility()
  const graphRef = useRef<TrafficRef>(null)
  const showGraph = verge?.traffic_graph !== false
  const {
    response: { data: memory },
  } = useMemoryData({ enabled: enabled && !!verge?.enable_memory_usage })
  const {
    response: { data: traffic },
  } = useTrafficData({ enabled: enabled && showGraph })
  useEffect(() => {
    if (traffic)
      graphRef.current?.appendData({
        ...traffic,
        upTotal: traffic.upTotal ?? 0,
        downTotal: traffic.downTotal ?? 0,
      })
  }, [traffic])
  if (!showGraph && !verge?.enable_memory_usage) return null
  return (
    <div className="tools-traffic">
      {showGraph && (
        <button
          type="button"
          aria-label={t('home.page.cards.trafficStats')}
          onClick={() => graphRef.current?.toggleStyle()}
        >
          <TrafficGraph ref={graphRef} />
        </button>
      )}
      {verge?.enable_memory_usage && (
        <span>
          {t('home.components.traffic.metrics.memoryUsage')}{' '}
          {enabled && memory ? parseTraffic(memory.inuse).join(' ') : '—'}
        </span>
      )}
    </div>
  )
}
