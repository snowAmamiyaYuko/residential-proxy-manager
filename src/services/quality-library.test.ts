import { describe, expect, it } from 'vitest'

import {
  applyScreeningResult,
  createDefaultScreeningConditions,
  createQualityEntry,
  entriesFromArchive,
  evaluateCoreQuality,
  extractNodeIdentity,
  planConfirmedQualityPrune,
  recordPatrolOutcome,
  selectPublishableEntries,
  shouldSkipForCooldown,
} from './quality-library'

describe('quality-library', () => {
  it('uses caller screening conditions and never marks incomplete data as prune-eligible', () => {
    const strict = {
      ...createDefaultScreeningConditions(),
      maxFraudScore: 5,
      requireResidential: true,
      minMbps: 20,
      maxDelayMs: 250,
    }

    expect(
      evaluateCoreQuality(
        { exitIp: '', fraudScore: 2, residential: true },
        strict,
      ),
    ).toMatchObject({ verdict: 'incomplete', pruneEligible: false })

    expect(
      evaluateCoreQuality(
        { exitIp: '203.0.113.10', fraudScore: '', residential: true },
        strict,
      ),
    ).toMatchObject({ verdict: 'incomplete', pruneEligible: false })

    expect(
      evaluateCoreQuality(
        { exitIp: '203.0.113.10', fraudScore: 2, residential: null },
        strict,
      ),
    ).toMatchObject({ verdict: 'incomplete', pruneEligible: false })

    // Speed/delay miss does not trigger pruning when core quality passed.
    expect(
      evaluateCoreQuality(
        {
          exitIp: '203.0.113.10',
          fraudScore: 3,
          residential: true,
          speedMbps: 10,
          delayMs: 300,
        },
        strict,
      ),
    ).toMatchObject({ verdict: 'below_threshold', pruneEligible: false })

    // Confirmed bad valid measurement triggers prune eligibility.
    expect(
      evaluateCoreQuality(
        { exitIp: '203.0.113.10', fraudScore: 6, residential: true },
        strict,
      ),
    ).toMatchObject({ verdict: 'rejected', pruneEligible: true })

    expect(
      evaluateCoreQuality(
        { exitIp: '203.0.113.10', fraudScore: 2, residential: false },
        strict,
      ),
    ).toMatchObject({ verdict: 'rejected', pruneEligible: true })
  })

  it('retains offline favorites, invalidates score on exit IP change, and requires re-screen after recovery', () => {
    const conditions = createDefaultScreeningConditions()
    const t0 = 1_700_000_000_000

    const initial = createQualityEntry({
      identity: 'OVPN TCP 198.51.100.20:1194 A1B2C3D4',
      protocol: 'openvpn',
      displayName: 'OVPN TCP | JP Tokyo | 203.0.113.20 | A1B2C3D4',
      source: 'vpngate',
      favorite: true,
    })

    const { entry: passed } = applyScreeningResult(
      initial,
      {
        exitIp: '203.0.113.20',
        location: '东京都青梅市',
        fraudScore: 2,
        residential: true,
        speedMbps: 68.4,
        delayMs: 86,
      },
      conditions,
      t0,
    )
    expect(passed.quality.status).toBe('passed')
    expect(passed.liveStatus).toBe('online')
    // Favorites never enter retest cooldown.
    expect(shouldSkipForCooldown(passed, t0 + 1000)).toBe(false)

    // Outage keeps favorite intact and still publishable (marked offline, never pruned).
    const offline = recordPatrolOutcome(
      passed,
      { state: 'offline' },
      t0 + 60_000,
    )
    expect(offline.liveStatus).toBe('offline')
    expect(offline.favorite).toBe(true)
    expect(offline.quality.status).toBe('passed')
    expect(planConfirmedQualityPrune([offline], conditions)).toEqual([])
    expect(selectPublishableEntries([offline], conditions)).toHaveLength(1)

    // Recovery from offline requires a full re-screen before trusting old status.
    const recovered = recordPatrolOutcome(
      offline,
      { state: 'ok', ip: '203.0.113.20', latencyMs: 92 },
      t0 + 120_000,
    )
    expect(recovered.liveStatus).toBe('recheck_needed')

    // Changing exit IP invalidates the old quality score and records IP history.
    const ipChanged = recordPatrolOutcome(
      passed,
      {
        state: 'ok',
        ip: '203.0.113.99',
        location: '大阪府大阪市',
        latencyMs: 95,
      },
      t0 + 180_000,
    )
    expect(ipChanged.quality.status).toBe('invalidated_by_ip_change')
    expect(ipChanged.liveStatus).toBe('recheck_needed')
    expect(ipChanged.exitHistory.map((item) => item.ip)).toEqual([
      '203.0.113.20',
      '203.0.113.99',
    ])
  })

  it('applies 30-day cooldown only to non-favorites and supports OpenVPN + HTTPS identities', () => {
    const conditions = createDefaultScreeningConditions()
    const t0 = 1_700_000_000_000

    const ovpnId = extractNodeIdentity({
      name: 'OVPN UDP | JP Osaka | 203.0.113.21 | 1234ABCD',
      type: 'openvpn',
      server: '198.51.100.21',
      port: 1194,
      proto: 'udp',
    })
    const httpsId = extractNodeIdentity({
      name: 'HTTPS | JP Tokyo | 203.0.113.22 | 5678EF01',
      type: 'http',
      server: 'jp-edge.example.test',
      port: 443,
      tls: true,
    })
    expect(ovpnId).toEqual({
      identity: 'OVPN UDP 198.51.100.21:1194 1234ABCD',
      protocol: 'openvpn',
    })
    expect(httpsId).toEqual({
      identity: 'HTTPS jp-edge.example.test:443 5678EF01',
      protocol: 'https',
    })

    const nonFav = createQualityEntry({
      identity: httpsId!.identity,
      protocol: 'https',
      displayName: 'HTTPS | JP Tokyo | 203.0.113.22 | 5678EF01',
      source: 'urnetwork',
      favorite: false,
    })
    const { entry: screened } = applyScreeningResult(
      nonFav,
      {
        exitIp: '203.0.113.22',
        fraudScore: 1,
        residential: true,
        speedMbps: 50,
        delayMs: 110,
      },
      conditions,
      t0,
    )
    expect(shouldSkipForCooldown(screened, t0 + 1000)).toBe(true)
    expect(
      shouldSkipForCooldown(screened, t0 + conditions.retestCooldownMs + 1),
    ).toBe(false)

    // Confirmed bad node appears in prune plan and is excluded from publishing.
    const { entry: bad } = applyScreeningResult(
      screened,
      { exitIp: '203.0.113.22', fraudScore: 45, residential: false },
      conditions,
      t0 + 2000,
    )
    expect(planConfirmedQualityPrune([bad], conditions)).toHaveLength(1)
    expect(selectPublishableEntries([bad], conditions)).toHaveLength(0)
  })

  it('converts loaded archive records and patrol checks into separated quality entries', () => {
    const conditions = createDefaultScreeningConditions()
    const entries = entriesFromArchive(
      {
        lines: [
          {
            key: 'k-ok',
            label: 'OVPN TCP | JP Tokyo | 203.0.113.20 | 00000000',
            location: '东京都青梅市',
            ip: '203.0.113.20',
            protocol: 'TCP',
            risk: 2,
            speed: 68.4,
            delay: 86,
            measured: '2026-12-19T08:00:00Z',
            favorite: true,
          },
          {
            key: 'k-offline-fav',
            label: 'HTTPS | JP Osaka | 203.0.113.21 | 00000001',
            location: '大阪府大阪市',
            ip: '203.0.113.21',
            protocol: 'HTTPS',
            risk: 3,
            speed: 55.1,
            delay: 99,
            measured: '2026-12-19T08:00:00Z',
            favorite: true,
          },
          {
            key: 'k-ip-changed',
            label: 'OVPN UDP | JP Fukuoka | 203.0.113.25 | 00000005',
            location: '福冈县福冈市',
            ip: '203.0.113.25',
            protocol: 'UDP',
            risk: 4,
            speed: 40.0,
            delay: 112,
            measured: '2026-12-19T08:00:00Z',
            favorite: false,
          },
        ],
        checks: [
          {
            key: 'k-offline-fav',
            state: 'failed',
            at: 1_700_000_100_000,
          },
          {
            key: 'k-ip-changed',
            state: 'ok',
            at: 1_700_000_200_000,
            ip: '203.0.113.99',
            ms: 120,
          },
        ],
        unreadable: 0,
        unmatched: 0,
        checking: false,
      },
      conditions,
    )

    expect(entries).toHaveLength(3)
    expect(entries[1]).toMatchObject({
      protocol: 'https',
      favorite: true,
      liveStatus: 'offline',
      quality: { status: 'passed' },
    })
    expect(entries[2]).toMatchObject({
      liveStatus: 'recheck_needed',
      quality: { status: 'invalidated_by_ip_change' },
    })
    expect(
      selectPublishableEntries(entries, conditions).map((e) => e.identity),
    ).toEqual(['k-ok', 'k-offline-fav'])
    expect(planConfirmedQualityPrune(entries, conditions)).toEqual([])
  })
})
