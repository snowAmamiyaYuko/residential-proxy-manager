import { describe, expect, it } from 'vitest'

import { buildHomeChainChoices } from '@/hooks/use-home-chain'
import type { ProxyViewV1 } from '@/types/proxy-view'

import { loadArchive } from './line-archive'
import {
  applyScreeningResult,
  createDefaultScreeningConditions,
  createQualityEntry,
  endpointFromProfileIdentity,
  entriesFromArchive,
  evaluateCoreQuality,
  extractNodeIdentity,
  findLatestPatrolCheckForTarget,
  isRejectedForPublish,
  matchPatrolChecksForTarget,
  normalizeIp,
  planConfirmedQualityPrune,
  recordPatrolOutcome,
  selectAutoFailoverCandidates,
  selectPublishPlan,
  selectPublishableEntries,
  shouldSkipForCooldown,
  type QualityNodeEntry,
  type SourceQualificationStatus,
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
            residential: true,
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
            residential: true,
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
            residential: true,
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
            at: Date.parse('2026-12-19T09:00:00Z'),
          },
          {
            key: 'k-ip-changed',
            state: 'ok',
            at: Date.parse('2026-12-19T09:05:00Z'),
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

  it('enforces real Residential tri-state and boundary conditions without falsely passing or pruning (A1 / P1-06)', () => {
    const defaultCond = createDefaultScreeningConditions() // maxFraudScore=7, requireResidential=true
    const nonResOk = { ...defaultCond, requireResidential: false }
    const scoreEight = { ...defaultCond, maxFraudScore: 8 }

    // Risk 2 + Residential=false -> rejected & pruneEligible when requireResidential=true, passed when false
    expect(
      evaluateCoreQuality(
        { exitIp: '203.0.113.10', fraudScore: 2, residential: false },
        defaultCond,
      ),
    ).toMatchObject({ verdict: 'rejected', pruneEligible: true })
    expect(
      evaluateCoreQuality(
        { exitIp: '203.0.113.10', fraudScore: 2, residential: false },
        nonResOk,
      ),
    ).toMatchObject({ verdict: 'passed', pruneEligible: false })

    // Missing/blank/invalid Residential or invalid risk -> incomplete, never pruneEligible
    for (const bad of [
      { exitIp: '203.0.113.10', fraudScore: 2, residential: null },
      { exitIp: '203.0.113.10', fraudScore: 2, residential: '' },
      { exitIp: '203.0.113.10', fraudScore: 2, residential: 'maybe' },
      { exitIp: '203.0.113.10', fraudScore: -1, residential: true },
      { exitIp: '203.0.113.10', fraudScore: 101, residential: true },
      { exitIp: '203.0.113.10', fraudScore: Number.NaN, residential: true },
    ]) {
      expect(evaluateCoreQuality(bad, defaultCond)).toMatchObject({
        verdict: 'incomplete',
        pruneEligible: false,
      })
    }

    // Score boundary: 7 passes and 8 rejects at maxFraudScore=7; 8 passes when raised to 8
    expect(
      evaluateCoreQuality(
        { exitIp: '203.0.113.10', fraudScore: 7, residential: true },
        defaultCond,
      ),
    ).toMatchObject({ verdict: 'passed', pruneEligible: false })
    expect(
      evaluateCoreQuality(
        { exitIp: '203.0.113.10', fraudScore: 8, residential: true },
        defaultCond,
      ),
    ).toMatchObject({ verdict: 'rejected', pruneEligible: true })
    expect(
      evaluateCoreQuality(
        { exitIp: '203.0.113.10', fraudScore: 8, residential: true },
        scoreEight,
      ),
    ).toMatchObject({ verdict: 'passed', pruneEligible: false })

    // entriesFromArchive: missing Residential column never masquerades as residential=true;
    // newer Filtered vs newer Failed after earlier Passed yield distinct outcomes
    const entries = entriesFromArchive(
      {
        lines: [
          {
            key: 'k-legacy-no-res',
            label: 'OVPN TCP | Legacy | 0000000A',
            location: '东京都',
            ip: '203.0.113.30',
            protocol: 'TCP',
            risk: 2,
            residential: null,
            speed: 50,
            delay: 80,
            measured: '2026-12-19T08:00:00Z',
            favorite: false,
          },
          {
            key: 'k-passed-then-filtered',
            label: 'OVPN TCP | BadLater | 0000000B',
            location: '东京都',
            ip: '203.0.113.31',
            protocol: 'TCP',
            risk: 2,
            residential: true,
            speed: 55,
            delay: 85,
            measured: '2026-12-19T08:00:00Z',
            favorite: false,
            latestEvidence: {
              status: 'Filtered',
              ip: '203.0.113.31',
              risk: 2,
              residential: false,
              speed: null,
              delay: 90,
              measured: '2026-12-20T08:00:00Z',
            },
          },
          {
            key: 'k-passed-then-timeout',
            label: 'OVPN TCP | TimeoutLater | 0000000C',
            location: '大阪府',
            ip: '203.0.113.32',
            protocol: 'TCP',
            risk: 3,
            residential: true,
            speed: 45,
            delay: 92,
            measured: '2026-12-19T08:00:00Z',
            favorite: false,
            latestEvidence: {
              status: 'Failed',
              ip: '',
              risk: null,
              residential: null,
              speed: null,
              delay: null,
              measured: '2026-12-20T08:00:00Z',
            },
          },
        ],
        checks: [],
        unreadable: 0,
        unmatched: 0,
        checking: false,
      },
      defaultCond,
    )

    // Legacy missing Residential -> unverified + recheck_needed, never pruned
    expect(entries[0].quality.status).toBe('unverified')
    expect(entries[0].liveStatus).toBe('recheck_needed')
    expect(planConfirmedQualityPrune([entries[0]], defaultCond)).toEqual([])

    // Passed then confirmed Filtered -> rejected + pruneEligible, lastPassed preserved
    expect(entries[1].quality.status).toBe('rejected')
    expect(entries[1].quality.residential).toBe(false)
    expect(entries[1].lastPassed?.status).toBe('passed')
    expect(planConfirmedQualityPrune([entries[1]], defaultCond)).toHaveLength(1)

    // Passed then timeout Failed -> recheck_needed, NOT rejected, NEVER pruned
    expect(entries[2].quality.status).toBe('passed')
    expect(entries[2].liveStatus).toBe('recheck_needed')
    expect(entries[2].recheckReason).toBe('incomplete_measurement')
    expect(planConfirmedQualityPrune([entries[2]], defaultCond)).toEqual([])
  })

  it('handles IPv6 normalization, immediate invalidation on new-IP incomplete screening, late observations, and persistent recovery recheck (A2 / P1-07)', () => {
    const conditions = createDefaultScreeningConditions()
    const t0 = 1_750_000_000_000

    // 1. Canonical IPv6 normalization (RFC 5952 + embedded IPv4 + invalid rejection)
    expect(normalizeIp('2001:0DB8:0000:0000:0000:0000:0000:0001')).toBe(
      '2001:db8::1',
    )
    expect(normalizeIp('2001:db8::1')).toBe('2001:db8::1')
    expect(normalizeIp('2001:0db8::0001:0002:0003')).toBe('2001:db8::1:2:3')
    expect(normalizeIp('::ffff:192.0.2.1')).toBe('::ffff:c000:201')
    expect(normalizeIp('0000:0000:0000:0000:0000:ffff:192.0.2.1')).toBe(
      '::ffff:c000:201',
    )
    expect(normalizeIp('2001:db8:::1')).toBeUndefined()
    expect(normalizeIp('2001:db8::zzzz')).toBeUndefined()
    expect(normalizeIp('2001:db8::1::2')).toBeUndefined()

    const base = createQualityEntry({
      identity: 'OVPN TCP 198.51.100.50:1194 AAAA1111',
      protocol: 'openvpn',
      displayName: 'OVPN TCP | IPv6 | AAAA1111',
      source: 'vpngate',
      favorite: false,
    })

    // Screen on expanded IPv6; patrol on compressed equivalent must NOT trigger IP drift
    const { entry: v6Passed } = applyScreeningResult(
      base,
      {
        exitIp: '2001:0DB8:0000:0000:0000:0000:0000:0001',
        fraudScore: 1,
        residential: true,
        speedMbps: 60,
        delayMs: 80,
      },
      conditions,
      t0,
    )
    expect(v6Passed.currentExitIp).toBe('2001:db8::1')
    expect(shouldSkipForCooldown(v6Passed, t0 + 1000)).toBe(true)

    const v6PatrolSame = recordPatrolOutcome(
      v6Passed,
      { state: 'ok', ip: '2001:db8::1', latencyMs: 82 },
      t0 + 10_000,
    )
    expect(v6PatrolSame.liveStatus).toBe('online')
    expect(v6PatrolSame.quality.status).toBe('passed')
    expect(shouldSkipForCooldown(v6PatrolSame, t0 + 15_000)).toBe(true)

    // 2. IP1 passed -> IP2 incomplete screening immediately invalidates IP1 score & cooldown
    const { entry: ip2Incomplete, verdict: ip2Verdict } = applyScreeningResult(
      v6Passed,
      {
        exitIp: '2001:db8::2',
        fraudScore: null,
        residential: null,
      },
      conditions,
      t0 + 20_000,
    )
    expect(ip2Verdict.verdict).toBe('incomplete')
    expect(ip2Incomplete.quality.status).toBe('invalidated_by_ip_change')
    expect(ip2Incomplete.currentExitIp).toBe('2001:db8::2')
    expect(ip2Incomplete.liveStatus).toBe('recheck_needed')
    expect(ip2Incomplete.recheckReason).toBe('ip_changed')
    expect(ip2Incomplete.cooldownUntil).toBeUndefined()
    expect(shouldSkipForCooldown(ip2Incomplete, t0 + 21_000)).toBe(false)

    // 3. Late/out-of-order patrol with old IP1 must NOT overwrite newer IP2 state
    const afterLatePatrol = recordPatrolOutcome(
      ip2Incomplete,
      { state: 'ok', ip: '2001:db8::1', latencyMs: 75 },
      t0 + 5_000,
    )
    expect(afterLatePatrol.currentExitIp).toBe('2001:db8::2')
    expect(afterLatePatrol.quality.status).toBe('invalidated_by_ip_change')
    expect(afterLatePatrol.liveStatus).toBe('recheck_needed')

    // Late screening must NOT overwrite newer valid screening
    const { entry: newerPass } = applyScreeningResult(
      ip2Incomplete,
      {
        exitIp: '2001:db8::2',
        fraudScore: 2,
        residential: true,
        speedMbps: 55,
        delayMs: 85,
      },
      conditions,
      t0 + 30_000,
    )
    const { entry: afterLateScreen } = applyScreeningResult(
      newerPass,
      {
        exitIp: '2001:db8::1',
        fraudScore: 99,
        residential: false,
      },
      conditions,
      t0 + 15_000,
    )
    expect(afterLateScreen.quality.status).toBe('passed')
    expect(afterLateScreen.quality.exitIp).toBe('2001:db8::2')

    // 4. offline -> patrol ok #1 -> patrol ok #2 MUST stay recheck_needed until full screening
    const off = recordPatrolOutcome(newerPass, { state: 'offline' }, t0 + 40_000)
    expect(off.liveStatus).toBe('offline')

    const ok1 = recordPatrolOutcome(
      off,
      { state: 'ok', ip: '2001:db8::2', latencyMs: 88 },
      t0 + 50_000,
    )
    expect(ok1.liveStatus).toBe('recheck_needed')
    expect(ok1.recheckReason).toBe('recovered_from_offline')
    expect(shouldSkipForCooldown(ok1, t0 + 51_000)).toBe(false)

    const ok2 = recordPatrolOutcome(
      ok1,
      { state: 'ok', ip: '2001:db8::2', latencyMs: 84 },
      t0 + 60_000,
    )
    expect(ok2.liveStatus).toBe('recheck_needed')
    expect(ok2.recheckReason).toBe('recovered_from_offline')
    expect(shouldSkipForCooldown(ok2, t0 + 61_000)).toBe(false)

    // Only full screening restores online + passed
    const { entry: reVerified } = applyScreeningResult(
      ok2,
      {
        exitIp: '2001:db8::2',
        fraudScore: 2,
        residential: true,
        speedMbps: 58,
        delayMs: 82,
      },
      conditions,
      t0 + 70_000,
    )
    expect(reVerified.liveStatus).toBe('online')
    expect(reVerified.recheckReason).toBeUndefined()
    expect(reVerified.quality.status).toBe('passed')
  })

  it('enforces shared selectPublishPlan independent favorite quota and Option 1 bad-favorite handling (A3 / P1-08)', () => {
    const baseCond = createDefaultScreeningConditions() // publishLimit=12
    const t0 = 1_750_000_000_000

    const makeEntry = (
      id: string,
      opts: {
        favorite?: boolean
        offline?: boolean
        rejected?: boolean
        inLatestRound?: boolean
        fraudScore?: number
        speedMbps?: number
      } = {},
    ): QualityNodeEntry => {
      let entry = createQualityEntry({
        identity: id,
        protocol: 'openvpn',
        displayName: `Display ${id}`,
        source: 'vpngate',
        favorite: Boolean(opts.favorite),
      })
      entry.inLatestRound = Boolean(opts.inLatestRound)
      entry = applyScreeningResult(
        entry,
        {
          exitIp: '203.0.113.10',
          fraudScore: opts.rejected ? 90 : (opts.fraudScore ?? 2),
          residential: opts.rejected ? false : true,
          speedMbps: opts.speedMbps ?? 50,
          delayMs: 90,
        },
        baseCond,
        t0,
      ).entry
      if (opts.offline) {
        entry = recordPatrolOutcome(entry, { state: 'offline' }, t0 + 10_000)
      }
      return entry
    }

    // 13 eligible favorites (including 2 offline) + 1 confirmed-bad favorite (Option 1)
    // + 14 current-round newly passed non-favorites + 3 older historical passed non-favorites
    const entries: QualityNodeEntry[] = []
    for (let i = 1; i <= 13; i++) {
      entries.push(
        makeEntry(`OVPN TCP 198.51.100.${i}:1194 FAV000${String(i).padStart(2, '0')}`, {
          favorite: true,
          offline: i >= 12,
          fraudScore: i % 5,
          speedMbps: 70 - i,
        }),
      )
    }
    const badFavId = 'OVPN TCP 198.51.100.99:1194 BADFAV01'
    entries.push(makeEntry(badFavId, { favorite: true, rejected: true }))

    const roundPassedIds: string[] = []
    for (let i = 1; i <= 14; i++) {
      const id = `OVPN TCP 198.51.101.${i}:1194 NEW000${String(i).padStart(2, '0')}`
      roundPassedIds.push(id)
      entries.push(
        makeEntry(id, {
          favorite: false,
          inLatestRound: true,
          fraudScore: i % 4,
          speedMbps: 80 - i,
        }),
      )
    }
    // Historical non-favorite passes NOT in current round
    for (let i = 1; i <= 3; i++) {
      entries.push(
        makeEntry(`OVPN TCP 198.51.102.${i}:1194 OLD000${String(i).padStart(2, '0')}`, {
          favorite: false,
          inLatestRound: false,
          fraudScore: 0,
          speedMbps: 99,
        }),
      )
    }
    // Duplicate of fav #1 also passed in current round (must dedupe & not consume tested quota)
    const fav1Id = 'OVPN TCP 198.51.100.1:1194 FAV00001'
    roundPassedIds.push(fav1Id)

    // 1. combined (publishLimit=12): 13 eligible favorites + 12 non-dup current-round passes = 25
    const combinedPlan = selectPublishPlan({
      entries,
      conditions: { publishMode: 'combined', publishLimit: 12 },
      currentRoundPassedIds: roundPassedIds,
      activeProtectedIds: [badFavId],
    })
    expect(combinedPlan.counts.favorites).toBe(13)
    expect(combinedPlan.counts.testedAdded).toBe(12)
    expect(combinedPlan.counts.totalSelected).toBe(25)
    expect(combinedPlan.counts.excludedRejectedFavorites).toBe(1)
    expect(combinedPlan.excludedRejectedFavorites.map((e) => e.identity)).toEqual([
      badFavId,
    ])
    expect(combinedPlan.activeProtectedExtras.map((e) => e.identity)).toEqual([
      badFavId,
    ])
    expect(
      combinedPlan.selected.some((e) => e.identity.includes('OLD000')),
    ).toBe(false)

    // 2. favorites (publishLimit=12): ALL 13 eligible favorites incl. offline (never truncated to 12!)
    const favPlan = selectPublishPlan({
      entries,
      conditions: { publishMode: 'favorites', publishLimit: 12 },
      currentRoundPassedIds: roundPassedIds,
    })
    expect(favPlan.counts.favorites).toBe(13)
    expect(favPlan.counts.testedAdded).toBe(0)
    expect(favPlan.counts.totalSelected).toBe(13)
    expect(favPlan.favorites.filter((e) => e.liveStatus === 'offline')).toHaveLength(2)
    expect(favPlan.excludedRejectedFavorites.map((e) => e.identity)).toEqual([
      badFavId,
    ])

    // 3. tested (publishLimit=12): ONLY current-round passes up to 12 (zero historical backfill!)
    const testedPlan = selectPublishPlan({
      entries,
      conditions: { publishMode: 'tested', publishLimit: 12 },
      currentRoundPassedIds: roundPassedIds,
    })
    expect(testedPlan.counts.favorites).toBe(0)
    expect(testedPlan.counts.testedAdded).toBe(12)
    expect(testedPlan.counts.totalSelected).toBe(12)
    expect(
      testedPlan.selected.every((e) => roundPassedIds.includes(e.identity)),
    ).toBe(true)

    // 4. tested with 0 current-round passes -> 0 selected (no historical backfill)
    const emptyTested = selectPublishPlan({
      entries,
      conditions: { publishMode: 'tested', publishLimit: 12 },
      currentRoundPassedIds: [],
    })
    expect(emptyTested.counts.totalSelected).toBe(0)

    // 5. missingSource tracking and backfill to publishLimit
    const topTestedId = testedPlan.selected[0].identity
    const allWithSource = new Set(entries.map((e) => e.identity))
    allWithSource.delete(topTestedId)
    const missingPlan = selectPublishPlan({
      entries,
      conditions: { publishMode: 'tested', publishLimit: 12 },
      currentRoundPassedIds: roundPassedIds,
      availableSourceIds: allWithSource,
    })
    expect(missingPlan.missingSource.map((e) => e.identity)).toEqual([
      topTestedId,
    ])
    expect(missingPlan.counts.testedAdded).toBe(12)
  })

  it('closes Round 8 Codex findings: A1-1 (Passed->Filtered->Failed), A2-1 (stepFailed), A2-2 (t1/t3/t2 late screening), A3-1 (rejected+IP drift), A3-2 (0-pass task round), A3-3 (profileId tie-break)', async () => {
    const cond = createDefaultScreeningConditions()
    const t1 = 1_760_000_000_000
    const t2 = t1 + 10_000
    const t3 = t1 + 20_000

    // A2-1: Failed screening step with valid IPPure fields (e.g. speed-test timeout at minMbps=0)
    // MUST NEVER create a passed verdict or 30d cooldown
    const freshNonFav = createQualityEntry({
      identity: 'OVPN TCP 198.51.100.81:1194 A2010001',
      protocol: 'openvpn',
      displayName: 'SpeedTimeoutNode',
      source: 'vpngate',
      favorite: false,
    })
    const { entry: afterStepFail, verdict: stepFailVerdict } =
      applyScreeningResult(
        freshNonFav,
        {
          exitIp: '203.0.113.81',
          fraudScore: 1,
          residential: true,
          delayMs: 80,
          stepFailed: true,
        },
        cond,
        t1,
      )
    expect(stepFailVerdict.verdict).toBe('incomplete')
    expect(afterStepFail.quality.status).not.toBe('passed')
    expect(afterStepFail.liveStatus).toBe('recheck_needed')
    expect(afterStepFail.cooldownUntil).toBeUndefined()
    expect(shouldSkipForCooldown(afterStepFail, t1 + 1000)).toBe(false)

    // A2-2: t1 IP1 passed -> t3 patrol sees IP2 -> late t2 IP1 passed arrives
    // MUST NOT revert currentExitIp to IP1, MUST NOT restore passed/cooldown!
    const { entry: atT1 } = applyScreeningResult(
      createQualityEntry({
        identity: 'OVPN TCP 198.51.100.82:1194 A2020001',
        protocol: 'openvpn',
        displayName: 'OutOfOrderNode',
        source: 'vpngate',
        favorite: false,
      }),
      {
        exitIp: '203.0.113.1',
        fraudScore: 1,
        residential: true,
        speedMbps: 60,
        delayMs: 80,
      },
      cond,
      t1,
    )
    const atT3PatrolIp2 = recordPatrolOutcome(
      atT1,
      { state: 'ok', ip: '203.0.113.2', latencyMs: 85 },
      t3,
    )
    expect(atT3PatrolIp2.currentExitIp).toBe('203.0.113.2')
    expect(atT3PatrolIp2.quality.status).toBe('invalidated_by_ip_change')

    const { entry: afterLateT2 } = applyScreeningResult(
      atT3PatrolIp2,
      {
        exitIp: '203.0.113.1',
        fraudScore: 1,
        residential: true,
        speedMbps: 65,
        delayMs: 75,
      },
      cond,
      t2,
    )
    expect(afterLateT2.currentExitIp).toBe('203.0.113.2')
    expect(afterLateT2.quality.status).toBe('invalidated_by_ip_change')
    expect(afterLateT2.liveStatus).toBe('recheck_needed')
    expect(afterLateT2.recheckReason).toBe('ip_changed')
    expect(afterLateT2.cooldownUntil).toBeUndefined()
    expect(shouldSkipForCooldown(afterLateT2, t3 + 1000)).toBe(false)

    // Also test t1 IP1 pass -> t3 offline -> late t2 IP1 pass must stay offline, no cooldown
    const atT3Offline = recordPatrolOutcome(atT1, { state: 'offline' }, t3)
    const { entry: afterLateT2OnOffline } = applyScreeningResult(
      atT3Offline,
      {
        exitIp: '203.0.113.1',
        fraudScore: 1,
        residential: true,
        speedMbps: 65,
        delayMs: 75,
      },
      cond,
      t2,
    )
    expect(afterLateT2OnOffline.liveStatus).toBe('offline')

    // A3-1 gap 3: Rejected favorite + subsequent IP drift MUST stay excluded until full re-screen passes!
    const favRejected = applyScreeningResult(
      createQualityEntry({
        identity: 'OVPN TCP 198.51.100.83:1194 A3010001',
        protocol: 'openvpn',
        displayName: 'RejectedThenDriftedFav',
        source: 'vpngate',
        favorite: true,
      }),
      {
        exitIp: '203.0.113.83',
        fraudScore: 92,
        residential: false,
      },
      cond,
      t1,
    ).entry
    expect(isRejectedForPublish(favRejected)).toBe(true)

    const favDrifted = recordPatrolOutcome(
      favRejected,
      { state: 'ok', ip: '203.0.113.183', latencyMs: 90 },
      t2,
    )
    expect(favDrifted.quality.status).toBe('invalidated_by_ip_change')
    expect(favDrifted.lastDecisiveStatus).toBe('rejected')
    expect(isRejectedForPublish(favDrifted)).toBe(true)
    const planAfterDrift = selectPublishPlan({
      entries: [favDrifted],
      conditions: { publishMode: 'favorites', publishLimit: 12 },
    })
    expect(planAfterDrift.counts.totalSelected).toBe(0)
    expect(planAfterDrift.counts.excludedRejectedFavorites).toBe(1)

    // Only a complete passing re-screen restores publish eligibility
    const { entry: favRePassed } = applyScreeningResult(
      favDrifted,
      {
        exitIp: '203.0.113.183',
        fraudScore: 2,
        residential: true,
        speedMbps: 55,
        delayMs: 88,
      },
      cond,
      t3,
    )
    expect(isRejectedForPublish(favRePassed)).toBe(false)
    expect(
      selectPublishPlan({
        entries: [favRePassed],
        conditions: { publishMode: 'favorites', publishLimit: 12 },
      }).counts.totalSelected,
    ).toBe(1)

    // A1-1 + A3-2 + A3-3 end-to-end through loadArchive -> entriesFromArchive -> selectPublishPlan
    const r1 = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      '"OVPN TCP 198.51.100.91:1194 F0000001","Passed","203.0.113.91","2","true","50.0","90","JP","Tokyo","Minato","2026-12-19T08:00:00Z",""',
      '"OVPN TCP 198.51.100.92:1194 F0000002","Passed","203.0.113.92","2","true","50.0","90","JP","Tokyo","Minato","2026-12-19T08:00:00Z",""',
    ].join('\r\n')
    const r2 = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      '"OVPN TCP 198.51.100.91:1194 F0000001","Filtered","203.0.113.91","2","false","","90","JP","Tokyo","Minato","2026-12-20T08:00:00Z","non_residential_ip"',
    ].join('\r\n')
    const r3 = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      '"OVPN TCP 198.51.100.91:1194 F0000001","Failed","","","","","","JP","Tokyo","Minato","2026-12-21T08:00:00Z","timeout"',
    ].join('\r\n')
    const label91 = 'OVPN TCP | 50.0 Mbps | JP Tokyo | 203.0.113.91 | F0000001'
    const label92 = 'OVPN TCP | 50.0 Mbps | JP Tokyo | 203.0.113.92 | F0000002'
    const shaHex = async (text: string) => {
      const buf = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(text),
      )
      return Array.from(new Uint8Array(buf), (b) =>
        b.toString(16).padStart(2, '0'),
      ).join('')
    }
    const hash91 = await shaHex(label91)
    const files = new Map<string, () => Promise<string>>([
      [
        'stable-labels.json',
        async () =>
          JSON.stringify({
            'OVPN TCP 198.51.100.91:1194 F0000001': label91,
            'OVPN TCP 198.51.100.92:1194 F0000002': label92,
          }),
      ],
      [`favorites/${hash91}.json`, async () => ''],
      ['reports/2026-12-19_08-00-00_aaaaaa/results.csv', async () => r1],
      ['reports/2026-12-20_08-00-00_bbbbbb/results.csv', async () => r2],
      ['reports/2026-12-21_08-00-00_cccccc/results.csv', async () => r3],
    ])
    const archive = await loadArchive(async () => files)
    const entries = entriesFromArchive(archive, cond)

    // A1-1: Passed -> Filtered -> Failed favorite MUST stay rejected + recheck_needed -> excluded!
    const fav91 = entries.find(
      (e) => e.identity === 'OVPN TCP 198.51.100.91:1194 F0000001',
    )!
    expect(fav91.quality.status).toBe('rejected')
    expect(fav91.liveStatus).toBe('recheck_needed')
    expect(
      selectPublishPlan({
        entries,
        conditions: { publishMode: 'favorites', publishLimit: 12 },
      }).counts,
    ).toMatchObject({ totalSelected: 0, excludedRejectedFavorites: 1 })

    // A3-2: Round 3 had 0 passes -> tested mode MUST return 0 (never resurrect Round 1!)
    expect(
      selectPublishPlan({
        entries,
        conditions: { publishMode: 'tested', publishLimit: 12 },
        currentRoundPassedIds: archive.lines
          .filter((l) => l.inLatestTaskRound === true)
          .map((l) => (l.profileId || l.key).trim().toUpperCase()),
      }).counts.totalSelected,
    ).toBe(0)
  })

  it('closes Round 9 Codex findings: A2-2 ipObservedAt window, A3-1 below_threshold after rejection, A1-1 4-round & IP2-then-noIP replay', async () => {
    const cond = {
      ...createDefaultScreeningConditions(),
      minMbps: 20,
      maxDelayMs: 200,
    }
    const t1 = 1_760_000_000_000
    const t2 = t1 + 10_000 // IPPure observed IP1
    const t3 = t1 + 20_000 // Patrol observed IP2 during download
    const t4 = t1 + 30_000 // Download completed at t4 without re-checking IP

    // A2-2: t1 IP1 pass -> t3 patrol IP2 -> t4 screening completed with ipObservedAt=t2 MUST NOT overwrite IP2!
    const baseA22 = applyScreeningResult(
      createQualityEntry({
        identity: 'OVPN TCP 198.51.100.95:1194 A2295001',
        protocol: 'openvpn',
        displayName: 'WindowDriftNode',
        source: 'vpngate',
        favorite: true,
      }),
      {
        exitIp: '203.0.113.1',
        fraudScore: 1,
        residential: true,
        speedMbps: 50,
        delayMs: 80,
      },
      cond,
      t1,
    ).entry
    const afterT3Patrol = recordPatrolOutcome(
      baseA22,
      { state: 'ok', ip: '203.0.113.2', latencyMs: 85 },
      t3,
    )
    const afterT4DownloadOk = applyScreeningResult(
      afterT3Patrol,
      {
        exitIp: '203.0.113.1',
        fraudScore: 1,
        residential: true,
        speedMbps: 60,
        delayMs: 75,
        ipObservedAt: t2,
      },
      cond,
      t4,
    ).entry
    expect(afterT4DownloadOk.currentExitIp).toBe('203.0.113.2')
    expect(afterT4DownloadOk.quality.status).toBe('invalidated_by_ip_change')
    expect(afterT4DownloadOk.liveStatus).toBe('recheck_needed')
    expect(afterT4DownloadOk.recheckReason).toBe('ip_changed')

    // Also test t4 download timeout (stepFailed=true, ipObservedAt=t2) must keep IP2
    const afterT4Timeout = applyScreeningResult(
      afterT3Patrol,
      {
        exitIp: '203.0.113.1',
        fraudScore: 1,
        residential: true,
        delayMs: 75,
        stepFailed: true,
        ipObservedAt: t2,
      },
      cond,
      t4,
    ).entry
    expect(afterT4Timeout.currentExitIp).toBe('203.0.113.2')
    expect(afterT4Timeout.quality.status).toBe('invalidated_by_ip_change')

    // Reverse arrival order (A2-2 polish): t2 IPPure IP1 + t4 download OK applied FIRST,
    // then late t3 patrol observing IP2 arrives -> MUST invalidate IP1 since t3 > t2!
    const nonFavAtT4 = applyScreeningResult(
      createQualityEntry({
        identity: 'OVPN TCP 198.51.100.95:1194 A2295002',
        protocol: 'openvpn',
        displayName: 'ReverseOrderDriftNode',
        source: 'vpngate',
        favorite: false,
      }),
      {
        exitIp: '203.0.113.1',
        fraudScore: 1,
        residential: true,
        speedMbps: 60,
        delayMs: 75,
        ipObservedAt: t2,
      },
      cond,
      t4,
    ).entry
    expect(shouldSkipForCooldown(nonFavAtT4, t4 + 1000)).toBe(true)
    const afterLateT3PatrolIp2 = recordPatrolOutcome(
      nonFavAtT4,
      { state: 'ok', ip: '203.0.113.2', latencyMs: 85 },
      t3,
    )
    expect(afterLateT3PatrolIp2.currentExitIp).toBe('203.0.113.2')
    expect(afterLateT3PatrolIp2.quality.status).toBe('invalidated_by_ip_change')
    expect(afterLateT3PatrolIp2.liveStatus).toBe('recheck_needed')
    expect(afterLateT3PatrolIp2.recheckReason).toBe('ip_changed')
    expect(shouldSkipForCooldown(afterLateT3PatrolIp2, t4 + 1000)).toBe(false)

    // A3-1 Sub-issue 3: Confirmed rejection followed by slow speed (3 Mbps < 20) OR high delay (500 ms > 200)
    // MUST remain excluded until a complete pass, while NEVER becoming prune-eligible for speed/delay miss
    const rejectedFav = applyScreeningResult(
      createQualityEntry({
        identity: 'OVPN TCP 198.51.100.96:1194 A3196001',
        protocol: 'openvpn',
        displayName: 'RejectedThenSlowFav',
        source: 'vpngate',
        favorite: true,
      }),
      { exitIp: '203.0.113.96', fraudScore: 2, residential: false },
      cond,
      t1,
    ).entry
    const slowNewIp = applyScreeningResult(
      rejectedFav,
      {
        exitIp: '203.0.113.196',
        fraudScore: 2,
        residential: true,
        speedMbps: 3,
        delayMs: 90,
      },
      cond,
      t2,
    ).entry
    expect(slowNewIp.quality.status).toBe('unverified')
    expect(slowNewIp.lastDecisiveStatus).toBe('rejected')
    expect(isRejectedForPublish(slowNewIp)).toBe(true)
    expect(planConfirmedQualityPrune([slowNewIp], cond)).toEqual([])
    expect(
      selectPublishPlan({
        entries: [slowNewIp],
        conditions: { publishMode: 'combined', publishLimit: 12 },
      }).counts,
    ).toMatchObject({ totalSelected: 0, excludedRejectedFavorites: 1 })

    const highDelayNewIp = applyScreeningResult(
      rejectedFav,
      {
        exitIp: '203.0.113.196',
        fraudScore: 2,
        residential: true,
        speedMbps: 40,
        delayMs: 500,
      },
      cond,
      t2,
    ).entry
    expect(isRejectedForPublish(highDelayNewIp)).toBe(true)
    expect(
      selectPublishPlan({
        entries: [highDelayNewIp],
        conditions: { publishMode: 'favorites', publishLimit: 12 },
      }).counts.totalSelected,
    ).toBe(0)

    // Complete pass next round restores eligibility
    const fullRePass = applyScreeningResult(
      slowNewIp,
      {
        exitIp: '203.0.113.196',
        fraudScore: 2,
        residential: true,
        speedMbps: 45,
        delayMs: 90,
      },
      cond,
      t3,
    ).entry
    expect(isRejectedForPublish(fullRePass)).toBe(false)
    expect(
      selectPublishPlan({
        entries: [fullRePass],
        conditions: { publishMode: 'favorites', publishLimit: 12 },
      }).counts.totalSelected,
    ).toBe(1)

    // Control: Never-rejected favorite with slow speed stays retainable
    const neverRejectedSlow = applyScreeningResult(
      createQualityEntry({
        identity: 'OVPN TCP 198.51.100.97:1194 A3197001',
        protocol: 'openvpn',
        displayName: 'NeverRejectedSlowFav',
        source: 'vpngate',
        favorite: true,
      }),
      {
        exitIp: '203.0.113.97',
        fraudScore: 2,
        residential: true,
        speedMbps: 3,
        delayMs: 90,
      },
      cond,
      t1,
    ).entry
    expect(isRejectedForPublish(neverRejectedSlow)).toBe(false)
    expect(
      selectPublishPlan({
        entries: [neverRejectedSlow],
        conditions: { publishMode: 'favorites', publishLimit: 12 },
      }).counts.totalSelected,
    ).toBe(1)

    // A1-1: (1) Passed -> Filtered (non-residential) -> Filtered (slow 3 Mbps) -> Failed (timeout)
    //       (2) Passed (IP1) -> Failed (IP2 partial) -> Failed (no IP)
    const id4r = 'OVPN TCP 198.51.100.98:1194 A1198001'
    const lbl4r = 'OVPN TCP | 50.0 Mbps | JP Tokyo | 203.0.113.98 | A1198001'
    const idIp2 = 'OVPN TCP 198.51.100.99:1194 A1199001'
    const lblIp2 = 'OVPN TCP | 50.0 Mbps | JP Osaka | 203.0.113.99 | A1199001'
    const shaHex = async (text: string) => {
      const buf = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(text),
      )
      return Array.from(new Uint8Array(buf), (b) =>
        b.toString(16).padStart(2, '0'),
      ).join('')
    }
    const archive4r = await loadArchive(
      async () =>
        new Map<string, () => Promise<string>>([
          [
            'stable-labels.json',
            async () => JSON.stringify({ [id4r]: lbl4r, [idIp2]: lblIp2 }),
          ],
          [`favorites/${await shaHex(lbl4r)}.json`, async () => ''],
          [`favorites/${await shaHex(lblIp2)}.json`, async () => ''],
          [
            'reports/2026-12-19_08-00-00_111111/results.csv',
            async () =>
              [
                '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
                `"${id4r}","Passed","203.0.113.98","2","true","50","80","JP","Tokyo","Minato","2026-12-19T08:00:00Z",""`,
                `"${idIp2}","Passed","203.0.113.99","2","true","50","80","JP","Osaka","Osaka","2026-12-19T08:00:00Z",""`,
              ].join('\r\n'),
          ],
          [
            'reports/2026-12-20_08-00-00_222222/results.csv',
            async () =>
              [
                '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
                `"${id4r}","Filtered","203.0.113.98","2","false","","90","JP","Tokyo","Minato","2026-12-20T08:00:00Z","non_residential_ip"`,
                `"${idIp2}","Failed","203.0.113.199","","true","","90","JP","Osaka","Osaka","2026-12-20T08:00:00Z","IPPure incomplete"`,
              ].join('\r\n'),
          ],
          [
            'reports/2026-12-21_08-00-00_333333/results.csv',
            async () =>
              [
                '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
                `"${id4r}","Filtered","203.0.113.198","2","true","3","90","JP","Tokyo","Minato","2026-12-21T08:00:00Z","speed_below_minimum"`,
                `"${idIp2}","Failed","","","","","","JP","Osaka","Osaka","2026-12-21T08:00:00Z","timeout"`,
              ].join('\r\n'),
          ],
          [
            'reports/2026-12-22_08-00-00_444444/results.csv',
            async () =>
              [
                '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
                `"${id4r}","Failed","","","","","","JP","Tokyo","Minato","2026-12-22T08:00:00Z","timeout"`,
              ].join('\r\n'),
          ],
        ]),
    )
    const entries4r = entriesFromArchive(archive4r, cond)
    const e4r = entries4r.find((e) => e.identity === id4r)!
    expect(e4r.lastDecisiveStatus).toBe('rejected')
    expect(isRejectedForPublish(e4r)).toBe(true)
    expect(e4r.liveStatus).toBe('recheck_needed')

    const eIp2 = entries4r.find((e) => e.identity === idIp2)!
    expect(eIp2.currentExitIp).toBe('203.0.113.199')
    expect(eIp2.quality.status).toBe('invalidated_by_ip_change')
    expect(eIp2.recheckReason).toBe('ip_changed')
    expect(
      selectPublishPlan({
        entries: entries4r,
        conditions: { publishMode: 'favorites', publishLimit: 12 },
      }).selected.map((e) => e.identity),
    ).toEqual([idIp2])

    // A3-2 Round 11 invariance: truncated Round 2 CSV with non-empty last-screen.json (`settled_without_report`)
    // MUST produce IDENTICAL preflight results regardless of Round 1's old score (2 vs 6) or brand-new identity!
    const preflightCond = {
      ...createDefaultScreeningConditions(),
      maxFraudScore: 4,
    }
    const idInv = 'OVPN TCP 198.51.170.1:1194 A3200001'
    const lblInv = 'OVPN TCP | 60.0 Mbps | JP Tokyo | 203.0.113.70 | A3200001'
    const r2Trunc =
      '"Profile","Status","ExitIP","CheckedAt"\r\n"OVPN TCP 198.51.170.1:1194 A3200001","Passed"'
    const r2Summary = JSON.stringify({
      version: 2,
      taskId: '2026-12-23_11-00-00_222222',
      reportRound: '2026-12-23_11-00-00_222222',
      lastAt: Date.parse('2026-12-23T11:01:00Z'),
      status: 'completed',
      total: 1,
      passed: 1,
      passedIds: [idInv],
    })
    const evalTruncatedWithR1 = async (r1Risk: number | null) => {
      const files = new Map<string, () => Promise<string>>([
        ['stable-labels.json', async () => JSON.stringify({ [idInv]: lblInv })],
        ['reports/2026-12-23_11-00-00_222222/results.csv', async () => r2Trunc],
        ['last-screen.json', async () => r2Summary],
      ])
      if (r1Risk !== null) {
        files.set(
          'reports/2026-12-23_09-00-00_111111/results.csv',
          async () =>
            [
              '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
              `"${idInv}","Passed","203.0.113.70","${r1Risk}","true","60","85","JP","Tokyo","Chuo","2026-12-23T09:00:00Z",""`,
            ].join('\r\n'),
        )
      }
      const arc = await loadArchive(async () => files)
      const ents = entriesFromArchive(arc, preflightCond)
      const roundIds = arc.lines
        .filter((l) => l.inLatestTaskRound === true)
        .map((l) => (l.profileId || l.key).trim().toUpperCase())
      const tested = selectPublishPlan({
        entries: ents,
        conditions: { publishMode: 'tested', publishLimit: 12 },
        currentRoundPassedIds: roundIds,
      })
      const combined = selectPublishPlan({
        entries: ents,
        conditions: { publishMode: 'combined', publishLimit: 12 },
        currentRoundPassedIds: roundIds,
      })
      return { arc, testedCount: tested.counts.totalSelected, combinedNew: combined.counts.testedAdded }
    }
    for (const r1Risk of [2, 6, null]) {
      const res = await evalTruncatedWithR1(r1Risk)
      expect(res.arc.taskRoundSource).toBe('settled_without_report')
      expect(res.arc.latestTaskRoundUnreadable).toBe(true)
      expect(res.arc.settledPassedIds).toEqual([idInv])
      expect(res.arc.missingCurrentRoundEvidenceCount).toBe(1)
      expect(res.testedCount).toBe(0)
      expect(res.combinedNew).toBe(0)
    }

    // Restoring valid Round 2 CSV computes strictly from Round 2 metrics
    const validR2Csv = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      `"${idInv}","Passed","203.0.113.70","2","true","60","85","JP","Tokyo","Chuo","2026-12-23T11:00:00Z",""`,
    ].join('\r\n')
    const restoredArc = await loadArchive(
      async () =>
        new Map<string, () => Promise<string>>([
          ['stable-labels.json', async () => JSON.stringify({ [idInv]: lblInv })],
          ['reports/2026-12-23_11-00-00_222222/results.csv', async () => validR2Csv],
          ['last-screen.json', async () => r2Summary],
        ]),
    )
    expect(restoredArc.taskRoundSource).toBe('settled')
    expect(restoredArc.missingCurrentRoundEvidenceCount).toBeUndefined()
    expect(
      selectPublishPlan({
        entries: entriesFromArchive(restoredArc, preflightCond),
        conditions: { publishMode: 'tested', publishLimit: 12 },
        currentRoundPassedIds: restoredArc.lines
          .filter((l) => l.inLatestTaskRound === true)
          .map((l) => (l.profileId || l.key).trim().toUpperCase()),
      }).counts.totalSelected,
    ).toBe(1)

    // Same-second unreadable report (with mtimeMs=600ms > 100ms, AND without mtimeMs) -> unreadable, tested=0
    const sameSecReadable = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      `"${idInv}","Passed","203.0.113.70","2","true","60","85","JP","Tokyo","Chuo","2026-12-23T10:00:01.100Z",""`,
    ].join('\r\n')
    for (const includeMtime of [true, false]) {
      const sameSecUnreadableArc = await loadArchive(
        async () =>
          new Map<string, () => Promise<string>>([
            ['stable-labels.json', async () => JSON.stringify({ [idInv]: lblInv })],
            [
              'reports/2026-12-23_10-00-01_abcdef/results.csv',
              async () => sameSecReadable,
            ],
            [
              'archive-meta.json',
              async () =>
                JSON.stringify({
                  version: 1,
                  newestReportRound: '2026-12-23_10-00-01_000001',
                  reports: [
                    {
                      round: '2026-12-23_10-00-01_000001',
                      readable: false,
                      reason: 'read_error',
                      ...(includeMtime
                        ? { mtimeMs: Date.parse('2026-12-23T10:00:01.600Z') }
                        : {}),
                    },
                    {
                      round: '2026-12-23_10-00-01_abcdef',
                      readable: true,
                      mtimeMs: Date.parse('2026-12-23T10:00:01.100Z'),
                    },
                  ],
                }),
            ],
          ]),
      )
      expect(sameSecUnreadableArc.taskRoundSource).toBe('unreadable')
      expect(sameSecUnreadableArc.latestTaskRoundUnreadable).toBe(true)
      expect(
        selectPublishPlan({
          entries: entriesFromArchive(sameSecUnreadableArc, preflightCond),
          conditions: { publishMode: 'tested', publishLimit: 12 },
          currentRoundPassedIds: sameSecUnreadableArc.lines
            .filter((l) => l.inLatestTaskRound === true)
            .map((l) => (l.profileId || l.key).trim().toUpperCase()),
        }).counts.totalSelected,
      ).toBe(0)
    }

    // Round 12 Codex A3-2 remaining cases:
    // (1) Header-only CSV, partial CSV (only Y of [X,Y]), and Passed row with blank FraudScore
    //     must be 100% invariant to Round 1's old X score (2 vs 6 vs absent)!
    const idX2 = 'OVPN TCP 198.51.171.1:1194 A3210001'
    const lblX2 = 'OVPN TCP | 60.0 Mbps | JP Tokyo | 203.0.113.71 | A3210001'
    const idY2 = 'OVPN TCP 198.51.171.2:1194 A3210002'
    const lblY2 = 'OVPN TCP | 60.0 Mbps | JP Osaka | 203.0.113.72 | A3210002'
    const hdr =
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"'
    const rowY2Valid = `"${idY2}","Passed","203.0.113.72","2","true","60","85","JP","Osaka","Osaka","2026-12-23T11:00:00Z",""`
    const rowX2Valid = `"${idX2}","Passed","203.0.113.71","2","true","60","85","JP","Tokyo","Chuo","2026-12-23T11:00:00Z",""`
    const rowX2BlankRisk = `"${idX2}","Passed","203.0.113.71","","true","60","85","JP","Tokyo","Chuo","2026-12-23T11:00:00Z",""`

    const runPerItemCase = async (
      passedIds: string[],
      r2Csv: string,
      oldXRisk: number | null,
    ) => {
      const files = new Map<string, () => Promise<string>>([
        [
          'stable-labels.json',
          async () => JSON.stringify({ [idX2]: lblX2, [idY2]: lblY2 }),
        ],
        ['reports/2026-12-23_11-00-00_222222/results.csv', async () => r2Csv],
        [
          'last-screen.json',
          async () =>
            JSON.stringify({
              version: 2,
              taskId: '2026-12-23_11-00-00_222222',
              reportRound: '2026-12-23_11-00-00_222222',
              lastAt: Date.parse('2026-12-23T11:01:00Z'),
              status: 'completed',
              total: passedIds.length,
              passed: passedIds.length,
              passedIds,
            }),
        ],
      ])
      if (oldXRisk !== null) {
        files.set(
          'reports/2026-12-23_09-00-00_111111/results.csv',
          async () =>
            [
              hdr,
              `"${idX2}","Passed","203.0.113.71","${oldXRisk}","true","60","85","JP","Tokyo","Chuo","2026-12-23T09:00:00Z",""`,
            ].join('\r\n'),
        )
      }
      const arc = await loadArchive(async () => files)
      const ents = entriesFromArchive(arc, preflightCond)
      const roundIds = arc.lines
        .filter((l) => l.inLatestTaskRound === true)
        .map((l) => (l.profileId || l.key).trim().toUpperCase())
      return {
        arc,
        tested: selectPublishPlan({
          entries: ents,
          conditions: { publishMode: 'tested', publishLimit: 12 },
          currentRoundPassedIds: roundIds,
        }).counts.totalSelected,
        combinedNew: selectPublishPlan({
          entries: ents,
          conditions: { publishMode: 'combined', publishLimit: 12 },
          currentRoundPassedIds: roundIds,
        }).counts.testedAdded,
      }
    }

    for (const oldRisk of [2, 6, null]) {
      // Header-only CSV -> 0 re-evaluated, missing=1
      const headerOnly = await runPerItemCase([idX2], hdr, oldRisk)
      expect(headerOnly.tested).toBe(0)
      expect(headerOnly.combinedNew).toBe(0)
      expect(headerOnly.arc.missingCurrentRoundEvidenceCount).toBe(1)

      // Partial CSV (only Y present of [X, Y]) -> only Y re-evaluated (1), missing=1
      const partialOnlyY = await runPerItemCase(
        [idX2, idY2],
        [hdr, rowY2Valid].join('\r\n'),
        oldRisk,
      )
      expect(partialOnlyY.tested).toBe(1)
      expect(partialOnlyY.combinedNew).toBe(1)
      expect(partialOnlyY.arc.settledPassedIds).toEqual([idX2, idY2])
      expect(partialOnlyY.arc.missingCurrentRoundEvidenceCount).toBe(1)
      expect(partialOnlyY.arc.taskRoundSource).toBe('settled_partial_report')

      // Passed row with blank FraudScore -> 0 re-evaluated, missing=1
      const blankRisk = await runPerItemCase(
        [idX2],
        [hdr, rowX2BlankRisk].join('\r\n'),
        oldRisk,
      )
      expect(blankRisk.tested).toBe(0)
      expect(blankRisk.combinedNew).toBe(0)
      expect(blankRisk.arc.missingCurrentRoundEvidenceCount).toBe(1)

      // Restoring both valid rows -> 2 re-evaluated, missing=0
      const bothValid = await runPerItemCase(
        [idX2, idY2],
        [hdr, rowX2Valid, rowY2Valid].join('\r\n'),
        oldRisk,
      )
      expect(bothValid.tested).toBe(2)
      expect(bothValid.combinedNew).toBe(2)
      expect(bothValid.arc.missingCurrentRoundEvidenceCount).toBeUndefined()
      expect(bothValid.arc.taskRoundSource).toBe('settled')
    }

    // (2) Same-second exact-ms tie (both 100ms, swapping `abcdef`/`000001`),
    //     older v2 summary + same-second unreadable without mtimeMs, AND strictly-earlier unreadable control
    for (const [readableSuffix, unreadableSuffix] of [
      ['abcdef', '000001'],
      ['000001', 'abcdef'],
    ]) {
      const exactTieArc = await loadArchive(
        async () =>
          new Map<string, () => Promise<string>>([
            ['stable-labels.json', async () => JSON.stringify({ [idInv]: lblInv })],
            [
              `reports/2026-12-23_10-00-01_${readableSuffix}/results.csv`,
              async () => sameSecReadable,
            ],
            [
              'archive-meta.json',
              async () =>
                JSON.stringify({
                  version: 1,
                  newestReportRound: `2026-12-23_10-00-01_${unreadableSuffix}`,
                  reports: [
                    {
                      round: `2026-12-23_10-00-01_${unreadableSuffix}`,
                      readable: false,
                      reason: 'read_error',
                      mtimeMs: Date.parse('2026-12-23T10:00:01.100Z'), // EXACT tie with readable CheckedAt!
                    },
                    {
                      round: `2026-12-23_10-00-01_${readableSuffix}`,
                      readable: true,
                      mtimeMs: Date.parse('2026-12-23T10:00:01.100Z'),
                    },
                  ],
                }),
            ],
          ]),
      )
      expect(exactTieArc.taskRoundSource).toBe('unreadable')
      expect(
        selectPublishPlan({
          entries: entriesFromArchive(exactTieArc, preflightCond),
          conditions: { publishMode: 'tested', publishLimit: 12 },
          currentRoundPassedIds: exactTieArc.lines
            .filter((l) => l.inLatestTaskRound === true)
            .map((l) => (l.profileId || l.key).trim().toUpperCase()),
        }).counts.totalSelected,
      ).toBe(0)
    }

    // Older v2 summary + newer same-second readable & unreadable (without mtimeMs) -> unreadable, tested=0
    const olderSummarySameSecArc = await loadArchive(
      async () =>
        new Map<string, () => Promise<string>>([
          ['stable-labels.json', async () => JSON.stringify({ [idInv]: lblInv })],
          [
            'reports/2026-12-23_10-00-01_abcdef/results.csv',
            async () => sameSecReadable,
          ],
          [
            'archive-meta.json',
            async () =>
              JSON.stringify({
                version: 1,
                newestReportRound: '2026-12-23_10-00-01_000001',
                reports: [
                  {
                    round: '2026-12-23_10-00-01_000001',
                    readable: false,
                    reason: 'read_error',
                  },
                  {
                    round: '2026-12-23_10-00-01_abcdef',
                    readable: true,
                    mtimeMs: Date.parse('2026-12-23T10:00:01.100Z'),
                  },
                ],
              }),
          ],
          [
            'last-screen.json',
            async () =>
              JSON.stringify({
                version: 2,
                taskId: '2026-12-23_09-00-00_111111',
                reportRound: '2026-12-23_09-00-00_111111',
                lastAt: Date.parse('2026-12-23T09:00:05Z'),
                status: 'all_failed',
                total: 1,
                passed: 0,
                passedIds: [],
              }),
          ],
        ]),
    )
    expect(olderSummarySameSecArc.taskRoundSource).toBe('unreadable')
    expect(olderSummarySameSecArc.lines[0].inLatestTaskRound).toBe(false)

    // Control: unreadable strictly EARLIER (50ms < 100ms) than readable -> readable wins cleanly!
    const earlierUnreadableControl = await loadArchive(
      async () =>
        new Map<string, () => Promise<string>>([
          ['stable-labels.json', async () => JSON.stringify({ [idInv]: lblInv })],
          [
            'reports/2026-12-23_10-00-01_000001/results.csv',
            async () => sameSecReadable,
          ],
          [
            'archive-meta.json',
            async () =>
              JSON.stringify({
                version: 1,
                newestReportRound: '2026-12-23_10-00-01_000001',
                reports: [
                  {
                    round: '2026-12-23_10-00-01_000001',
                    readable: true,
                    mtimeMs: Date.parse('2026-12-23T10:00:01.100Z'),
                  },
                  {
                    round: '2026-12-23_10-00-01_abcdef',
                    readable: false,
                    reason: 'read_error',
                    mtimeMs: Date.parse('2026-12-23T10:00:01.050Z'),
                  },
                ],
              }),
          ],
        ]),
    )
    expect(earlierUnreadableControl.taskRoundSource).toBe('report_estimate')
    expect(earlierUnreadableControl.lines[0].inLatestTaskRound).toBe(true)

    // Round 14 Codex A3-2: ExitIP validity parity between line-archive & quality-library
    // Covers blank, malformed IPv4 (`192.0.2.999`), non-IP text, valid IPv4 (`192.0.2.7`),
    // and valid compressed IPv6 (`2001:db8::7`) across ALL 3 historical variants (risk 2 / 6 / none)
    // AND ALL 3 summary paths (matched v2 summary, no summary, older v2 summary).
    const r14IpCases = [
      { ip: '', valid: false },
      { ip: '192.0.2.999', valid: false },
      { ip: 'not-an-ip', valid: false },
      { ip: '192.0.2.7', valid: true },
      { ip: '2001:db8::7', valid: true },
    ] as const
    const r14R1Ts = Date.parse('2026-12-23T09:00:00Z')
    const r14R2Ts = Date.parse('2026-12-23T11:00:00Z')

    for (const summaryMode of ['matched', 'none', 'older'] as const) {
      for (const { ip, valid } of r14IpCases) {
        for (const oldRisk of [2, 6, null] as const) {
          const r2Row = `"${idX2}","Passed","${ip}","2","true","50","88","JP","Tokyo","Chuo","2026-12-23T11:00:00Z",""`
          const files = new Map<string, () => Promise<string>>([
            ['stable-labels.json', async () => JSON.stringify({ [idX2]: lblX2 })],
            [
              'reports/2026-12-23_11-00-00_222222/results.csv',
              async () => [hdr, r2Row].join('\r\n'),
            ],
          ])
          if (oldRisk !== null) {
            files.set(
              'reports/2026-12-23_09-00-00_111111/results.csv',
              async () =>
                [
                  hdr,
                  `"${idX2}","Passed","192.0.2.7","${oldRisk}","true","50","88","JP","Tokyo","Chuo","2026-12-23T09:00:00Z",""`,
                ].join('\r\n'),
            )
          }
          if (summaryMode === 'matched') {
            files.set(
              'last-screen.json',
              async () =>
                JSON.stringify({
                  version: 2,
                  taskId: '2026-12-23_11-00-00_222222',
                  reportRound: '2026-12-23_11-00-00_222222',
                  lastAt: Date.parse('2026-12-23T11:01:00Z'),
                  status: 'completed',
                  total: 1,
                  passed: 1,
                  passedIds: [idX2],
                }),
            )
          } else if (summaryMode === 'older') {
            files.set(
              'last-screen.json',
              async () =>
                JSON.stringify({
                  version: 2,
                  taskId: '2026-12-23_09-00-00_111111',
                  reportRound: '2026-12-23_09-00-00_111111',
                  lastAt: Date.parse('2026-12-23T09:01:00Z'),
                  status: 'completed',
                  total: 1,
                  passed: oldRisk !== null ? 1 : 0,
                  passedIds: oldRisk !== null ? [idX2] : [],
                }),
            )
          }

          const arc = await loadArchive(async () => files)
          const ents = entriesFromArchive(arc, preflightCond)
          const roundIds = arc.lines
            .filter((l) => l.inLatestTaskRound === true)
            .map((l) => (l.profileId || l.key).trim().toUpperCase())
          const testedPlan = selectPublishPlan({
            entries: ents,
            conditions: { publishMode: 'tested', publishLimit: 12 },
            currentRoundPassedIds: roundIds,
          })
          const combinedPlan = selectPublishPlan({
            entries: ents,
            conditions: { publishMode: 'combined', publishLimit: 12 },
            currentRoundPassedIds: roundIds,
          })

          if (!valid) {
            expect(testedPlan.counts.totalSelected).toBe(0)
            expect(combinedPlan.counts.testedAdded).toBe(0)
            expect(roundIds).toEqual([])
            if (summaryMode === 'matched') {
              expect(arc.missingCurrentRoundEvidenceCount).toBe(1)
              expect(arc.taskRoundSource).toBe('settled_without_report')
            }
            // Historical evidence from Round 1 remains intact when present
            if (oldRisk !== null) {
              const e = ents.find((item) => item.identity === idX2)
              expect(e?.quality.measuredAt).toBe(r14R1Ts)
            }
          } else {
            expect(testedPlan.counts.totalSelected).toBe(1)
            expect(combinedPlan.counts.testedAdded).toBe(1)
            expect(roundIds).toEqual([idX2])
            expect(arc.missingCurrentRoundEvidenceCount).toBeUndefined()
            const e = ents.find((item) => item.identity === idX2)
            expect(e?.quality.measuredAt).toBe(r14R2Ts)
          }
        }
      }
    }
  })

  it('matches patrol checks strictly by endpoint across preflight and Home choices in both row orders (C1 · P1-09 Round 21)', async () => {
    const shaHex = async (text: string) => {
      const buf = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(text),
      )
      return Array.from(new Uint8Array(buf), (b) =>
        b.toString(16).padStart(2, '0'),
      ).join('')
    }

    const favId = 'OVPN TCP 192.0.2.8:1194 AABBCCDD'
    const favEp = 'openvpn|tcp||192.0.2.8:1194'
    const activeEp = 'openvpn|tcp||192.0.2.9:1194'
    expect(endpointFromProfileIdentity(favId)).toBe(favEp)

    const labelVariants = [
      'OVPN TCP | 60.0 Mbps / 72 ms | 住宅·风险1 | JP Tokyo | 203.0.113.8 | AABBCCDD',
      'OVPN TCP | JP Tokyo Custom Legacy',
    ]

    for (const sharedLabel of labelVariants) {
      const sharedKey = await shaHex(sharedLabel)
      const favRow = {
        key: sharedKey,
        endpoint: favEp,
        state: 'ok',
        ip: '203.0.113.8',
        ms: 72,
        at: 1_775_000_000_000,
      }
      const activeRow = {
        key: sharedKey,
        endpoint: activeEp,
        state: 'failed',
        at: 1_775_000_000_000,
      }

      // Test BOTH row orders ([F, A] and [A, F]) to prove order independence
      for (const orderedRows of [
        [favRow, activeRow],
        [activeRow, favRow],
      ]) {
        const archive = await loadArchive(
          async () =>
            new Map<string, () => Promise<string>>([
              [
                'stable-labels.json',
                async () => JSON.stringify({ [favId]: sharedLabel }),
              ],
              [`favorites/${sharedKey}.json`, async () => ''],
              [
                'reports/2026-12-25_10-00-00_aaaaaa/results.csv',
                async () =>
                  [
                    '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
                    `"${favId}","Passed","203.0.113.8","1","true","60.0","72","JP","Tokyo","Chuo","2026-12-25T10:00:00Z",""`,
                  ].join('\r\n'),
              ],
              [
                'patrol-history.json',
                async () =>
                  JSON.stringify({
                    history: [
                      {
                        at: 1_775_000_000_000,
                        rows: orderedRows,
                      },
                    ],
                  }),
              ],
            ]),
        )

        // 1. Preflight (`entriesFromArchive`): Favorite F MUST stay online with 203.0.113.8
        const entries = entriesFromArchive(
          archive,
          createDefaultScreeningConditions(),
          1_775_000_001_000,
        )
        const favEntry = entries.find((e) => e.identity === favId)!
        expect(favEntry).toBeDefined()
        expect(favEntry.liveStatus).toBe('online')
        expect(favEntry.currentExitIp).toBe('203.0.113.8')

        // 2. Home choices (`buildHomeChainChoices`):
        //    (a) Active runtime exit A (192.0.2.9:1194) MUST be offline and MUST NOT show F's IP!
        const view = {
          standalone: ['rec-hk', 'rec-exit'],
          groups: [
            {
              name: 'Proxies',
              type: 'Selector',
              now: sharedLabel,
              members: [
                { kind: 'node', name: 'HK-01', recordId: 'rec-hk' },
                { kind: 'node', name: sharedLabel, recordId: 'rec-exit' },
              ],
            },
          ],
          records: {
            'rec-hk': {
              recordId: 'rec-hk',
              name: 'HK-01',
              type: 'Shadowsocks',
              udp: true,
              xudp: false,
              tfo: false,
              mptcp: false,
              smux: false,
              source: { kind: 'core', proxyName: 'HK-01' },
              history: [],
            },
            'rec-exit': {
              recordId: 'rec-exit',
              name: sharedLabel,
              type: 'OpenVPN',
              udp: false,
              xudp: false,
              tfo: false,
              mptcp: false,
              smux: false,
              source: { kind: 'core', proxyName: sharedLabel },
              history: [],
            },
          },
        } as unknown as ProxyViewV1
        const profile = { uid: 'p-c1' } as unknown as IProfileItem
        const choicesForActiveA = buildHomeChainChoices({
          view,
          groupName: 'Proxies',
          profile,
          runtimeCfg: {
            proxies: [
              { name: 'HK-01', type: 'ss', server: 'hk.example.test', port: 443 },
              {
                name: sharedLabel,
                type: 'openvpn',
                proto: 'tcp',
                server: '192.0.2.9',
                port: 1194,
              },
            ],
            attachedExitNames: [sharedLabel],
            confirmedFrontNames: ['HK-01'],
          },
          archive,
        })
        const choiceA = choicesForActiveA.find((c) => c.name === sharedLabel)!
        expect(choiceA.exit).toBe(true)
        expect(choiceA.offline).toBe(true)
        expect(choiceA.check?.state).toBe('failed')
        expect(choiceA.check?.endpoint).toBe(activeEp)
        expect(choiceA.ip).toBeUndefined()
        expect(choiceA.line).toBeUndefined()

        //    (b) Active runtime exit F (192.0.2.8:1194) MUST be online and show F's IP!
        const choicesForFavF = buildHomeChainChoices({
          view,
          groupName: 'Proxies',
          profile,
          runtimeCfg: {
            proxies: [
              { name: 'HK-01', type: 'ss', server: 'hk.example.test', port: 443 },
              {
                name: sharedLabel,
                type: 'openvpn',
                proto: 'tcp',
                server: '192.0.2.8',
                port: 1194,
              },
            ],
            attachedExitNames: [sharedLabel],
            confirmedFrontNames: ['HK-01'],
          },
          archive,
        })
        const choiceF = choicesForFavF.find((c) => c.name === sharedLabel)!
        expect(choiceF.exit).toBe(true)
        expect(choiceF.offline).toBe(false)
        expect(choiceF.check?.state).toBe('ok')
        expect(choiceF.check?.endpoint).toBe(favEp)
        expect(choiceF.ip).toBe('203.0.113.8')
        expect(choiceF.line?.favorite).toBe(true)

        // 3. Ambiguous endpoint-less query fails closed; legacy endpoint-less history falls back
        expect(
          matchPatrolChecksForTarget(archive.checks, { key: sharedKey }),
        ).toEqual([])
        expect(
          findLatestPatrolCheckForTarget(
            [{ key: sharedKey, state: 'ok', at: 1_775_000_000_000, ip: '203.0.113.8' }],
            { key: sharedKey, endpoint: favEp },
          )?.ip,
        ).toBe('203.0.113.8')
      }
    }
  })

  it('R27-02: enforces target country, risk 7/8, zero=unlimited, non-veto display location, and primary>backup failover tiers', async () => {
    const cond = {
      ...createDefaultScreeningConditions(),
      maxFraudScore: 7,
      requireResidential: true,
      minMbps: 0,
      maxDelayMs: 0,
      targetCountries: ['JP'],
    }
    // Real exit country JP + risk 7 + residential passes even with blank display location & 0 speed/delay limits
    expect(
      evaluateCoreQuality(
        {
          exitIp: '203.0.113.50',
          countryCode: 'JP',
          location: '',
          fraudScore: 7,
          residential: true,
          speedMbps: 1.2,
          delayMs: 420,
        },
        cond,
      ),
    ).toMatchObject({ verdict: 'passed', pruneEligible: false })

    // Risk 8 rejected; non-JP country rejected; missing country incomplete (never pruneEligible)
    expect(
      evaluateCoreQuality(
        {
          exitIp: '203.0.113.50',
          countryCode: 'JP',
          fraudScore: 8,
          residential: true,
          speedMbps: 90,
          delayMs: 50,
        },
        cond,
      ),
    ).toMatchObject({
      verdict: 'rejected',
      pruneEligible: true,
      reasons: ['fraud_score_exceeded'],
    })
    expect(
      evaluateCoreQuality(
        {
          exitIp: '203.0.113.51',
          countryCode: 'US',
          fraudScore: 0,
          residential: true,
          speedMbps: 90,
          delayMs: 50,
        },
        cond,
      ),
    ).toMatchObject({
      verdict: 'rejected',
      pruneEligible: true,
      reasons: ['exit_country_mismatch'],
    })
    expect(
      evaluateCoreQuality(
        {
          exitIp: '203.0.113.52',
          countryCode: '',
          fraudScore: 0,
          residential: true,
        },
        cond,
      ),
    ).toMatchObject({
      verdict: 'incomplete',
      pruneEligible: false,
      reasons: ['missing_exit_country'],
    })

    // Auto failover selection: Tier 1 primary > Tier 2 backup; excludes non-favorites, offline,
    // recheck_needed, expired quality, revoked/missing source-meta, and confirmed-bad favorites
    const now = 1_800_000_000_000
    const mkEntry = (
      id: string,
      opts: {
        favorite: boolean
        primary?: boolean
        ip?: string
        liveStatus?: QualityNodeEntry['liveStatus']
        recheckReason?: QualityNodeEntry['recheckReason']
        fraudScore?: number
        measuredAt?: number
        country?: string
      },
    ): QualityNodeEntry => {
      const base = createQualityEntry({
        identity: id,
        protocol: 'openvpn',
        displayName: `OVPN TCP | ${id}`,
        source: 'vpngate',
        favorite: opts.favorite,
      })
      const applied = applyScreeningResult(
        base,
        {
          exitIp: opts.ip ?? '203.0.113.10',
          countryCode: opts.country ?? 'JP',
          fraudScore: opts.fraudScore ?? 2,
          residential: true,
          speedMbps: 45,
          delayMs: 80,
        },
        cond,
        opts.measuredAt ?? now - 60_000,
      ).entry
      return {
        ...applied,
        favorite: opts.favorite,
        primary: opts.primary,
        liveStatus: opts.liveStatus ?? applied.liveStatus,
        recheckReason: opts.recheckReason,
      }
    }

    const p1 = mkEntry('OVPN TCP 198.51.100.1:443 AAAAAAAA', { favorite: true, primary: true, ip: '203.0.113.1' })
    const b1 = mkEntry('OVPN TCP 198.51.100.2:443 BBBBBBBB', { favorite: true, primary: false, ip: '203.0.113.2' })
    const candOnly = mkEntry('OVPN TCP 198.51.100.3:443 CCCCCCCC', { favorite: false, primary: true, ip: '203.0.113.3' })
    const revokedPrimary = mkEntry('OVPN TCP 198.51.100.4:443 DDDDDDDD', { favorite: true, primary: true, ip: '203.0.113.4' })
    const missingMetaFav = mkEntry('OVPN TCP 198.51.100.5:443 EEEEEEEE', { favorite: true, primary: true, ip: '203.0.113.5' })
    const offlinePrimary = mkEntry('OVPN TCP 198.51.100.6:443 FFFFFFFF', { favorite: true, primary: true, ip: '203.0.113.6', liveStatus: 'offline' })
    const recheckPrimary = mkEntry('OVPN TCP 198.51.100.7:443 11111111', { favorite: true, primary: true, ip: '203.0.113.7', liveStatus: 'recheck_needed', recheckReason: 'ip_changed' })
    const expiredPrimary = mkEntry('OVPN TCP 198.51.100.8:443 22222222', { favorite: true, primary: true, ip: '203.0.113.8', measuredAt: now - 8 * 24 * 60 * 60 * 1000 })
    const badFav = mkEntry('OVPN TCP 198.51.100.9:443 33333333', { favorite: true, primary: true, ip: '203.0.113.9', fraudScore: 9 })

    const sourceEligibilityById = new Map<string, SourceQualificationStatus>([
      [p1.identity, 'eligible'],
      [b1.identity, 'eligible'],
      [candOnly.identity, 'eligible'],
      [revokedPrimary.identity, 'disqualified'],
      [offlinePrimary.identity, 'eligible'],
      [recheckPrimary.identity, 'eligible'],
      [expiredPrimary.identity, 'eligible'],
      [badFav.identity, 'eligible'],
    ])

    const sel = selectAutoFailoverCandidates({
      entries: [b1, p1, candOnly, revokedPrimary, missingMetaFav, offlinePrimary, recheckPrimary, expiredPrimary, badFav],
      conditions: cond,
      sourceEligibilityById,
      now,
    })

    expect(sel.primaries.map((e) => e.identity)).toEqual([p1.identity])
    expect(sel.backups.map((e) => e.identity)).toEqual([b1.identity])
    expect(sel.ordered.map((x) => `${x.tier}:${x.entry.identity}`)).toEqual([
      `primary:${p1.identity}`,
      `backup:${b1.identity}`,
    ])
    const exById = Object.fromEntries(sel.excluded.map((x) => [x.identity, x.reason]))
    expect(exById[candOnly.identity]).toBe('not_favorite')
    expect(exById[revokedPrimary.identity]).toBe('source_disqualified')
    expect(exById[missingMetaFav.identity]).toBe('source_missing_meta')
    expect(exById[offlinePrimary.identity]).toBe('live_offline')
    expect(exById[recheckPrimary.identity]).toBe('live_recheck_needed')
    expect(exById[expiredPrimary.identity]).toBe('quality_expired')
    expect(exById[badFav.identity]).toBe('quality_rejected')

    // loadArchive parses primary-lines.json (only for actual favorites!) and source-meta.json
    const labelA = 'OVPN TCP | 45.0 Mbps / 80 ms | 住宅·风险2 | JP 东京 | 203.0.113.1 | AAAAAAAA'
    const labelB = 'OVPN TCP | 40.0 Mbps / 90 ms | 住宅·风险2 | JP 大阪 | 203.0.113.2 | BBBBBBBB'
    const sha256Hex = async (s: string) => {
      const buf = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(s),
      )
      return Array.from(new Uint8Array(buf), (b) =>
        b.toString(16).padStart(2, '0'),
      ).join('')
    }
    const keyA = await sha256Hex(labelA)
    const keyB = await sha256Hex(labelB)
    const files = new Map<string, () => Promise<string>>([
      ['stable-labels.json', async () => JSON.stringify({ [p1.identity]: labelA, [b1.identity]: labelB })],
      [`favorites/${keyA}.json`, async () => ''],
      ['primary-lines.json', async () => JSON.stringify({ version: 1, keys: [keyA, keyB], updatedAt: now })],
      [
        'source-meta.json',
        async () =>
          JSON.stringify({
            version: 1,
            entries: {
              [p1.identity]: {
                source: 'vpngate',
                profileId: p1.identity,
                configHash: 'F'.repeat(64),
                country: 'JP',
                advertisedBps: 850_000_000,
                speedUnit: 'bps',
                totalUsers: 12345,
                qualification: 'eligible',
                reason: 'ok',
                observedAt: now,
              },
            },
          }),
      ],
      [
        'reports/2027-01-02_12-00-00_abcdef/results.csv',
        async () =>
          [
            ['Profile', 'Status', 'ExitIP', 'FraudScore', 'Residential', 'Mbps', 'DelayMs', 'Country', 'Region', 'City', 'ASN', 'ASOrganization', 'Front', 'CheckedAt'],
            [p1.identity, 'Passed', '203.0.113.1', '2', 'true', '45', '80', 'JP', 'Tokyo', 'Minato', 'AS123', 'ISP', 'HK-01', '2027-01-02T04:00:00Z'],
            [b1.identity, 'Passed', '203.0.113.2', '2', 'true', '40', '90', 'JP', 'Osaka', 'Osaka', 'AS123', 'ISP', 'HK-01', '2027-01-02T04:00:00Z'],
          ]
            .map((cols) => cols.map((c) => `"${c}"`).join(','))
            .join('\n'),
      ],
    ])
    const loaded = await loadArchive(async () => files)
    const recA = loaded.lines.find((l) => l.key === keyA)!
    const recB = loaded.lines.find((l) => l.key === keyB)!
    expect(recA.favorite).toBe(true)
    expect(recA.primary).toBe(true)
    expect(recA.sourceMeta?.advertisedBps).toBe(850_000_000)
    expect(recA.sourceMeta?.totalUsers).toBe(12345)
    // keyB was listed in primary-lines.json but is NOT favorited -> MUST NOT appear as primary!
    expect(recB.favorite).toBe(false)
    expect(recB.primary).toBe(false)

    // R27-02c: entriesFromArchive preserves authoritative CSV `Country` (never inferred from Chinese location)
    // and enforces `countries: ['JP']` alias identically to `targetCountries: ['JP']`.
    const usId = 'OVPN TCP 198.51.100.44:443 44444444'
    const noCountryId = 'OVPN TCP 198.51.100.45:443 55555555'
    const keyUs = await sha256Hex(usId)
    const keyNoCountry = await sha256Hex(noCountryId)
    const replayFiles = new Map<string, () => Promise<string>>([
      ['stable-labels.json', async () => '{}'],
      [`favorites/${keyUs}.json`, async () => ''],
      [`favorites/${keyNoCountry}.json`, async () => ''],
      [
        'reports/2027-01-02_13-00-00_abcdef/results.csv',
        async () =>
          [
            ['Profile', 'Status', 'ExitIP', 'FraudScore', 'Residential', 'Mbps', 'DelayMs', 'Country', 'Region', 'City', 'ASN', 'ASOrganization', 'Front', 'CheckedAt'],
            [usId, 'Filtered', '203.0.113.44', '1', 'true', '60', '70', 'US', 'Tokyo', 'Minato', 'AS1', 'ISP', 'HK-01', '2027-01-02T05:00:00Z'],
            [noCountryId, 'Filtered', '203.0.113.45', '1', 'true', '60', '70', '', 'Tokyo', 'Minato', 'AS1', 'ISP', 'HK-01', '2027-01-02T05:00:00Z'],
          ]
            .map((cols) => cols.map((c) => `"${c}"`).join(','))
            .join('\n'),
      ],
    ])
    const replayArchive = await loadArchive(async () => replayFiles)
    const defaultWithCountries = {
      ...createDefaultScreeningConditions(),
      countries: ['JP'],
    }
    const replayedEntries = entriesFromArchive(
      replayArchive,
      defaultWithCountries,
      now,
    )
    const usEntry = replayedEntries.find((e) => e.identity === usId)!
    const noCountryEntry = replayedEntries.find((e) => e.identity === noCountryId)!
    expect(usEntry.quality.status).toBe('rejected')
    expect(noCountryEntry.quality.status).not.toBe('passed')
    expect(noCountryEntry.liveStatus).toBe('recheck_needed')
  })
})
