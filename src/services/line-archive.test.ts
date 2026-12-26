import { describe, expect, it } from 'vitest'

import { loadArchive, parseResidentialTriState } from './line-archive'

describe('loadArchive empty-mount handling (R-P1-07)', () => {
  it('returns an empty archive when allowEmpty is true and stable-labels.json does not exist yet', async () => {
    const emptyRead = async () => new Map<string, () => Promise<string>>()
    const archive = await loadArchive(emptyRead, { allowEmpty: true })
    expect(archive.lines).toEqual([])
    expect(archive.checks).toEqual([])
    expect(archive.unreadable).toBe(0)
    expect(archive.unmatched).toBe(0)
    expect(archive.checking).toBe(false)
  })

  it('still throws for manual folder selection when allowEmpty is omitted', async () => {
    const emptyRead = async () => new Map<string, () => Promise<string>>()
    await expect(loadArchive(emptyRead)).rejects.toThrow('Select the state folder')
  })
})

describe('loadArchive Residential tri-state and latest quality evidence (A1 / P1-06)', () => {
  it('parses Residential tri-state faithfully without coercing blank or invalid values', () => {
    expect(parseResidentialTriState('true')).toBe(true)
    expect(parseResidentialTriState('TRUE')).toBe(true)
    expect(parseResidentialTriState(' false ')).toBe(false)
    expect(parseResidentialTriState('FALSE')).toBe(false)
    expect(parseResidentialTriState('')).toBeNull()
    expect(parseResidentialTriState('yes')).toBeNull()
    expect(parseResidentialTriState(undefined)).toBeNull()
  })

  it('keeps legacy CSVs without Residential column readable with residential=null', async () => {
    const legacyCsv = [
      '"Profile","Status","ExitIP","FraudScore","Mbps","DelayMs","Country","Region","City","CheckedAt"',
      '"OVPN TCP 198.51.100.10:1194 A1B2C3D4","Passed","203.0.113.10","2","50.5","90","JP","Tokyo","Minato","2026-12-18T10:00:00Z"',
    ].join('\r\n')
    const files = new Map<string, () => Promise<string>>([
      [
        'stable-labels.json',
        async () =>
          JSON.stringify({
            'OVPN TCP 198.51.100.10:1194 A1B2C3D4':
              'OVPN TCP | 50.5 Mbps | JP Tokyo | 203.0.113.10 | A1B2C3D4',
          }),
      ],
      ['reports/2026-12-18_10-00-00_abcdef/results.csv', async () => legacyCsv],
    ])
    const archive = await loadArchive(async () => files)
    expect(archive.unreadable).toBe(0)
    expect(archive.lines).toHaveLength(1)
    expect(archive.lines[0].residential).toBeNull()
    expect(archive.lines[0].latestEvidence?.residential).toBeNull()
    expect(archive.lines[0].risk).toBe(2)
  })

  it('preserves last-passed facts while surfacing newer Filtered and Failed rows in latestEvidence', async () => {
    const round1Csv = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      '"OVPN TCP 198.51.100.11:1194 11111111","Passed","203.0.113.11","2","true","60.0","85","JP","Tokyo","Chuo","2026-12-19T08:00:00Z",""',
      '"OVPN TCP 198.51.100.12:1194 22222222","Passed","203.0.113.12","3","true","48.0","95","JP","Osaka","Osaka","2026-12-19T08:00:00Z",""',
    ].join('\r\n')
    const round2Csv = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      '"OVPN TCP 198.51.100.11:1194 11111111","Filtered","203.0.113.11","2","false","","90","JP","Tokyo","Chuo","2026-12-20T08:00:00Z","non_residential_ip"',
      '"OVPN TCP 198.51.100.12:1194 22222222","Failed","","","","","","JP","Osaka","Osaka","2026-12-20T08:00:00Z","timeout"',
    ].join('\r\n')

    const files = new Map<string, () => Promise<string>>([
      [
        'stable-labels.json',
        async () =>
          JSON.stringify({
            'OVPN TCP 198.51.100.11:1194 11111111':
              'OVPN TCP | 60.0 Mbps | JP Tokyo | 203.0.113.11 | 11111111',
            'OVPN TCP 198.51.100.12:1194 22222222':
              'OVPN TCP | 48.0 Mbps | JP Osaka | 203.0.113.12 | 22222222',
          }),
      ],
      ['reports/2026-12-19_08-00-00_aaaaaa/results.csv', async () => round1Csv],
      ['reports/2026-12-20_08-00-00_bbbbbb/results.csv', async () => round2Csv],
    ])

    const archive = await loadArchive(async () => files)
    expect(archive.lines).toHaveLength(2)

    const filteredLine = archive.lines.find((l) => l.label.endsWith('11111111'))!
    expect(filteredLine.risk).toBe(2)
    expect(filteredLine.residential).toBe(true)
    expect(filteredLine.latestEvidence).toMatchObject({
      status: 'Filtered',
      ip: '203.0.113.11',
      risk: 2,
      residential: false,
      measured: '2026-12-20T08:00:00Z',
    })

    const timeoutLine = archive.lines.find((l) => l.label.endsWith('22222222'))!
    expect(timeoutLine.risk).toBe(3)
    expect(timeoutLine.residential).toBe(true)
    expect(timeoutLine.latestEvidence).toMatchObject({
      status: 'Failed',
      ip: '',
      risk: null,
      residential: null,
      measured: '2026-12-20T08:00:00Z',
    })
  })

  it('retains intermediate confirmed Filtered rejection across a later Failed timeout and separates latestTaskRound from latestRound (A1-1 + A3-2 + A3-3)', async () => {
    const round1Csv = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      '"OVPN TCP 198.51.100.31:1194 31313131","Passed","203.0.113.31","2","true","60.0","85","JP","Tokyo","Chuo","2026-12-19T08:00:00Z",""',
      '"OVPN TCP 198.51.100.32:1194 32323232","Passed","203.0.113.32","3","true","50.0","90","JP","Osaka","Osaka","2026-12-19T08:00:00Z",""',
    ].join('\r\n')
    const round2Csv = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      '"OVPN TCP 198.51.100.31:1194 31313131","Filtered","203.0.113.31","2","false","","90","JP","Tokyo","Chuo","2026-12-20T08:00:00Z","non_residential_ip"',
    ].join('\r\n')
    const round3Csv = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      '"OVPN TCP 198.51.100.31:1194 31313131","Failed","","","","","","JP","Tokyo","Chuo","2026-12-21T08:00:00Z","timeout"',
      '"OVPN TCP 198.51.100.32:1194 32323232","Failed","","","","","","JP","Osaka","Osaka","2026-12-21T08:00:00Z","timeout"',
    ].join('\r\n')

    const files = new Map<string, () => Promise<string>>([
      [
        'stable-labels.json',
        async () =>
          JSON.stringify({
            'OVPN TCP 198.51.100.31:1194 31313131':
              'OVPN TCP | 60.0 Mbps | JP Tokyo | 203.0.113.31 | 31313131',
            'OVPN TCP 198.51.100.32:1194 32323232':
              'OVPN TCP | 50.0 Mbps | JP Osaka | 203.0.113.32 | 32323232',
          }),
      ],
      ['reports/2026-12-19_08-00-00_aaaaaa/results.csv', async () => round1Csv],
      ['reports/2026-12-20_08-00-00_bbbbbb/results.csv', async () => round2Csv],
      ['reports/2026-12-21_08-00-00_cccccc/results.csv', async () => round3Csv],
    ])

    const archive = await loadArchive(async () => files)
    // A3-2: latestTaskRound is round 3 (0 passes); latestRound remains round 1 for history
    expect(archive.latestTaskRound).toBe('2026-12-21_08-00-00_cccccc')
    expect(archive.latestRound).toBe('2026-12-19_08-00-00_aaaaaa')

    const line31 = archive.lines.find(
      (l) => l.profileId === 'OVPN TCP 198.51.100.31:1194 31313131',
    )!
    expect(line31.inLatestRound).toBe(true)
    expect(line31.inLatestTaskRound).toBe(false)
    expect(line31.latestDecisiveEvidence).toMatchObject({
      status: 'Filtered',
      residential: false,
      measured: '2026-12-20T08:00:00Z',
    })
    expect(line31.qualityEvents?.map((e) => e.status)).toEqual([
      'Passed',
      'Filtered',
      'Failed',
    ])

    const line32 = archive.lines.find(
      (l) => l.profileId === 'OVPN TCP 198.51.100.32:1194 32323232',
    )!
    expect(line32.inLatestTaskRound).toBe(false)
    expect(line32.qualityEvents?.map((e) => e.status)).toEqual([
      'Passed',
      'Failed',
    ])
  })

  it('guards truncated newest CSV, reconciles settled last-screen.json (0-candidate & stale-rejected), and preserves 4-round bounded events (A1-1 + A3-2)', async () => {
    const round1Csv = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      '"OVPN TCP 198.51.100.41:1194 41414141","Passed","203.0.113.41","2","true","60.0","85","JP","Tokyo","Chuo","2026-12-19T08:00:00Z",""',
    ].join('\r\n')
    const round2Truncated = '"Profile","Status","ExitIP","CheckedAt"\r\n"OVPN TCP 198.51.100.41:1194 41414141","Passed"'
    const labels = JSON.stringify({
      'OVPN TCP 198.51.100.41:1194 41414141':
        'OVPN TCP | 60.0 Mbps | JP Tokyo | 203.0.113.41 | 41414141',
    })

    // A3-2 Repro 2: Truncated newest CSV must NEVER fall back latestTaskRound to Round 1
    const truncatedArchive = await loadArchive(
      async () =>
        new Map<string, () => Promise<string>>([
          ['stable-labels.json', async () => labels],
          ['reports/2026-12-19_08-00-00_aaaaaa/results.csv', async () => round1Csv],
          ['reports/2026-12-20_08-00-00_bbbbbb/results.csv', async () => round2Truncated],
        ]),
    )
    expect(truncatedArchive.unreadable).toBe(1)
    expect(truncatedArchive.latestRound).toBe('2026-12-19_08-00-00_aaaaaa')
    expect(truncatedArchive.latestTaskRound).toBe('2026-12-20_08-00-00_bbbbbb')
    expect(truncatedArchive.latestTaskRoundUnreadable).toBe(true)
    expect(truncatedArchive.taskRoundSource).toBe('unreadable')
    expect(truncatedArchive.lines[0].inLatestTaskRound).toBe(false)

    // A3-2 Repro 3: Newer 0-candidate last-screen.json (no new CSV) clears inLatestTaskRound
    const noCandArchive = await loadArchive(
      async () =>
        new Map<string, () => Promise<string>>([
          ['stable-labels.json', async () => labels],
          ['reports/2026-12-19_08-00-00_aaaaaa/results.csv', async () => round1Csv],
          [
            'last-screen.json',
            async () =>
              JSON.stringify({
                version: 2,
                taskId: 'task-nocand',
                reportRound: null,
                lastAt: Date.parse('2026-12-21T08:00:00Z'),
                status: 'no_candidates',
                total: 0,
                passed: 0,
                passedIds: [],
                passedKeys: [],
              }),
          ],
        ]),
    )
    expect(noCandArchive.latestRound).toBe('2026-12-19_08-00-00_aaaaaa')
    expect(noCandArchive.taskRoundSource).toBe('settled')
    expect(noCandArchive.lines[0].inLatestTaskRound).toBe(false)

    // A3-2 Repro 1: Raw CSV has Passed, but settled last-screen.json for SAME reportRound has passedIds=[]
    const settledEmptyArchive = await loadArchive(
      async () =>
        new Map<string, () => Promise<string>>([
          ['stable-labels.json', async () => labels],
          ['reports/2026-12-19_08-00-00_aaaaaa/results.csv', async () => round1Csv],
          [
            'last-screen.json',
            async () =>
              JSON.stringify({
                version: 2,
                taskId: '2026-12-19_08-00-00_aaaaaa',
                reportRound: '2026-12-19_08-00-00_aaaaaa',
                lastAt: Date.parse('2026-12-19T08:01:00Z'),
                status: 'all_stale',
                total: 1,
                passed: 0,
                passedIds: [],
                passedKeys: [],
              }),
          ],
        ]),
    )
    expect(settledEmptyArchive.taskRoundSource).toBe('settled')
    expect(settledEmptyArchive.lines[0].inLatestTaskRound).toBe(false)

    // A3-2 Round 10 cases:
    // (a) Newer all_failed last-screen.json whose reportRound CSV is missing on disk
    const missingR2Archive = await loadArchive(
      async () =>
        new Map<string, () => Promise<string>>([
          ['stable-labels.json', async () => labels],
          ['reports/2026-12-19_08-00-00_aaaaaa/results.csv', async () => round1Csv],
          [
            'last-screen.json',
            async () =>
              JSON.stringify({
                version: 2,
                taskId: '2026-12-20_08-00-00_bbbbbb',
                reportRound: '2026-12-20_08-00-00_bbbbbb',
                lastAt: Date.parse('2026-12-20T08:00:05Z'),
                status: 'all_failed',
                total: 1,
                passed: 0,
                passedIds: [],
                passedKeys: [],
              }),
          ],
        ]),
    )
    expect(missingR2Archive.latestRound).toBe('2026-12-19_08-00-00_aaaaaa')
    expect(missingR2Archive.latestTaskRound).toBe('2026-12-20_08-00-00_bbbbbb')
    expect(missingR2Archive.latestTaskRoundUnreadable).toBe(true)
    expect(missingR2Archive.taskRoundSource).toBe('settled')
    expect(missingR2Archive.lines[0].inLatestTaskRound).toBe(false)

    // (b) Oversized (>12 MiB) newest CSV flagged in archive-meta.json (with or without last-screen.json)
    const oversizedNoSummary = await loadArchive(
      async () =>
        new Map<string, () => Promise<string>>([
          ['stable-labels.json', async () => labels],
          ['reports/2026-12-19_08-00-00_aaaaaa/results.csv', async () => round1Csv],
          [
            'archive-meta.json',
            async () =>
              JSON.stringify({
                version: 1,
                newestReportRound: '2026-12-20_08-00-00_cccccc',
                reports: [
                  {
                    round: '2026-12-20_08-00-00_cccccc',
                    readable: false,
                    reason: 'too_large',
                    mtimeMs: Date.parse('2026-12-20T08:00:05Z'),
                  },
                  {
                    round: '2026-12-19_08-00-00_aaaaaa',
                    readable: true,
                    mtimeMs: Date.parse('2026-12-19T08:00:05Z'),
                  },
                ],
              }),
          ],
        ]),
    )
    expect(oversizedNoSummary.latestTaskRound).toBe('2026-12-20_08-00-00_cccccc')
    expect(oversizedNoSummary.latestTaskRoundUnreadable).toBe(true)
    expect(oversizedNoSummary.taskRoundSource).toBe('unreadable')
    expect(oversizedNoSummary.lines[0].inLatestTaskRound).toBe(false)

    // (c) Same-second reverse-ordered directories (`abcdef` older 1-pass vs `000001` newer 0-pass)
    const sameSecOlderCsv = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      '"OVPN TCP 198.51.100.41:1194 41414141","Passed","203.0.113.41","2","true","60.0","85","JP","Tokyo","Chuo","2026-12-23T10:00:00.100Z",""',
    ].join('\r\n')
    const sameSecNewerCsv = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      '"OVPN TCP 198.51.100.41:1194 41414141","Failed","","","","","","JP","Tokyo","Chuo","2026-12-23T10:00:00.800Z","timeout"',
    ].join('\r\n')
    const sameSecArchive = await loadArchive(
      async () =>
        new Map<string, () => Promise<string>>([
          ['stable-labels.json', async () => labels],
          ['reports/2026-12-23_10-00-00_abcdef/results.csv', async () => sameSecOlderCsv],
          ['reports/2026-12-23_10-00-00_000001/results.csv', async () => sameSecNewerCsv],
          [
            'last-screen.json',
            async () =>
              JSON.stringify({
                version: 2,
                taskId: '2026-12-23_10-00-00_000001',
                reportRound: '2026-12-23_10-00-00_000001',
                lastAt: Date.parse('2026-12-23T10:00:00.900Z'),
                status: 'all_failed',
                total: 1,
                passed: 0,
                passedIds: [],
                passedKeys: [],
              }),
          ],
        ]),
    )
    expect(sameSecArchive.latestTaskRound).toBe('2026-12-23_10-00-00_000001')
    expect(sameSecArchive.taskRoundSource).toBe('settled')
    expect(sameSecArchive.lines[0].inLatestTaskRound).toBe(false)

    // (d) Same-round CSV truncated while last-screen.json still holds a non-empty passedId -> settled_without_report + unreadable=true
    const truncatedWithPassedSummary = await loadArchive(
      async () =>
        new Map<string, () => Promise<string>>([
          ['stable-labels.json', async () => labels],
          ['reports/2026-12-19_08-00-00_aaaaaa/results.csv', async () => round1Csv],
          ['reports/2026-12-20_08-00-00_bbbbbb/results.csv', async () => round2Truncated],
          [
            'last-screen.json',
            async () =>
              JSON.stringify({
                version: 2,
                taskId: '2026-12-20_08-00-00_bbbbbb',
                reportRound: '2026-12-20_08-00-00_bbbbbb',
                lastAt: Date.parse('2026-12-20T08:01:00Z'),
                status: 'completed',
                total: 1,
                passed: 1,
                passedIds: ['OVPN TCP 198.51.100.41:1194 41414141'],
              }),
          ],
        ]),
    )
    expect(truncatedWithPassedSummary.latestTaskRoundUnreadable).toBe(true)
    expect(truncatedWithPassedSummary.taskRoundSource).toBe(
      'settled_without_report',
    )

    // (e) Old last-screen.json + genuinely NEWER readable CSV -> newer CSV wins!
    const round3NewerCsv = [
      '"Profile","Status","ExitIP","FraudScore","Residential","Mbps","DelayMs","Country","Region","City","CheckedAt","Detail"',
      '"OVPN TCP 198.51.100.41:1194 41414141","Passed","203.0.113.41","2","true","65.0","80","JP","Tokyo","Chuo","2026-12-22T08:00:00Z",""',
    ].join('\r\n')
    const newerCsvBeatsStaleSummary = await loadArchive(
      async () =>
        new Map<string, () => Promise<string>>([
          ['stable-labels.json', async () => labels],
          ['reports/2026-12-19_08-00-00_aaaaaa/results.csv', async () => round1Csv],
          ['reports/2026-12-22_08-00-00_dddddd/results.csv', async () => round3NewerCsv],
          [
            'last-screen.json',
            async () =>
              JSON.stringify({
                version: 2,
                taskId: '2026-12-19_08-00-00_aaaaaa',
                reportRound: '2026-12-19_08-00-00_aaaaaa',
                lastAt: Date.parse('2026-12-19T08:01:00Z'),
                status: 'all_failed',
                total: 1,
                passed: 0,
                passedIds: [],
              }),
          ],
        ]),
    )
    expect(newerCsvBeatsStaleSummary.latestTaskRound).toBe(
      '2026-12-22_08-00-00_dddddd',
    )
    expect(newerCsvBeatsStaleSummary.taskRoundSource).toBe('report_estimate')
    expect(newerCsvBeatsStaleSummary.lines[0].inLatestTaskRound).toBe(true)
  })

  it('preserves endpoint metadata on patrol history rows (C1 · P1-09)', async () => {
    const archive = await loadArchive(
      async () =>
        new Map<string, () => Promise<string>>([
          ['stable-labels.json', async () => '{}'],
          [
            'patrol-history.json',
            async () =>
              JSON.stringify({
                history: [
                  {
                    at: 1_770_000_000_000,
                    rows: [
                      {
                        key: 'a'.repeat(64),
                        endpoint: 'http||tls|fav-tokyo.example.test:443',
                        state: 'ok',
                        ip: '203.0.113.10',
                        ms: 72,
                      },
                      {
                        key: 'a'.repeat(64),
                        endpoint: 'http||tls|active-tokyo.example.test:8443',
                        state: 'failed',
                      },
                    ],
                  },
                ],
              }),
          ],
        ]),
    )
    expect(archive.checks).toHaveLength(2)
    expect(archive.checks[0].endpoint).toBe(
      'http||tls|fav-tokyo.example.test:443',
    )
    expect(archive.checks[1].endpoint).toBe(
      'http||tls|active-tokyo.example.test:8443',
    )
  })
})
