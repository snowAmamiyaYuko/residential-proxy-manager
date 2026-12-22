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
})
