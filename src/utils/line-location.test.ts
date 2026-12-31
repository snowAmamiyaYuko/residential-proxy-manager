import { describe, expect, it } from 'vitest'

import { lineLocation } from './line-location'

describe('lineLocation', () => {
  it('combines ip-api.com Chinese regionName and Chinese city cleanly', () => {
    expect(lineLocation('JP', '东京都', '青梅市')).toBe('东京都青梅市')
    expect(lineLocation('JP', '千叶县', '船桥市')).toBe('千叶县船桥市')
    expect(lineLocation('JP', '东京都', '东京都')).toBe('东京都')
    expect(lineLocation('JP', '东京', '港区')).toBe('东京都港区')
  })

  it('maps ip-api.com Chinese regionName paired with English city names', () => {
    expect(lineLocation('JP', '东京都', 'Chiyoda City')).toBe('东京都千代田区')
    expect(lineLocation('JP', '大阪府', 'Minoh')).toBe('大阪府箕面市')
    expect(lineLocation('JP', '东京都', 'Tokyo')).toBe('东京都')
    expect(lineLocation('JP', '千叶县', 'UnknownTown')).toBe(
      '千叶县 · UnknownTown',
    )
  })

  it('preserves English IPPure fallback mapping and disambiguates duplicate names', () => {
    expect(lineLocation('JP', 'Tokyo', 'Ota')).toBe('东京都大田区')
    expect(lineLocation('JP', 'Gunma', 'Ota')).toBe('群马县太田市')
    expect(lineLocation('JP', 'Tokyo', 'Tokyo')).toBe('东京都')
  })

  it('handles F1 · P2-06 required Japanese cities and unknown regions without duplication or fabrication', () => {
    expect(lineLocation('JP', 'Tokyo', 'Tokyo')).toBe('东京都')
    expect(lineLocation('JP', 'Tokyo', 'Minato')).toBe('东京都港区')
    expect(lineLocation('JP', '东京都', '港区')).toBe('东京都港区')
    expect(lineLocation('JP', 'Kanagawa', 'Yokohama')).toBe('神奈川县横滨市')
    expect(lineLocation('JP', '神奈川县', '横滨市')).toBe('神奈川县横滨市')
    expect(lineLocation('JP', 'UnknownPref', 'UnknownPref')).toBe('UnknownPref')
    expect(lineLocation('JP', 'UnknownPref', 'UnknownCity')).toBe(
      'UnknownPref · UnknownCity',
    )
    expect(lineLocation('JP', '', '')).toBe('JP')
    expect(lineLocation('', '', '')).toBe('—')
  })
})
