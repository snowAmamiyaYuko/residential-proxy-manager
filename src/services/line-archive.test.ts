import { describe, expect, it } from 'vitest'

import { loadArchive } from './line-archive'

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
