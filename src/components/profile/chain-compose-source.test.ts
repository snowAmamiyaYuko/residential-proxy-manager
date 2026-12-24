import { describe, expect, it, vi } from 'vitest'

import {
  composeChainProfile,
  parseProfileYaml,
  parseProviderNodesYaml,
} from '@/services/profile-composer'

import { createChainComposeSourceController } from './chain-compose-source'

function createDeferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (reason?: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

const VALID_YAML_A = `
proxies:
  - name: A-HK-01
    type: ss
    server: 198.51.100.1
    port: 8388
proxy-groups:
  - name: Proxies
    type: select
    proxies: [A-HK-01]
rules:
  - MATCH,Proxies
`

const VALID_YAML_B = `
proxies:
  - name: B-SG-01
    type: ss
    server: 198.51.100.2
    port: 8388
proxy-groups:
  - name: Proxies
    type: select
    proxies: [B-SG-01]
rules:
  - MATCH,Proxies
`

describe('chain-compose-source (B2 · P2-07)', () => {
  it('discards slow profile A when switching to profile B and clears stale content immediately', async () => {
    const reqA = createDeferred<string>()
    const reqB = createDeferred<string>()
    const readProfileFile = vi.fn((uid: string) =>
      uid === 'A' ? reqA.promise : reqB.promise,
    )
    const ctrl = createChainComposeSourceController({
      readProfileFile,
      readFailedMessage: 'read_failed',
    })

    ctrl.openDialog()
    const pA = ctrl.selectProfile('A')
    expect(ctrl.getState().loadingBase).toBe(true)
    expect(ctrl.canCompose()).toBe(false)

    // Switch to B while A is still pending
    const pB = ctrl.selectProfile('B')
    expect(ctrl.getState().selectedUid).toBe('B')
    expect(ctrl.getState().baseYaml).toBe('')
    expect(ctrl.getState().result).toBeNull()

    reqB.resolve(VALID_YAML_B)
    await pB
    expect(ctrl.getState().baseYaml).toBe(VALID_YAML_B)
    expect(ctrl.getState().loadingBase).toBe(false)

    // Slow A resolves AFTER B: must be ignored completely
    reqA.resolve(VALID_YAML_A)
    await pA
    expect(ctrl.getState().selectedUid).toBe('B')
    expect(ctrl.getState().baseYaml).toBe(VALID_YAML_B)
    expect(ctrl.getState().errorMsg).toBe('')
  })

  it('clears previous profile A content when switching to failing profile B and blocks compose/export/save', async () => {
    const readProfileFile = vi.fn(async (uid: string) => {
      if (uid === 'A') return VALID_YAML_A
      throw new Error('disk_error')
    })
    const ctrl = createChainComposeSourceController({
      readProfileFile,
      readFailedMessage: 'read_failed',
    })

    ctrl.openDialog()
    await ctrl.selectProfile('A')
    const composedA = composeChainProfile(parseProfileYaml(VALID_YAML_A), [])
    expect(ctrl.setComposeOutcome(composedA)).toBe(true)
    expect(ctrl.canExportOrSave()).toBe(true)

    await ctrl.selectProfile('B')
    expect(ctrl.getState().selectedUid).toBe('B')
    expect(ctrl.getState().baseYaml).toBe('')
    expect(ctrl.getState().result).toBeNull()
    expect(ctrl.getState().errorMsg).toBe('read_failed')
    expect(ctrl.canCompose()).toBe(false)
    expect(ctrl.canExportOrSave()).toBe(false)
  })

  it('prevents slow profile A from overwriting subsequent manual edits', async () => {
    const reqA = createDeferred<string>()
    const ctrl = createChainComposeSourceController({
      readProfileFile: () => reqA.promise,
      readFailedMessage: 'read_failed',
    })

    ctrl.openDialog()
    const pA = ctrl.selectProfile('A')
    ctrl.editBaseYaml(VALID_YAML_B)
    expect(ctrl.getState().baseSourceKind).toBe('manual')
    expect(ctrl.getState().selectedUid).toBe('')
    expect(ctrl.getState().loadingBase).toBe(false)

    reqA.resolve(VALID_YAML_A)
    await pA
    expect(ctrl.getState().baseYaml).toBe(VALID_YAML_B)
    expect(ctrl.getState().baseSourceKind).toBe('manual')
  })

  it('guards races between local file import and profile reads, and never calls host provider loader for standalone files', async () => {
    const reqA = createDeferred<string>()
    const fileRead = createDeferred<string>()
    const readProfileProviders = vi.fn(async () => ({ providerNodes: {} }))
    const ctrl = createChainComposeSourceController({
      readProfileFile: () => reqA.promise,
      readProfileProviders,
      readFailedMessage: 'read_failed',
    })

    ctrl.openDialog()
    const pA = ctrl.selectProfile('A')
    const pFile = ctrl.importBaseFile(() => fileRead.promise)
    expect(ctrl.getState().baseSourceKind).toBe('file')
    expect(ctrl.getState().selectedUid).toBe('')

    fileRead.resolve(VALID_YAML_B)
    await pFile
    expect(ctrl.getState().baseYaml).toBe(VALID_YAML_B)
    expect(readProfileProviders).not.toHaveBeenCalled()

    // Late profile A must not overwrite imported file
    reqA.resolve(VALID_YAML_A)
    await pA
    expect(ctrl.getState().baseYaml).toBe(VALID_YAML_B)
    expect(ctrl.getState().baseSourceKind).toBe('file')

    // Reverse race: slow file import followed by profile B read
    const slowFile = createDeferred<string>()
    const pSlowFile = ctrl.importBaseFile(() => slowFile.promise)
    const pB = ctrl.selectProfile('B')
    // Since mock always returns reqA.promise which is already resolved to VALID_YAML_A:
    await pB
    expect(ctrl.getState().baseYaml).toBe(VALID_YAML_A)
    expect(ctrl.getState().selectedUid).toBe('B')
    expect(readProfileProviders).toHaveBeenCalledWith('B')

    slowFile.resolve('stale-file-yaml')
    await pSlowFile
    expect(ctrl.getState().baseYaml).toBe(VALID_YAML_A)
  })

  it('cancels pre-close in-flight requests across close and reopen, and guards manual provider file imports', async () => {
    const reqBeforeClose = createDeferred<string>()
    const ctrl = createChainComposeSourceController({
      readProfileFile: () => reqBeforeClose.promise,
      readFailedMessage: 'read_failed',
    })

    ctrl.openDialog()
    const pOld = ctrl.selectProfile('A')
    ctrl.closeDialog()
    ctrl.openDialog()
    ctrl.editBaseYaml(VALID_YAML_B)

    // Pre-close request finishes after reopen: must be ignored
    reqBeforeClose.resolve(VALID_YAML_A)
    await pOld
    expect(ctrl.getState().open).toBe(true)
    expect(ctrl.getState().baseYaml).toBe(VALID_YAML_B)

    // Manual provider file import binds strictly to current base revision
    const provYaml = `
proxies:
  - name: P-HK-01
    type: trojan
    server: 198.51.100.30
    port: 443
`
    await ctrl.importProviderFile(
      'airport',
      async () => provYaml,
      parseProviderNodesYaml,
    )
    expect(ctrl.getState().providerNodes.airport).toHaveLength(1)
    expect(ctrl.getState().providerNodes.airport[0].name).toBe('P-HK-01')

    // Editing base YAML clears previous provider nodes cleanly
    ctrl.editBaseYaml(VALID_YAML_A)
    expect(ctrl.getState().providerNodes).toEqual({})
  })
})
