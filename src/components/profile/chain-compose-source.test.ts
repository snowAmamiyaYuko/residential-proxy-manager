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

  it('never restores stale profile A after mid-save switch to B and save failure, and submits only confirmed B YAML', async () => {
    const ctrl = createChainComposeSourceController({
      readProfileFile: async (uid) =>
        uid === 'A' ? VALID_YAML_A : VALID_YAML_B,
      readFailedMessage: 'read_failed',
    })

    ctrl.openDialog()
    await ctrl.selectProfile('A')
    const composedA = composeChainProfile(parseProfileYaml(VALID_YAML_A), [])
    expect(ctrl.setComposeOutcome(composedA)).toBe(true)

    const saveA = createDeferred<void>()
    const submittedYamls: string[] = []
    const savePromiseA = ctrl.saveComposedProfile({
      saveFn: async (snapshot) => {
        submittedYamls.push(snapshot.yaml)
        return saveA.promise
      },
      onSaved: async () => {},
      saveFailedMessage: 'save_failed',
      refreshFailedMessage: 'refresh_failed',
    })

    // While A's save is still in flight, user switches to B and B finishes loading
    await ctrl.selectProfile('B')
    expect(ctrl.getState().selectedUid).toBe('B')
    expect(ctrl.getState().result).toBeNull()
    expect(ctrl.canExportOrSave()).toBe(false)

    // Now A's save fails late: MUST NOT restore A's result or clobber B!
    saveA.reject(new Error('network_fail'))
    const outcomeA = await savePromiseA
    expect(outcomeA).toEqual({ ok: false, stage: 'create', stale: true })
    expect(ctrl.getState().selectedUid).toBe('B')
    expect(ctrl.getState().baseYaml).toBe(VALID_YAML_B)
    expect(ctrl.getState().result).toBeNull()
    expect(ctrl.getState().errorMsg).toBe('')
    expect(ctrl.canExportOrSave()).toBe(false)

    // Re-compose B and save: createProfile MUST receive B's YAML (containing B-SG-01, never A-HK-01)
    const composedB = composeChainProfile(parseProfileYaml(VALID_YAML_B), [])
    expect(ctrl.setComposeOutcome(composedB)).toBe(true)
    expect(ctrl.canExportOrSave()).toBe(true)

    const outcomeB = await ctrl.saveComposedProfile({
      saveFn: async (snapshot) => {
        submittedYamls.push(snapshot.yaml)
      },
      onSaved: async () => {},
      saveFailedMessage: 'save_failed',
      refreshFailedMessage: 'refresh_failed',
    })
    expect(outcomeB).toEqual({ ok: true })
    expect(submittedYamls).toHaveLength(2)
    expect(submittedYamls[1]).toContain('B-SG-01')
    expect(submittedYamls[1]).not.toContain('A-HK-01')
  })

  it('separates post-create refresh failure from create failure so users are not led to duplicate creation', async () => {
    const ctrl = createChainComposeSourceController({
      readProfileFile: async () => VALID_YAML_A,
      readFailedMessage: 'read_failed',
    })
    ctrl.openDialog()
    await ctrl.selectProfile('A')
    const composedA = composeChainProfile(parseProfileYaml(VALID_YAML_A), [])
    expect(ctrl.setComposeOutcome(composedA)).toBe(true)

    const outcome = await ctrl.saveComposedProfile({
      saveFn: async () => {},
      onSaved: async () => {
        throw new Error('list_refresh_timeout')
      },
      saveFailedMessage: 'save_failed',
      refreshFailedMessage: 'refresh_failed',
    })
    expect(outcome).toEqual({ ok: false, stage: 'refresh', stale: false })
    expect(ctrl.getState().result).toBeNull()
    expect(ctrl.canExportOrSave()).toBe(false)
    expect(ctrl.getState().errorMsg).toContain('refresh_failed')
  })

  it('blocks compose/save while replacing a provider, never leaks old nodes, and preserves concurrent distinct providers resolving out-of-order', async () => {
    const provBaseYaml = `
proxy-providers:
  poolA:
    type: file
    path: providers/a.yaml
  poolB:
    type: file
    path: providers/b.yaml
proxy-groups:
  - name: Proxies
    type: select
    use: [poolA, poolB]
rules:
  - MATCH,Proxies
`
    const oldProvYaml = `
proxies:
  - { name: Old-Node, type: trojan, server: 198.51.100.10, port: 443 }
`
    const newProvAYaml = `
proxies:
  - { name: New-A, type: trojan, server: 198.51.100.11, port: 443 }
`
    const newProvBYaml = `
proxies:
  - { name: New-B, type: trojan, server: 198.51.100.12, port: 443 }
`
    const ctrl = createChainComposeSourceController({
      readProfileFile: async () => provBaseYaml,
      readFailedMessage: 'read_failed',
    })
    ctrl.openDialog()
    ctrl.editBaseYaml(provBaseYaml)

    await ctrl.importProviderFile(
      'poolA',
      async () => oldProvYaml,
      parseProviderNodesYaml,
    )
    expect(ctrl.getState().providerNodes.poolA.map((n) => n.name)).toEqual([
      'Old-Node',
    ])

    // Start replacing poolA (slow) AND concurrently loading poolB (faster)
    const deferredA = createDeferred<string>()
    const deferredB = createDeferred<string>()
    const pA = ctrl.importProviderFile(
      'poolA',
      () => deferredA.promise,
      parseProviderNodesYaml,
    )
    expect(ctrl.getState().loadingProviders).toEqual(['poolA'])
    expect(ctrl.getState().providerNodes.poolA).toBeUndefined()
    expect(ctrl.canCompose()).toBe(false)
    expect(ctrl.canExportOrSave()).toBe(false)

    const pB = ctrl.importProviderFile(
      'poolB',
      () => deferredB.promise,
      parseProviderNodesYaml,
    )
    expect(ctrl.getState().loadingProviders).toEqual(['poolA', 'poolB'])

    // Resolve poolB first (out-of-order relative to poolA!)
    deferredB.resolve(newProvBYaml)
    await pB
    expect(ctrl.getState().providerNodes.poolB.map((n) => n.name)).toEqual([
      'New-B',
    ])
    // Still blocked while poolA replacement is pending
    expect(ctrl.canCompose()).toBe(false)

    // Now resolve poolA replacement: BOTH poolA (New-A) and poolB (New-B) must be present!
    deferredA.resolve(newProvAYaml)
    await pA
    expect(ctrl.getState().loadingProviders).toEqual([])
    expect(ctrl.getState().providerNodes.poolA.map((n) => n.name)).toEqual([
      'New-A',
    ])
    expect(ctrl.getState().providerNodes.poolB.map((n) => n.name)).toEqual([
      'New-B',
    ])
    expect(ctrl.canCompose()).toBe(true)

    const composed = composeChainProfile(parseProfileYaml(provBaseYaml), [], {
      providerNodes: ctrl.getState().providerNodes,
      materializeProviders: new Set(ctrl.getState().manualProviderNames),
    })
    expect(composed.frontNodes.map((n) => n.name)).toEqual([
      'A | poolA | New-A',
      'A | poolB | New-B',
    ])
    expect(composed.yaml).not.toContain('Old-Node')
    expect(composed.externalFileDependencies).toEqual([])
  })

  it('binds inheritedMeta strictly to selected profile UID and clears it on UID switch, file import, or manual edit', async () => {
    const savedMeta = {
      targetGroup: 'Proxies',
      catchAllGroup: 'Proxies',
      exits: [{ name: 'Tokyo', endpoint: 'http||tls|tokyo.example.test:443' }],
      baseFronts: [{ name: 'JP-01', endpoint: 'ss|||198.51.100.1:8388' }],
    }
    const ctrl = createChainComposeSourceController({
      readProfileFile: async (uid) =>
        uid === 'saved-1' ? VALID_YAML_A : VALID_YAML_B,
      readProfileProviders: async (uid) => ({
        providerNodes: {},
        composedMeta: uid === 'saved-1' ? savedMeta : null,
      }),
      readFailedMessage: 'read_failed',
    })
    ctrl.openDialog()
    await ctrl.selectProfile('saved-1')
    expect(ctrl.getState().inheritedMeta).toEqual(savedMeta)

    // Switching UID clears previous inheritedMeta
    await ctrl.selectProfile('other-2')
    expect(ctrl.getState().inheritedMeta).toBeNull()

    // Reload saved-1 then manually edit -> clears inheritedMeta immediately
    await ctrl.selectProfile('saved-1')
    expect(ctrl.getState().inheritedMeta).toEqual(savedMeta)
    ctrl.editBaseYaml(VALID_YAML_B)
    expect(ctrl.getState().inheritedMeta).toBeNull()

    // Reload saved-1 then import standalone file -> clears inheritedMeta immediately
    await ctrl.selectProfile('saved-1')
    expect(ctrl.getState().inheritedMeta).toEqual(savedMeta)
    await ctrl.importBaseFile(async () => VALID_YAML_B)
    expect(ctrl.getState().inheritedMeta).toBeNull()
  })
})
