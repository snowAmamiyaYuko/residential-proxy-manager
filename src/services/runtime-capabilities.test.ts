import { describe, expect, it } from 'vitest'

import {
  describeProtectionBoundaries,
  resolveRuntimeCapabilities,
} from './runtime-capabilities'

describe('R27-01 protection boundaries & runtime capabilities', () => {
  it('never claims whole-machine or bypass-app/UDP coverage under system proxy or unprivileged Sidecar', () => {
    const summary = describeProtectionBoundaries({
      mode: 'standalone',
      systemProxyEnabled: true,
      tunEnabled: false,
      isElevated: false,
      protectedGroups: ['Residential'],
      mutexStatus: { conflict: false, status: 'clear' },
    })
    expect(summary.coreRoutingCovered).toBe(true)
    expect(summary.systemProxyCoversProxyAwareOnly).toBe(true)
    expect(summary.systemProxyCoversBypassApps).toBe(false)
    expect(summary.systemProxyCoversNativeUdp).toBe(false)
    expect(summary.tunWholeMachineVerified).toBe(false)
    expect(summary.wholeMachineClaimed).toBe(false)
    expect(summary.mutexBlocked).toBe(false)
    expect(summary.notices.some((n) => n.includes('原生 UDP'))).toBe(true)
    expect(summary.notices.some((n) => n.includes('Sidecar'))).toBe(true)
  })

  it('distinguishes installed-stopped service from active runtime conflict and fail-closed permission denial', () => {
    const stopped = describeProtectionBoundaries({
      mode: 'native',
      systemProxyEnabled: false,
      tunEnabled: false,
      isElevated: true,
      protectedGroups: [],
      mutexStatus: { conflict: false, status: 'service_installed_stopped' },
    })
    expect(stopped.mutexBlocked).toBe(false)
    expect(stopped.notices.some((n) => n.includes('未运行'))).toBe(true)

    const permDenied = describeProtectionBoundaries({
      mode: 'native',
      systemProxyEnabled: false,
      tunEnabled: false,
      isElevated: false,
      mutexStatus: {
        conflict: true,
        status: 'permission_denied',
        message: '权限不足，已按互斥保护暂停接管',
      },
    })
    expect(permDenied.mutexBlocked).toBe(true)
    expect(permDenied.mutexStatus).toBe('permission_denied')
    expect(permDenied.notices[0]).toContain('权限不足')
  })

  it('keeps native service management disabled under isolated sidecar policy', () => {
    const cap = resolveRuntimeCapabilities('native')
    expect(cap.canManageService).toBe(false)
    expect(cap.canControlSystemProxy).toBe(true)
  })
})
