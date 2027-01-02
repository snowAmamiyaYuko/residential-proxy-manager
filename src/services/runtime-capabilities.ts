export type RuntimeMode = 'native' | 'standalone' | 'offline'

export interface RuntimeCapabilities {
  mode: RuntimeMode
  canControlSystemProxy: boolean
  canControlTun: boolean
  canManageService: boolean
  canImportProfileUrl: boolean
  canUpdateRemoteProfile: boolean
  canViewCoreLogs: boolean
  canControlWindow: boolean
  canUseBuiltinEngine: boolean
  tunUnavailableReason?: string
  serviceUnavailableReason?: string
  remoteProfileUnavailableReason?: string
}

type RuntimeWindow = Window & {
  __TAURI_INTERNALS__?: unknown
  __VFC_STANDALONE__?: boolean
  __VFC_LINE_ENGINE__?: unknown
}

export function detectRuntimeMode(
  win: Partial<RuntimeWindow> | undefined = typeof window !== 'undefined'
    ? (window as RuntimeWindow)
    : undefined,
): RuntimeMode {
  if (!win) return 'offline'
  if (win.__VFC_STANDALONE__ === true) return 'standalone'
  if (win.__TAURI_INTERNALS__) return 'native'
  if (win.__VFC_LINE_ENGINE__) return 'standalone'
  return 'offline'
}

export function resolveRuntimeCapabilities(
  mode: RuntimeMode,
): RuntimeCapabilities {
  if (mode === 'native') {
    return {
      mode,
      canControlSystemProxy: true,
      canControlTun: true,
      // Phase-1 isolated native build sets `ISOLATED_SIDECAR_ONLY = true` in Rust
      // (`src-tauri/src/core/service.rs`) so upstream Clash Verge service install /
      // uninstall operations are intentionally disabled; admin-mode TUN stays available.
      canManageService: false,
      canImportProfileUrl: true,
      canUpdateRemoteProfile: true,
      canViewCoreLogs: true,
      canControlWindow: true,
      canUseBuiltinEngine: true,
      serviceUnavailableReason:
        '当前隔离版已禁用原版系统服务安装；如需开启 TUN 虚拟网卡，请以管理员权限启动客户端',
    }
  }
  if (mode === 'standalone') {
    return {
      mode,
      canControlSystemProxy: true,
      canControlTun: false,
      canManageService: false,
      canImportProfileUrl: false,
      canUpdateRemoteProfile: false,
      canViewCoreLogs: true,
      canControlWindow: false,
      canUseBuiltinEngine: true,
      tunUnavailableReason:
        '独立端以普通用户 Sidecar 模式运行，不支持 TUN 虚拟网卡与系统服务安装',
      serviceUnavailableReason:
        '独立端以普通用户 Sidecar 模式运行，不支持系统服务安装',
      remoteProfileUnavailableReason:
        '独立端仅支持本地 YAML 导入与代理链合成，远程订阅链接导入/更新请在原生客户端使用',
    }
  }
  return {
    mode: 'offline',
    canControlSystemProxy: false,
    canControlTun: false,
    canManageService: false,
    canImportProfileUrl: false,
    canUpdateRemoteProfile: false,
    canViewCoreLogs: false,
    canControlWindow: false,
    canUseBuiltinEngine: false,
    tunUnavailableReason: '离线查看器为只读模式，不连接代理内核或系统服务',
    serviceUnavailableReason: '离线查看器为只读模式，不连接系统服务',
    remoteProfileUnavailableReason: '离线查看器为只读模式，不发起网络请求',
  }
}

export function getRuntimeCapabilities(
  win?: Partial<RuntimeWindow>,
): RuntimeCapabilities {
  return resolveRuntimeCapabilities(detectRuntimeMode(win))
}

export type RuntimeMutexState =
  | 'clear'
  | 'service_installed_stopped'
  | 'original_running'
  | 'permission_denied'
  | 'inspection_failed'
  | 'unchecked'

export interface ProtectionBoundaryInput {
  mode: RuntimeMode
  systemProxyEnabled: boolean
  tunEnabled: boolean
  isElevated: boolean
  tunVerified?: boolean
  protectedGroups?: readonly string[]
  mutexStatus?: {
    conflict: boolean
    status: RuntimeMutexState
    reverseConflictDetected?: boolean
    message?: string
  }
}

export interface ProtectionBoundarySummary {
  coreRoutingCovered: boolean
  systemProxyCoversProxyAwareOnly: boolean
  systemProxyCoversBypassApps: false
  systemProxyCoversNativeUdp: false
  tunWholeMachineVerified: boolean
  wholeMachineClaimed: false
  mutexBlocked: boolean
  mutexStatus: RuntimeMutexState
  notices: string[]
}

/**
 * R27-01: Honest capability & protection boundary formatter shared by UI and
 * diagnostics. Never claims whole-machine coverage without verified elevated
 * TUN route/IPv6/DNS/UDP evidence, and always distinguishes core routing,
 * system proxy (proxy-aware apps only), TUN, and runtime mutual exclusion.
 */
export function describeProtectionBoundaries(
  input: ProtectionBoundaryInput,
): ProtectionBoundarySummary {
  const notices: string[] = []
  const groups = (input.protectedGroups || []).filter(Boolean)
  const coreRoutingCovered = input.mode !== 'offline' && groups.length > 0
  const mutexStatus = input.mutexStatus?.status ?? 'unchecked'
  const mutexBlocked = Boolean(input.mutexStatus?.conflict)

  if (mutexBlocked) {
    notices.push(
      input.mutexStatus?.message ||
        '检测到与原版 Clash Verge 运行态互斥冲突，已暂停接管系统代理/TUN。',
    )
  } else if (mutexStatus === 'service_installed_stopped') {
    notices.push(
      '原版 Clash Verge 服务已安装但未运行，不构成运行态冲突（不会连接或改动原版服务）。',
    )
  }

  if (input.systemProxyEnabled) {
    notices.push(
      '系统代理模式仅覆盖遵循 Windows 系统代理的应用，不保护绕过代理的应用与原生 UDP。',
    )
  }

  const tunWholeMachineVerified = Boolean(
    input.tunEnabled && input.isElevated && input.tunVerified,
  )
  if (!input.isElevated) {
    notices.push(
      '当前未提权（Sidecar 模式），TUN 已关闭，不宣称整机覆盖。',
    )
  } else if (input.tunEnabled && !input.tunVerified) {
    notices.push(
      'TUN 已开启，但整机覆盖仍需按实际路由表、IPv6、DNS 与 UDP 实测认定。',
    )
  }

  return {
    coreRoutingCovered,
    systemProxyCoversProxyAwareOnly: Boolean(input.systemProxyEnabled),
    systemProxyCoversBypassApps: false,
    systemProxyCoversNativeUdp: false,
    tunWholeMachineVerified,
    wholeMachineClaimed: false,
    mutexBlocked,
    mutexStatus,
    notices,
  }
}
