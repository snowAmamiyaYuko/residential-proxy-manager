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
