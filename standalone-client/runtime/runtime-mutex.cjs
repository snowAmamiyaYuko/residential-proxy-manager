'use strict'

const path = require('node:path')
const { execFileSync } = require('node:child_process')

const ORIGINAL_GUI_NAMES = new Set([
  'clash-verge.exe',
  'clash verge.exe',
  'clash-verge-rev.exe',
])

const ORIGINAL_SERVICE_PROC_NAMES = new Set([
  'clash-verge-service.exe',
  'clash-verge-service-ipc.exe',
])

const CORE_PROC_NAMES = new Set([
  'verge-mihomo.exe',
  'verge-mihomo-alpha.exe',
  'mihomo.exe',
  'clash-meta.exe',
])

const ORIGINAL_SERVICE_NAMES = new Set([
  'clash_verge_service',
  'clash-verge-service',
])

function normalizeWinPath(p) {
  if (typeof p !== 'string' || !p.trim()) return ''
  let s = p.trim()
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    s = s.slice(1, -1).trim()
  }
  if (s.startsWith('\\\\?\\UNC\\')) s = '\\\\' + s.slice(8)
  else if (s.startsWith('\\\\?\\')) s = s.slice(4)
  return path.resolve(s).replace(/[/\\]+$/, '').toLowerCase()
}

function isPathInsideDir(targetPath, dirPath) {
  const target = normalizeWinPath(targetPath)
  const dir = normalizeWinPath(dirPath)
  if (!target || !dir) return false
  if (target === dir) return true
  return target.startsWith(`${dir}\\`) || target.startsWith(`${dir}/`)
}

function normalizePidSet(pids) {
  const out = new Set()
  if (!pids) return out
  const iter = pids instanceof Set || Array.isArray(pids) ? pids : [pids]
  for (const p of iter) {
    const n = Number(p)
    if (Number.isInteger(n) && n > 0) out.add(n)
  }
  return out
}

function isExternalOriginalPathHint(text) {
  const lower = String(text || '').toLowerCase()
  if (!lower) return false
  return (
    lower.includes('clash verge') ||
    lower.includes('io.github.clash-verge-rev') ||
    lower.includes('clash-verge-rev') ||
    lower.includes('clash_verge_service') ||
    lower.includes('clash-verge-service')
  )
}

/**
 * Classifies a snapshot of OS processes and Windows services to determine
 * whether an EXTERNAL original Clash Verge instance is running or actively
 * occupying resources.
 *
 * Critical identity rules (R27-01):
 * - NEVER judge solely by filename `verge-mihomo.exe` or `clash-verge.exe`
 *   (our own packaged build copies `clash-verge.exe` -> `ProxyManager.exe` and
 *   runs its own `verge-mihomo.exe` and temporary probe cores).
 * - Excludes `selfPid`, `managedPids`, direct children of `selfPid` /
 *   `managedPids`, and any process whose executable path or config dir resides
 *   inside `ownAppDirs`.
 * - Distinguishes Windows service `installed_stopped` (NOT a conflict) from
 *   `running` / `start_pending` (conflict). NEVER connects to Clash Verge's
 *   service IPC pipe!
 * - If inspection failed due to insufficient permissions or OS query errors,
 *   returns fail-closed `status: 'inspection_failed'`, `conflict: true`.
 */
function classifyOriginalClashVergeConflict({
  processes = [],
  services = [],
  inspectionError = null,
  selfPid = process.pid,
  managedPids = [],
  ownAppDirs = [],
  now = Date.now(),
} = {}) {
  if (inspectionError) {
    const detail =
      typeof inspectionError === 'string'
        ? inspectionError
        : inspectionError?.message || String(inspectionError)
    const isPermission =
      /access is denied|permission|unauthorized|拒绝访问|权限/i.test(detail)
    return {
      conflict: true,
      failClosed: true,
      status: isPermission ? 'permission_denied' : 'inspection_failed',
      reason: isPermission ? 'insufficient_permissions' : 'inspection_error',
      message: isPermission
        ? '权限不足，无法安全检测原版 Clash Verge 是否正在运行；已按互斥保护暂停接管系统代理/TUN/严格模式，请检查权限或手动确认原版已退出。'
        : `无法检测原版 Clash Verge 运行状态（${detail.slice(0, 160)}）；已按互斥保护暂停接管系统代理/TUN/严格模式。`,
      conflictingProcesses: [],
      runningServices: [],
      installedStoppedServices: [],
      serviceInstalledOnly: false,
      checkedAt: now,
    }
  }

  const ownedPids = normalizePidSet([selfPid, ...normalizePidSet(managedPids)])
  const ownDirs = (Array.isArray(ownAppDirs) ? ownAppDirs : [])
    .map(normalizeWinPath)
    .filter(Boolean)

  const isOwnedPath = (p) => ownDirs.some((dir) => isPathInsideDir(p, dir))

  // Build parent->child ancestry from ownedPids so indirect managed helpers
  // (e.g. temporary probe mihomo spawned by our engine host) are also excluded.
  const procList = Array.isArray(processes) ? processes : []
  const descendantOwnedPids = new Set(ownedPids)
  let added = true
  while (added) {
    added = false
    for (const proc of procList) {
      const pid = Number(proc?.pid)
      const ppid = Number(proc?.ppid)
      if (
        Number.isInteger(pid) &&
        pid > 0 &&
        Number.isInteger(ppid) &&
        descendantOwnedPids.has(ppid) &&
        !descendantOwnedPids.has(pid)
      ) {
        descendantOwnedPids.add(pid)
        added = true
      }
    }
  }

  const conflictingProcesses = []
  for (const proc of procList) {
    const pid = Number(proc?.pid)
    if (!Number.isInteger(pid) || pid <= 0) continue
    if (descendantOwnedPids.has(pid)) continue

    const name = String(proc?.name || '').trim().toLowerCase()
    const exePath = typeof proc?.exePath === 'string' ? proc.exePath.trim() : ''
    const cmdLine =
      typeof proc?.commandLine === 'string' ? proc.commandLine.trim() : ''

    if (!name) continue

    // If the process binary resides inside our own portable/install directory,
    // it belongs to our own ProxyManager installation — not original Clash Verge.
    if (exePath && isOwnedPath(exePath)) continue
    // Also exclude our own temporary probe cores whose command line targets our own state/temp dir.
    if (
      CORE_PROC_NAMES.has(name) &&
      cmdLine &&
      ownDirs.some((dir) => cmdLine.toLowerCase().includes(dir))
    ) {
      continue
    }

    if (ORIGINAL_GUI_NAMES.has(name)) {
      conflictingProcesses.push({
        pid,
        name: proc.name,
        role: 'original_gui',
        exePath,
      })
      continue
    }

    if (ORIGINAL_SERVICE_PROC_NAMES.has(name)) {
      conflictingProcesses.push({
        pid,
        name: proc.name,
        role: 'original_service_process',
        exePath,
      })
      continue
    }

    if (CORE_PROC_NAMES.has(name)) {
      // For `verge-mihomo.exe`, require either non-empty external path/cmdline
      // OR external `verge-mihomo*` binary outside ownAppDirs. For generic
      // `mihomo.exe` / `clash-meta.exe`, require explicit Clash Verge path/arg hint
      // so unrelated user tools aren't falsely flagged.
      const isVergeMihomo =
        name === 'verge-mihomo.exe' || name === 'verge-mihomo-alpha.exe'
      const hasOriginalHint =
        isExternalOriginalPathHint(exePath) ||
        isExternalOriginalPathHint(cmdLine)
      if ((isVergeMihomo && (exePath || cmdLine || true)) || hasOriginalHint) {
        // Note: if `exePath` is completely missing (e.g. elevated process whose
        // image path could not be read by an unelevated caller) and it's
        // `verge-mihomo.exe` with a non-owned PID, treat conservatively as conflict!
        if (isVergeMihomo || hasOriginalHint) {
          conflictingProcesses.push({
            pid,
            name: proc.name,
            role: 'original_core',
            exePath,
          })
        }
      }
    }
  }

  const runningServices = []
  const installedStoppedServices = []
  for (const svc of Array.isArray(services) ? services : []) {
    const svcName = String(svc?.name || '').trim().toLowerCase()
    const svcDisplay = String(svc?.displayName || '').trim()
    const svcBinary = String(svc?.binaryPath || '').trim()
    if (
      !ORIGINAL_SERVICE_NAMES.has(svcName) &&
      !isExternalOriginalPathHint(svcDisplay) &&
      !isExternalOriginalPathHint(svcBinary)
    ) {
      continue
    }
    if (svcBinary && isOwnedPath(svcBinary)) continue

    const stateRaw = String(svc?.state || '').trim().toLowerCase()
    const isActive =
      stateRaw === 'running' ||
      stateRaw === 'start pending' ||
      stateRaw === 'start_pending' ||
      stateRaw === 'continue pending'
    const entry = {
      name: svc.name,
      displayName: svcDisplay || svc.name,
      state: svc.state || 'Unknown',
      startMode: svc.startMode || '',
      binaryPath: svcBinary,
    }
    if (isActive) {
      runningServices.push(entry)
    } else {
      installedStoppedServices.push(entry)
    }
  }

  const conflict =
    conflictingProcesses.length > 0 || runningServices.length > 0
  const serviceInstalledOnly =
    !conflict && installedStoppedServices.length > 0

  if (conflict) {
    const parts = []
    if (conflictingProcesses.length > 0) {
      const names = [...new Set(conflictingProcesses.map((p) => `${p.name}(PID ${p.pid})`))].slice(0, 4)
      parts.push(`进程：${names.join('、')}`)
    }
    if (runningServices.length > 0) {
      const names = runningServices.map((s) => `${s.name}(${s.state})`).slice(0, 2)
      parts.push(`运行中服务：${names.join('、')}`)
    }
    return {
      conflict: true,
      failClosed: false,
      status: 'original_running',
      reason: 'original_clash_verge_active',
      message: `检测到原版 Clash Verge 正在运行（${parts.join('；')}）。本客户端与原版运行态互斥，已停止抢占且不会终止原版，请先退出原版后再继续。`,
      conflictingProcesses,
      runningServices,
      installedStoppedServices,
      serviceInstalledOnly: false,
      checkedAt: now,
    }
  }

  return {
    conflict: false,
    failClosed: false,
    status: serviceInstalledOnly ? 'service_installed_stopped' : 'clear',
    reason: serviceInstalledOnly ? 'service_installed_but_stopped' : 'none',
    message: serviceInstalledOnly
      ? '检测到原版 Clash Verge 服务已安装但处于停止状态，不构成运行态冲突。'
      : '',
    conflictingProcesses: [],
    runningServices: [],
    installedStoppedServices,
    serviceInstalledOnly,
    checkedAt: now,
  }
}

/**
 * Queries Windows OS process & service metadata strictly READ-ONLY via
 * PowerShell CIM (NEVER connects to Clash Verge's IPC pipe or service).
 */
function inspectWindowsProcessesAndServices() {
  if (process.platform !== 'win32') {
    return { processes: [], services: [] }
  }
  const psScript = `
$ErrorActionPreference = 'Stop'
$procs = @(Get-CimInstance Win32_Process -Filter "Name='clash-verge.exe' OR Name='Clash Verge.exe' OR Name='clash-verge-rev.exe' OR Name='verge-mihomo.exe' OR Name='verge-mihomo-alpha.exe' OR Name='mihomo.exe' OR Name='clash-verge-service.exe'" | ForEach-Object {
  @{
    pid = [int]$_.ProcessId
    ppid = [int]$_.ParentProcessId
    name = [string]$_.Name
    exePath = if ($_.ExecutablePath) { [string]$_.ExecutablePath } else { '' }
    commandLine = if ($_.CommandLine) { [string]$_.CommandLine } else { '' }
  }
})
$svcs = @(Get-CimInstance Win32_Service -Filter "Name='clash_verge_service' OR Name='clash-verge-service'" -ErrorAction SilentlyContinue | ForEach-Object {
  @{
    name = [string]$_.Name
    displayName = [string]$_.DisplayName
    state = [string]$_.State
    startMode = [string]$_.StartMode
    binaryPath = if ($_.PathName) { [string]$_.PathName } else { '' }
  }
})
@{ processes = $procs; services = $svcs } | ConvertTo-Json -Depth 4 -Compress
`.trim()

  const raw = execFileSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', psScript],
    { windowsHide: true, encoding: 'utf8', timeout: 8000 },
  ).trim()
  if (!raw) return { processes: [], services: [] }
  const parsed = JSON.parse(raw)
  const normArr = (v) => (Array.isArray(v) ? v : v ? [v] : [])
  return {
    processes: normArr(parsed.processes),
    services: normArr(parsed.services),
  }
}

/**
 * Bidirectional runtime mutual exclusion guard (R27-01):
 * - Original started first -> blocks system proxy / TUN / Mode B takeover cleanly
 *   with zero side effects on original Clash Verge.
 * - Our client started first, then original starts later (or wakes from sleep) ->
 *   detects reverse conflict, invokes `onReverseConflict(result)` so our client
 *   immediately stops contending (yields proxy guard / refuses re-apply without
 *   killing original or overwriting external takeover).
 * - Original exits -> clears conflict state so user can retry/enable cleanly.
 */
function createRuntimeMutexGuard({
  inspectOs = inspectWindowsProcessesAndServices,
  getManagedPids = () => [],
  getOwnAppDirs = () => [],
  selfPid = process.pid,
  nowFn = () => Date.now(),
  pollIntervalMs = 5000,
  onReverseConflict = null,
  onConflictCleared = null,
  logger = null,
} = {}) {
  let lastResult = {
    conflict: false,
    failClosed: false,
    status: 'unchecked',
    reason: 'not_checked_yet',
    message: '',
    conflictingProcesses: [],
    runningServices: [],
    installedStoppedServices: [],
    serviceInstalledOnly: false,
    reverseConflictDetected: false,
    checkedAt: 0,
  }
  let weWereActiveWithoutConflict = false
  let timer = null
  let disposed = false

  function evaluateNow({ markActive = false, reason = 'manual_check' } = {}) {
    let snapshot = null
    let inspectionError = null
    try {
      snapshot = inspectOs()
    } catch (err) {
      inspectionError = err
    }

    const raw = classifyOriginalClashVergeConflict({
      processes: snapshot?.processes || [],
      services: snapshot?.services || [],
      inspectionError,
      selfPid,
      managedPids: getManagedPids(),
      ownAppDirs: getOwnAppDirs(),
      now: nowFn(),
    })

    const wasConflict = Boolean(lastResult.conflict)
    const reverseConflictDetected = Boolean(
      raw.conflict && weWereActiveWithoutConflict,
    )

    if (!raw.conflict && markActive) {
      weWereActiveWithoutConflict = true
    }

    const result = {
      ...raw,
      reverseConflictDetected,
      checkReason: reason,
    }
    lastResult = result

    if (result.conflict && !wasConflict && reverseConflictDetected) {
      logger?.(
        'WARN',
        `[R27-01] Reverse runtime conflict detected (${reason}): ${result.message}`,
      )
      try {
        onReverseConflict?.(result)
      } catch (cbErr) {
        logger?.(
          'ERROR',
          `[R27-01] onReverseConflict callback error: ${cbErr?.message || cbErr}`,
        )
      }
    } else if (!result.conflict && wasConflict) {
      logger?.('INFO', `[R27-01] Runtime conflict cleared (${reason})`)
      try {
        onConflictCleared?.(result)
      } catch {}
    }

    return result
  }

  function checkBeforeTakeover(actionLabel = 'takeover') {
    const res = evaluateNow({ markActive: false, reason: `before_${actionLabel}` })
    if (res.conflict) {
      const err = new Error(res.message)
      err.code =
        res.status === 'permission_denied' || res.status === 'inspection_failed'
          ? 'RUNTIME_MUTEX_INSPECTION_FAILED'
          : 'ORIGINAL_CLASH_VERGE_CONFLICT'
      err.conflictStatus = res
      throw err
    }
    weWereActiveWithoutConflict = true
    return res
  }

  function markSessionActive() {
    if (!lastResult.conflict) {
      weWereActiveWithoutConflict = true
    }
  }

  function startWatcher() {
    if (disposed || timer || pollIntervalMs <= 0) return
    timer = setInterval(() => {
      if (disposed) return
      evaluateNow({ reason: 'periodic_watch' })
    }, pollIntervalMs)
    if (typeof timer.unref === 'function') timer.unref()
  }

  function stopWatcher() {
    if (timer) {
      clearInterval(timer)
      timer = null
    }
  }

  function dispose() {
    disposed = true
    stopWatcher()
  }

  return {
    evaluateNow,
    checkBeforeTakeover,
    markSessionActive,
    getLastResult: () => ({ ...lastResult }),
    startWatcher,
    stopWatcher,
    dispose,
  }
}

module.exports = {
  normalizeWinPath,
  isPathInsideDir,
  classifyOriginalClashVergeConflict,
  inspectWindowsProcessesAndServices,
  createRuntimeMutexGuard,
}
