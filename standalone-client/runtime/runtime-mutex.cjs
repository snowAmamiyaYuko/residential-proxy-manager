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
 * Critical identity rules (R27-01c):
 * - Excludes `selfPid`, `managedPids`, and ALL descendant PIDs of `selfPid` /
 *   `managedPids` (so our own Mihomo child or probe child is excluded by PID
 *   EVEN IF its binary lives in a shared folder!).
 * - `ownAppDirs` must ONLY contain directories genuinely owned by our isolated
 *   ProxyManager installation/state (NEVER a shared binary folder such as
 *   original Clash Verge's install dir!). No loose command-line substring match.
 * - Distinguishes Windows service `installed_stopped` (NOT a conflict) from
 *   `running` / `start_pending` (conflict). NEVER connects to Clash Verge's
 *   service IPC pipe!
 * - If inspection failed due to insufficient permissions, non-terminating CIM
 *   errors, or empty/unparseable output, returns fail-closed `conflict: true`.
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
  // (e.g. temporary probe mihomo spawned by our engine host) are excluded by PID.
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

    // Only exclude by path when the process's OWN executable resides inside
    // our isolated ProxyManager installation/state directory (never via loose
    // commandLine substring matching or shared external binary folders).
    if (exePath && isOwnedPath(exePath)) continue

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
      const isVergeMihomo =
        name === 'verge-mihomo.exe' || name === 'verge-mihomo-alpha.exe'
      const hasOriginalHint =
        isExternalOriginalPathHint(exePath) ||
        isExternalOriginalPathHint(cmdLine)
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
 * Parses raw PowerShell CIM inspection stdout strictly (R27-01c):
 * Distinguishes verified-empty `{ ok: true, processes: [], services: [] }`
 * from empty/truncated/corrupt stdout (throws explicit inspection error!).
 */
function parseWindowsInspectionOutput(rawStdout) {
  const raw = String(rawStdout || '').trim()
  if (!raw) {
    throw new Error('OS process/service inspection returned empty output')
  }
  let parsed
  try {
    parsed = JSON.parse(raw)
  } catch (err) {
    throw new Error(
      `OS process/service inspection returned invalid JSON: ${err?.message || err}`,
    )
  }
  if (!parsed || typeof parsed !== 'object' || parsed.ok !== true) {
    throw new Error(
      `OS process/service inspection missing ok=true sentinel`,
    )
  }
  const normArr = (v) => (Array.isArray(v) ? v : v ? [v] : [])
  return {
    processes: normArr(parsed.processes),
    services: normArr(parsed.services),
  }
}

/**
 * Queries Windows OS process & service metadata strictly READ-ONLY via
 * PowerShell CIM (NEVER connects to Clash Verge's IPC pipe or service).
 * Uses `-ErrorAction Stop` on BOTH process and service queries (never masks
 * permission/WMI errors with `SilentlyContinue`) and emits an explicit
 * `{ ok: true, processes, services }` sentinel.
 */
function inspectWindowsProcessesAndServices() {
  if (process.platform !== 'win32') {
    return { processes: [], services: [] }
  }
  const psScript = `
$ErrorActionPreference = 'Stop'
$procs = @(Get-CimInstance Win32_Process -Filter "Name='clash-verge.exe' OR Name='Clash Verge.exe' OR Name='clash-verge-rev.exe' OR Name='verge-mihomo.exe' OR Name='verge-mihomo-alpha.exe' OR Name='mihomo.exe' OR Name='clash-verge-service.exe'" -ErrorAction Stop | ForEach-Object {
  @{
    pid = [int]$_.ProcessId
    ppid = [int]$_.ParentProcessId
    name = [string]$_.Name
    exePath = if ($_.ExecutablePath) { [string]$_.ExecutablePath } else { '' }
    commandLine = if ($_.CommandLine) { [string]$_.CommandLine } else { '' }
  }
})
$svcs = @(Get-CimInstance Win32_Service -Filter "Name='clash_verge_service' OR Name='clash-verge-service'" -ErrorAction Stop | ForEach-Object {
  @{
    name = [string]$_.Name
    displayName = [string]$_.DisplayName
    state = [string]$_.State
    startMode = [string]$_.StartMode
    binaryPath = if ($_.PathName) { [string]$_.PathName } else { '' }
  }
})
@{ ok = $true; processes = $procs; services = $svcs } | ConvertTo-Json -Depth 4 -Compress
`.trim()

  const raw = execFileSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', psScript],
    { windowsHide: true, encoding: 'utf8', timeout: 8000 },
  )
  return parseWindowsInspectionOutput(raw)
}

/**
 * Bidirectional runtime mutual exclusion guard (R27-01c):
 * - Original started first -> blocks system proxy / TUN / Mode B takeover cleanly
 *   with zero side effects on original Clash Verge.
 * - Our client started first, then original starts later (or wakes from sleep) ->
 *   detects reverse conflict, invokes `onReverseConflict(result)` and tracks exact
 *   yield outcome (`restored` | `yielded_external_takeover` | `restore_failed_pending`).
 * - If restore fails (`restore_failed_pending`), keeps pending status & re-attempts
 *   ownership-checked restore on subsequent checks or explicit `retryReverseConflictYield()`
 *   instead of falsely claiming yielded!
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
    yieldStatus: 'none',
    yieldError: '',
    checkedAt: 0,
  }
  let weWereActiveWithoutConflict = false
  let yieldStatus = 'none'
  let yieldError = ''
  let timer = null
  let disposed = false

  function runYieldCallback(result, reason) {
    if (typeof onReverseConflict !== 'function') return
    try {
      const outcome = onReverseConflict(result)
      if (outcome && typeof outcome === 'object' && typeof outcome.yieldStatus === 'string') {
        yieldStatus = outcome.yieldStatus
        yieldError = typeof outcome.error === 'string' ? outcome.error : ''
      } else {
        yieldStatus = 'restored'
        yieldError = ''
      }
      if (yieldStatus === 'restore_failed_pending') {
        logger?.(
          'ERROR',
          `[R27-01c] Reverse-conflict proxy restore FAILED (${reason}); keeping restore_failed_pending for retry: ${yieldError}`,
        )
      } else {
        logger?.(
          'WARN',
          `[R27-01c] Reverse-conflict yield outcome=${yieldStatus} (${reason})`,
        )
      }
    } catch (cbErr) {
      yieldStatus = 'restore_failed_pending'
      yieldError = cbErr?.message || String(cbErr)
      logger?.(
        'ERROR',
        `[R27-01c] onReverseConflict callback threw (${reason}): ${yieldError}`,
      )
    }
  }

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

    const preliminary = {
      ...raw,
      reverseConflictDetected,
      yieldStatus,
      yieldError,
      checkReason: reason,
    }

    if (
      preliminary.conflict &&
      reverseConflictDetected &&
      (!wasConflict || yieldStatus === 'restore_failed_pending')
    ) {
      runYieldCallback(preliminary, reason)
    } else if (!preliminary.conflict && wasConflict) {
      // Conflict cleared: if a previous restore failed, still allow retry or reset once clean
      if (yieldStatus !== 'restore_failed_pending') {
        yieldStatus = 'none'
        yieldError = ''
      }
      logger?.('INFO', `[R27-01c] Runtime conflict cleared (${reason})`)
      try {
        onConflictCleared?.(preliminary)
      } catch {}
    }

    const finalResult = {
      ...preliminary,
      yieldStatus,
      yieldError,
    }
    lastResult = finalResult
    return finalResult
  }

  function retryReverseConflictYield(reason = 'manual_retry_yield') {
    const res = evaluateNow({ markActive: false, reason })
    if (res.yieldStatus === 'restore_failed_pending' && !res.conflict) {
      // Even if original already exited, still attempt pending ownership-checked restore
      runYieldCallback(res, reason)
      lastResult = { ...res, yieldStatus, yieldError }
    }
    return { ...lastResult }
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
    retryReverseConflictYield,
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
  parseWindowsInspectionOutput,
  classifyOriginalClashVergeConflict,
  inspectWindowsProcessesAndServices,
  createRuntimeMutexGuard,
}
