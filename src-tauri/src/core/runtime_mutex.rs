use anyhow::{Result, anyhow, bail};
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;

const ORIGINAL_GUI_NAMES: &[&str] = &["clash-verge.exe", "clash verge.exe", "clash-verge-rev.exe"];
const ORIGINAL_SERVICE_PROC_NAMES: &[&str] = &["clash-verge-service.exe", "clash-verge-service-ipc.exe"];
const CORE_PROC_NAMES: &[&str] = &[
    "verge-mihomo.exe",
    "verge-mihomo-alpha.exe",
    "mihomo.exe",
    "clash-meta.exe",
];
const ORIGINAL_SERVICE_NAMES: &[&str] = &["clash_verge_service", "clash-verge-service"];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProcessSnapshot {
    pub(crate) pid: u32,
    pub(crate) ppid: u32,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) exe_path: String,
    #[serde(default)]
    pub(crate) command_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServiceSnapshot {
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) display_name: String,
    #[serde(default)]
    pub(crate) state: String,
    #[serde(default)]
    pub(crate) start_mode: String,
    #[serde(default)]
    pub(crate) binary_path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConflictStatus {
    Clear,
    ServiceInstalledStopped,
    OriginalRunning,
    PermissionDenied,
    InspectionFailed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MutexAssessment {
    pub(crate) conflict: bool,
    pub(crate) fail_closed: bool,
    pub(crate) status: ConflictStatus,
    pub(crate) message: String,
    pub(crate) conflicting_pids: Vec<u32>,
    pub(crate) running_services: Vec<String>,
    pub(crate) installed_stopped_services: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct WindowsInspectionEnvelope {
    ok: Option<bool>,
    #[serde(default)]
    processes: VecOrSingle<ProcessSnapshot>,
    #[serde(default)]
    services: VecOrSingle<ServiceSnapshot>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum VecOrSingle<T> {
    Many(Vec<T>),
    One(T),
}

impl<T> Default for VecOrSingle<T> {
    fn default() -> Self {
        Self::Many(Vec::new())
    }
}

impl<T> VecOrSingle<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::Many(v) => v,
            Self::One(item) => vec![item],
        }
    }
}

fn normalize_win_path(raw: &str) -> String {
    let mut s = raw.trim();
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        s = s[1..s.len() - 1].trim();
    }
    let stripped = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        s.to_owned()
    };
    stripped
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn is_path_inside_dir(target: &str, dir: &str) -> bool {
    let norm_target = normalize_win_path(target);
    let norm_dir = normalize_win_path(dir);
    if norm_target.is_empty() || norm_dir.is_empty() {
        return false;
    }
    if norm_target == norm_dir {
        return true;
    }
    norm_target
        .strip_prefix(&norm_dir)
        .is_some_and(|rest| rest.starts_with('\\'))
}

fn has_original_path_hint(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("clash verge")
        || lower.contains("io.github.clash-verge-rev")
        || lower.contains("clash-verge-rev")
        || lower.contains("clash_verge_service")
        || lower.contains("clash-verge-service")
}

fn collect_owned_descendants(
    processes: &[ProcessSnapshot],
    self_pid: u32,
    managed_pids: &[u32],
) -> HashSet<u32> {
    let mut owned = HashSet::new();
    if self_pid > 0 {
        owned.insert(self_pid);
    }
    for &pid in managed_pids {
        if pid > 0 {
            owned.insert(pid);
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for proc in processes {
            if proc.pid > 0 && proc.ppid > 0 && owned.contains(&proc.ppid) && owned.insert(proc.pid) {
                changed = true;
            }
        }
    }
    owned
}

fn is_conflicting_process(proc: &ProcessSnapshot) -> bool {
    let name = proc.name.trim().to_ascii_lowercase();
    if name.is_empty() {
        return false;
    }
    if ORIGINAL_GUI_NAMES.contains(&name.as_str()) || ORIGINAL_SERVICE_PROC_NAMES.contains(&name.as_str()) {
        return true;
    }
    if CORE_PROC_NAMES.contains(&name.as_str()) {
        let is_verge_mihomo = name == "verge-mihomo.exe" || name == "verge-mihomo-alpha.exe";
        return is_verge_mihomo
            || has_original_path_hint(&proc.exe_path)
            || has_original_path_hint(&proc.command_line);
    }
    false
}

fn collect_conflicting_pids(
    processes: &[ProcessSnapshot],
    owned_pids: &HashSet<u32>,
    own_app_dirs: &[String],
) -> Vec<u32> {
    let mut conflicting_pids = Vec::new();
    for proc in processes {
        if proc.pid == 0 || owned_pids.contains(&proc.pid) {
            continue;
        }
        let owned_path = !proc.exe_path.trim().is_empty()
            && own_app_dirs.iter().any(|dir| is_path_inside_dir(&proc.exe_path, dir));
        if owned_path {
            continue;
        }
        if is_conflicting_process(proc) {
            conflicting_pids.push(proc.pid);
        }
    }
    conflicting_pids
}

fn classify_services(
    services: &[ServiceSnapshot],
    own_app_dirs: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut running = Vec::new();
    let mut stopped = Vec::new();
    for svc in services {
        let svc_lower = svc.name.trim().to_ascii_lowercase();
        let relevant = ORIGINAL_SERVICE_NAMES.contains(&svc_lower.as_str())
            || has_original_path_hint(&svc.display_name)
            || has_original_path_hint(&svc.binary_path);
        let owned_path = !svc.binary_path.trim().is_empty()
            && own_app_dirs.iter().any(|dir| is_path_inside_dir(&svc.binary_path, dir));
        if !relevant || owned_path {
            continue;
        }
        let state_lower = svc.state.trim().to_ascii_lowercase();
        let active = matches!(
            state_lower.as_str(),
            "running" | "start pending" | "start_pending" | "continue pending"
        );
        if active {
            running.push(svc.name.clone());
        } else {
            stopped.push(svc.name.clone());
        }
    }
    (running, stopped)
}

/// Pure classifier for external original Clash Verge processes and Windows services (R27-01c/d).
///
/// - Excludes `self_pid`, `managed_pids`, and all descendant PIDs.
/// - Only excludes by `own_app_dirs` when the process executable path itself resides inside
///   `own_app_dirs` (never whitelists shared external Mihomo directories or loose cmdline substrings).
/// - Distinguishes installed-stopped services (non-blocking) from running services (blocking).
/// - Fail-closed on inspection or permission errors.
pub(crate) fn classify_original_clash_verge_conflict(
    processes: &[ProcessSnapshot],
    services: &[ServiceSnapshot],
    inspection_error: Option<&str>,
    self_pid: u32,
    managed_pids: &[u32],
    own_app_dirs: &[String],
) -> MutexAssessment {
    if let Some(detail) = inspection_error {
        let lower = detail.to_ascii_lowercase();
        let is_perm = lower.contains("access is denied")
            || lower.contains("permission")
            || lower.contains("unauthorized")
            || detail.contains("拒绝访问")
            || detail.contains("权限");
        return MutexAssessment {
            conflict: true,
            fail_closed: true,
            status: if is_perm {
                ConflictStatus::PermissionDenied
            } else {
                ConflictStatus::InspectionFailed
            },
            message: if is_perm {
                "权限不足，无法安全检测原版 Clash Verge 是否正在运行；已按互斥保护暂停接管系统代理/TUN。".to_owned()
            } else {
                format!("无法检测原版 Clash Verge 运行状态（{detail}）；已按互斥保护暂停接管系统代理/TUN。")
            },
            conflicting_pids: Vec::new(),
            running_services: Vec::new(),
            installed_stopped_services: Vec::new(),
        };
    }

    let owned_pids = collect_owned_descendants(processes, self_pid, managed_pids);
    let conflicting_pids = collect_conflicting_pids(processes, &owned_pids, own_app_dirs);
    let (running_services, installed_stopped_services) = classify_services(services, own_app_dirs);

    if !conflicting_pids.is_empty() || !running_services.is_empty() {
        return MutexAssessment {
            conflict: true,
            fail_closed: false,
            status: ConflictStatus::OriginalRunning,
            message: format!(
                "检测到原版 Clash Verge 正在运行（进程数 {}，运行中服务数 {}）。本客户端与原版运行态互斥，已停止接管且不会终止原版，请先退出原版后重试。",
                conflicting_pids.len(),
                running_services.len()
            ),
            conflicting_pids,
            running_services,
            installed_stopped_services,
        };
    }

    let status = if installed_stopped_services.is_empty() {
        ConflictStatus::Clear
    } else {
        ConflictStatus::ServiceInstalledStopped
    };
    MutexAssessment {
        conflict: false,
        fail_closed: false,
        status,
        message: String::new(),
        conflicting_pids,
        running_services,
        installed_stopped_services,
    }
}

/// Strictly parses read-only Windows CIM JSON output, requiring `ok == true` sentinel.
/// Empty or malformed output returns `Err` so callers fail closed instead of assuming clear.
pub(crate) fn parse_windows_inspection_output(
    raw: &str,
) -> Result<(Vec<ProcessSnapshot>, Vec<ServiceSnapshot>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("OS process/service inspection returned empty output");
    }
    let parsed: WindowsInspectionEnvelope = serde_json::from_str(trimmed)
        .map_err(|err| anyhow!("OS process/service inspection returned invalid JSON: {err}"))?;
    if parsed.ok != Some(true) {
        bail!("OS process/service inspection missing ok=true sentinel");
    }
    Ok((parsed.processes.into_vec(), parsed.services.into_vec()))
}

#[cfg(target_os = "windows")]
fn inspect_windows_processes_and_services() -> Result<(Vec<ProcessSnapshot>, Vec<ServiceSnapshot>)> {
    use std::os::windows::process::CommandExt as _;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const PS_SCRIPT: &str = r#"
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
"#;

    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            PS_SCRIPT,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|err| anyhow!("failed to invoke PowerShell CIM inspection: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("PowerShell CIM inspection failed: {}", stderr.trim());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_windows_inspection_output(&stdout)
}

#[cfg(not(target_os = "windows"))]
fn inspect_windows_processes_and_services() -> Result<(Vec<ProcessSnapshot>, Vec<ServiceSnapshot>)> {
    Ok((Vec::new(), Vec::new()))
}

fn collect_own_app_dirs() -> Vec<String> {
    let mut dirs = Vec::new();
    if let Ok(home) = crate::utils::dirs::app_home_dir() {
        dirs.push(home.to_string_lossy().into_owned());
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let parent_str = parent.to_string_lossy();
        // Never treat a directory whose path points to original Clash Verge as own_app_dirs.
        if !has_original_path_hint(&parent_str) && Path::new(parent_str.as_ref()).is_dir() {
            dirs.push(parent_str.into_owned());
        }
    }
    dirs
}

/// Checks bidirectional runtime mutual exclusion BEFORE enabling System Proxy or TUN (R27-01d).
/// Never connects to original Clash Verge's service IPC pipe and never terminates original Clash Verge.
pub(crate) fn check_before_takeover(action_label: &str) -> Result<MutexAssessment> {
    let self_pid = std::process::id();
    let managed_pids: Vec<u32> = crate::core::CoreManager::global()
        .sidecar_pid()
        .into_iter()
        .collect();
    let own_dirs = collect_own_app_dirs();

    let assessment = match inspect_windows_processes_and_services() {
        Ok((procs, svcs)) => classify_original_clash_verge_conflict(
            &procs,
            &svcs,
            None,
            self_pid,
            &managed_pids,
            &own_dirs,
        ),
        Err(err) => {
            let msg = err.to_string();
            classify_original_clash_verge_conflict(&[], &[], Some(&msg), self_pid, &managed_pids, &own_dirs)
        }
    };

    if assessment.conflict {
        bail!("[{action_label}] {}", assessment.message);
    }
    Ok(assessment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_self_managed_descendants_own_dir_and_stopped_service() {
        let own_dir = r"D:\apps\ProxyManager-portable".to_owned();
        let procs = vec![
            ProcessSnapshot {
                pid: 1000,
                ppid: 100,
                name: "ProxyManager.exe".to_owned(),
                exe_path: format!(r"{own_dir}\ProxyManager.exe"),
                command_line: String::new(),
            },
            ProcessSnapshot {
                pid: 1001,
                ppid: 1000,
                name: "verge-mihomo.exe".to_owned(),
                exe_path: format!(r"{own_dir}\verge-mihomo.exe"),
                command_line: String::new(),
            },
            ProcessSnapshot {
                pid: 1002,
                ppid: 1001,
                name: "verge-mihomo.exe".to_owned(),
                exe_path: r"C:\Temp\probe\verge-mihomo.exe".to_owned(),
                command_line: String::new(),
            },
            ProcessSnapshot {
                pid: 1003,
                ppid: 100,
                name: "clash-verge.exe".to_owned(),
                exe_path: format!(r"{own_dir}\clash-verge.exe"),
                command_line: String::new(),
            },
        ];
        let svcs = vec![ServiceSnapshot {
            name: "clash_verge_service".to_owned(),
            display_name: "Clash Verge Service".to_owned(),
            state: "Stopped".to_owned(),
            start_mode: "Manual".to_owned(),
            binary_path: r"D:\snow\Clash Verge\clash-verge-service.exe".to_owned(),
        }];

        let res = classify_original_clash_verge_conflict(&procs, &svcs, None, 1000, &[1001], &[own_dir]);
        assert!(!res.conflict);
        assert_eq!(res.status, ConflictStatus::ServiceInstalledStopped);
        assert_eq!(res.installed_stopped_services, vec!["clash_verge_service"]);
    }

    #[test]
    fn shared_binary_dir_does_not_mask_external_original_clash_verge() {
        let own_dir = r"D:\apps\ProxyManager-portable".to_owned();
        let shared_dir = r"D:\snow\Clash Verge";
        let procs = vec![
            // Our own sidecar child happens to run binary from shared_dir -> excluded by PID
            ProcessSnapshot {
                pid: 2001,
                ppid: 2000,
                name: "verge-mihomo.exe".to_owned(),
                exe_path: format!(r"{shared_dir}\verge-mihomo.exe"),
                command_line: String::new(),
            },
            // External original Clash Verge GUI in the same shared_dir -> MUST conflict!
            ProcessSnapshot {
                pid: 9901,
                ppid: 1,
                name: "clash-verge.exe".to_owned(),
                exe_path: format!(r"{shared_dir}\clash-verge.exe"),
                command_line: String::new(),
            },
        ];
        let res = classify_original_clash_verge_conflict(&procs, &[], None, 2000, &[2001], &[own_dir]);
        assert!(res.conflict);
        assert_eq!(res.status, ConflictStatus::OriginalRunning);
        assert_eq!(res.conflicting_pids, vec![9901]);
    }

    #[test]
    fn running_service_and_permission_or_empty_output_fail_closed() {
        let running = classify_original_clash_verge_conflict(
            &[],
            &[ServiceSnapshot {
                name: "clash_verge_service".to_owned(),
                display_name: "Clash Verge Service".to_owned(),
                state: "Running".to_owned(),
                start_mode: "Auto".to_owned(),
                binary_path: r"D:\snow\Clash Verge\clash-verge-service.exe".to_owned(),
            }],
            None,
            2000,
            &[],
            &[],
        );
        assert!(running.conflict);
        assert_eq!(running.status, ConflictStatus::OriginalRunning);

        let denied = classify_original_clash_verge_conflict(&[], &[], Some("Access is denied"), 2000, &[], &[]);
        assert!(denied.conflict);
        assert!(denied.fail_closed);
        assert_eq!(denied.status, ConflictStatus::PermissionDenied);

        assert!(parse_windows_inspection_output("").is_err());
        assert!(parse_windows_inspection_output(r#"{"processes":[]}"#).is_err());
        let ok = parse_windows_inspection_output(r#"{"ok":true,"processes":[],"services":[]}"#);
        assert!(ok.is_ok());
    }
}
