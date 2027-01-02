use crate::{
    config::Config,
    core::{CoreManager, handle},
    enhance::{PendingOverlayAction, install_pending_overlay},
    utils::dirs,
};
use anyhow::{Context as _, Result, anyhow, bail};
use clash_verge_logging::{Type, logging};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    process::{Child, ChildStdin, Command},
    sync::{Mutex, oneshot},
    time,
};

struct EngineProcess {
    port: u16,
    token: String,
    child: Child,
    stdin: Arc<Mutex<ChildStdin>>,
}

static ENGINE: Mutex<Option<EngineProcess>> = Mutex::const_new(None);
static RELOAD_LOCK: Mutex<()> = Mutex::const_new(());
const STARTUP_TIMEOUT: Duration = Duration::from_secs(12);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(35);
const HOST_DRAIN_MS: u64 = 6000;
const SHUTDOWN_WAIT: Duration = Duration::from_secs(7);
const KILL_WAIT: Duration = Duration::from_millis(1000);

fn is_safe_single_segment(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && !name.contains('\\') && !name.contains("..")
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn read_committed_overlay_revision(live_path: &Path) -> Result<Option<u64>> {
    if !live_path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(live_path)
        .with_context(|| format!("读取已提交覆盖层失败: {}", live_path.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .with_context(|| format!("解析已提交覆盖层失败: {}", live_path.display()))?;
    Ok(val.get("revision").and_then(Value::as_u64))
}

fn find_host_script() -> Result<PathBuf> {
    if let Ok(res_dir) = dirs::app_resources_dir() {
        let bundled = res_dir.join("line-engine").join("native-engine-host.cjs");
        if bundled.is_file() {
            return Ok(bundled);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let sibling = parent
            .join("resources")
            .join("line-engine")
            .join("native-engine-host.cjs");
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    let dev = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../standalone-client/runtime/native-engine-host.cjs");
    if dev.is_file() {
        return Ok(dev);
    }
    bail!("未找到内置家宽引擎宿主脚本（resources/line-engine/native-engine-host.cjs）")
}

const NODE_EXE_NAME: &str = if cfg!(windows) { "node.exe" } else { "node" };

fn resolve_node_binary_from(
    custom_env: Option<&str>,
    resource_dir: Option<&Path>,
    exe_dir: Option<&Path>,
) -> PathBuf {
    if let Some(custom) = custom_env {
        let p = PathBuf::from(custom);
        if p.is_file() {
            return p;
        }
    }
    if let Some(res_dir) = resource_dir {
        let bundled = res_dir.join("line-engine").join(NODE_EXE_NAME);
        if bundled.is_file() {
            return bundled;
        }
    }
    if let Some(parent) = exe_dir {
        let sibling = parent
            .join("resources")
            .join("line-engine")
            .join(NODE_EXE_NAME);
        if sibling.is_file() {
            return sibling;
        }
    }
    #[cfg(windows)]
    {
        for candidate in [
            r"C:\Program Files\nodejs\node.exe",
            r"C:\Program Files (x86)\nodejs\node.exe",
        ] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return p;
            }
        }
    }
    PathBuf::from("node")
}

fn resolve_node_binary() -> PathBuf {
    let custom = std::env::var("VFC_NODE_BIN").ok();
    let res_dir = dirs::app_resources_dir().ok();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    resolve_node_binary_from(custom.as_deref(), res_dir.as_deref(), exe_dir.as_deref())
}

async fn write_stdin_json(stdin: &Mutex<ChildStdin>, payload: &Value) {
    let Ok(mut line) = serde_json::to_string(payload) else {
        return;
    };
    line.push('\n');
    let mut guard = stdin.lock().await;
    let _ = guard.write_all(line.as_bytes()).await;
    let _ = guard.flush().await;
    drop(guard);
}

fn cleanup_candidate_file(path: Option<&Path>) {
    if let Some(p) = path
        && p.exists()
    {
        let _ = std::fs::remove_file(p);
    }
}

fn commit_live_overlay_file(
    live_path: &Path,
    candidate_path: Option<&Path>,
    remove_overlay: bool,
) -> Result<()> {
    if let Some(candidate) = candidate_path {
        if let Some(parent) = live_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::rename(candidate, live_path).with_context(|| {
            format!(
                "提交运行时覆盖层失败: {} -> {}",
                candidate.display(),
                live_path.display()
            )
        })?;
        return Ok(());
    }
    if remove_overlay {
        if live_path.exists() {
            std::fs::remove_file(live_path).with_context(|| {
                format!(
                    "删除旧运行时覆盖层失败: {}",
                    live_path.display()
                )
            })?;
        }
        return Ok(());
    }
    bail!("Missing staged candidate overlay path");
}

struct ReloadTarget {
    uid: String,
    op_id: String,
    revision: u64,
    expected_prev_revision: Option<u64>,
    base_fingerprint: Option<String>,
    live_path: PathBuf,
    candidate_path: Option<PathBuf>,
    remove_overlay: bool,
}

fn resolve_reload_target(msg: &Value) -> std::result::Result<ReloadTarget, (&'static str, String)> {
    let uid = msg.get("uid").and_then(Value::as_str).unwrap_or_default().trim();
    if !is_safe_single_segment(uid) {
        return Err(("INVALID_UID", "无效的订阅 UID".to_owned()));
    }
    let op_id = msg
        .get("opId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned();
    let revision = msg.get("revision").and_then(Value::as_u64).unwrap_or(0);
    let expected_prev_revision = msg.get("expectedPrevRevision").and_then(Value::as_u64);
    let base_fingerprint = msg
        .get("baseFingerprint")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let remove_overlay = msg
        .get("removeOverlay")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let app_home = dirs::app_home_dir().map_err(|_| ("", "无法定位应用数据目录".to_owned()))?;
    let overlay_dir = app_home.join("line-engine").join("runtime-overlay");
    let live_path = overlay_dir.join(format!("{uid}.json"));

    let candidate_name = msg
        .get("candidateFile")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let candidate_path = if let Some(name) = candidate_name {
        if !is_safe_single_segment(name) || !name.starts_with(&format!("{uid}.candidate.")) {
            return Err(("", "非法候选覆盖层文件名".to_owned()));
        }
        let path = overlay_dir.join(name);
        if !path.is_file() {
            return Err(("", "候选覆盖层文件不存在".to_owned()));
        }
        Some(path)
    } else if remove_overlay {
        None
    } else {
        return Err(("", "缺少候选覆盖层文件名".to_owned()));
    };

    Ok(ReloadTarget {
        uid: uid.to_owned(),
        op_id,
        revision,
        expected_prev_revision,
        base_fingerprint,
        live_path,
        candidate_path,
        remove_overlay,
    })
}

async fn verify_active_profile_and_fingerprint(
    uid: &str,
    expected_fp: Option<&str>,
) -> std::result::Result<(), (&'static str, String)> {
    let profiles = Config::profiles().await.data_arc();
    let active_uid = profiles.current.as_deref();
    if active_uid != Some(uid) {
        return Err((
            "PROFILE_CHANGED",
            format!(
                "当前激活订阅已切换（目标={uid}，当前={}），已跳过本次覆盖层重载",
                active_uid.unwrap_or("none")
            ),
        ));
    }
    if let Some(wanted_fp) = expected_fp {
        let item = profiles
            .get_item(uid)
            .map_err(|_| ("PROFILE_CHANGED", format!("未找到目标订阅 {uid}")))?;
        let file_name = item
            .file
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ("BASE_PROFILE_CHANGED", "目标订阅缺少配置文件路径".to_owned()))?;
        let profiles_dir = dirs::app_profiles_dir()
            .map_err(|_| ("BASE_PROFILE_CHANGED", "无法定位订阅目录".to_owned()))?;
        let raw_bytes = std::fs::read(profiles_dir.join(file_name))
            .map_err(|_| ("BASE_PROFILE_CHANGED", "无法读取基础订阅文件以校验指纹".to_owned()))?;
        let actual_fp = sha256_hex_bytes(&raw_bytes);
        if actual_fp != wanted_fp {
            return Err((
                "BASE_PROFILE_CHANGED",
                format!("基础订阅 {uid} 已在提交期间发生变更，已拒绝过期覆盖层提交"),
            ));
        }
    }
    Ok(())
}

fn verify_expected_revision(target: &ReloadTarget) -> std::result::Result<(), (&'static str, String)> {
    let Some(expected_prev) = target.expected_prev_revision else {
        return Ok(());
    };
    match read_committed_overlay_revision(&target.live_path) {
        Ok(Some(actual_rev)) if actual_rev != expected_prev => Err((
            "REVISION_CONFLICT",
            format!(
                "覆盖层版本冲突（预期前置版本={expected_prev}，实际已提交版本={actual_rev}）"
            ),
        )),
        Ok(None) if expected_prev > 0 && target.live_path.exists() => {
            Err(("REVISION_CONFLICT", "已提交覆盖层缺少版本号".to_owned()))
        }
        Err(err) => Err(("REVISION_CONFLICT", format!("{err:#}"))),
        _ => Ok(()),
    }
}

async fn handle_reload_request(msg: &Value, id: &str) -> Value {
    let _reload_guard = RELOAD_LOCK.lock().await;

    let target = match resolve_reload_target(msg) {
        Ok(target) => target,
        Err((code, error)) => {
            return if code.is_empty() {
                json!({ "type": "reload-response", "id": id, "ok": false, "error": error })
            } else {
                json!({ "type": "reload-response", "id": id, "ok": false, "code": code, "error": error })
            };
        }
    };

    // N3: Verify active UID + actual base YAML SHA-256 + expected previous revision BEFORE reload.
    if let Err((code, error)) =
        verify_active_profile_and_fingerprint(&target.uid, target.base_fingerprint.as_deref()).await
    {
        cleanup_candidate_file(target.candidate_path.as_deref());
        return json!({
            "type": "reload-response",
            "id": id,
            "ok": false,
            "code": code,
            "error": error
        });
    }

    if let Err((code, error)) = verify_expected_revision(&target) {
        cleanup_candidate_file(target.candidate_path.as_deref());
        return json!({
            "type": "reload-response",
            "id": id,
            "ok": false,
            "code": code,
            "error": error
        });
    }

    let action = match &target.candidate_path {
        Some(path) => PendingOverlayAction::Candidate(path.clone()),
        None => PendingOverlayAction::Remove,
    };
    let pending_guard = install_pending_overlay(target.uid.clone(), action);
    let update_res = CoreManager::global().update_config_forced().await;
    drop(pending_guard);

    match update_res {
        Ok(outcome) if outcome.is_valid() => {
            if let Err((code, error)) = verify_active_profile_and_fingerprint(
                &target.uid,
                target.base_fingerprint.as_deref(),
            )
            .await
            {
                cleanup_candidate_file(target.candidate_path.as_deref());
                let _ = CoreManager::global().update_config_forced().await;
                return json!({
                    "type": "reload-response",
                    "id": id,
                    "ok": false,
                    "code": code,
                    "error": error
                });
            }
            if let Err(commit_err) = commit_live_overlay_file(
                &target.live_path,
                target.candidate_path.as_deref(),
                target.remove_overlay,
            ) {
                cleanup_candidate_file(target.candidate_path.as_deref());
                let rollback_ok = matches!(
                    CoreManager::global().update_config_forced().await,
                    Ok(rb) if rb.is_valid()
                );
                return json!({
                    "type": "reload-response",
                    "id": id,
                    "ok": false,
                    "rollbackFailed": !rollback_ok,
                    "rollbackError": if rollback_ok { "" } else { "覆盖层提交失败后恢复内核失败" },
                    "error": format!("{commit_err:#}")
                });
            }
            handle::Handle::refresh_clash();
            json!({
                "type": "reload-response",
                "id": id,
                "ok": true,
                "committedOpId": target.op_id,
                "committedRevision": target.revision
            })
        }
        Ok(outcome) => {
            cleanup_candidate_file(target.candidate_path.as_deref());
            json!({
                "type": "reload-response",
                "id": id,
                "ok": false,
                "error": format!("运行时配置校验未通过: {outcome}")
            })
        }
        Err(err) => {
            cleanup_candidate_file(target.candidate_path.as_deref());
            json!({
                "type": "reload-response",
                "id": id,
                "ok": false,
                "error": format!("{err:#}")
            })
        }
    }
}

async fn handle_parent_message(msg: Value, stdin: Arc<Mutex<ChildStdin>>) {
    let kind = msg.get("type").and_then(Value::as_str).unwrap_or_default();
    let id = msg
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    match kind {
        "reload-request" => {
            let reply = handle_reload_request(&msg, &id).await;
            write_stdin_json(&stdin, &reply).await;
        }
        "live-proxies-request" => {
            let reply = match handle::Handle::mihomo().get_proxies().await {
                Ok(snapshot) => {
                    let mut active_names = Vec::new();
                    for proxy in snapshot.proxies.values() {
                        if let Some(now) = proxy.now.as_deref()
                            && !now.is_empty()
                        {
                            active_names.push(now.to_owned());
                        }
                        if let Some(fixed) = proxy.fixed.as_deref()
                            && !fixed.is_empty()
                        {
                            active_names.push(fixed.to_owned());
                        }
                    }
                    json!({
                        "type": "live-proxies-response",
                        "id": id,
                        "ok": true,
                        "activeNames": active_names
                    })
                }
                Err(err) => json!({
                    "type": "live-proxies-response",
                    "id": id,
                    "ok": false,
                    "error": format!("{err}")
                }),
            };
            write_stdin_json(&stdin, &reply).await;
        }
        "shutdown-ack" => {
            let settled = msg.get("settled").and_then(Value::as_bool).unwrap_or(false);
            let timed_out = msg.get("timedOut").and_then(Value::as_bool).unwrap_or(false);
            logging!(
                info,
                Type::Core,
                "[line-engine] shutdown-ack settled={settled} timed_out={timed_out}"
            );
        }
        "log" => {
            let level = msg.get("level").and_then(Value::as_str).unwrap_or("INFO");
            let text = msg.get("message").and_then(Value::as_str).unwrap_or_default();
            if level.eq_ignore_ascii_case("ERROR") || level.eq_ignore_ascii_case("WARN") {
                logging!(warn, Type::Core, "[line-engine] {text}");
            } else {
                logging!(info, Type::Core, "[line-engine] {text}");
            }
        }
        _ => {}
    }
}

async fn spawn_engine_process() -> Result<EngineProcess> {
    let host_script = dunce::simplified(&find_host_script()?).to_path_buf();
    let app_home = dunce::simplified(&dirs::app_home_dir()?).to_path_buf();
    let engine_dir = app_home.join("line-engine");
    let core = Config::verge().await.latest_arc().get_valid_clash_core();
    let mihomo_bin = dunce::simplified(&dirs::clash_core_path(core.as_str())?).to_path_buf();
    let node_bin = resolve_node_binary();

    let mut command = Command::new(&node_bin);
    command
        .arg(&host_script)
        .env("VFC_APP_HOME", &app_home)
        .env("VFC_ENGINE_DIR", &engine_dir)
        .env("VFC_MIHOMO_BIN", &mihomo_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x08000000);

    let mut child = command.spawn().with_context(|| {
        format!(
            "未能启动内置家宽引擎（需要本机 Node.js 22.18+，尝试路径: {}）",
            node_bin.display()
        )
    })?;

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("Line engine stdin unavailable"))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("Line engine stdout unavailable"))?;
    let child_stderr = child.stderr.take();

    if let Some(stderr) = child_stderr {
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let clipped: String = line.chars().take(512).collect();
                logging!(warn, Type::Core, "[line-engine stderr] {clipped}");
            }
        });
    }

    let stdin = Arc::new(Mutex::new(child_stdin));
    let stdin_for_reader = Arc::clone(&stdin);
    let (ready_tx, ready_rx) = oneshot::channel::<Result<(u16, String)>>();

    tokio::spawn(async move {
        let mut ready_tx = Some(ready_tx);
        let mut lines = BufReader::new(child_stdout).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let Ok(msg) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if msg.get("type").and_then(Value::as_str) == Some("ready") {
                if let Some(tx) = ready_tx.take() {
                    let port = msg
                        .get("port")
                        .and_then(Value::as_u64)
                        .and_then(|p| u16::try_from(p).ok())
                        .unwrap_or(0);
                    let token = msg
                        .get("token")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    if port > 0 && !token.is_empty() {
                        let _ = tx.send(Ok((port, token)));
                    } else {
                        let _ = tx.send(Err(anyhow!("Invalid ready handshake from line engine")));
                    }
                }
                continue;
            }
            let stdin_clone = Arc::clone(&stdin_for_reader);
            tokio::spawn(handle_parent_message(msg, stdin_clone));
        }
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err(anyhow!("Line engine exited before ready")));
        }
    });

    let err = match time::timeout(STARTUP_TIMEOUT, ready_rx).await {
        Ok(Ok(Ok((port, token)))) => {
            return Ok(EngineProcess {
                port,
                token,
                child,
                stdin,
            });
        }
        Ok(Ok(Err(err))) => err,
        Ok(Err(_)) => anyhow!("Line engine handshake channel closed"),
        Err(_) => anyhow!("Line engine startup timed out"),
    };
    let _ = child.start_kill();
    let _ = time::timeout(KILL_WAIT, child.wait()).await;
    Err(err)
}

async fn ensure_started() -> Result<(u16, String)> {
    let mut guard = ENGINE.lock().await;
    if let Some(proc) = guard.as_mut() {
        match proc.child.try_wait() {
            Ok(None) => return Ok((proc.port, proc.token.clone())),
            _ => {
                *guard = None;
            }
        }
    }
    let spawned = spawn_engine_process().await?;
    let endpoint = (spawned.port, spawned.token.clone());
    *guard = Some(spawned);
    drop(guard);
    Ok(endpoint)
}

fn route_for_action(action: &str) -> Result<(reqwest::Method, &'static str)> {
    match action {
        "status" => Ok((reqwest::Method::GET, "/api/line-engine/status")),
        "startPatrol" => Ok((reqwest::Method::POST, "/api/line-engine/patrol/start")),
        "stopPatrol" => Ok((reqwest::Method::POST, "/api/line-engine/patrol/stop")),
        "startScreen" => Ok((reqwest::Method::POST, "/api/line-engine/screen/start")),
        "stopScreen" => Ok((reqwest::Method::POST, "/api/line-engine/screen/stop")),
        "updateConditions" => Ok((reqwest::Method::POST, "/api/line-engine/conditions")),
        "toggleFavorite" => Ok((reqwest::Method::POST, "/api/line-engine/favorite")),
        "togglePrimary" => Ok((reqwest::Method::POST, "/api/line-engine/primary")),
        "archiveStamp" => Ok((reqwest::Method::GET, "/api/line-archive/stamp")),
        "archiveBundle" => Ok((reqwest::Method::GET, "/api/line-archive/bundle")),
        "protectionStatus" => Ok((reqwest::Method::GET, "/api/line-engine/protection/status")),
        "checkRuntimeConflict" => Ok((reqwest::Method::POST, "/api/line-engine/protection/check-conflict")),
        _ => bail!("Unsupported line engine action: {action}"),
    }
}

pub(crate) async fn call(action: &str, payload: Option<Value>) -> Result<Value> {
    let (method, path) = route_for_action(action)?;
    let (port, token) = ensure_started().await?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(REQUEST_TIMEOUT)
        .build()
        .context("Failed to build loopback HTTP client")?;
    let url = format!("http://127.0.0.1:{port}{path}");
    let mut req = client
        .request(method.clone(), &url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
    if method == reqwest::Method::POST {
        req = req.json(&payload.unwrap_or_else(|| json!({})));
    }
    let resp = req.send().await.context("Line engine request failed")?;
    let status = resp.status();
    let body: Value = resp
        .json()
        .await
        .context("Line engine returned invalid JSON")?;
    if !status.is_success() {
        let detail = body
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Line engine request failed");
        bail!("{detail}");
    }
    Ok(body)
}

pub(crate) async fn notify_profile_updated(uid: &str) {
    if !is_safe_single_segment(uid) {
        return;
    }
    let stdin = {
        let guard = ENGINE.lock().await;
        guard.as_ref().map(|proc| Arc::clone(&proc.stdin))
    };
    if let Some(stdin) = stdin {
        write_stdin_json(
            &stdin,
            &json!({ "type": "profile-updated", "uid": uid }),
        )
        .await;
    }
}

pub(crate) async fn shutdown() {
    let proc = ENGINE.lock().await.take();
    let Some(mut proc) = proc else {
        return;
    };
    write_stdin_json(
        &proc.stdin,
        &json!({ "type": "shutdown", "timeoutMs": HOST_DRAIN_MS }),
    )
    .await;
    if time::timeout(SHUTDOWN_WAIT, proc.child.wait()).await.is_err() {
        let _ = proc.child.start_kill();
        let _ = time::timeout(KILL_WAIT, proc.child.wait()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_single_segment_sha256_revision_and_tombstone_commit() -> Result<()> {
        assert!(is_safe_single_segment("RDzGHY6OpfmS"));
        assert!(!is_safe_single_segment(""));
        assert!(!is_safe_single_segment("../escape"));
        assert!(!is_safe_single_segment("a/b"));
        assert!(!is_safe_single_segment(r"a\b"));
        assert_eq!(
            sha256_hex_bytes(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );

        let tmp = std::env::temp_dir().join(format!("vfc-overlay-test-{}", nanoid::nanoid!()));
        std::fs::create_dir_all(&tmp)?;
        let live = tmp.join("u1.json");
        let cand1 = tmp.join("u1.candidate.1.json");
        let cand_tombstone = tmp.join("u1.candidate.2.json");

        assert_eq!(read_committed_overlay_revision(&live)?, None);

        std::fs::write(&cand1, r#"{"version":1,"revision":1,"opId":"op-1","proxies":[{"name":"Exit1"}]}"#)?;
        commit_live_overlay_file(&live, Some(&cand1), false)?;
        assert!(!cand1.exists());
        assert_eq!(read_committed_overlay_revision(&live)?, Some(1));

        // Tombstone commit keeps verifiable revision & opId on disk after removing last exit.
        std::fs::write(
            &cand_tombstone,
            r#"{"version":1,"revision":2,"opId":"op-2","removed":true,"proxies":[]}"#,
        )?;
        commit_live_overlay_file(&live, Some(&cand_tombstone), true)?;
        assert!(!cand_tombstone.exists());
        assert_eq!(read_committed_overlay_revision(&live)?, Some(2));
        assert!(std::fs::read_to_string(&live)?.contains("\"removed\":true"));

        assert_eq!(
            route_for_action("togglePrimary")?.1,
            "/api/line-engine/primary"
        );
        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn prefers_custom_then_bundled_node_binary_for_portable_deployments() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("vfc-node-bin-test-{}", nanoid::nanoid!()));
        let res_engine = tmp.join("res").join("line-engine");
        let exe_engine = tmp.join("portable").join("resources").join("line-engine");
        std::fs::create_dir_all(&res_engine)?;
        std::fs::create_dir_all(&exe_engine)?;

        let res_node = res_engine.join(NODE_EXE_NAME);
        let exe_node = exe_engine.join(NODE_EXE_NAME);
        let custom_node = tmp.join("custom-node.bin");
        std::fs::write(&exe_node, b"exe-node")?;

        // 1. Sibling `resources/line-engine/node(.exe)` works when resource_dir has none.
        assert_eq!(
            resolve_node_binary_from(None, Some(&tmp.join("res")), Some(&tmp.join("portable"))),
            exe_node
        );

        // 2. Resource-dir bundled node takes precedence over exe sibling.
        std::fs::write(&res_node, b"res-node")?;
        assert_eq!(
            resolve_node_binary_from(None, Some(&tmp.join("res")), Some(&tmp.join("portable"))),
            res_node
        );

        // 3. Explicit `VFC_NODE_BIN` overrides bundled copies.
        std::fs::write(&custom_node, b"custom-node")?;
        let custom_str = custom_node.to_string_lossy().into_owned();
        assert_eq!(
            resolve_node_binary_from(
                Some(&custom_str),
                Some(&tmp.join("res")),
                Some(&tmp.join("portable"))
            ),
            custom_node
        );

        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }
}
