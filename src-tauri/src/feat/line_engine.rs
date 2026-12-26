use crate::{
    config::Config,
    core::{CoreManager, handle},
    utils::dirs,
};
use anyhow::{Context as _, Result, anyhow, bail};
use clash_verge_logging::{Type, logging};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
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
const STARTUP_TIMEOUT: Duration = Duration::from_secs(12);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(35);
const SHUTDOWN_WAIT: Duration = Duration::from_millis(1500);
const KILL_WAIT: Duration = Duration::from_millis(1000);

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

fn resolve_node_binary() -> PathBuf {
    if let Ok(custom) = std::env::var("VFC_NODE_BIN") {
        let p = PathBuf::from(custom);
        if p.is_file() {
            return p;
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

async fn write_stdin_json(stdin: &Arc<Mutex<ChildStdin>>, payload: &Value) {
    let Ok(mut line) = serde_json::to_string(payload) else {
        return;
    };
    line.push('\n');
    let mut guard = stdin.lock().await;
    let _ = guard.write_all(line.as_bytes()).await;
    let _ = guard.flush().await;
}

async fn handle_parent_message(msg: Value, stdin: Arc<Mutex<ChildStdin>>) {
    let kind = msg.get("type").and_then(Value::as_str).unwrap_or_default();
    let id = msg.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
    match kind {
        "reload-request" => {
            let reply = match CoreManager::global().update_config_forced().await {
                Ok(outcome) if outcome.is_valid() => {
                    handle::Handle::refresh_clash();
                    json!({ "type": "reload-response", "id": id, "ok": true })
                }
                Ok(outcome) => json!({
                    "type": "reload-response",
                    "id": id,
                    "ok": false,
                    "error": format!("运行时配置校验未通过: {outcome}")
                }),
                Err(err) => json!({
                    "type": "reload-response",
                    "id": id,
                    "ok": false,
                    "error": format!("{err:#}")
                }),
            };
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
    let host_script = find_host_script()?;
    let app_home = dirs::app_home_dir()?;
    let engine_dir = app_home.join("line-engine");
    let core = Config::verge().await.latest_arc().get_valid_clash_core();
    let mihomo_bin = dirs::clash_core_path(core.as_str())?;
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
            "未能启动内置家宽引擎（需要本机 Node.js 22+，尝试路径: {}）",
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

    match time::timeout(STARTUP_TIMEOUT, ready_rx).await {
        Ok(Ok(Ok((port, token)))) => Ok(EngineProcess {
            port,
            token,
            child,
            stdin,
        }),
        other => {
            let _ = child.start_kill();
            let _ = time::timeout(KILL_WAIT, child.wait()).await;
            match other {
                Ok(Ok(Err(err))) => Err(err),
                Ok(Err(_)) => Err(anyhow!("Line engine handshake channel closed")),
                Err(_) => Err(anyhow!("Line engine startup timed out")),
            }
        }
    }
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
        "archiveStamp" => Ok((reqwest::Method::GET, "/api/line-archive/stamp")),
        "archiveBundle" => Ok((reqwest::Method::GET, "/api/line-archive/bundle")),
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

pub(crate) async fn shutdown() {
    let proc = ENGINE.lock().await.take();
    let Some(mut proc) = proc else {
        return;
    };
    write_stdin_json(&proc.stdin, &json!({ "type": "shutdown" })).await;
    if time::timeout(SHUTDOWN_WAIT, proc.child.wait()).await.is_err() {
        let _ = proc.child.start_kill();
        let _ = time::timeout(KILL_WAIT, proc.child.wait()).await;
    }
}
