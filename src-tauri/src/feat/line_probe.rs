use crate::{config::Config, utils::dirs};
use anyhow::{Context as _, Result, ensure};
use clash_verge_logging::{Type, logging};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, TcpListener},
    path::Path,
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    process::{Child, Command},
    sync::{Mutex, Notify},
    time,
};

static PROBE: Mutex<()> = Mutex::const_new(());
static GENERATION: AtomicU64 = AtomicU64::new(0);
static CANCEL: Notify = Notify::const_new();
const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const STDERR_LIMIT: u64 = 512;
const IP_ENDPOINTS: &[&str] = &["http://ip-api.com/json/?fields=status,query"];

async fn wait_cancelled(generation: u64) {
    loop {
        let notified = CANCEL.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if GENERATION.load(Ordering::SeqCst) != generation {
            return;
        }
        notified.await;
    }
}

async fn fetch_ip(client: &reqwest::Client, url: &str) -> Option<String> {
    let mut response = client.get(url).send().await.ok()?.error_for_status().ok()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > 65536 {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    let info: Value = serde_json::from_slice(&bytes).ok()?;
    if let Some(status) = info.get("status").and_then(Value::as_str)
        && status != "success"
    {
        return None;
    }
    let ip = info
        .get("query")
        .or_else(|| info.get("ip"))?
        .as_str()?
        .parse::<IpAddr>()
        .ok()?;
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    Some(ip.to_string())
}

async fn public_ip(port: u16, auth: &str) -> Option<String> {
    let proxy = reqwest::Proxy::all(format!("http://{LOOPBACK}:{port}")).ok()?.basic_auth("probe", auth);
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(9))
        .build()
        .ok()?;
    for &url in IP_ENDPOINTS {
        if let Some(ip) = fetch_ip(&client, url).await {
            return Some(ip);
        }
    }
    None
}

async fn selected_nodes(uid: &str, names: &[String]) -> Result<Vec<Value>> {
    let profiles = Config::profiles().await.data_arc();
    ensure!(profiles.current.as_deref() == Some(uid), "Profile changed");
    let runtime = Config::runtime().await.data_arc();
    let proxies = runtime.config.as_ref().and_then(|cfg| cfg.get("proxies"))
        .and_then(serde_yaml_ng::Value::as_sequence).context("No runtime proxies")?;
    let mut nodes = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let original = proxies.iter().find(|node| node.get("name").and_then(|v| v.as_str()) == Some(name.as_str()))
            .context("Missing runtime node")?;
        ensure!(original.get("dialer-proxy").is_none() && original.get("server").is_some(), "Not an independent node");
        let mut node = serde_json::to_value(original).context("Invalid runtime proxy")?;
        node["name"] = json!(format!("hop-{index}"));
        if index > 0 {
            node["dialer-proxy"] = json!(format!("hop-{}", index - 1));
        }
        nodes.push(node);
    }
    Ok(nodes)
}

async fn wait_ports(child: &mut Child, ports: &[u16]) -> Result<()> {
    for &port in ports {
        time::timeout(Duration::from_secs(4), async {
            loop {
                ensure!(child.try_wait()?.is_none(), "Probe core stopped");
                if TcpStream::connect((LOOPBACK, port)).await.is_ok() {
                    return Ok::<_, anyhow::Error>(());
                }
                time::sleep(Duration::from_millis(80)).await;
            }
        })
        .await??;
    }
    Ok(())
}

async fn probe_ports(child: &mut Child, bytes: &[u8], ports: &[u16], password: &str) -> Result<Vec<String>> {
    let mut stdin = child.stdin.take().context("Probe input unavailable")?;
    stdin.write_all(bytes).await?;
    drop(stdin);
    wait_ports(child, ports).await?;
    let ips = futures::future::join_all(ports.iter().map(|&port| public_ip(port, password))).await;
    Ok(ips.into_iter().map(Option::unwrap_or_default).collect())
}

async fn run_probe(
    binary: &Path,
    directory: &Path,
    bytes: &[u8],
    ports: &[u16],
    password: &str,
    generation: u64,
) -> Result<Vec<String>> {
    let mut command = Command::new(binary);
    command.arg("-d").arg(directory).args(["-f", "-"])
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x08000000);
    let mut child = command.spawn()?;
    let stderr = child.stderr.take();
    let outcome = tokio::select! {
        biased;
        () = wait_cancelled(generation) => Err(anyhow::anyhow!("Probe superseded")),
        result = time::timeout(Duration::from_secs(21), probe_ports(&mut child, bytes, ports, password)) => {
            result.context("Probe timeout")?
        }
    };
    let _ = child.kill().await;
    // Drain stderr only after child exit so a live process cannot block and failures retain diagnostics.
    if outcome.is_err()
        && GENERATION.load(Ordering::SeqCst) == generation
        && let Some(pipe) = stderr
    {
        let mut buf = Vec::new();
        if let Ok(Ok(_)) = time::timeout(
            Duration::from_millis(200),
            pipe.take(STDERR_LIMIT).read_to_end(&mut buf),
        )
        .await
        {
            let text = String::from_utf8_lossy(&buf).replace(password, "[redacted]");
            let snippet = text.trim();
            if !snippet.is_empty() {
                logging!(warn, Type::Core, "Line probe stderr: {snippet}");
            }
        }
    }
    outcome
}

// Independent inbound listeners force A and A→B respectively, without changing live routes.
// Feed the config over stdin; proxy credentials must not appear in files, logs or arguments.
pub(crate) async fn measure(uid: &str, names: &[String]) -> Result<Vec<String>> {
    ensure!((1..=2).contains(&names.len()) && names.first() != names.get(1), "Invalid path");
    let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    CANCEL.notify_waiters();
    let _guard = PROBE.lock().await;
    ensure!(GENERATION.load(Ordering::SeqCst) == generation, "Probe superseded");
    let nodes = selected_nodes(uid, names).await?;
    let core = Config::verge().await.latest_arc().get_valid_clash_core();
    let binary = dirs::clash_core_path(core.as_str())?;
    let reserved = (0..nodes.len()).map(|_| TcpListener::bind((LOOPBACK, 0))).collect::<std::io::Result<Vec<_>>>()?;
    let ports = reserved.iter().map(|socket| socket.local_addr().map(|addr| addr.port())).collect::<std::io::Result<Vec<_>>>()?;
    let listeners: Vec<_> = ports.iter().enumerate().map(|(index, port)| json!({
        "name": format!("input-{index}"), "type": "mixed", "listen": "127.0.0.1",
        "port": port, "proxy": format!("hop-{index}")
    })).collect();
    let password = nanoid::nanoid!();
    let bytes = serde_json::to_vec(&json!({
        "mode": "rule", "allow-lan": false, "log-level": "silent",
        "authentication": [format!("probe:{password}")],
        "listeners": listeners, "proxies": nodes, "rules": ["MATCH,REJECT"]
    }))?;
    let directory = std::env::temp_dir().join(format!("verge-probe-{}", nanoid::nanoid!()));
    tokio::fs::create_dir(&directory).await?;
    drop(reserved);
    let outcome = Box::pin(run_probe(&binary, &directory, &bytes, &ports, &password, generation)).await;
    let _ = tokio::fs::remove_dir_all(&directory).await;
    outcome
}
