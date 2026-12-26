use crate::{config::Config, utils::dirs};
use anyhow::{Context as _, Result, ensure};
use clash_verge_logging::{Type, logging};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket},
    path::Path,
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    process::{Child, Command},
    sync::{Mutex, Notify},
    time,
};

static PROBE: Mutex<()> = Mutex::const_new(());
static GENERATION: AtomicU64 = AtomicU64::new(0);
static CANCEL: Notify = Notify::const_new();
const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const STDERR_LIMIT: usize = 512;
const STDERR_CAPTURE_LIMIT: usize = 4096;
const TOTAL_PROBE_TIMEOUT: Duration = Duration::from_secs(24);
const PORT_WAIT_TIMEOUT: Duration = Duration::from_secs(4);
const CHILD_REAP_TIMEOUT: Duration = Duration::from_secs(2);
const STDERR_JOIN_TIMEOUT: Duration = Duration::from_millis(200);
const IP_ENDPOINTS: &[&str] = &[
    "http://ip-api.com/json/?fields=status,query",
    "https://my.ippure.com/v1/info",
];

const SECRET_FIELD_KEYS: &[&str] = &[
    "password",
    "uuid",
    "token",
    "auth",
    "auth-str",
    "username",
    "private-key",
    "key",
    "cert",
    "ca",
    "tls-crypt",
    "tls-auth",
    "psk",
    "short-id",
    "public-key",
    "obfs-password",
    "encryption",
];

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token", "password", "pass", "pwd", "key", "secret", "auth", "apikey", "api_key",
];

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

fn collect_secrets_from_value(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if SECRET_FIELD_KEYS.iter().any(|&key| key == lower) {
                    if let Some(s) = v.as_str() {
                        let trimmed = s.trim();
                        if trimmed.len() >= 3 && !out.iter().any(|existing| existing == trimmed) {
                            out.push(trimmed.to_string());
                        }
                    }
                } else {
                    collect_secrets_from_value(v, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_secrets_from_value(item, out);
            }
        }
        _ => {}
    }
}

fn collect_node_secrets(nodes: &[Value], password: &str) -> Vec<String> {
    let mut secrets = Vec::new();
    if !password.is_empty() {
        secrets.push(password.to_string());
    }
    for node in nodes {
        collect_secrets_from_value(node, &mut secrets);
    }
    // Redact longest secrets first so substrings never leave fragments behind.
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    secrets
}

fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        out.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];
        let end_authority = rest
            .find(['/', '?', '#', ' ', '\t', '\r', '\n', '"', '\''])
            .unwrap_or(rest.len());
        let authority = &rest[..end_authority];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[redacted]@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &rest[end_authority..];
    }
    out.push_str(rest);
    out
}

fn redact_sensitive_query_params(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(eq_pos) = rest.find('=') {
        let prefix = &rest[..eq_pos];
        let key_start = prefix
            .rfind(['?', '&', ' ', '\t', ';', '"', '\'', '(', ','])
            .map_or(0, |idx| idx + 1);
        let key = &prefix[key_start..];
        let lower_key = key.to_ascii_lowercase();
        let is_sensitive = SENSITIVE_QUERY_KEYS.iter().any(|&k| k == lower_key);
        out.push_str(&rest[..=eq_pos]);
        rest = &rest[eq_pos + 1..];
        if is_sensitive {
            let val_end = rest
                .find(['&', '#', ' ', '\t', '\r', '\n', '"', '\'', ')', ','])
                .unwrap_or(rest.len());
            out.push_str("[redacted]");
            rest = &rest[val_end..];
        }
    }
    out.push_str(rest);
    out
}

pub(crate) fn sanitize_probe_diagnostic_with_truncation(
    raw: &str,
    secrets: &[String],
    truncated: bool,
) -> String {
    let mut text = raw.to_string();
    let mut max_secret_len: usize = 64;
    for secret in secrets {
        if !secret.is_empty() {
            max_secret_len = max_secret_len.max(secret.len());
            text = text.replace(secret.as_str(), "[redacted]");
        }
    }
    text = redact_url_userinfo(&text);
    text = redact_sensitive_query_params(&text);
    // When raw stderr hit the capture limit, drop the unsafe trailing window
    // (at least max_secret_len bytes, backed up to the last whitespace boundary)
    // so a secret sliced across the capture boundary never leaks a prefix fragment.
    if truncated {
        if text.len() <= max_secret_len {
            text.clear();
        } else {
            let mut safe_cut = text.len() - max_secret_len;
            while safe_cut > 0 && !text.is_char_boundary(safe_cut) {
                safe_cut -= 1;
            }
            while safe_cut > 0 {
                let Some(ch) = text[..safe_cut].chars().next_back() else {
                    break;
                };
                if ch.is_whitespace() {
                    break;
                }
                safe_cut -= ch.len_utf8();
            }
            text.truncate(safe_cut);
        }
    }
    let compact: String = text
        .chars()
        .map(|ch| if ch.is_control() && ch != '\n' { ' ' } else { ch })
        .collect();
    let trimmed = compact.trim();
    if trimmed.len() <= STDERR_LIMIT {
        trimmed.to_string()
    } else {
        let mut end = STDERR_LIMIT;
        while !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        trimmed[..end].to_string()
    }
}

async fn drain_stderr_bounded<R: AsyncRead + Unpin>(mut reader: R, limit: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::with_capacity(limit.min(1024));
    let mut truncated = false;
    let mut chunk = [0u8; 1024];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if kept.len() < limit {
                    let remaining = limit - kept.len();
                    let take = remaining.min(n);
                    if n > remaining {
                        truncated = true;
                    }
                    kept.extend_from_slice(&chunk[..take]);
                } else if n > 0 {
                    truncated = true;
                }
            }
        }
    }
    (kept, truncated)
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
    let proxy = reqwest::Proxy::all(format!("http://{LOOPBACK}:{port}"))
        .ok()?
        .basic_auth("probe", auth);
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(proxy)
        .user_agent("ProxyManager/2.6")
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .build()
        .ok()?;
    for &url in IP_ENDPOINTS {
        if let Some(ip) = fetch_ip(&client, url).await {
            return Some(ip);
        }
    }
    None
}

struct SelectedProbeConfig {
    nodes: Vec<Value>,
    hosts: Option<Value>,
    dns: Option<Value>,
}

fn extract_probe_dns(runtime_cfg: &serde_yaml_ng::Mapping) -> Option<Value> {
    let dns = runtime_cfg.get("dns")?;
    if dns.get("enable").and_then(serde_yaml_ng::Value::as_bool) != Some(true) {
        return None;
    }
    let json_dns = serde_json::to_value(dns).ok()?;
    let obj = json_dns.as_object()?;
    let direct_resolvers = |key: &str| -> Vec<String> {
        obj.get(key)
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.contains('#'))
                    .map(ToString::to_string)
                    .collect()
            })
    };
    let resolvers = {
        let proxy_ns = direct_resolvers("proxy-server-nameserver");
        if proxy_ns.is_empty() {
            direct_resolvers("nameserver")
        } else {
            proxy_ns
        }
    };
    if resolvers.is_empty() {
        return None;
    }
    let mut out = serde_json::Map::new();
    out.insert("enable".to_string(), json!(true));
    out.insert("respect-rules".to_string(), json!(false));
    out.insert("nameserver".to_string(), json!(resolvers));
    out.insert("proxy-server-nameserver".to_string(), json!(resolvers));
    for field in ["ipv6", "use-hosts", "use-system-hosts"] {
        if let Some(flag) = obj.get(field).and_then(Value::as_bool) {
            out.insert(field.to_string(), json!(flag));
        }
    }
    let bootstrap = direct_resolvers("default-nameserver");
    if !bootstrap.is_empty() {
        out.insert("default-nameserver".to_string(), json!(bootstrap));
    }
    Some(Value::Object(out))
}

fn extract_probe_hosts(runtime_cfg: &serde_yaml_ng::Mapping) -> Option<Value> {
    let hosts = runtime_cfg.get("hosts")?;
    match serde_json::to_value(hosts).ok()? {
        Value::Object(obj) if !obj.is_empty() => Some(Value::Object(obj)),
        _ => None,
    }
}

async fn selected_nodes(uid: &str, names: &[String]) -> Result<SelectedProbeConfig> {
    let profiles = Config::profiles().await.data_arc();
    ensure!(profiles.current.as_deref() == Some(uid), "Profile changed");
    let runtime = Config::runtime().await.data_arc();
    let runtime_cfg = runtime.config.as_ref().context("No runtime config")?;
    let proxies = runtime_cfg
        .get("proxies")
        .and_then(serde_yaml_ng::Value::as_sequence)
        .context("No runtime proxies")?;
    let mut nodes = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let original = proxies
            .iter()
            .find(|node| node.get("name").and_then(|v| v.as_str()) == Some(name.as_str()))
            .context("Missing runtime node")?;
        ensure!(
            original.get("dialer-proxy").is_none() && original.get("server").is_some(),
            "Not an independent node"
        );
        let mut node = serde_json::to_value(original).context("Invalid runtime proxy")?;
        node["name"] = json!(format!("hop-{index}"));
        if index > 0 {
            node["dialer-proxy"] = json!(format!("hop-{}", index - 1));
        }
        nodes.push(node);
    }
    Ok(SelectedProbeConfig {
        nodes,
        hosts: extract_probe_hosts(runtime_cfg),
        dns: extract_probe_dns(runtime_cfg),
    })
}

async fn wait_ports(
    child: &mut Child,
    ports: &[u16],
    port_timeout: Duration,
) -> std::result::Result<(), (&'static str, anyhow::Error)> {
    for &port in ports {
        let waited = time::timeout(port_timeout, async {
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        return Err(anyhow::anyhow!(
                            "Probe core stopped (code={:?})",
                            status.code()
                        ));
                    }
                    Ok(None) => {}
                    Err(err) => return Err(anyhow::anyhow!("Probe core status error: {err}")),
                }
                // Cap each loopback connect attempt at 200ms so Windows TCP SYN retry
                // (~2s on a not-yet-bound loopback port) never blinds child-exit detection
                // or stalls port readiness polling.
                if let Ok(Ok(_)) =
                    time::timeout(Duration::from_millis(200), TcpStream::connect((LOOPBACK, port)))
                        .await
                {
                    return Ok::<_, anyhow::Error>(());
                }
                time::sleep(Duration::from_millis(80)).await;
            }
        })
        .await;
        match waited {
            Ok(Ok(())) => {}
            Ok(Err(err)) => return Err(("wait_ports", err)),
            Err(_) => {
                return Err((
                    "wait_ports_timeout",
                    anyhow::anyhow!("Probe listener not ready"),
                ));
            }
        }
    }
    Ok(())
}

async fn probe_ports(
    child: &mut Child,
    bytes: &[u8],
    ports: &[u16],
    password: &str,
    port_timeout: Duration,
) -> std::result::Result<Vec<String>, (&'static str, anyhow::Error)> {
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| ("stdin", anyhow::anyhow!("Probe input unavailable")))?;
    if let Err(err) = stdin.write_all(bytes).await {
        drop(stdin);
        return Err(("stdin", anyhow::anyhow!("Probe stdin write failed: {err}")));
    }
    drop(stdin);
    wait_ports(child, ports, port_timeout).await?;
    let ips = futures::future::join_all(ports.iter().map(|&port| public_ip(port, password))).await;
    Ok(ips.into_iter().map(Option::unwrap_or_default).collect())
}

struct ProbeCommandSpec<'a> {
    bytes: &'a [u8],
    ports: &'a [u16],
    password: &'a str,
    secrets: &'a [String],
    generation: u64,
    total_timeout: Duration,
    port_timeout: Duration,
}

struct ProbeRunReport {
    outcome: Result<Vec<String>>,
    stage: &'static str,
    exit_code: Option<i32>,
    elapsed_ms: u128,
    redacted_stderr: String,
}

async fn run_probe_command(mut command: Command, spec: &ProbeCommandSpec<'_>) -> ProbeRunReport {
    let started = Instant::now();
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x08000000);

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            return ProbeRunReport {
                outcome: Err(anyhow::anyhow!("Probe spawn failed: {err}")),
                stage: "spawn",
                exit_code: None,
                elapsed_ms: started.elapsed().as_millis(),
                redacted_stderr: String::new(),
            };
        }
    };

    // Drain stderr concurrently from spawn time so chatty output never deadlocks the pipe.
    let mut stderr_task = child
        .stderr
        .take()
        .map(|pipe| tokio::spawn(drain_stderr_bounded(pipe, STDERR_CAPTURE_LIMIT)));

    // Never early-return via `?` inside select!; every branch flows through unified teardown.
    let (outcome, stage) = tokio::select! {
        biased;
        () = wait_cancelled(spec.generation) => (Err(anyhow::anyhow!("Probe superseded")), "cancelled"),
        result = time::timeout(
            spec.total_timeout,
            probe_ports(&mut child, spec.bytes, spec.ports, spec.password, spec.port_timeout),
        ) => match result {
            Ok(Ok(ips)) => (Ok(ips), "ok"),
            Ok(Err((err_stage, err))) => (Err(err), err_stage),
            Err(_) => (Err(anyhow::anyhow!("Probe timeout")), "timeout"),
        }
    };

    // Unified bounded termination + reap across ALL outcomes (ok, error, timeout, cancelled).
    // Use non-blocking `start_kill` so the entire kill+wait sequence is bounded by CHILD_REAP_TIMEOUT.
    let exit_code = match child.try_wait() {
        Ok(Some(status)) => status.code(),
        Ok(None) => {
            let _ = child.start_kill();
            time::timeout(CHILD_REAP_TIMEOUT, child.wait())
                .await
                .ok()
                .and_then(Result::ok)
                .and_then(|status| status.code())
        }
        Err(_) => None,
    };

    let (raw_stderr, stderr_truncated) = if let Some(mut handle) = stderr_task.take() {
        match time::timeout(STDERR_JOIN_TIMEOUT, &mut handle).await {
            Ok(Ok((buf, truncated))) => (String::from_utf8_lossy(&buf).into_owned(), truncated),
            _ => {
                handle.abort();
                (String::new(), false)
            }
        }
    } else {
        (String::new(), false)
    };

    let report = ProbeRunReport {
        outcome,
        stage,
        exit_code,
        elapsed_ms: started.elapsed().as_millis(),
        redacted_stderr: sanitize_probe_diagnostic_with_truncation(
            &raw_stderr,
            spec.secrets,
            stderr_truncated,
        ),
    };

    if report.outcome.is_err() && GENERATION.load(Ordering::SeqCst) == spec.generation {
        if report.redacted_stderr.is_empty() {
            logging!(
                warn,
                Type::Core,
                "Line probe failed: stage={}, exit_code={:?}, elapsed_ms={}",
                report.stage,
                report.exit_code,
                report.elapsed_ms
            );
        } else {
            logging!(
                warn,
                Type::Core,
                "Line probe failed: stage={}, exit_code={:?}, elapsed_ms={}, stderr={}",
                report.stage,
                report.exit_code,
                report.elapsed_ms,
                report.redacted_stderr
            );
        }
    }

    report
}

async fn run_probe(binary: &Path, directory: &Path, spec: &ProbeCommandSpec<'_>) -> Result<Vec<String>> {
    let mut command = Command::new(binary);
    command.arg("-d").arg(directory).args(["-f", "-"]);
    run_probe_command(command, spec).await.outcome
}

// Independent inbound listeners force A and A→B respectively, without changing live routes.
// Feed the config over stdin; proxy credentials must not appear in files, logs or arguments.
pub(crate) async fn measure(uid: &str, names: &[String]) -> Result<Vec<String>> {
    ensure!(
        (1..=2).contains(&names.len()) && names.first() != names.get(1),
        "Invalid path"
    );
    let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    CANCEL.notify_waiters();
    let _guard = PROBE.lock().await;
    ensure!(GENERATION.load(Ordering::SeqCst) == generation, "Probe superseded");
    let selected = selected_nodes(uid, names).await?;
    let nodes = selected.nodes;
    let core = Config::verge().await.latest_arc().get_valid_clash_core();
    let binary = dirs::clash_core_path(core.as_str())?;
    let reserved = (0..nodes.len())
        .map(|_| TcpListener::bind((LOOPBACK, 0)))
        .collect::<std::io::Result<Vec<_>>>()?;
    let ports = reserved
        .iter()
        .map(|socket| socket.local_addr().map(|addr| addr.port()))
        .collect::<std::io::Result<Vec<_>>>()?;
    let listeners: Vec<_> = ports
        .iter()
        .enumerate()
        .map(|(index, port)| {
            json!({
                "name": format!("input-{index}"), "type": "mixed", "listen": "127.0.0.1",
                "port": port, "proxy": format!("hop-{index}")
            })
        })
        .collect();
    let reserved_dns = if selected.hosts.is_some() {
        Some(UdpSocket::bind((LOOPBACK, 0))?)
    } else {
        None
    };
    let hosts_dns_port = reserved_dns
        .as_ref()
        .map(|sock| sock.local_addr().map(|addr| addr.port()))
        .transpose()?;
    let password = nanoid::nanoid!();
    let secrets = collect_node_secrets(&nodes, &password);
    let mut payload = serde_json::Map::new();
    payload.insert("mode".to_string(), json!("rule"));
    payload.insert("allow-lan".to_string(), json!(false));
    payload.insert("log-level".to_string(), json!("silent"));
    payload.insert("authentication".to_string(), json!([format!("probe:{password}")]));
    let final_dns = match (selected.dns, hosts_dns_port) {
        (Some(Value::Object(mut dns_map)), Some(dns_port)) => {
            dns_map.insert("listen".to_string(), json!(format!("127.0.0.1:{dns_port}")));
            dns_map.insert("use-hosts".to_string(), json!(true));
            dns_map.insert(
                "proxy-server-nameserver".to_string(),
                json!([format!("udp://127.0.0.1:{dns_port}")]),
            );
            Some(Value::Object(dns_map))
        }
        (None, Some(dns_port)) => Some(json!({
            "enable": true,
            "respect-rules": false,
            "listen": format!("127.0.0.1:{dns_port}"),
            "use-hosts": true,
            "nameserver": ["223.5.5.5", "119.29.29.29"],
            "proxy-server-nameserver": [format!("udp://127.0.0.1:{dns_port}")]
        })),
        (dns, _) => dns,
    };
    if let Some(dns) = final_dns {
        payload.insert("dns".to_string(), dns);
    }
    if let Some(hosts) = selected.hosts {
        payload.insert("hosts".to_string(), hosts);
    }
    payload.insert("listeners".to_string(), json!(listeners));
    payload.insert("proxies".to_string(), json!(nodes));
    payload.insert("rules".to_string(), json!(["MATCH,REJECT"]));
    let bytes = serde_json::to_vec(&Value::Object(payload))?;
    let directory = std::env::temp_dir().join(format!("verge-probe-{}", nanoid::nanoid!()));
    tokio::fs::create_dir(&directory).await?;
    drop(reserved);
    drop(reserved_dns);
    let spec = ProbeCommandSpec {
        bytes: &bytes,
        ports: &ports,
        password: &password,
        secrets: &secrets,
        generation,
        total_timeout: TOTAL_PROBE_TIMEOUT,
        port_timeout: PORT_WAIT_TIMEOUT,
    };
    let outcome = Box::pin(run_probe(&binary, &directory, &spec)).await;
    let _ = tokio::fs::remove_dir_all(&directory).await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell_command(script: &str) -> Command {
        #[cfg(windows)]
        {
            let mut cmd = Command::new("cmd");
            cmd.args(["/C", script]);
            cmd
        }
        #[cfg(not(windows))]
        {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", script]);
            cmd
        }
    }

    fn sleep_command() -> Command {
        #[cfg(windows)]
        {
            let mut cmd = Command::new("ping");
            cmd.args(["-n", "15", "127.0.0.1"]);
            cmd
        }
        #[cfg(not(windows))]
        {
            let mut cmd = Command::new("sleep");
            cmd.arg("15");
            cmd
        }
    }

    #[test]
    fn redacts_probe_password_node_secrets_and_url_credentials() {
        let nodes = vec![json!({
            "name": "hop-0",
            "type": "http",
            "server": "proxy.example.test",
            "port": 443,
            "username": "alice-user",
            "password": "SYNTHETIC_NODE_SECRET_999",
            "tls": true
        })];
        let secrets = collect_node_secrets(&nodes, "SYNTHETIC_PROBE_PW_123");
        let raw = "dial http://bob:URLPASS@proxy.example.test:443/sub?token=TOK_888&password=PWD_777&ok=1 auth=SYNTHETIC_PROBE_PW_123 node=SYNTHETIC_NODE_SECRET_999 user=alice-user";
        let sanitized = sanitize_probe_diagnostic_with_truncation(raw, &secrets, false);
        assert!(!sanitized.contains("SYNTHETIC_PROBE_PW_123"));
        assert!(!sanitized.contains("SYNTHETIC_NODE_SECRET_999"));
        assert!(!sanitized.contains("alice-user"));
        assert!(!sanitized.contains("URLPASS"));
        assert!(!sanitized.contains("TOK_888"));
        assert!(!sanitized.contains("PWD_777"));
        assert!(sanitized.contains("proxy.example.test:443"));
        assert!(sanitized.contains("[redacted]"));
    }

    #[test]
    fn drops_partial_secret_split_across_capture_truncation_boundary() {
        let secret = "SYNTHETIC_BOUNDARY_SECRET_TOKEN_XYZ987";
        let secrets = vec![secret.to_string()];
        // Simulate raw stream truncated mid-secret (first 20 chars of secret at the very end).
        let truncated_raw = format!(
            "probe failed on host.example.test {} {}",
            "a ".repeat(100),
            &secret[..20]
        );
        let sanitized = sanitize_probe_diagnostic_with_truncation(&truncated_raw, &secrets, true);
        assert!(!sanitized.contains(&secret[..10]));
        assert!(!sanitized.contains("SYNTHETIC_BOUNDARY"));
        assert!(sanitized.contains("host.example.test"));
    }

    #[tokio::test]
    async fn handles_immediate_exit_broken_stdin_stderr_flood_timeout_and_cancellation() -> Result<()> {
        let sock = TcpListener::bind((LOOPBACK, 0))?;
        let unused_port = sock.local_addr()?.port();
        drop(sock);

        let secrets = vec!["SYNTHETIC_SECRET_MARKER".to_string()];

        // 1. Immediate exit with secret in stderr -> bounded exit, secret redacted.
        let gen1 = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        #[cfg(windows)]
        let exit_script = "echo err SYNTHETIC_SECRET_MARKER 1>&2 & exit /b 7";
        #[cfg(not(windows))]
        let exit_script = "echo 'err SYNTHETIC_SECRET_MARKER' >&2; exit 7";
        let r1 = run_probe_command(
            shell_command(exit_script),
            &ProbeCommandSpec {
                bytes: b"{}",
                ports: &[unused_port],
                password: "SYNTHETIC_SECRET_MARKER",
                secrets: &secrets,
                generation: gen1,
                total_timeout: Duration::from_secs(5),
                port_timeout: Duration::from_secs(3),
            },
        )
        .await;
        assert!(r1.outcome.is_err());
        assert!(
            matches!(r1.stage, "wait_ports" | "stdin"),
            "unexpected r1 stage: {}",
            r1.stage
        );
        assert!(!r1.redacted_stderr.contains("SYNTHETIC_SECRET_MARKER"));
        assert!(r1.redacted_stderr.contains("[redacted]"));
        assert!(r1.elapsed_ms < 5000);

        // 2. Broken stdin (large payload written to child that exits immediately) -> bounded error.
        let gen_stdin = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        let big_payload = vec![b'x'; 256 * 1024];
        #[cfg(windows)]
        let fast_exit = "exit /b 3";
        #[cfg(not(windows))]
        let fast_exit = "exit 3";
        let r_stdin = run_probe_command(
            shell_command(fast_exit),
            &ProbeCommandSpec {
                bytes: &big_payload,
                ports: &[unused_port],
                password: "SYNTHETIC_SECRET_MARKER",
                secrets: &secrets,
                generation: gen_stdin,
                total_timeout: Duration::from_secs(5),
                port_timeout: Duration::from_secs(3),
            },
        )
        .await;
        assert!(r_stdin.outcome.is_err());
        assert!(
            matches!(r_stdin.stage, "stdin" | "wait_ports"),
            "unexpected r_stdin stage: {}",
            r_stdin.stage
        );
        assert!(r_stdin.elapsed_ms < 5000);

        // 3. Continuous stderr flood (>64 KiB) -> concurrent drain prevents pipe deadlock.
        let gen2 = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        #[cfg(windows)]
        let flood_script =
            "for /L %i in (1,1,1500) do @echo FLOOD_SYNTHETIC_SECRET_MARKER_0123456789ABCDEF 1>&2";
        #[cfg(not(windows))]
        let flood_script = "i=0; while [ $i -lt 1500 ]; do echo FLOOD_SYNTHETIC_SECRET_MARKER_0123456789ABCDEF >&2; i=$((i+1)); done";
        let r2 = run_probe_command(
            shell_command(flood_script),
            &ProbeCommandSpec {
                bytes: b"{}",
                ports: &[unused_port],
                password: "SYNTHETIC_SECRET_MARKER",
                secrets: &secrets,
                generation: gen2,
                total_timeout: Duration::from_secs(10),
                port_timeout: Duration::from_secs(6),
            },
        )
        .await;
        assert!(r2.outcome.is_err());
        assert!(r2.redacted_stderr.len() <= STDERR_LIMIT);
        assert!(!r2.redacted_stderr.contains("SYNTHETIC_SECRET_MARKER"));
        assert!(r2.redacted_stderr.contains("[redacted]"));

        // 4. Total timeout kills & reaps long-lived child instead of early-returning via `?`.
        let gen3 = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        let r3 = run_probe_command(
            sleep_command(),
            &ProbeCommandSpec {
                bytes: b"{}",
                ports: &[unused_port],
                password: "SYNTHETIC_SECRET_MARKER",
                secrets: &secrets,
                generation: gen3,
                total_timeout: Duration::from_millis(250),
                port_timeout: Duration::from_secs(5),
            },
        )
        .await;
        assert!(r3.outcome.is_err());
        assert_eq!(r3.stage, "timeout");
        assert!(r3.elapsed_ms < 4000);

        // 5. Generation cancellation supersedes immediately and kills child.
        let gen4 = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        let cancel_handle = tokio::spawn(async move {
            time::sleep(Duration::from_millis(120)).await;
            GENERATION.fetch_add(1, Ordering::SeqCst);
            CANCEL.notify_waiters();
        });
        let r4 = run_probe_command(
            sleep_command(),
            &ProbeCommandSpec {
                bytes: b"{}",
                ports: &[unused_port],
                password: "SYNTHETIC_SECRET_MARKER",
                secrets: &secrets,
                generation: gen4,
                total_timeout: Duration::from_secs(5),
                port_timeout: Duration::from_secs(5),
            },
        )
        .await;
        let _ = cancel_handle.await;
        assert!(r4.outcome.is_err());
        assert_eq!(r4.stage, "cancelled");
        assert!(r4.elapsed_ms < 4000);
        Ok(())
    }
}
