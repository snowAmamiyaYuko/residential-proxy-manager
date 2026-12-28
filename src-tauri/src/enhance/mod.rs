mod chain;
pub(crate) mod proxy_chain;

use self::chain::load_chain_item;
use crate::config::dns::{DnsOverrideState, dns_override_source};
use crate::core::handle::Handle;
use crate::core::notify::NoticeStatus;
use crate::utils::dirs;
use crate::{
    config::{Config, IProfiles, IVerge, PrfItem, profiles::current_mapping},
    constants,
    utils::tmpl,
};
use anyhow::{Context as _, Result};
use clash_verge_config_render::{
    ChainItem, ChainType, RenderProfile, RenderSettings, RenderedConfig, ResultLog, SeqMap, render,
};
use parking_lot::Mutex;
use serde_yaml_ng::Mapping;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::fs;
use tristr::alias::String;

struct ConfigValues {
    render: RenderSettings,
    enable_dns_settings: bool,
    dns_override_confirmation: Option<String>,
}

fn default_profile() -> RenderProfile {
    RenderProfile {
        config: Default::default(),
        profile_name: Default::default(),
        merge_item: Arc::new(ChainItem {
            uid: "".into(),
            data: ChainType::Merge(Mapping::new()),
        }),
        script_item: Arc::new(ChainItem {
            uid: "".into(),
            data: ChainType::Script(tmpl::ITEM_SCRIPT.into()),
        }),
        rules_item: Arc::new(ChainItem {
            uid: "".into(),
            data: ChainType::Rules(SeqMap::default()),
        }),
        proxies_item: Arc::new(ChainItem {
            uid: "".into(),
            data: ChainType::Proxies(SeqMap::default()),
        }),
        groups_item: Arc::new(ChainItem {
            uid: "".into(),
            data: ChainType::Groups(SeqMap::default()),
        }),
        global_merge: Arc::new(ChainItem {
            uid: "Merge".into(),
            data: ChainType::Merge(Mapping::new()),
        }),
        global_script: Arc::new(ChainItem {
            uid: "Script".into(),
            data: ChainType::Script(tmpl::ITEM_SCRIPT.into()),
        }),
    }
}

async fn chain_item_or_default(
    item: Option<&PrfItem>,
    default_item: impl FnOnce() -> Arc<ChainItem>,
) -> Arc<ChainItem> {
    if let Some(item) = item {
        load_chain_item(item).await.unwrap_or_else(default_item)
    } else {
        default_item()
    }
}

async fn get_config_values(profile_uid: &str) -> ConfigValues {
    let clash = Config::clash().await;
    let clash_arc = clash.latest_arc();
    let clash_config = clash_arc.0.clone();
    drop(clash_arc);
    drop(clash);

    let verge = Config::verge().await;

    let verge_arc = verge.latest_arc();
    let IVerge {
        ref enable_tun_mode,
        ref enable_builtin_enhanced,
        ref verge_socks_enabled,
        ref verge_http_enabled,
        ref enable_external_controller,
        ..
    } = **verge_arc;
    let enable_external_controller = enable_external_controller.unwrap_or(false);
    let dns_settings = verge_arc.dns_settings_for(profile_uid);
    let dns_override_confirmation = dns_settings.confirmation;

    let (enable_tun, enable_builtin, socks_enabled, http_enabled, enable_dns_settings) = (
        enable_tun_mode.unwrap_or(false),
        enable_builtin_enhanced.unwrap_or(true),
        verge_socks_enabled.unwrap_or(false),
        verge_http_enabled.unwrap_or(false),
        dns_settings.enabled,
    );

    #[cfg(not(target_os = "windows"))]
    let redir_enabled = verge_arc.verge_redir_enabled.unwrap_or(false);

    #[cfg(target_os = "linux")]
    let tproxy_enabled = verge_arc.verge_tproxy_enabled.unwrap_or(false);

    drop(verge_arc);
    drop(verge);

    ConfigValues {
        render: RenderSettings {
            clash_config,
            enable_tun,
            enable_builtin,
            socks_enabled,
            http_enabled,
            enable_external_controller,
            #[cfg(not(target_os = "windows"))]
            redir_enabled,
            #[cfg(target_os = "linux")]
            tproxy_enabled,
        },
        enable_dns_settings,
        dns_override_confirmation,
    }
}

#[allow(clippy::cognitive_complexity)]
async fn collect_profile_items(profiles: &IProfiles) -> Result<RenderProfile> {
    let current_profile_uid = match profiles.current.clone() {
        Some(uid) => uid,
        None => return Ok(default_profile()),
    };

    let current = current_mapping(profiles)
        .await
        .with_context(|| format!("failed to read current profile \"{current_profile_uid}\""))?;

    let current_item = match profiles.get_item(&current_profile_uid) {
        Ok(item) => item,
        Err(err) => {
            return Err(err).with_context(|| format!("failed to get current profile \"{current_profile_uid}\""));
        }
    };

    let merge_uid = current_item.current_merge().cloned().unwrap_or_else(|| "Merge".into());
    let script_uid = current_item
        .current_script()
        .cloned()
        .unwrap_or_else(|| "Script".into());
    let rules_uid = current_item.current_rules().cloned().unwrap_or_else(|| "Rules".into());
    let proxies_uid = current_item
        .current_proxies()
        .cloned()
        .unwrap_or_else(|| "Proxies".into());
    let groups_uid = current_item
        .current_groups()
        .cloned()
        .unwrap_or_else(|| "Groups".into());

    let name = current_item.name.clone().unwrap_or_default();

    let RenderProfile {
        merge_item: default_merge,
        script_item: default_script,
        rules_item: default_rules,
        proxies_item: default_proxies,
        groups_item: default_groups,
        global_merge: default_global_merge,
        global_script: default_global_script,
        ..
    } = default_profile();

    let (merge_item, script_item, rules_item, proxies_item, groups_item, global_merge, global_script) = tokio::join!(
        chain_item_or_default(profiles.get_item(&merge_uid).ok(), || default_merge,),
        chain_item_or_default(profiles.get_item(&script_uid).ok(), || default_script,),
        chain_item_or_default(profiles.get_item(&rules_uid).ok(), || default_rules,),
        chain_item_or_default(profiles.get_item(&proxies_uid).ok(), || default_proxies,),
        chain_item_or_default(profiles.get_item(&groups_uid).ok(), || default_groups,),
        chain_item_or_default(profiles.get_item("Merge").ok(), || default_global_merge,),
        chain_item_or_default(profiles.get_item("Script").ok(), || default_global_script,),
    );

    Ok(RenderProfile {
        config: current,
        merge_item,
        script_item,
        rules_item,
        proxies_item,
        groups_item,
        global_merge,
        global_script,
        profile_name: name,
    })
}

struct DiscardedKeysNotice {
    pending: Option<String>,
    last: Vec<String>,
}

static DISCARDED_KEYS_NOTICE: Mutex<DiscardedKeysNotice> = Mutex::new(DiscardedKeysNotice {
    pending: None,
    last: Vec::new(),
});

pub(crate) fn take_discarded_keys_notice() -> Option<String> {
    DISCARDED_KEYS_NOTICE.lock().pending.take()
}

/// One notice per distinct set, so regenerations with unchanged extensions stay quiet.
fn notify_discarded_keys(keys: Vec<String>) {
    let mut notice = DISCARDED_KEYS_NOTICE.lock();
    if notice.last == keys {
        return;
    }
    let should_notify = !keys.is_empty();
    if should_notify {
        notice.pending = Some(keys.join(", ").into());
    }
    notice.last = keys;
    drop(notice);

    if should_notify {
        Handle::notice(NoticeStatus::EnhanceDiscardedKeys, "");
    }
}

async fn read_dns_settings(enabled: bool) -> Option<Mapping> {
    if !enabled {
        return None;
    }

    let dns_path = dirs::app_home_dir().ok()?.join(constants::files::DNS_CONFIG);
    if !dns_path.exists() {
        return None;
    }
    let yaml = fs::read_to_string(&dns_path).await.ok()?;
    serde_yaml_ng::from_str(&yaml).ok()
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct OverlayGroupAppend {
    name: std::string::String,
    #[serde(default)]
    add: Vec<std::string::String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeOverlayFile {
    #[serde(default)]
    removed: bool,
    target_group: Option<std::string::String>,
    #[serde(default)]
    proxies: Vec<serde_json::Value>,
    #[serde(default)]
    created_groups: Vec<serde_json::Value>,
    #[serde(default)]
    group_appends: Vec<OverlayGroupAppend>,
    catch_all_rule: Option<std::string::String>,
}

#[derive(Clone)]
pub(crate) enum PendingOverlayAction {
    Candidate(std::path::PathBuf),
    Remove,
}

#[derive(Clone)]
struct PendingOverlayOverride {
    uid: std::string::String,
    action: PendingOverlayAction,
}

static PENDING_OVERLAY: Mutex<Option<PendingOverlayOverride>> = Mutex::new(None);

pub(crate) struct PendingOverlayGuard;

impl Drop for PendingOverlayGuard {
    fn drop(&mut self) {
        *PENDING_OVERLAY.lock() = None;
    }
}

pub(crate) fn install_pending_overlay(
    uid: std::string::String,
    action: PendingOverlayAction,
) -> PendingOverlayGuard {
    *PENDING_OVERLAY.lock() = Some(PendingOverlayOverride { uid, action });
    PendingOverlayGuard
}

fn load_line_engine_overlay(profile_uid: &str) -> (Option<RuntimeOverlayFile>, bool) {
    if profile_uid.is_empty()
        || profile_uid.contains('/')
        || profile_uid.contains('\\')
        || profile_uid.contains("..")
    {
        return (None, false);
    }
    let pending = PENDING_OVERLAY.lock().clone();
    let (overlay_path, is_pending) = if let Some(over) = pending
        && over.uid == profile_uid
    {
        match over.action {
            PendingOverlayAction::Remove => return (None, true),
            PendingOverlayAction::Candidate(path) => (path, true),
        }
    } else {
        let Ok(app_home) = dirs::app_home_dir() else {
            return (None, false);
        };
        (
            app_home
                .join("line-engine")
                .join("runtime-overlay")
                .join(format!("{profile_uid}.json")),
            false,
        )
    };
    let Ok(raw) = std::fs::read_to_string(overlay_path) else {
        return (None, is_pending);
    };
    let Ok(overlay) = serde_json::from_str::<RuntimeOverlayFile>(&raw) else {
        return (None, is_pending);
    };
    if overlay.removed || overlay.proxies.is_empty() {
        return (None, is_pending);
    }
    (Some(overlay), is_pending)
}

fn find_group_index(groups: &[serde_yaml_ng::Value], name: &str) -> Option<usize> {
    groups
        .iter()
        .position(|g| g.get("name").and_then(serde_yaml_ng::Value::as_str) == Some(name))
}

fn append_members_to_group(
    groups: &mut [serde_yaml_ng::Value],
    group_name: &str,
    add_names: &[std::string::String],
) -> Result<()> {
    let idx = find_group_index(groups, group_name)
        .ok_or_else(|| anyhow::anyhow!("overlay target proxy-group \"{group_name}\" not found"))?;
    let group_map = groups
        .get_mut(idx)
        .and_then(serde_yaml_ng::Value::as_mapping_mut)
        .ok_or_else(|| anyhow::anyhow!("overlay target proxy-group \"{group_name}\" is invalid"))?;
    let members_val = group_map
        .entry(serde_yaml_ng::Value::String("proxies".to_owned()))
        .or_insert_with(|| serde_yaml_ng::Value::Sequence(Vec::new()));
    let members = members_val
        .as_sequence_mut()
        .ok_or_else(|| anyhow::anyhow!("proxy-group \"{group_name}\" proxies is not a list"))?;
    let mut member_set: HashSet<std::string::String> = members
        .iter()
        .filter_map(serde_yaml_ng::Value::as_str)
        .map(ToOwned::to_owned)
        .collect();
    for name in add_names {
        if !name.is_empty() && member_set.insert(name.clone()) {
            members.push(serde_yaml_ng::Value::String(name.clone()));
        }
    }
    Ok(())
}

fn apply_overlay_rules_delta(config: &mut Mapping, catch_all_rule: &str) -> Result<()> {
    let rules_seq = config
        .entry(serde_yaml_ng::Value::String("rules".to_owned()))
        .or_insert_with(|| serde_yaml_ng::Value::Sequence(Vec::new()));
    let rules = rules_seq
        .as_sequence_mut()
        .ok_or_else(|| anyhow::anyhow!("config rules is not a list"))?;
    let match_idx = rules.iter().position(|entry| {
        entry
            .as_str()
            .is_some_and(|rule| rule.trim_start().to_ascii_uppercase().starts_with("MATCH,"))
    });
    let next_rule = serde_yaml_ng::Value::String(catch_all_rule.to_owned());
    if let Some(idx) = match_idx {
        rules[idx] = next_rule;
    } else {
        rules.push(next_rule);
    }
    Ok(())
}

fn apply_overlay_proxies(
    config: &mut Mapping,
    proxies: Vec<serde_json::Value>,
) -> Result<Vec<std::string::String>> {
    let proxies_seq = config
        .entry(serde_yaml_ng::Value::String("proxies".to_owned()))
        .or_insert_with(|| serde_yaml_ng::Value::Sequence(Vec::new()));
    let proxies_list = proxies_seq
        .as_sequence_mut()
        .ok_or_else(|| anyhow::anyhow!("config proxies is not a list"))?;
    let mut existing_names: HashSet<std::string::String> = proxies_list
        .iter()
        .filter_map(|node| node.get("name").and_then(serde_yaml_ng::Value::as_str))
        .map(ToOwned::to_owned)
        .collect();
    let mut added_names = Vec::new();
    for proxy_json in proxies {
        let yaml_val = serde_yaml_ng::to_value(proxy_json).context("invalid overlay proxy")?;
        let Some(name) = yaml_val
            .get("name")
            .and_then(serde_yaml_ng::Value::as_str)
            .map(ToOwned::to_owned)
        else {
            continue;
        };
        if !name.is_empty() && existing_names.insert(name.clone()) {
            proxies_list.push(yaml_val);
            added_names.push(name);
        }
    }
    Ok(added_names)
}

fn apply_overlay_groups(
    config: &mut Mapping,
    target_group: Option<&str>,
    created_groups: Vec<serde_json::Value>,
    group_appends: &[OverlayGroupAppend],
    added_names: &[std::string::String],
) -> Result<()> {
    let groups_seq = config
        .entry(serde_yaml_ng::Value::String("proxy-groups".to_owned()))
        .or_insert_with(|| serde_yaml_ng::Value::Sequence(Vec::new()));
    let groups = groups_seq
        .as_sequence_mut()
        .ok_or_else(|| anyhow::anyhow!("config proxy-groups is not a list"))?;

    let mut created_names = HashSet::new();
    for grp_json in created_groups {
        let yaml_grp = serde_yaml_ng::to_value(grp_json).context("invalid overlay createdGroup")?;
        let Some(name) = yaml_grp
            .get("name")
            .and_then(serde_yaml_ng::Value::as_str)
            .map(ToOwned::to_owned)
        else {
            continue;
        };
        if name.is_empty() || find_group_index(groups, &name).is_some() {
            continue;
        }
        groups.push(yaml_grp);
        created_names.insert(name);
    }

    if group_appends.is_empty() {
        let target_name = target_group
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("overlay missing targetGroup"))?;
        if !created_names.contains(target_name) {
            append_members_to_group(groups, target_name, added_names)?;
        }
    } else {
        for append in group_appends {
            if !append.name.is_empty() && !append.add.is_empty() {
                append_members_to_group(groups, &append.name, &append.add)?;
            }
        }
    }

    if let Some(target_name) = target_group.filter(|s| !s.is_empty())
        && find_group_index(groups, target_name).is_none()
    {
        anyhow::bail!("overlay targetGroup \"{target_name}\" missing after apply");
    }
    Ok(())
}

fn apply_overlay_delta_strict(config: &mut Mapping, overlay: RuntimeOverlayFile) -> Result<()> {
    let added_names = apply_overlay_proxies(config, overlay.proxies)?;
    if added_names.is_empty() {
        return Ok(());
    }
    apply_overlay_groups(
        config,
        overlay.target_group.as_deref(),
        overlay.created_groups,
        &overlay.group_appends,
        &added_names,
    )?;
    if let Some(rule) = overlay.catch_all_rule.as_deref().filter(|s| !s.is_empty()) {
        apply_overlay_rules_delta(config, rule)?;
    }
    Ok(())
}

fn apply_line_engine_overlay(config: &mut Mapping, profile_uid: &str) -> Result<()> {
    let (Some(overlay), is_pending) = load_line_engine_overlay(profile_uid) else {
        return Ok(());
    };
    let mut staged = config.clone();
    match apply_overlay_delta_strict(&mut staged, overlay) {
        Ok(()) => {
            *config = staged;
            Ok(())
        }
        Err(err) if is_pending => Err(err),
        Err(err) => {
            clash_verge_logging::logging!(
                warn,
                clash_verge_logging::Type::Config,
                "Skipped incompatible persisted line-engine overlay for {profile_uid}: {err:#}"
            );
            Ok(())
        }
    }
}

/// Returns the enhanced profile, its original keys, script logs, and DNS override decision.
pub async fn render_runtime_config(
    profiles: &IProfiles,
) -> Result<(Mapping, HashSet<String>, HashMap<String, ResultLog>, DnsOverrideState)> {
    let profile_uid = profiles.current.as_deref().unwrap_or_default();
    let settings = get_config_values(profile_uid).await;
    let profile = collect_profile_items(profiles).await?;
    let dns_override = DnsOverrideState::new(
        profile_uid,
        dns_override_source(profile_uid, &profile.config)?,
        settings.enable_dns_settings,
        settings.dns_override_confirmation,
    );
    let dns_config = read_dns_settings(dns_override.enabled).await;
    let RenderedConfig {
        mut config,
        exists_keys,
        logs,
        discarded_keys,
    } = render(
        profile,
        settings.render,
        dns_config,
        clash_verge_profile_script::execute,
    )
    .await;
    apply_line_engine_overlay(&mut config, profile_uid)?;
    if let Ok(item) = profiles.get_item(profile_uid) {
        proxy_chain::apply(&mut config, item);
    }
    notify_discarded_keys(discarded_keys);

    Ok((config, exists_keys, logs, dns_override))
}

#[cfg(test)]
mod overlay_tests {
    use super::*;

    fn assert_alpha_dedup_case(tmp: &std::path::Path) -> Result<()> {
        let cand_alpha = tmp.join("u1.candidate.alpha.json");
        std::fs::write(
            &cand_alpha,
            r#"{
              "version": 1,
              "targetGroup": "Alpha",
              "proxies": [
                { "name": "HK-01", "type": "http", "server": "198.51.100.1", "port": 443 },
                { "name": "Tokyo", "type": "openvpn", "server": "192.0.2.10", "port": 1194, "proto": "udp" }
              ],
              "createdGroups": [],
              "groupAppends": [{ "name": "Alpha", "add": ["Tokyo"] }],
              "catchAllRule": null
            }"#,
        )?;
        let mut cfg_alpha: Mapping = serde_yaml_ng::from_str(
            r"
proxies:
  - name: HK-01
    type: http
    server: 198.51.100.99
    port: 443
proxy-groups:
  - name: Alpha
    type: select
    proxies: [HK-01]
rules:
  - MATCH,Alpha
",
        )?;
        {
            let _guard = install_pending_overlay(
                "u1".to_owned(),
                PendingOverlayAction::Candidate(cand_alpha),
            );
            apply_line_engine_overlay(&mut cfg_alpha, "u1")?;
        }
        assert!(PENDING_OVERLAY.lock().is_none());
        let proxies = cfg_alpha
            .get("proxies")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .context("proxies")?;
        assert_eq!(proxies.len(), 2);
        assert_eq!(
            proxies[0].get("server").and_then(serde_yaml_ng::Value::as_str),
            Some("198.51.100.99")
        );
        let groups = cfg_alpha
            .get("proxy-groups")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .context("groups")?;
        let alpha_members: Vec<&str> = groups[0]
            .get("proxies")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .context("alpha members")?
            .iter()
            .filter_map(serde_yaml_ng::Value::as_str)
            .collect();
        assert_eq!(alpha_members, vec!["HK-01", "Tokyo"]);
        Ok(())
    }

    fn assert_direct_create_group_case(tmp: &std::path::Path) -> Result<()> {
        let cand_direct = tmp.join("u2.candidate.direct.json");
        std::fs::write(
            &cand_direct,
            r#"{
              "version": 1,
              "targetGroup": "Proxies",
              "proxies": [{ "name": "Tokyo", "type": "openvpn", "server": "192.0.2.10", "port": 1194, "proto": "udp" }],
              "createdGroups": [{ "name": "Proxies", "type": "select", "proxies": ["DIRECT", "HK-01", "Tokyo"] }],
              "groupAppends": [],
              "catchAllRule": "MATCH,Proxies"
            }"#,
        )?;
        let mut cfg_direct: Mapping = serde_yaml_ng::from_str(
            r"
proxies:
  - name: HK-01
    type: http
    server: 198.51.100.1
    port: 443
rules:
  - MATCH,DIRECT
",
        )?;
        {
            let _guard = install_pending_overlay(
                "u2".to_owned(),
                PendingOverlayAction::Candidate(cand_direct),
            );
            apply_line_engine_overlay(&mut cfg_direct, "u2")?;
        }
        let g2 = cfg_direct
            .get("proxy-groups")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .context("g2")?;
        assert_eq!(g2.len(), 1);
        assert_eq!(
            g2[0].get("name").and_then(serde_yaml_ng::Value::as_str),
            Some("Proxies")
        );
        let r2 = cfg_direct
            .get("rules")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .context("r2")?;
        assert_eq!(r2[0].as_str(), Some("MATCH,Proxies"));
        Ok(())
    }

    fn assert_japan_fail_closed_and_tombstone_cases(tmp: &std::path::Path) -> Result<()> {
        let cand_japan = tmp.join("u3.candidate.japan.json");
        std::fs::write(
            &cand_japan,
            r#"{
              "version": 1,
              "targetGroup": "Proxies",
              "proxies": [{ "name": "Tokyo", "type": "openvpn", "server": "192.0.2.10", "port": 1194, "proto": "udp" }],
              "createdGroups": [{ "name": "Proxies", "type": "select", "proxies": ["DIRECT", "HK-01", "Tokyo"] }],
              "groupAppends": [],
              "catchAllRule": "MATCH,Proxies"
            }"#,
        )?;
        let mut cfg_japan: Mapping = serde_yaml_ng::from_str(
            r"
proxies:
  - name: HK-01
    type: http
    server: 198.51.100.1
    port: 443
proxy-groups:
  - name: Japan
    type: select
    proxies: [HK-01]
rules:
  - MATCH,DIRECT
",
        )?;
        {
            let _guard = install_pending_overlay(
                "u3".to_owned(),
                PendingOverlayAction::Candidate(cand_japan),
            );
            apply_line_engine_overlay(&mut cfg_japan, "u3")?;
        }
        let g3 = cfg_japan
            .get("proxy-groups")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .context("g3")?;
        assert_eq!(g3.len(), 2);
        let japan_members: Vec<&str> = g3[0]
            .get("proxies")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .context("japan members")?
            .iter()
            .filter_map(serde_yaml_ng::Value::as_str)
            .collect();
        assert_eq!(japan_members, vec!["HK-01"]);

        // Missing targetGroup without createdGroups -> fail-closed error, never mutates Japan!
        let cand_missing = tmp.join("u3.candidate.missing.json");
        std::fs::write(
            &cand_missing,
            r#"{
              "version": 1,
              "targetGroup": "NonExistent",
              "proxies": [{ "name": "Osaka", "type": "openvpn", "server": "192.0.2.11", "port": 1194, "proto": "udp" }],
              "createdGroups": [],
              "groupAppends": [{ "name": "NonExistent", "add": ["Osaka"] }],
              "catchAllRule": null
            }"#,
        )?;
        let mut cfg_fail = cfg_japan.clone();
        {
            let _guard = install_pending_overlay(
                "u3".to_owned(),
                PendingOverlayAction::Candidate(cand_missing),
            );
            assert!(apply_line_engine_overlay(&mut cfg_fail, "u3").is_err());
        }
        assert_eq!(cfg_fail, cfg_japan);

        // Tombstone removed=true suppresses overlay cleanly
        let cand_removed = tmp.join("u3.candidate.removed.json");
        std::fs::write(
            &cand_removed,
            r#"{ "version": 1, "removed": true, "proxies": [] }"#,
        )?;
        {
            let _guard = install_pending_overlay(
                "u3".to_owned(),
                PendingOverlayAction::Candidate(cand_removed),
            );
            assert!(load_line_engine_overlay("u3").0.is_none());
        }
        Ok(())
    }

    #[test]
    fn pending_overlay_handles_alpha_direct_auto_japan_and_missing_group_fail_closed() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("vfc-enhance-test-{}", nanoid::nanoid!()));
        std::fs::create_dir_all(&tmp)?;
        let res = (|| -> Result<()> {
            assert_alpha_dedup_case(&tmp)?;
            assert_direct_create_group_case(&tmp)?;
            assert_japan_fail_closed_and_tombstone_cases(&tmp)?;
            Ok(())
        })();
        let _ = std::fs::remove_dir_all(&tmp);
        res
    }
}
