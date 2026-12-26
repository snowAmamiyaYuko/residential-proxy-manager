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
struct RuntimeOverlayFile {
    target_group: Option<std::string::String>,
    #[serde(default)]
    proxies: Vec<serde_json::Value>,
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

fn load_line_engine_overlay(profile_uid: &str) -> Option<RuntimeOverlayFile> {
    if profile_uid.is_empty()
        || profile_uid.contains('/')
        || profile_uid.contains('\\')
        || profile_uid.contains("..")
    {
        return None;
    }
    let pending = PENDING_OVERLAY.lock().clone();
    let overlay_path = if let Some(over) = pending
        && over.uid == profile_uid
    {
        match over.action {
            PendingOverlayAction::Remove => return None,
            PendingOverlayAction::Candidate(path) => path,
        }
    } else {
        dirs::app_home_dir()
            .ok()?
            .join("line-engine")
            .join("runtime-overlay")
            .join(format!("{profile_uid}.json"))
    };
    let raw = std::fs::read_to_string(overlay_path).ok()?;
    let overlay = serde_json::from_str::<RuntimeOverlayFile>(&raw).ok()?;
    (!overlay.proxies.is_empty()).then_some(overlay)
}

fn append_overlay_names_to_group(
    config: &mut Mapping,
    preferred: Option<&str>,
    added_names: Vec<std::string::String>,
) {
    let Some(groups) = config
        .get_mut("proxy-groups")
        .and_then(serde_yaml_ng::Value::as_sequence_mut)
    else {
        return;
    };
    let target_idx = preferred
        .and_then(|wanted| {
            groups.iter().position(|g| {
                g.get("name").and_then(serde_yaml_ng::Value::as_str) == Some(wanted)
            })
        })
        .or_else(|| {
            groups
                .iter()
                .position(|g| g.get("name").and_then(serde_yaml_ng::Value::as_str) == Some("Proxies"))
        })
        .or_else(|| {
            groups
                .iter()
                .position(|g| g.get("type").and_then(serde_yaml_ng::Value::as_str) == Some("select"))
        });
    let Some(group_map) = target_idx
        .and_then(|idx| groups.get_mut(idx))
        .and_then(serde_yaml_ng::Value::as_mapping_mut)
    else {
        return;
    };
    let members_val = group_map
        .entry(serde_yaml_ng::Value::String("proxies".to_owned()))
        .or_insert_with(|| serde_yaml_ng::Value::Sequence(Vec::new()));
    let Some(members) = members_val.as_sequence_mut() else {
        return;
    };
    let mut member_set: HashSet<std::string::String> = members
        .iter()
        .filter_map(serde_yaml_ng::Value::as_str)
        .map(ToOwned::to_owned)
        .collect();
    for name in added_names {
        if member_set.insert(name.clone()) {
            members.push(serde_yaml_ng::Value::String(name));
        }
    }
}

fn apply_line_engine_overlay(config: &mut Mapping, profile_uid: &str) {
    let Some(overlay) = load_line_engine_overlay(profile_uid) else {
        return;
    };
    let proxies_seq = config
        .entry(serde_yaml_ng::Value::String("proxies".to_owned()))
        .or_insert_with(|| serde_yaml_ng::Value::Sequence(Vec::new()));
    let Some(proxies_list) = proxies_seq.as_sequence_mut() else {
        return;
    };
    let mut existing_names: HashSet<std::string::String> = proxies_list
        .iter()
        .filter_map(|node| node.get("name").and_then(serde_yaml_ng::Value::as_str))
        .map(ToOwned::to_owned)
        .collect();
    let mut added_names = Vec::new();
    for proxy_json in overlay.proxies {
        let Ok(yaml_val) = serde_yaml_ng::to_value(proxy_json) else {
            continue;
        };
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
    if !added_names.is_empty() {
        append_overlay_names_to_group(config, overlay.target_group.as_deref(), added_names);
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
    apply_line_engine_overlay(&mut config, profile_uid);
    if let Ok(item) = profiles.get_item(profile_uid) {
        proxy_chain::apply(&mut config, item);
    }
    notify_discarded_keys(discarded_keys);

    Ok((config, exists_keys, logs, dns_override))
}

#[cfg(test)]
mod overlay_tests {
    use super::*;

    #[test]
    fn pending_overlay_applies_to_custom_target_group_and_clears_on_drop() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("vfc-enhance-test-{}", nanoid::nanoid!()));
        std::fs::create_dir_all(&tmp)?;
        let candidate = tmp.join("u1.candidate.1.json");
        std::fs::write(
            &candidate,
            r#"{
              "version": 1,
              "targetGroup": "Alpha",
              "proxies": [
                { "name": "HK-01", "type": "http", "server": "198.51.100.1", "port": 443 },
                { "name": "Tokyo", "type": "openvpn", "server": "192.0.2.10", "port": 1194, "proto": "udp" }
              ]
            }"#,
        )?;

        let mut cfg: Mapping = serde_yaml_ng::from_str(
            r#"
proxies:
  - name: HK-01
    type: http
    server: 198.51.100.99
    port: 443
proxy-groups:
  - name: Alpha
    type: select
    proxies:
      - HK-01
  - name: Proxies
    type: select
    proxies:
      - HK-01
"#,
        )?;

        {
            let _guard = install_pending_overlay(
                "u1".to_owned(),
                PendingOverlayAction::Candidate(candidate.clone()),
            );
            apply_line_engine_overlay(&mut cfg, "u1");
        }

        // Guard dropped -> pending override cleared.
        assert!(PENDING_OVERLAY.lock().is_none());

        let proxies = cfg
            .get("proxies")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .context("missing proxies")?;
        assert_eq!(proxies.len(), 2);
        // Base HK-01 must NOT be overwritten by colliding overlay node.
        assert_eq!(
            proxies[0].get("server").and_then(serde_yaml_ng::Value::as_str),
            Some("198.51.100.99")
        );
        assert_eq!(
            proxies[1].get("name").and_then(serde_yaml_ng::Value::as_str),
            Some("Tokyo")
        );

        let groups = cfg
            .get("proxy-groups")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .context("missing groups")?;
        let alpha_members: Vec<&str> = groups[0]
            .get("proxies")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .context("missing alpha members")?
            .iter()
            .filter_map(serde_yaml_ng::Value::as_str)
            .collect();
        let proxies_members: Vec<&str> = groups[1]
            .get("proxies")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .context("missing proxies members")?
            .iter()
            .filter_map(serde_yaml_ng::Value::as_str)
            .collect();
        assert_eq!(alpha_members, vec!["HK-01", "Tokyo"]);
        assert_eq!(proxies_members, vec!["HK-01"]);

        // Remove action suppresses overlay cleanly.
        {
            let _guard = install_pending_overlay("u1".to_owned(), PendingOverlayAction::Remove);
            assert!(load_line_engine_overlay("u1").is_none());
        }

        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }
}
