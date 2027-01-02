use crate::config::PrfItem;
use clash_verge_profile::ProxyChain;
use parking_lot::Mutex;
use serde_yaml_ng::{Mapping, Value};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

pub(crate) const PREFIX: &str = "🔗\u{2009}";

/// UID-scoped verified Mode A protected chain authorizations: `(uid, group_name) -> chain_name`.
/// Any group listed in `profile.protected_groups` remains sealed to `["REJECT"]` until
/// explicitly authorized for the exact active `(uid, group_name, chain_name)` tuple.
static VERIFIED_PROTECTED_CHAINS: LazyLock<Mutex<HashMap<(String, String), String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(crate) fn is_protected_chain_verified(uid: &str, group_name: &str, chain_name: &str) -> bool {
    if uid.is_empty() || group_name.is_empty() || chain_name.is_empty() {
        return false;
    }
    VERIFIED_PROTECTED_CHAINS
        .lock()
        .get(&(uid.to_owned(), group_name.to_owned()))
        .is_some_and(|verified| verified == chain_name)
}

pub(crate) fn clear_verified_protected_groups(uid: &str) {
    if uid.is_empty() {
        return;
    }
    VERIFIED_PROTECTED_CHAINS
        .lock()
        .retain(|(entry_uid, _), _| entry_uid != uid);
}

#[cfg(test)]
pub(crate) fn register_verified_protected_chain(uid: &str, group_name: &str, chain_name: &str) {
    VERIFIED_PROTECTED_CHAINS
        .lock()
        .insert((uid.to_owned(), group_name.to_owned()), chain_name.to_owned());
}

fn names(nodes: &[Value]) -> impl Iterator<Item = &str> {
    nodes.iter().filter_map(|node| node.get("name")?.as_str())
}

fn build_chain(chain: &ProxyChain, originals: &HashMap<&str, &Value>) -> Option<Vec<Value>> {
    let (entry, hops) = chain.nodes.split_first()?;
    originals.get(entry.as_str())?;
    let mut previous = entry.to_string();
    let mut copies = Vec::new();
    for (index, hop) in hops.iter().enumerate() {
        let mut copy = originals.get(hop.as_str())?.as_mapping()?.clone();
        let name = if index + 1 == hops.len() {
            chain.name.to_string()
        } else {
            format!("{} · {}", chain.name, index + 1)
        };
        copy.insert("name".into(), name.clone().into());
        copy.insert("dialer-proxy".into(), previous.into());
        copies.push(Value::Mapping(copy));
        previous = name;
    }
    Some(copies)
}

fn strip_dynamic_provider_fields(group: &mut Mapping) {
    for key in [
        "use",
        "include-all",
        "include-all-proxies",
        "include-all-providers",
        "filter",
        "exclude-filter",
        "exclude-type",
    ] {
        group.remove(Value::from(key));
    }
}

fn apply_protected_group(
    group: &mut Mapping,
    uid: &str,
    group_name: &str,
    chain: Option<&ProxyChain>,
    originals: &HashMap<&str, &Value>,
    generated: &mut Vec<Value>,
) {
    strip_dynamic_provider_fields(group);
    group.insert("type".into(), "select".into());

    if let Some(active_chain) = chain
        && is_protected_chain_verified(uid, group_name, active_chain.name.as_str())
        && let Some(copies) = build_chain(active_chain, originals)
    {
        generated.extend(copies);
        group.insert(
            "proxies".into(),
            Value::Sequence(vec![Value::from(active_chain.name.as_str()), Value::from("REJECT")]),
        );
        return;
    }

    // Fail-closed: seal protected group strictly to REJECT until verified.
    group.insert("proxies".into(), Value::Sequence(vec![Value::from("REJECT")]));
}

pub(super) fn apply(config: &mut Mapping, profile: &PrfItem) {
    let protected_set: HashSet<&str> = profile
        .protected_groups
        .iter()
        .map(|g| g.as_str().trim())
        .filter(|g| !g.is_empty())
        .collect();
    if profile.proxy_chains.is_empty() && protected_set.is_empty() {
        return;
    }
    let selected: HashMap<_, _> = profile.selected_chains().collect();
    if selected.is_empty() && protected_set.is_empty() {
        return;
    }
    let profile_uid = profile.uid.as_deref().unwrap_or_default();
    let proxies = config
        .get("proxies")
        .and_then(Value::as_sequence)
        .map_or(&[][..], Vec::as_slice);
    let originals = proxies
        .iter()
        .filter_map(|p| Some((p.get("name")?.as_str()?, p)))
        .collect::<HashMap<_, _>>();
    let mut groups = config
        .get("proxy-groups")
        .and_then(Value::as_sequence)
        .cloned()
        .unwrap_or_default();
    // The implicit GLOBAL would otherwise expose every intermediate hop and every other group's exit.
    if !names(&groups).any(|name| name == "GLOBAL") {
        let members = ["DIRECT", "REJECT"]
            .into_iter()
            .chain(names(proxies))
            .chain(names(&groups))
            .map(Value::from)
            .collect();
        let mut global = Mapping::new();
        global.insert("name".into(), "GLOBAL".into());
        global.insert("type".into(), "select".into());
        global.insert("proxies".into(), Value::Sequence(members));
        groups.push(Value::Mapping(global));
    }

    let mut generated = Vec::new();
    let mut groups_modified = false;
    for group in groups.iter_mut().filter_map(Value::as_mapping_mut) {
        let Some(name) = group.get("name").and_then(Value::as_str).map(str::to_owned) else {
            continue;
        };
        if protected_set.contains(name.as_str()) {
            let chain = selected.get(name.as_str()).copied();
            apply_protected_group(group, profile_uid, &name, chain, &originals, &mut generated);
            groups_modified = true;
            continue;
        }
        if ["include-all", "include-all-proxies"]
            .iter()
            .any(|key| group.get(*key).and_then(Value::as_bool) == Some(true))
        {
            // Mihomo applies filter to collected nodes, leaving explicit members intact.
            let filter = group
                .get("filter")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .split('`')
                .map(|pattern| format!("^(?!{PREFIX}).*(?:{pattern})"))
                .collect::<Vec<_>>()
                .join("`");
            group.insert("filter".into(), filter.into());
        }
        let Some(chain) = selected.get(name.as_str()) else {
            continue;
        };
        // A fixed url-test can still fall back to a bare node when a hop fails.
        // Pin the group only in the active runtime. Disconnect renders its original policy again.
        if group.get("type").and_then(Value::as_str) != Some("select") {
            group.insert("type".into(), "select".into());
        }
        if let Some(copies) = build_chain(chain, &originals) {
            generated.extend(copies);
        } else {
            // Keep a selected but incomplete chain on a rejecting adapter, never the bare exit.
            let mut unavailable = Mapping::new();
            unavailable.insert("name".into(), chain.name.as_str().into());
            unavailable.insert("type".into(), "reject".into());
            generated.push(Value::Mapping(unavailable));
        }
        let members = group
            .entry("proxies".into())
            .or_insert_with(|| Value::Sequence(Vec::new()));
        if let Some(members) = members.as_sequence_mut() {
            // With store-selected disabled the first member takes traffic immediately on reload.
            members.insert(0, chain.name.as_str().into());
        }
        groups_modified = true;
    }
    if groups_modified || !generated.is_empty() {
        config.insert("proxy-groups".into(), Value::Sequence(groups));
    }
    if !generated.is_empty()
        && let Some(proxies) = config
            .entry("proxies".into())
            .or_insert_with(|| Value::Sequence(Vec::new()))
            .as_sequence_mut()
    {
        proxies.extend(generated);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Context as _, Result};
    use clash_verge_profile::PrfSelected;

    fn sample_config() -> Mapping {
        serde_yaml_ng::from_str(
            "
proxies:
  - { name: Front-A, type: http, server: 127.0.0.1, port: 10001 }
  - { name: Exit-B, type: http, server: 127.0.0.1, port: 10002 }
proxy-groups:
  - name: ProtectedGroup
    type: url-test
    use: [dyn-provider]
    include-all: true
    proxies: [DIRECT, Front-A, Exit-B]
  - name: OrdinaryGroup
    type: select
    proxies: [Front-A, DIRECT]
",
        )
        .unwrap_or_default()
    }

    #[test]
    fn protected_group_seals_to_reject_before_verification_and_opens_only_when_verified() -> Result<()> {
        let chain_name = format!("{PREFIX}Front-A → Exit-B 〔ProtectedGroup〕");
        let uid = "r27-01d-test-uid-1";
        clear_verified_protected_groups(uid);

        let mut profile = PrfItem {
            uid: Some(uid.into()),
            protected_groups: vec!["ProtectedGroup".into()],
            selected: Some(vec![PrfSelected {
                name: Some("ProtectedGroup".into()),
                now: Some(chain_name.as_str().into()),
            }]),
            ..PrfItem::default()
        };
        profile.proxy_chains.insert(
            "ProtectedGroup".into(),
            ProxyChain {
                name: chain_name.as_str().into(),
                nodes: vec!["Front-A".into(), "Exit-B".into()],
                previous: Some("DIRECT".into()),
            },
        );

        // Unverified: MUST strip use/include-all/DIRECT/bare and seal to ["REJECT"]
        let mut cfg_unverified = sample_config();
        apply(&mut cfg_unverified, &profile);
        let groups = cfg_unverified
            .get("proxy-groups")
            .and_then(Value::as_sequence)
            .cloned()
            .unwrap_or_default();
        let prot = groups
            .iter()
            .find_map(|g| {
                let m = g.as_mapping()?;
                (m.get("name").and_then(Value::as_str) == Some("ProtectedGroup")).then_some(m)
            })
            .context("ProtectedGroup present")?;
        assert_eq!(prot.get("type").and_then(Value::as_str), Some("select"));
        assert!(prot.get("use").is_none());
        assert!(prot.get("include-all").is_none());
        assert_eq!(
            prot.get("proxies").and_then(Value::as_sequence),
            Some(&vec![Value::from("REJECT")])
        );

        // Verified for exact (uid, group, chain): opens strictly to [chain, "REJECT"]
        register_verified_protected_chain(uid, "ProtectedGroup", &chain_name);
        let mut cfg_verified = sample_config();
        apply(&mut cfg_verified, &profile);
        let groups_v = cfg_verified
            .get("proxy-groups")
            .and_then(Value::as_sequence)
            .cloned()
            .unwrap_or_default();
        let prot_v = groups_v
            .iter()
            .find_map(|g| {
                let m = g.as_mapping()?;
                (m.get("name").and_then(Value::as_str) == Some("ProtectedGroup")).then_some(m)
            })
            .context("ProtectedGroup present")?;
        assert_eq!(
            prot_v.get("proxies").and_then(Value::as_sequence),
            Some(&vec![Value::from(chain_name.as_str()), Value::from("REJECT")])
        );

        // Cross-profile same-name group (Profile V without protected_groups) MUST NOT be sealed!
        let profile_v = PrfItem {
            uid: Some("r27-01d-test-uid-2".into()),
            protected_groups: Vec::new(),
            ..PrfItem::default()
        };
        let mut cfg_v = sample_config();
        apply(&mut cfg_v, &profile_v);
        let groups_other = cfg_v
            .get("proxy-groups")
            .and_then(Value::as_sequence)
            .cloned()
            .unwrap_or_default();
        let prot_other = groups_other
            .iter()
            .find_map(|g| {
                let m = g.as_mapping()?;
                (m.get("name").and_then(Value::as_str) == Some("ProtectedGroup")).then_some(m)
            })
            .context("ProtectedGroup present")?;
        assert_eq!(
            prot_other.get("proxies").and_then(Value::as_sequence),
            Some(&vec![
                Value::from("DIRECT"),
                Value::from("Front-A"),
                Value::from("Exit-B")
            ])
        );

        clear_verified_protected_groups(uid);
        Ok(())
    }
}
