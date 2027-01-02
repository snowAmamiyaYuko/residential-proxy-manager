use crate::{
    config::{Config, MixedPort},
    core::proxy_control::{self, SystemProxyStateUnknown},
    singleton,
    utils::server,
};
use anyhow::Result;
use clash_verge_logging::{Type, logging};
use std::{
    mem::DropGuard,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use sysproxy::{Autoproxy, GuardMonitor, GuardType, Sysproxy};
use tokio::sync::Mutex as TokioMutex;
use tristr::alias::String;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProxyApplyStep {
    Sysproxy,
    Autoproxy,
}

const fn proxy_apply_steps(sys_enabled: bool, auto_enabled: bool) -> [ProxyApplyStep; 2] {
    // Disabling PAC clears WinINET proxy flags on Windows, so pure global
    // proxy mode must clear PAC before enabling Sysproxy.
    if sys_enabled && !auto_enabled {
        [ProxyApplyStep::Autoproxy, ProxyApplyStep::Sysproxy]
    } else {
        [ProxyApplyStep::Sysproxy, ProxyApplyStep::Autoproxy]
    }
}

/// Maximum guard drain time before OS state is unknown.
const GUARD_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Authoritative OS state after a failed proxy write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthoritativeState {
    /// No write is known to have landed.
    Unchanged,
    /// A partial write left no known target.
    Unknown,
}

/// Choose state from reliable evidence that a write landed.
fn authoritative_state(error: &anyhow::Error, earlier_step_completed: bool) -> AuthoritativeState {
    // Linux setter success is not reliable write evidence.
    authoritative_state_from(!cfg!(target_os = "linux"), error, earlier_step_completed)
}

/// Testable form with explicit write-evidence reliability.
fn authoritative_state_from(
    write_evidence_is_reliable: bool,
    error: &anyhow::Error,
    earlier_step_completed: bool,
) -> AuthoritativeState {
    if !write_evidence_is_reliable {
        return AuthoritativeState::Unchanged;
    }
    // A completed earlier setter is evidence outside the current error.
    if earlier_step_completed {
        return AuthoritativeState::Unknown;
    }
    match error.downcast_ref::<sysproxy::Error>() {
        Some(sysproxy::Error::ProxyWrite { progress, .. }) if !progress.nothing_written() => {
            AuthoritativeState::Unknown
        }
        _ => AuthoritativeState::Unchanged,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OsProxyState {
    AlreadyApplied,
    DifferentOrUnknown,
}

#[cfg(any(target_os = "macos", test))]
fn target_is_already_in_place(snapshot: &sysproxy::ProxySnapshot, sys: &Sysproxy, auto: &Autoproxy) -> bool {
    if auto.enable {
        // PAC writes bypass state too.
        snapshot.matches_pac(auto) && snapshot.bypass_matches(&sys.bypass)
    } else if sys.enable {
        snapshot.matches_global(sys)
    } else {
        // Bypass state is inert while every proxy is disabled.
        snapshot.is_all_disabled()
    }
}

/// Treat failed reads as different so writes are skipped only with proof.
fn classify_os_proxy_state(snapshot: Result<bool>) -> OsProxyState {
    match snapshot {
        Ok(true) => OsProxyState::AlreadyApplied,
        _ => OsProxyState::DifferentOrUnknown,
    }
}

#[cfg(target_os = "macos")]
fn read_os_proxy_state(sys: &Sysproxy, auto: &Autoproxy) -> OsProxyState {
    // Use the per-protocol snapshot rather than the synthesized proxy view.
    let already_applied = Sysproxy::snapshot()
        .map(|snapshot| target_is_already_in_place(&snapshot, sys, auto))
        .map_err(anyhow::Error::from);

    if let Err(err) = &already_applied {
        logging!(warn, Type::Core, "failed to read OS proxy snapshot: {err:#}");
    }

    classify_os_proxy_state(already_applied)
}

#[cfg(not(target_os = "macos"))]
fn read_os_proxy_state(_sys: &Sysproxy, _auto: &Autoproxy) -> OsProxyState {
    classify_os_proxy_state(Err(anyhow::anyhow!("per-protocol proxy snapshots are macOS only")))
}

/// Disable, drain a racing guard if needed, then disable again.
async fn disable_until_the_last_write_is_ours<Disable, DisableFuture, Drain, DrainFuture>(
    drained: bool,
    disable: Disable,
    drain_again: Drain,
) -> Result<()>
where
    Disable: Fn() -> DisableFuture,
    DisableFuture: std::future::Future<Output = Result<()>>,
    Drain: FnOnce() -> DrainFuture,
    DrainFuture: std::future::Future<Output = bool>,
{
    disable().await?;
    if drained {
        return Ok(());
    }

    // The final disable should follow the last in-flight guard write, but a guard that will not
    // stop must not keep the proxy on: disable again either way.
    if !drain_again().await {
        logging!(
            warn,
            Type::Core,
            "the system proxy guard did not finish within {GUARD_DRAIN_TIMEOUT:?}; disabling anyway"
        );
    }
    disable().await
}

/// Return the first failure after logging every attempted write.
fn first_failure<const N: usize>(attempts: [(&'static str, Result<()>); N]) -> Result<()> {
    let mut first: Option<anyhow::Error> = None;
    for (what, outcome) in attempts {
        let Err(error) = outcome else { continue };
        logging!(warn, Type::Core, "failed to turn the {what} off: {error:#}");
        if first.is_none() {
            first = Some(error);
        }
    }
    first.map_or(Ok(()), Err)
}

/// Attempt to disable both proxy kinds even if the first fails.
fn disable_both<Global, Pac>(disable_global: Global, disable_pac: Pac) -> Result<()>
where
    Global: FnOnce() -> Result<()>,
    Pac: FnOnce() -> Result<()>,
{
    let global = disable_global();
    let pac = disable_pac();
    first_failure([("global proxy", global), ("PAC", pac)])
}

/// Treats a missing network service as a completed disable: with nothing to write to, the
/// requested "no proxy" state already holds.
///
/// Enabling still fails: the guard is opt-in and nothing else re-applies the proxy when a
/// service appears, so a skipped enable would claim a proxy the OS never received.
///
/// Reports whether the write reached the OS, so recovery does not mistake a skip for evidence.
fn skip_without_network_service(enabling: bool, outcome: sysproxy::Result<()>) -> Result<bool> {
    match outcome {
        Err(error) if !enabling && proxy_control::is_missing_network_service(&error) => {
            logging!(warn, Type::Core, "no active network service, nothing to turn off");
            Ok(false)
        }
        other => other.map(|()| true).map_err(anyhow::Error::from),
    }
}

/// Force both proxy kinds off, in one blocking hop.
async fn disable_all_proxies(sys: Sysproxy, auto: Autoproxy) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        disable_both(
            || skip_without_network_service(sys.enable, sys.set_system_proxy()).map(|_reached_os| ()),
            || skip_without_network_service(auto.enable, auto.set_auto_proxy()).map(|_reached_os| ()),
        )
    })
    .await?
}

/// Reconcile OS and guard state while preserving the original failure.
async fn recover_from_failed_write<Guard, Compensate, CompensateFuture>(
    error: anyhow::Error,
    earlier_step_completed: bool,
    recover_guard: Guard,
    compensate: Compensate,
) -> anyhow::Error
where
    Guard: FnOnce(AuthoritativeState),
    Compensate: FnOnce() -> CompensateFuture,
    CompensateFuture: std::future::Future<Output = Result<()>>,
{
    let state = authoritative_state(&error, earlier_step_completed);
    recover_guard(state);

    match state {
        AuthoritativeState::Unchanged => error,
        AuthoritativeState::Unknown => {
            if let Err(compensation) = compensate().await {
                logging!(
                    warn,
                    Type::Core,
                    "failed to force the system proxy off after a partial write: {compensation:#}"
                );
            }
            error.context(SystemProxyStateUnknown)
        }
    }
}

async fn current_os_proxy_state(sys: Sysproxy, auto: Autoproxy) -> OsProxyState {
    tokio::task::spawn_blocking(move || read_os_proxy_state(&sys, &auto))
        .await
        .unwrap_or_else(|join_error| {
            logging!(warn, Type::Core, "failed to read OS proxy state: {join_error}");
            OsProxyState::DifferentOrUnknown
        })
}

/// Tracks whether this isolated native instance actively took ownership of the
/// OS system proxy or PAC, and what target it wrote (R-P0-01).
#[derive(Clone, Debug, PartialEq, Eq)]
enum OwnedProxyTarget {
    Global { host: std::string::String, port: u16 },
    Pac { url: std::string::String },
}

/// Snapshot of OS proxy/PAC settings captured right before our first takeover
/// so releasing or exiting restores the user's prior proxy (e.g. upstream Clash
/// Verge) instead of blindly disabling everything (R-P0-01).
#[derive(Clone, Debug)]
struct PreTakeoverProxySnapshot {
    global: Sysproxy,
    pac: Autoproxy,
}

/// Recorded when a partial OS proxy write occurred AND automatic compensation
/// also failed, leaving the original `pre_takeover` snapshot preserved for a
/// subsequent verified recovery attempt (R-P0-01).
#[derive(Clone, Debug, PartialEq, Eq)]
struct UnconfirmedRecovery {
    previous_owned: Option<OwnedProxyTarget>,
    attempted_target: Option<OwnedProxyTarget>,
    reason: std::string::String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnershipCheck {
    StillOwned,
    ExternallyTakenOver,
    ReadFailed,
}

fn target_matches_global(target: Option<&OwnedProxyTarget>, g_host: &str, g_port: u16) -> bool {
    matches!(
        target,
        Some(OwnedProxyTarget::Global { host, port }) if g_host == host.as_str() && g_port == *port
    )
}

fn target_matches_pac(target: Option<&OwnedProxyTarget>, p_url: &str) -> bool {
    matches!(
        target,
        Some(OwnedProxyTarget::Pac { url }) if p_url == url.as_str()
    )
}

/// Pure safety classifier when recovering from an unconfirmed partial takeover:
/// - `ReadFailed`: OS read failed; abort conservatively and keep snapshot intact.
/// - `ExternallyTakenOver`: either global proxy or PAC is enabled and points to
///   a foreign target (neither our previous owned target, nor our attempted target,
///   nor the pre-takeover snapshot).
/// - `StillOwned`: OS only holds disabled state, our previous/attempted target,
///   or the pre-takeover snapshot — safe to restore `snapshot`.
fn classify_unconfirmed_recovery_safety(
    unconfirmed: &UnconfirmedRecovery,
    snapshot: &PreTakeoverProxySnapshot,
    current_global: Option<(bool, &str, u16)>,
    current_pac: Option<(bool, &str)>,
) -> OwnershipCheck {
    let (Some((g_en, g_host, g_port)), Some((p_en, p_url))) = (current_global, current_pac) else {
        return OwnershipCheck::ReadFailed;
    };

    let global_is_ours_or_prev = !g_en
        || target_matches_global(unconfirmed.attempted_target.as_ref(), g_host, g_port)
        || target_matches_global(unconfirmed.previous_owned.as_ref(), g_host, g_port)
        || (snapshot.global.enable && g_host == snapshot.global.host.as_str() && g_port == snapshot.global.port);

    let pac_is_ours_or_prev = !p_en
        || target_matches_pac(unconfirmed.attempted_target.as_ref(), p_url)
        || target_matches_pac(unconfirmed.previous_owned.as_ref(), p_url)
        || (snapshot.pac.enable && p_url == snapshot.pac.url.as_str());

    if global_is_ours_or_prev && pac_is_ours_or_prev {
        OwnershipCheck::StillOwned
    } else {
        OwnershipCheck::ExternallyTakenOver
    }
}

/// Pure ownership classification helper (R-P0-01):
/// - `ReadFailed`: OS read failed; treated conservatively so we never silently
///   assume external takeover or blindly overwrite an unknown OS state.
/// - `StillOwned`: live OS state still matches the exact target we wrote.
/// - `ExternallyTakenOver`: another app now controls OS proxy/PAC.
fn classify_os_ownership(
    owned: Option<&OwnedProxyTarget>,
    current_global: Option<(bool, &str, u16)>,
    current_pac: Option<(bool, &str)>,
) -> OwnershipCheck {
    match owned {
        None => OwnershipCheck::ExternallyTakenOver,
        Some(OwnedProxyTarget::Global { host, port }) => match current_global {
            None => OwnershipCheck::ReadFailed,
            Some((true, cur_host, cur_port)) if cur_host == host.as_str() && cur_port == *port => {
                OwnershipCheck::StillOwned
            }
            Some(_) => OwnershipCheck::ExternallyTakenOver,
        },
        Some(OwnedProxyTarget::Pac { url }) => match current_pac {
            None => OwnershipCheck::ReadFailed,
            Some((true, cur_url)) if cur_url == url.as_str() => OwnershipCheck::StillOwned,
            Some(_) => OwnershipCheck::ExternallyTakenOver,
        },
    }
}

#[cfg(test)]
fn should_clear_owned_os_proxy(
    owned: Option<&OwnedProxyTarget>,
    current_global: Option<(bool, &str, u16)>,
    current_pac: Option<(bool, &str)>,
) -> bool {
    classify_os_ownership(owned, current_global, current_pac) == OwnershipCheck::StillOwned
}

#[cfg(test)]
const fn restoration_plan(snapshot: Option<&PreTakeoverProxySnapshot>) -> ([ProxyApplyStep; 2], bool, bool) {
    match snapshot {
        Some(prev) => (
            proxy_apply_steps(prev.global.enable, prev.pac.enable),
            prev.global.enable,
            prev.pac.enable,
        ),
        None => (proxy_apply_steps(false, false), false, false),
    }
}

async fn capture_pre_takeover_snapshot() -> Option<PreTakeoverProxySnapshot> {
    tokio::task::spawn_blocking(|| {
        let global = Sysproxy::get_system_proxy().ok()?;
        let pac = Autoproxy::get_auto_proxy().ok()?;
        Some(PreTakeoverProxySnapshot { global, pac })
    })
    .await
    .ok()
    .flatten()
}

async fn check_current_os_ownership(owned: &OwnedProxyTarget) -> OwnershipCheck {
    let owned_clone = owned.clone();
    tokio::task::spawn_blocking(move || {
        let global = Sysproxy::get_system_proxy()
            .ok()
            .map(|p| (p.enable, p.host, p.port));
        let pac = Autoproxy::get_auto_proxy().ok().map(|p| (p.enable, p.url));
        classify_os_ownership(
            Some(&owned_clone),
            global.as_ref().map(|(e, h, p)| (*e, h.as_str(), *p)),
            pac.as_ref().map(|(e, u)| (*e, u.as_str())),
        )
    })
    .await
    .unwrap_or(OwnershipCheck::ReadFailed)
}

async fn check_unconfirmed_recovery_safety(
    unconfirmed: &UnconfirmedRecovery,
    snapshot: &PreTakeoverProxySnapshot,
) -> OwnershipCheck {
    let unconfirmed_clone = unconfirmed.clone();
    let snapshot_clone = snapshot.clone();
    tokio::task::spawn_blocking(move || {
        let global = Sysproxy::get_system_proxy()
            .ok()
            .map(|p| (p.enable, p.host, p.port));
        let pac = Autoproxy::get_auto_proxy().ok().map(|p| (p.enable, p.url));
        classify_unconfirmed_recovery_safety(
            &unconfirmed_clone,
            &snapshot_clone,
            global.as_ref().map(|(e, h, p)| (*e, h.as_str(), *p)),
            pac.as_ref().map(|(e, u)| (*e, u.as_str())),
        )
    })
    .await
    .unwrap_or(OwnershipCheck::ReadFailed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TakeoverPreparation {
    Proceed,
    YieldExternallyDisplaced,
}

/// Testable async helper for preparing a takeover baseline on enable (R-P0-01):
/// - Always checks `UnconfirmedRecovery` FIRST (takes precedence over any prior
///   `owned_target`) so mode-switch double failures never bypass OS ownership
///   verification on retry.
/// - Aborts with zero writes on read failure; yields with zero writes if an
///   external app took over; preserves the original snapshot when still safe.
/// - Otherwise captures a fresh pre-takeover snapshot before any OS write.
async fn prepare_takeover_baseline_with<CheckSafety, CheckFuture, Capture, CaptureFuture>(
    owned_target: &TokioMutex<Option<OwnedProxyTarget>>,
    pre_takeover: &TokioMutex<Option<PreTakeoverProxySnapshot>>,
    unconfirmed_recovery: &TokioMutex<Option<UnconfirmedRecovery>>,
    externally_displaced: &AtomicBool,
    check_safety: CheckSafety,
    capture_snapshot: Capture,
) -> Result<TakeoverPreparation>
where
    CheckSafety: FnOnce(UnconfirmedRecovery, PreTakeoverProxySnapshot) -> CheckFuture,
    CheckFuture: std::future::Future<Output = OwnershipCheck>,
    Capture: FnOnce() -> CaptureFuture,
    CaptureFuture: std::future::Future<Output = Option<PreTakeoverProxySnapshot>>,
{
    let pending = {
        let unc = unconfirmed_recovery.lock().await.clone();
        let snap = pre_takeover.lock().await.clone();
        unc.zip(snap)
    };
    if let Some((unconfirmed, snapshot)) = pending {
        match check_safety(unconfirmed, snapshot).await {
            OwnershipCheck::StillOwned => {
                // Keep original `pre_takeover` intact; safe to retry takeover.
                return Ok(TakeoverPreparation::Proceed);
            }
            OwnershipCheck::ExternallyTakenOver => {
                logging!(
                    info,
                    Type::Core,
                    "skipping OS proxy retry takeover because another application took ownership"
                );
                externally_displaced.store(true, Ordering::Release);
                *owned_target.lock().await = None;
                *unconfirmed_recovery.lock().await = None;
                *pre_takeover.lock().await = None;
                return Ok(TakeoverPreparation::YieldExternallyDisplaced);
            }
            OwnershipCheck::ReadFailed => {
                logging!(
                    warn,
                    Type::Core,
                    "failed to verify OS state before retrying takeover after unconfirmed write; preserving snapshot and aborting with zero writes"
                );
                anyhow::bail!("failed to verify OS proxy ownership before retrying takeover");
            }
        }
    }

    let currently_owned = owned_target.lock().await.is_some();
    if currently_owned {
        return Ok(TakeoverPreparation::Proceed);
    }
    if externally_displaced.load(Ordering::Acquire) {
        return Ok(TakeoverPreparation::YieldExternallyDisplaced);
    }

    let Some(captured) = capture_snapshot().await else {
        logging!(
            warn,
            Type::Core,
            "failed to capture pre-takeover OS proxy snapshot; aborting takeover with zero writes"
        );
        anyhow::bail!("failed to read existing OS proxy state before takeover");
    };
    *pre_takeover.lock().await = Some(captured);
    Ok(TakeoverPreparation::Proceed)
}

/// Testable async helper for handling a failed OS proxy write (R-P0-01):
/// - If a partial write landed AND compensation ALSO failed, demotes any prior
///   `owned_target` into `UnconfirmedRecovery.previous_owned` (setting
///   `owned_target = None`) while preserving `pre_takeover` so neither retry
///   nor disable/reset can bypass ownership checks.
/// - Only clears `owned_target` + `pre_takeover` + `unconfirmed_recovery` when
///   compensation ACTUALLY ran and succeeded (or clears freshly captured
///   `pre_takeover` on a zero-write failure with no prior `UnconfirmedRecovery`).
#[allow(clippy::too_many_arguments)]
async fn reconcile_failed_takeover_with<Guard, Compensate, CompensateFuture>(
    owned_target: &TokioMutex<Option<OwnedProxyTarget>>,
    pre_takeover: &TokioMutex<Option<PreTakeoverProxySnapshot>>,
    unconfirmed_recovery: &TokioMutex<Option<UnconfirmedRecovery>>,
    attempted_target: Option<OwnedProxyTarget>,
    error: anyhow::Error,
    earlier_step_completed: bool,
    recover_guard: Guard,
    compensate: Compensate,
) -> anyhow::Error
where
    Guard: FnOnce(AuthoritativeState),
    Compensate: FnOnce() -> CompensateFuture,
    CompensateFuture: std::future::Future<Output = Result<()>>,
{
    let comp_attempted = AtomicBool::new(false);
    let comp_failure = parking_lot::Mutex::new(None::<std::string::String>);
    let failed_outcome = recover_from_failed_write(
        error,
        earlier_step_completed,
        recover_guard,
        || {
            let comp_attempted_ref = &comp_attempted;
            let comp_failure_ref = &comp_failure;
            async move {
                comp_attempted_ref.store(true, Ordering::Release);
                let res = compensate().await;
                if let Err(ref comp_err) = res {
                    *comp_failure_ref.lock() = Some(format!("{comp_err:#}"));
                }
                res
            }
        },
    )
    .await;

    let compensation_ran = comp_attempted.load(Ordering::Acquire);
    let comp_err_reason = comp_failure.into_inner();
    if let Some(reason) = comp_err_reason {
        // R-P0-01: Demote any prior `owned_target` into `UnconfirmedRecovery`
        // so confirmed ownership and unconfirmed state NEVER coexist, and keep
        // `pre_takeover` intact!
        let prior_owned = owned_target.lock().await.take();
        let existing_prev = unconfirmed_recovery
            .lock()
            .await
            .as_ref()
            .and_then(|u| u.previous_owned.clone());
        *unconfirmed_recovery.lock().await = Some(UnconfirmedRecovery {
            previous_owned: prior_owned.or(existing_prev),
            attempted_target,
            reason,
        });
    } else if compensation_ran {
        // Compensation actually ran and restored `pre_takeover` -> clear all ownership & recovery state.
        *owned_target.lock().await = None;
        *pre_takeover.lock().await = None;
        *unconfirmed_recovery.lock().await = None;
    } else {
        // Zero-write failure (`Unchanged`): NEVER discard an earlier unconfirmed
        // recovery or its original `pre_takeover` snapshot!
        let still_unowned = owned_target.lock().await.is_none();
        let has_prior_unconfirmed = unconfirmed_recovery.lock().await.is_some();
        if still_unowned && !has_prior_unconfirmed {
            *pre_takeover.lock().await = None;
        }
    }

    failed_outcome
}

/// Testable async helper to safely recover a preserved `pre_takeover` snapshot
/// after an earlier unconfirmed partial write (R-P0-01):
/// - Drops all mutex guards before awaiting OS reads/writes.
/// - Yields without writing if an external app took over in the meantime.
/// - Preserves snapshot & marker if OS read or restore fails again; clears all
///   only after restoration succeeds.
async fn recover_unconfirmed_snapshot_with<CheckSafety, CheckFuture, Restore, RestoreFuture>(
    owned_target: &TokioMutex<Option<OwnedProxyTarget>>,
    pre_takeover: &TokioMutex<Option<PreTakeoverProxySnapshot>>,
    unconfirmed_recovery: &TokioMutex<Option<UnconfirmedRecovery>>,
    externally_displaced: &AtomicBool,
    check_safety: CheckSafety,
    restore: Restore,
) -> Result<bool>
where
    CheckSafety: FnOnce(UnconfirmedRecovery, PreTakeoverProxySnapshot) -> CheckFuture,
    CheckFuture: std::future::Future<Output = OwnershipCheck>,
    Restore: FnOnce(PreTakeoverProxySnapshot) -> RestoreFuture,
    RestoreFuture: std::future::Future<Output = Result<()>>,
{
    let pending = {
        let unc = unconfirmed_recovery.lock().await.clone();
        let snap = pre_takeover.lock().await.clone();
        unc.zip(snap)
    };
    let Some((unconfirmed, snapshot)) = pending else {
        return Ok(false);
    };

    match check_safety(unconfirmed, snapshot.clone()).await {
        OwnershipCheck::ExternallyTakenOver => {
            logging!(
                info,
                Type::Core,
                "skipping unconfirmed pre-takeover recovery because another application now owns OS proxy"
            );
            externally_displaced.store(true, Ordering::Release);
            *owned_target.lock().await = None;
            *unconfirmed_recovery.lock().await = None;
            *pre_takeover.lock().await = None;
            Ok(true)
        }
        OwnershipCheck::ReadFailed => {
            logging!(
                warn,
                Type::Core,
                "failed to verify OS state before unconfirmed recovery; keeping original snapshot intact"
            );
            anyhow::bail!("failed to verify OS state before recovering unconfirmed pre-takeover snapshot");
        }
        OwnershipCheck::StillOwned => {
            restore(snapshot).await?;
            *owned_target.lock().await = None;
            *pre_takeover.lock().await = None;
            *unconfirmed_recovery.lock().await = None;
            Ok(true)
        }
    }
}

/// Testable async release helper ensuring `pre_takeover` MutexGuard is dropped
/// BEFORE invoking async OS restoration and re-locking to clear both locks
/// (prevents Rust `if let` temporary guard self-deadlock — R-P0-01).
async fn release_owned_snapshot_with<Restore, RestoreFuture>(
    owned_target: &TokioMutex<Option<OwnedProxyTarget>>,
    pre_takeover: &TokioMutex<Option<PreTakeoverProxySnapshot>>,
    restore: Restore,
) -> Result<bool>
where
    Restore: FnOnce(PreTakeoverProxySnapshot) -> RestoreFuture,
    RestoreFuture: std::future::Future<Output = Result<()>>,
{
    let prev_snapshot = { pre_takeover.lock().await.clone() };
    let Some(prev_snapshot) = prev_snapshot else {
        return Ok(false);
    };
    restore(prev_snapshot).await?;
    *owned_target.lock().await = None;
    *pre_takeover.lock().await = None;
    Ok(true)
}

async fn restore_pre_takeover_os_proxy(snapshot: PreTakeoverProxySnapshot) -> Result<()> {
    let steps = proxy_apply_steps(snapshot.global.enable, snapshot.pac.enable);
    tokio::task::spawn_blocking(move || {
        for step in steps {
            match step {
                ProxyApplyStep::Autoproxy => {
                    skip_without_network_service(snapshot.pac.enable, snapshot.pac.set_auto_proxy())?;
                }
                ProxyApplyStep::Sysproxy => {
                    skip_without_network_service(snapshot.global.enable, snapshot.global.set_system_proxy())?;
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .map_err(|error| anyhow::Error::from(error).context("system proxy restore task did not finish"))?
}

pub(crate) struct Sysopt {
    // Owns the proxy target pair; every reader and writer goes through this lock.
    proxy_state_lock: TokioMutex<(Sysproxy, Autoproxy)>,
    // Records the exact OS proxy target this instance last applied, if any (R-P0-01).
    owned_target: TokioMutex<Option<OwnedProxyTarget>>,
    // Captures the pre-takeover OS proxy/PAC state so exit/disable restores it (R-P0-01).
    pre_takeover: TokioMutex<Option<PreTakeoverProxySnapshot>>,
    // Tracks unconfirmed partial-write compensation so `pre_takeover` is preserved (R-P0-01).
    unconfirmed_recovery: TokioMutex<Option<UnconfirmedRecovery>>,
    // Set when an external app took over OS proxy so restart replays yield cleanly (R-P0-01).
    externally_displaced: AtomicBool,
    reset_sysproxy: AtomicBool,
    guard: TokioMutex<GuardMonitor>,
}

impl Default for Sysopt {
    fn default() -> Self {
        Self {
            proxy_state_lock: TokioMutex::new((Sysproxy::default(), Autoproxy::default())),
            owned_target: TokioMutex::new(None),
            pre_takeover: TokioMutex::new(None),
            unconfirmed_recovery: TokioMutex::new(None),
            externally_displaced: AtomicBool::new(false),
            reset_sysproxy: AtomicBool::new(false),
            guard: TokioMutex::new(GuardMonitor::new(GuardType::None, Duration::from_secs(30))),
        }
    }
}

#[cfg(target_os = "windows")]
static DEFAULT_BYPASS: &str = "localhost;127.*;192.168.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;*.local;<local>";
#[cfg(target_os = "windows")]
static BYPASS_SEPARATOR: &str = ";";
#[cfg(target_os = "linux")]
static DEFAULT_BYPASS: &str = "localhost,127.0.0.1,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,::1";
#[cfg(any(target_os = "linux", target_os = "macos"))]
static BYPASS_SEPARATOR: &str = ",";
#[cfg(target_os = "macos")]
static DEFAULT_BYPASS: &str = crate::constants::sysproxy::MACOS_DEFAULT_BYPASS;

pub(super) fn format_bypass(use_default: bool, custom_bypass: &str) -> String {
    if custom_bypass.is_empty() {
        DEFAULT_BYPASS.into()
    } else if use_default {
        format!("{DEFAULT_BYPASS}{BYPASS_SEPARATOR}{custom_bypass}").into()
    } else {
        custom_bypass.into()
    }
}

async fn get_bypass() -> String {
    let verge = Config::verge().await.latest_arc();
    let use_default = verge.use_default_bypass.unwrap_or(true);
    let custom_bypass = verge.system_proxy_bypass.as_deref().unwrap_or("");

    format_bypass(use_default, custom_bypass)
}

singleton!(Sysopt, SYSOPT);

impl Sysopt {
    fn new() -> Self {
        Self::default()
    }

    /// Stop the guard and return whether it drained.
    async fn drain_guard(guard: &GuardMonitor) -> bool {
        let idle = guard.shutdown();
        let drained = idle.wait_timeout(GUARD_DRAIN_TIMEOUT).await;
        if !drained {
            logging!(
                warn,
                Type::Core,
                "the system proxy guard did not finish within {GUARD_DRAIN_TIMEOUT:?}"
            );
        }
        drained
    }

    /// Stop the guard before handing OS proxy ownership elsewhere.
    pub(super) async fn stop_proxy_guard(&self) -> bool {
        let guard = self.guard.lock().await;
        Self::drain_guard(&guard).await
    }

    /// Reconcile guard state with configuration and report success.
    pub(super) async fn refresh_guard(&self) -> bool {
        logging!(info, Type::Core, "Refreshing system proxy guard...");
        let verge = Config::verge().await.latest_arc();
        let mut guard = self.guard.lock().await;
        if !verge.enable_system_proxy.unwrap_or_default() {
            logging!(info, Type::Core, "System proxy is disabled.");
            let _drained = Self::drain_guard(&guard).await;
            return true;
        }
        if !verge.enable_proxy_guard.unwrap_or_default() {
            logging!(info, Type::Core, "System proxy guard is disabled.");
            let _drained = Self::drain_guard(&guard).await;
            return true;
        }
        // R27-01d: Never start/run the periodic proxy guard while original Clash Verge is active.
        let mutex_blocked = !matches!(
            tokio::task::spawn_blocking(|| {
                crate::core::runtime_mutex::check_before_takeover("refresh_proxy_guard")
            })
            .await,
            Ok(Ok(_))
        );
        if mutex_blocked {
            logging!(
                warn,
                Type::Core,
                "Stopping system proxy guard due to original Clash Verge runtime conflict"
            );
            let _drained = Self::drain_guard(&guard).await;
            return false;
        }
        logging!(
            info,
            Type::Core,
            "Updating system proxy with duration: {} seconds",
            verge.proxy_guard_duration.unwrap_or(30)
        );
        guard.set_interval(Duration::from_secs(verge.proxy_guard_duration.unwrap_or(30)));
        logging!(info, Type::Core, "Starting system proxy guard...");
        if !guard.start() {
            logging!(
                warn,
                Type::Core,
                "the system proxy guard refused to start; a previous run has not finished"
            );
        }
        while guard.get_state().is_pendding() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // `start()` false may also mean a guard was already running.
        !guard.get_state().is_stopped()
    }

    /// Reconcile the guard with the authoritative state.
    fn recover_guard_after_failure(guard: &mut GuardMonitor, state: AuthoritativeState, was_running: bool) {
        match state {
            AuthoritativeState::Unchanged if was_running => {
                let restarted = guard.start();
                if !restarted {
                    logging!(
                        warn,
                        Type::Core,
                        "the system proxy guard refused to start again after a failed write; it is not running"
                    );
                }
            }
            AuthoritativeState::Unchanged => {}
            AuthoritativeState::Unknown => {
                guard.set_guard_type(GuardType::None);
            }
        }
    }

    /// Wait for any in-progress `update_sysproxy` to finish, so that a
    /// subsequent read of OS-level sysproxy state sees a fully applied
    /// configuration instead of a partially-applied one (e.g. SOCKS already
    /// disabled but HTTP still enabled mid-transition).
    pub(crate) async fn wait_idle(&self) {
        let _ = self.proxy_state_lock.lock().await;
    }

    /// Handles the `!sys_enable` ownership check and pre-takeover restoration.
    /// Returns `Ok(true)` if disable/restore completed or safely yielded;
    /// returns `Ok(false)` only when still owned with no snapshot and caller
    /// should fall through to clearing OS proxies.
    async fn try_clear_owned_sysproxy(&self, guard: &mut GuardMonitor) -> Result<bool> {
        self.externally_displaced.store(false, Ordering::Release);
        // R-P0-01: Unconfirmed recovery ALWAYS takes precedence over any
        // prior `owned_target` so half-written mode switches are verified
        // consistently and never misclassified as external takeover.
        if recover_unconfirmed_snapshot_with(
            &self.owned_target,
            &self.pre_takeover,
            &self.unconfirmed_recovery,
            &self.externally_displaced,
            |unc, snap| async move { check_unconfirmed_recovery_safety(&unc, &snap).await },
            restore_pre_takeover_os_proxy,
        )
        .await?
        {
            guard.set_guard_type(GuardType::None);
            return Ok(true);
        }
        let mut owned = self.owned_target.lock().await;
        let Some(prev_owned) = owned.as_ref() else {
            guard.set_guard_type(GuardType::None);
            return Ok(true);
        };
        match check_current_os_ownership(prev_owned).await {
            OwnershipCheck::ExternallyTakenOver => {
                logging!(
                    info,
                    Type::Core,
                    "skipping OS proxy clear because another application took ownership"
                );
                *owned = None;
                *self.pre_takeover.lock().await = None;
                guard.set_guard_type(GuardType::None);
                Ok(true)
            }
            OwnershipCheck::ReadFailed => {
                logging!(
                    warn,
                    Type::Core,
                    "failed to inspect OS proxy ownership before clear; aborting without overwriting"
                );
                guard.set_guard_type(GuardType::None);
                anyhow::bail!("failed to verify OS proxy ownership before clearing");
            }
            OwnershipCheck::StillOwned => {
                let prev_snapshot = { self.pre_takeover.lock().await.clone() };
                if let Some(snapshot) = prev_snapshot {
                    restore_pre_takeover_os_proxy(snapshot).await?;
                    *owned = None;
                    *self.pre_takeover.lock().await = None;
                    guard.set_guard_type(GuardType::None);
                    return Ok(true);
                }
                drop(owned);
                Ok(false)
            }
        }
    }

    async fn ensure_runtime_mutex_clear(sys_enable: bool) -> Result<()> {
        if !sys_enable {
            return Ok(());
        }
        tokio::task::spawn_blocking(|| {
            crate::core::runtime_mutex::check_before_takeover("enable_system_proxy")
        })
        .await
        .map_err(|err| anyhow::anyhow!("runtime mutex check task failed: {err}"))??;
        Ok(())
    }

    /// init the sysproxy
    #[allow(
        clippy::significant_drop_tightening,
        reason = "the proxy state lock must stay held until the OS write finishes; wait_idle relies on it"
    )]
    pub(super) async fn update_sysproxy(&self) -> Result<()> {
        let mut proxy_state = self.proxy_state_lock.lock().await;
        let verge = Config::verge().await.latest_arc();
        // Configured, not live: this runs while the Core is being started or restarted, and
        // asking a Core that is not up yet would only fall back here anyway.
        let port = MixedPort::desired().await;
        let pac_port = server::embedded_server_port()?;
        let bypass = get_bypass().await;

        let (sys_enable, pac_enable, proxy_host, proxy_guard) = (
            verge.enable_system_proxy.unwrap_or_default(),
            verge.proxy_auto_config.unwrap_or_default(),
            verge.proxy_host.as_deref().unwrap_or("127.0.0.1"),
            verge.enable_proxy_guard.unwrap_or_default(),
        );

        let (sys, auto, guard_type) = {
            let (sys, auto) = &mut *proxy_state;
            sys.host = proxy_host.into();
            sys.port = port;
            sys.bypass = bypass.into();
            auto.url = format!("http://{proxy_host}:{pac_port}/commands/pac");

            // `enable_system_proxy` is the master switch.
            // When disabled, force clear both global proxy and PAC at OS level.
            let guard_type = if !sys_enable {
                sys.enable = false;
                auto.enable = false;
                GuardType::None
            } else if pac_enable {
                sys.enable = false;
                auto.enable = true;
                if proxy_guard {
                    GuardType::Autoproxy(auto.clone())
                } else {
                    GuardType::None
                }
            } else {
                sys.enable = true;
                auto.enable = false;
                if proxy_guard {
                    GuardType::Sysproxy(sys.clone())
                } else {
                    GuardType::None
                }
            };

            (sys.clone(), auto.clone(), guard_type)
        };

        // R27-01d: Enforce bidirectional runtime mutual exclusion with original
        // Clash Verge BEFORE acquiring/writing OS system proxy state!
        Self::ensure_runtime_mutex_clear(sys_enable).await?;

        let mut guard = self.guard.lock().await;

        // Drain the guard before any OS read or write.
        let guard_was_running = !guard.get_state().is_stopped();
        let idle = guard.shutdown();
        let drained = idle.wait_timeout(GUARD_DRAIN_TIMEOUT).await;

        // R-P0-01: When system proxy is disabled, never touch the OS proxy/PAC
        // unless this instance actually took ownership and still owns it; when
        // still owned, restore the pre-takeover OS snapshot if one was captured.
        if !sys_enable {
            if self.try_clear_owned_sysproxy(&mut guard).await? {
                return Ok(());
            }
        } else {
            // R-P0-01: Verify ownership & baseline before touching OS on enable
            // (including yielding cleanly if an external app took over during or
            // after an earlier unconfirmed partial write).
            let prep = prepare_takeover_baseline_with(
                &self.owned_target,
                &self.pre_takeover,
                &self.unconfirmed_recovery,
                &self.externally_displaced,
                |unc, snap| async move { check_unconfirmed_recovery_safety(&unc, &snap).await },
                capture_pre_takeover_snapshot,
            )
            .await;
            match prep {
                Ok(TakeoverPreparation::Proceed) => {}
                Ok(TakeoverPreparation::YieldExternallyDisplaced) => {
                    logging!(
                        info,
                        Type::Core,
                        "skipping OS proxy re-apply because an external application took ownership"
                    );
                    guard.set_guard_type(GuardType::None);
                    return Ok(());
                }
                Err(err) => {
                    guard.set_guard_type(GuardType::None);
                    return Err(err);
                }
            }
        }

        // A slow guard does not stop the write, but it does make the OS read untrustworthy.
        if cfg!(target_os = "macos")
            && drained
            && current_os_proxy_state(sys.clone(), auto.clone()).await == OsProxyState::AlreadyApplied
        {
            guard.set_guard_type(guard_type);
            return Ok(());
        }

        let apply_steps = proxy_apply_steps(sys.enable, auto.enable);
        let next_owned_target = if !sys_enable {
            None
        } else if pac_enable {
            Some(OwnedProxyTarget::Pac {
                url: auto.url.clone(),
            })
        } else {
            Some(OwnedProxyTarget::Global {
                host: sys.host.clone(),
                port: sys.port,
            })
        };

        // Prepare compensation: if a pre-takeover OS snapshot exists (e.g. original
        // Clash Verge had PAC or global proxy ON), restore THAT snapshot on partial
        // write failure instead of blindly disabling both proxies (R-P0-01).
        let compensation_snapshot = { self.pre_takeover.lock().await.clone() };
        let compensation = {
            let (mut off_sys, mut off_auto) = (sys.clone(), auto.clone());
            off_sys.enable = false;
            off_auto.enable = false;
            (off_sys, off_auto)
        };

        // Only a step that actually wrote is evidence the OS changed; a skipped one is not.
        let applied = tokio::task::spawn_blocking(move || {
            let mut earlier_step_reached_os = false;
            for step in apply_steps {
                let written = match step {
                    ProxyApplyStep::Autoproxy => skip_without_network_service(auto.enable, auto.set_auto_proxy()),
                    ProxyApplyStep::Sysproxy => skip_without_network_service(sys.enable, sys.set_system_proxy()),
                };
                match written {
                    Ok(reached_os) => earlier_step_reached_os |= reached_os,
                    Err(error) => return Err((earlier_step_reached_os, error)),
                }
            }
            Ok(())
        })
        .await;

        let (earlier_step_completed, error) = match applied {
            Ok(Ok(())) => {
                if next_owned_target.is_none() {
                    *self.pre_takeover.lock().await = None;
                }
                *self.owned_target.lock().await = next_owned_target;
                *self.unconfirmed_recovery.lock().await = None;
                guard.set_guard_type(guard_type);
                return Ok(());
            }
            Ok(Err(failure)) => failure,
            Err(error) => (
                false,
                anyhow::Error::from(error).context("the system proxy write task did not finish"),
            ),
        };

        let failed_outcome = reconcile_failed_takeover_with(
            &self.owned_target,
            &self.pre_takeover,
            &self.unconfirmed_recovery,
            next_owned_target,
            error,
            earlier_step_completed,
            |state| Self::recover_guard_after_failure(&mut guard, state, guard_was_running),
            || async move {
                if let Some(snapshot) = compensation_snapshot {
                    restore_pre_takeover_os_proxy(snapshot).await
                } else {
                    disable_all_proxies(compensation.0, compensation.1).await
                }
            },
        )
        .await;
        Err(failed_outcome)
    }

    /// reset the sysproxy
    #[allow(
        clippy::significant_drop_tightening,
        reason = "the proxy state lock must stay held until the disable finishes; wait_idle relies on it"
    )]
    pub(super) async fn reset_sysproxy(&self) -> Result<()> {
        if self
            .reset_sysproxy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Ok(());
        }
        let _reset_sysproxy = DropGuard::new((), |()| {
            self.reset_sysproxy.store(false, Ordering::SeqCst);
        });
        let mut proxy_state = self.proxy_state_lock.lock().await;
        let guard = self.guard.lock().await;
        let drained = Self::drain_guard(&guard).await;

        // R-P0-01: Always check unconfirmed recovery FIRST (takes precedence over
        // any prior `owned_target`), then check normal ownership before clearing.
        if recover_unconfirmed_snapshot_with(
            &self.owned_target,
            &self.pre_takeover,
            &self.unconfirmed_recovery,
            &self.externally_displaced,
            |unc, snap| async move { check_unconfirmed_recovery_safety(&unc, &snap).await },
            restore_pre_takeover_os_proxy,
        )
        .await?
        {
            return Ok(());
        }
        let owned_snapshot = self.owned_target.lock().await.clone();
        let Some(prev_owned) = owned_snapshot else {
            return Ok(());
        };
        match check_current_os_ownership(&prev_owned).await {
            OwnershipCheck::ExternallyTakenOver => {
                logging!(
                    info,
                    Type::Core,
                    "skipping reset_sysproxy because OS proxy is no longer owned by this client"
                );
                self.externally_displaced.store(true, Ordering::Release);
                *self.owned_target.lock().await = None;
                *self.pre_takeover.lock().await = None;
                return Ok(());
            }
            OwnershipCheck::ReadFailed => {
                logging!(
                    warn,
                    Type::Core,
                    "failed to read OS proxy ownership during reset_sysproxy; skipping write conservatively"
                );
                anyhow::bail!("failed to verify OS proxy ownership during reset");
            }
            OwnershipCheck::StillOwned => {}
        }

        // R-P0-01: Drop `pre_takeover` MutexGuard before awaiting OS restoration
        // and re-locking to clear (verified via timeout async test).
        if release_owned_snapshot_with(&self.owned_target, &self.pre_takeover, restore_pre_takeover_os_proxy).await? {
            return Ok(());
        }

        // 直接关闭所有代理
        let (sys, auto) = {
            let (sys, auto) = &mut *proxy_state;
            sys.enable = false;
            auto.enable = false;
            (sys.clone(), auto.clone())
        };

        // The match is trustworthy only after the guard drained.
        if cfg!(target_os = "macos")
            && drained
            && current_os_proxy_state(sys.clone(), auto.clone()).await == OsProxyState::AlreadyApplied
        {
            *self.owned_target.lock().await = None;
            *self.pre_takeover.lock().await = None;
            return Ok(());
        }

        let outcome = disable_until_the_last_write_is_ours(
            drained,
            || disable_all_proxies(sys.clone(), auto.clone()),
            || Self::drain_guard(&guard),
        )
        .await;
        if outcome.is_ok() {
            *self.owned_target.lock().await = None;
            *self.pre_takeover.lock().await = None;
        }
        outcome
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, reason = "tests assert by panicking")]
mod tests {
    use super::{
        AtomicBool, AuthoritativeState, BYPASS_SEPARATOR, DEFAULT_BYPASS, Duration, Ordering, OsProxyState,
        OwnedProxyTarget, OwnershipCheck, PreTakeoverProxySnapshot, ProxyApplyStep, SystemProxyStateUnknown,
        TakeoverPreparation, TokioMutex, UnconfirmedRecovery, authoritative_state, authoritative_state_from,
        classify_os_ownership, classify_os_proxy_state, classify_unconfirmed_recovery_safety, disable_both,
        disable_until_the_last_write_is_ours, first_failure, format_bypass, prepare_takeover_baseline_with,
        proxy_apply_steps, reconcile_failed_takeover_with, recover_from_failed_write,
        recover_unconfirmed_snapshot_with, release_owned_snapshot_with, restoration_plan, should_clear_owned_os_proxy,
        target_is_already_in_place,
    };
    use parking_lot::Mutex;
    use std::collections::VecDeque;
    use sysproxy::{Autoproxy, Sysproxy};

    #[test]
    fn ownership_guard_never_clears_unowned_or_externally_taken_over_os_proxy() {
        // 1. Original app has global proxy enabled; this app never took ownership -> zero writes
        assert!(!should_clear_owned_os_proxy(
            None,
            Some((true, "127.0.0.1", 7897)),
            Some((false, "")),
        ));
        // 2. Original app has PAC enabled; this app never took ownership -> zero writes
        assert!(!should_clear_owned_os_proxy(
            None,
            Some((false, "", 0)),
            Some((true, "http://127.0.0.1:33331/commands/pac")),
        ));
        // 3. This app owns global proxy on 127.0.0.1:7898 and OS still matches -> safe to restore
        let owned_global = OwnedProxyTarget::Global {
            host: "127.0.0.1".to_owned(),
            port: 7898,
        };
        assert_eq!(
            classify_os_ownership(
                Some(&owned_global),
                Some((true, "127.0.0.1", 7898)),
                Some((false, "")),
            ),
            OwnershipCheck::StillOwned
        );
        // 4. External app took over global proxy to port 7897 -> ExternallyTakenOver (zero writes)
        assert_eq!(
            classify_os_ownership(
                Some(&owned_global),
                Some((true, "127.0.0.1", 7897)),
                Some((false, "")),
            ),
            OwnershipCheck::ExternallyTakenOver
        );
        // 5. OS read failure -> ReadFailed (conservative; never misclassified as lost ownership)
        assert_eq!(
            classify_os_ownership(Some(&owned_global), None, Some((false, ""))),
            OwnershipCheck::ReadFailed
        );
        // 6. Pre-takeover restoration preserves original global proxy / PAC ordering
        let prev_global = PreTakeoverProxySnapshot {
            global: Sysproxy {
                enable: true,
                host: "127.0.0.1".into(),
                port: 7897,
                bypass: DEFAULT_BYPASS.into(),
            },
            pac: Autoproxy::default(),
        };
        assert_eq!(
            restoration_plan(Some(&prev_global)),
            ([ProxyApplyStep::Autoproxy, ProxyApplyStep::Sysproxy], true, false)
        );
        let prev_pac = PreTakeoverProxySnapshot {
            global: Sysproxy::default(),
            pac: Autoproxy {
                enable: true,
                url: "http://127.0.0.1:33331/commands/pac".into(),
            },
        };
        assert_eq!(
            restoration_plan(Some(&prev_pac)),
            ([ProxyApplyStep::Sysproxy, ProxyApplyStep::Autoproxy], false, true)
        );
    }

    #[tokio::test]
    async fn release_owned_snapshot_completes_without_mutex_self_deadlock() {
        let owned = TokioMutex::new(Some(OwnedProxyTarget::Global {
            host: "127.0.0.1".to_owned(),
            port: 7898,
        }));
        let pre = TokioMutex::new(Some(PreTakeoverProxySnapshot {
            global: Sysproxy {
                enable: true,
                host: "127.0.0.1".into(),
                port: 7897,
                bypass: DEFAULT_BYPASS.into(),
            },
            pac: Autoproxy::default(),
        }));
        let restored_port = Mutex::new(None);
        let outcome = tokio::time::timeout(
            Duration::from_secs(1),
            release_owned_snapshot_with(&owned, &pre, |snap| {
                let target = &restored_port;
                async move {
                    *target.lock() = Some(snap.global.port);
                    Ok(())
                }
            }),
        )
        .await
        .expect("release_owned_snapshot_with must not self-deadlock")
        .expect("restore should succeed");
        assert!(outcome);
        assert_eq!(*restored_port.lock(), Some(7897));
        assert!(owned.lock().await.is_none());
        assert!(pre.lock().await.is_none());
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn unconfirmed_partial_write_preserves_original_pac_snapshot_until_confirmed_recovery() {
        let original_pac_url = "http://127.0.0.1:33331/commands/pac";
        let original_snapshot = PreTakeoverProxySnapshot {
            global: Sysproxy::default(),
            pac: Autoproxy {
                enable: true,
                url: original_pac_url.into(),
            },
        };
        let owned = TokioMutex::new(None);
        let pre = TokioMutex::new(Some(original_snapshot.clone()));
        let unconfirmed = TokioMutex::new(None::<UnconfirmedRecovery>);
        let externally_displaced = AtomicBool::new(false);
        let attempted = OwnedProxyTarget::Global {
            host: "127.0.0.1".to_owned(),
            port: 7898,
        };

        // Step 1 disabled PAC (earlier_step_completed = true), step 2 global write
        // failed, AND compensation restore ALSO failed -> pre_takeover MUST stay intact!
        let err = reconcile_failed_takeover_with(
            &owned,
            &pre,
            &unconfirmed,
            Some(attempted.clone()),
            refused(),
            true,
            |_| {},
            || async { anyhow::bail!("compensation PAC restore failed") },
        )
        .await;
        assert!(SystemProxyStateUnknown::is_in(&err));
        assert!(owned.lock().await.is_none());
        assert_eq!(
            pre.lock().await.as_ref().map(|s| (s.pac.enable, s.pac.url.as_str())),
            Some((true, original_pac_url))
        );
        assert!(unconfirmed.lock().await.is_some());

        let unc_record = unconfirmed
            .lock()
            .await
            .clone()
            .expect("unconfirmed recovery must be recorded");
        // If an external app takes over to another port before recovery, classify as ExternallyTakenOver
        assert_eq!(
            classify_unconfirmed_recovery_safety(
                &unc_record,
                &original_snapshot,
                Some((true, "127.0.0.1", 9999)),
                Some((false, "")),
            ),
            OwnershipCheck::ExternallyTakenOver
        );
        // When OS still holds our half-written disabled state, classify as safe (StillOwned)
        assert_eq!(
            classify_unconfirmed_recovery_safety(
                &unc_record,
                &original_snapshot,
                Some((false, "", 0)),
                Some((false, "")),
            ),
            OwnershipCheck::StillOwned
        );

        // Now recovery succeeds -> original PAC restored AND both snapshot & marker clear cleanly!
        let restored_pac = Mutex::new(None);
        let recovered = recover_unconfirmed_snapshot_with(
            &owned,
            &pre,
            &unconfirmed,
            &externally_displaced,
            |unc, snap| async move {
                classify_unconfirmed_recovery_safety(&unc, &snap, Some((false, "", 0)), Some((false, "")))
            },
            |snap| {
                let target = &restored_pac;
                async move {
                    *target.lock() = Some((snap.pac.enable, snap.pac.url));
                    Ok(())
                }
            },
        )
        .await
        .expect("confirmed recovery should succeed");
        assert!(recovered);
        assert_eq!(*restored_pac.lock(), Some((true, original_pac_url.into())));
        assert!(pre.lock().await.is_none());
        assert!(unconfirmed.lock().await.is_none());
        assert!(!externally_displaced.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn unconfirmed_recovery_yields_with_zero_writes_when_external_app_took_over() {
        let original_snapshot = PreTakeoverProxySnapshot {
            global: Sysproxy::default(),
            pac: Autoproxy {
                enable: true,
                url: "http://127.0.0.1:33331/commands/pac".into(),
            },
        };
        let owned = TokioMutex::new(None);
        let pre = TokioMutex::new(Some(original_snapshot));
        let unconfirmed = TokioMutex::new(Some(UnconfirmedRecovery {
            previous_owned: None,
            attempted_target: Some(OwnedProxyTarget::Global {
                host: "127.0.0.1".to_owned(),
                port: 7898,
            }),
            reason: "compensation failed".to_owned(),
        }));
        let externally_displaced = AtomicBool::new(false);
        let restore_called = Mutex::new(false);

        let handled = recover_unconfirmed_snapshot_with(
            &owned,
            &pre,
            &unconfirmed,
            &externally_displaced,
            |unc, snap| async move {
                classify_unconfirmed_recovery_safety(&unc, &snap, Some((true, "127.0.0.1", 9999)), Some((false, "")))
            },
            |_| {
                let flag = &restore_called;
                async move {
                    *flag.lock() = true;
                    Ok(())
                }
            },
        )
        .await
        .expect("external takeover should yield cleanly");
        assert!(handled);
        assert!(!*restore_called.lock());
        assert!(externally_displaced.load(Ordering::Acquire));
        assert!(pre.lock().await.is_none());
        assert!(unconfirmed.lock().await.is_none());
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn double_failure_then_zero_write_retry_failure_still_recovers_original_pac() {
        let original_pac_url = "http://127.0.0.1:33331/commands/pac";
        let original_snapshot = PreTakeoverProxySnapshot {
            global: Sysproxy::default(),
            pac: Autoproxy {
                enable: true,
                url: original_pac_url.into(),
            },
        };
        let owned = TokioMutex::new(None);
        let pre = TokioMutex::new(Some(original_snapshot.clone()));
        let unconfirmed = TokioMutex::new(None::<UnconfirmedRecovery>);
        let externally_displaced = AtomicBool::new(false);
        let attempted = OwnedProxyTarget::Global {
            host: "127.0.0.1".to_owned(),
            port: 7898,
        };

        // 1. First takeover: step 1 wrote, step 2 failed, compensation failed.
        let _ = reconcile_failed_takeover_with(
            &owned,
            &pre,
            &unconfirmed,
            Some(attempted.clone()),
            refused(),
            true,
            |_| {},
            || async { anyhow::bail!("initial compensation failed") },
        )
        .await;
        assert!(unconfirmed.lock().await.is_some());
        assert!(pre.lock().await.is_some());

        // 2. Retry enable verifies OS safety -> Proceed (preserving original PAC snapshot),
        //    then step 1 fails BEFORE any write (`Unchanged`, compensation does NOT run).
        let prep = prepare_takeover_baseline_with(
            &owned,
            &pre,
            &unconfirmed,
            &externally_displaced,
            |unc, snap| async move {
                classify_unconfirmed_recovery_safety(&unc, &snap, Some((false, "", 0)), Some((false, "")))
            },
            || async { panic!("must NOT re-capture half-written OS state as baseline") },
        )
        .await
        .expect("safe retry should proceed");
        assert_eq!(prep, TakeoverPreparation::Proceed);

        let _ = reconcile_failed_takeover_with(
            &owned,
            &pre,
            &unconfirmed,
            Some(attempted),
            refused(),
            false,
            |_| {},
            || async { panic!("zero-write Unchanged failure must not invoke compensation") },
        )
        .await;
        // Original PAC snapshot and unconfirmed marker MUST survive the zero-write retry!
        assert_eq!(
            pre.lock().await.as_ref().map(|s| (s.pac.enable, s.pac.url.as_str())),
            Some((true, original_pac_url))
        );
        assert!(unconfirmed.lock().await.is_some());

        // 3. Subsequent disable/reset still recovers the original PAC and clears state.
        let restored_pac = Mutex::new(None);
        let recovered = recover_unconfirmed_snapshot_with(
            &owned,
            &pre,
            &unconfirmed,
            &externally_displaced,
            |unc, snap| async move {
                classify_unconfirmed_recovery_safety(&unc, &snap, Some((false, "", 0)), Some((false, "")))
            },
            |snap| {
                let target = &restored_pac;
                async move {
                    *target.lock() = Some((snap.pac.enable, snap.pac.url));
                    Ok(())
                }
            },
        )
        .await
        .expect("reset recovery should succeed");
        assert!(recovered);
        assert_eq!(*restored_pac.lock(), Some((true, original_pac_url.into())));
        assert!(pre.lock().await.is_none());
        assert!(unconfirmed.lock().await.is_none());
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn double_failure_then_external_takeover_yields_on_retry_enable_with_zero_writes() {
        let original_snapshot = PreTakeoverProxySnapshot {
            global: Sysproxy::default(),
            pac: Autoproxy {
                enable: true,
                url: "http://127.0.0.1:33331/commands/pac".into(),
            },
        };
        let owned = TokioMutex::new(None);
        let pre = TokioMutex::new(Some(original_snapshot));
        let unconfirmed = TokioMutex::new(None::<UnconfirmedRecovery>);
        let externally_displaced = AtomicBool::new(false);
        let attempted = OwnedProxyTarget::Global {
            host: "127.0.0.1".to_owned(),
            port: 7898,
        };

        // 1. Double failure leaves unconfirmed recovery + original PAC snapshot.
        let _ = reconcile_failed_takeover_with(
            &owned,
            &pre,
            &unconfirmed,
            Some(attempted),
            refused(),
            true,
            |_| {},
            || async { anyhow::bail!("compensation failed") },
        )
        .await;

        // 2. External app takes over OS proxy to 127.0.0.1:9999 before retry enable.
        //    Retry MUST yield with zero writes and set externally_displaced = true.
        let prep = prepare_takeover_baseline_with(
            &owned,
            &pre,
            &unconfirmed,
            &externally_displaced,
            |unc, snap| async move {
                classify_unconfirmed_recovery_safety(&unc, &snap, Some((true, "127.0.0.1", 9999)), Some((false, "")))
            },
            || async { panic!("must not capture when externally displaced") },
        )
        .await
        .expect("external takeover should yield cleanly");
        assert_eq!(prep, TakeoverPreparation::YieldExternallyDisplaced);
        assert!(externally_displaced.load(Ordering::Acquire));
        assert!(pre.lock().await.is_none());
        assert!(unconfirmed.lock().await.is_none());

        // 3. Subsequent auto-replay enable continues yielding cleanly.
        let replay = prepare_takeover_baseline_with(
            &owned,
            &pre,
            &unconfirmed,
            &externally_displaced,
            |_, _| async { panic!("already externally displaced") },
            || async { panic!("must not capture while externally displaced") },
        )
        .await
        .expect("replay should continue yielding");
        assert_eq!(replay, TakeoverPreparation::YieldExternallyDisplaced);
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn owned_global_switch_to_pac_double_failure_demotes_ownership_and_guards_all_paths() {
        let original_global_port = 7897;
        let original_snapshot = PreTakeoverProxySnapshot {
            global: Sysproxy {
                enable: true,
                host: "127.0.0.1".into(),
                port: original_global_port,
                bypass: DEFAULT_BYPASS.into(),
            },
            pac: Autoproxy::default(),
        };
        let owned_global = OwnedProxyTarget::Global {
            host: "127.0.0.1".to_owned(),
            port: 7898,
        };
        let attempted_pac = OwnedProxyTarget::Pac {
            url: "http://127.0.0.1:33333/commands/pac".to_owned(),
        };

        // --- Branch A: Read failure preserves snapshot; half-written OS recovers original snapshot ---
        {
            let owned = TokioMutex::new(Some(owned_global.clone()));
            let pre = TokioMutex::new(Some(original_snapshot.clone()));
            let unconfirmed = TokioMutex::new(None::<UnconfirmedRecovery>);
            let externally_displaced = AtomicBool::new(false);

            // Switching Global -> PAC: step 1 disabled Global, step 2 PAC write & compensation failed.
            let err = reconcile_failed_takeover_with(
                &owned,
                &pre,
                &unconfirmed,
                Some(attempted_pac.clone()),
                refused(),
                true,
                |_| {},
                || async { anyhow::bail!("compensation restore failed") },
            )
            .await;
            assert!(SystemProxyStateUnknown::is_in(&err));
            // Old `owned_target` MUST be demoted to None and preserved inside `unconfirmed_recovery`!
            assert!(owned.lock().await.is_none());
            let unc_val = unconfirmed.lock().await.clone().expect("must record unconfirmed recovery");
            assert_eq!(unc_val.previous_owned, Some(owned_global.clone()));
            assert_eq!(unc_val.attempted_target, Some(attempted_pac.clone()));
            assert!(pre.lock().await.is_some());

            // Read failure during retry AND during reset must abort conservatively and preserve evidence.
            assert!(
                prepare_takeover_baseline_with(
                    &owned,
                    &pre,
                    &unconfirmed,
                    &externally_displaced,
                    |unc, snap| async move { classify_unconfirmed_recovery_safety(&unc, &snap, None, Some((false, ""))) },
                    || async { panic!("must not capture on read failure") },
                )
                .await
                .is_err()
            );
            assert!(pre.lock().await.is_some());
            assert!(unconfirmed.lock().await.is_some());

            assert!(
                recover_unconfirmed_snapshot_with(
                    &owned,
                    &pre,
                    &unconfirmed,
                    &externally_displaced,
                    |unc, snap| async move { classify_unconfirmed_recovery_safety(&unc, &snap, None, Some((false, ""))) },
                    |_| async { panic!("must not restore on read failure") },
                )
                .await
                .is_err()
            );
            assert!(pre.lock().await.is_some());
            assert!(unconfirmed.lock().await.is_some());

            // When OS still holds our half-written disabled state, disable/reset restores original Global 7897!
            let restored_port = Mutex::new(None);
            let recovered = recover_unconfirmed_snapshot_with(
                &owned,
                &pre,
                &unconfirmed,
                &externally_displaced,
                |unc, snap| async move {
                    classify_unconfirmed_recovery_safety(&unc, &snap, Some((false, "", 0)), Some((false, "")))
                },
                |snap| {
                    let target = &restored_port;
                    async move {
                        *target.lock() = Some(snap.global.port);
                        Ok(())
                    }
                },
            )
            .await
            .expect("half-written state should recover original snapshot");
            assert!(recovered);
            assert_eq!(*restored_port.lock(), Some(original_global_port));
            assert!(owned.lock().await.is_none());
            assert!(pre.lock().await.is_none());
            assert!(unconfirmed.lock().await.is_none());
        }

        // --- Branch B: External app takes over after Global->PAC double failure -> retry yields 0 writes ---
        {
            let owned = TokioMutex::new(Some(owned_global));
            let pre = TokioMutex::new(Some(original_snapshot));
            let unconfirmed = TokioMutex::new(None::<UnconfirmedRecovery>);
            let externally_displaced = AtomicBool::new(false);

            let _ = reconcile_failed_takeover_with(
                &owned,
                &pre,
                &unconfirmed,
                Some(attempted_pac),
                refused(),
                true,
                |_| {},
                || async { anyhow::bail!("compensation restore failed") },
            )
            .await;
            assert!(owned.lock().await.is_none());

            let prep = prepare_takeover_baseline_with(
                &owned,
                &pre,
                &unconfirmed,
                &externally_displaced,
                |unc, snap| async move {
                    classify_unconfirmed_recovery_safety(
                        &unc,
                        &snap,
                        Some((true, "127.0.0.1", 9999)),
                        Some((false, "")),
                    )
                },
                || async { panic!("must not capture when externally displaced") },
            )
            .await
            .expect("retry after external takeover must yield cleanly");
            assert_eq!(prep, TakeoverPreparation::YieldExternallyDisplaced);
            assert!(externally_displaced.load(Ordering::Acquire));
            assert!(owned.lock().await.is_none());
            assert!(pre.lock().await.is_none());
            assert!(unconfirmed.lock().await.is_none());
        }
    }

    #[cfg(target_os = "macos")]
    use super::skip_without_network_service;

    #[cfg(target_os = "macos")]
    #[test]
    fn a_machine_with_no_network_service_has_nothing_to_turn_off() {
        for missing in [
            sysproxy::Error::NoActiveNetworkService,
            sysproxy::Error::NetworkInterface,
        ] {
            assert_eq!(skip_without_network_service(false, Err(missing)).ok(), Some(false));
        }
        assert_eq!(skip_without_network_service(false, Ok(())).ok(), Some(true));
        assert!(skip_without_network_service(false, Err(sysproxy::Error::RequiresAdminPrivileges)).is_err());
    }

    /// Enabling the global proxy disables PAC first; that skipped step must not look like a write.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_skipped_step_is_not_evidence_that_the_os_was_touched() {
        let skipped = skip_without_network_service(false, Err(sysproxy::Error::NoActiveNetworkService));
        let earlier_step_reached_os = skipped.unwrap_or(true);
        assert!(!earlier_step_reached_os);

        let failed = skip_without_network_service(true, Err(sysproxy::Error::NoActiveNetworkService))
            .err()
            .unwrap_or_else(|| anyhow::anyhow!("enabling without a network service must fail"));

        assert_eq!(
            authoritative_state(&failed, earlier_step_reached_os),
            AuthoritativeState::Unchanged
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn turning_the_proxy_on_without_a_network_service_still_fails() {
        assert!(skip_without_network_service(true, Err(sysproxy::Error::NoActiveNetworkService)).is_err());
        assert!(skip_without_network_service(true, Err(sysproxy::Error::NetworkInterface)).is_err());
    }

    #[test]
    fn empty_custom_bypass_uses_defaults() {
        assert_eq!(format_bypass(false, ""), DEFAULT_BYPASS);
    }

    #[test]
    fn custom_bypass_can_replace_defaults() {
        assert_eq!(format_bypass(false, "example.com"), "example.com");
    }

    #[test]
    fn default_and_custom_bypass_use_platform_separator() {
        assert_eq!(
            format_bypass(true, "example.com"),
            format!("{DEFAULT_BYPASS}{BYPASS_SEPARATOR}example.com")
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_default_and_custom_bypass_use_semicolon() {
        assert_eq!(
            format_bypass(true, "example.com"),
            format!("{DEFAULT_BYPASS};example.com")
        );
    }

    async fn record_disable_sequence(
        drained: bool,
        second_drain: bool,
        disable_answers: &[bool],
    ) -> (Vec<&'static str>, bool) {
        let calls = Mutex::new(Vec::new());
        let remaining = Mutex::new(disable_answers.iter().copied().collect::<VecDeque<bool>>());
        let result = disable_until_the_last_write_is_ours(
            drained,
            || {
                calls.lock().push("disable");
                let succeeds = remaining.lock().pop_front().unwrap_or(true);
                async move {
                    if succeeds {
                        Ok(())
                    } else {
                        anyhow::bail!("networksetup refused")
                    }
                }
            },
            || {
                calls.lock().push("drain");
                async move { second_drain }
            },
        )
        .await;
        (calls.into_inner(), result.is_ok())
    }

    fn failure_text(result: anyhow::Result<()>) -> std::string::String {
        result.map_or_else(|error| format!("{error:#}"), |()| "no failure".to_owned())
    }

    #[test]
    fn every_proxy_kind_is_attempted_even_after_one_of_them_failed() {
        let attempted = Mutex::new(Vec::new());

        let failed = disable_both(
            || {
                attempted.lock().push("global proxy");
                Err(anyhow::anyhow!("global refused"))
            },
            || {
                attempted.lock().push("PAC");
                Err(anyhow::anyhow!("PAC refused"))
            },
        );

        assert_eq!(&*attempted.lock(), &["global proxy", "PAC"]);
        assert_eq!(failure_text(failed), "global refused");
    }

    #[test]
    fn a_later_failure_is_still_reported_when_the_first_one_succeeded() {
        let failed = first_failure([("global proxy", Ok(())), ("PAC", Err(anyhow::anyhow!("PAC refused")))]);

        assert_eq!(failure_text(failed), "PAC refused");
    }

    #[test]
    fn nothing_is_reported_when_every_kind_went_through() {
        assert!(first_failure([("global proxy", Ok(())), ("PAC", Ok(()))]).is_ok());
    }

    struct Recovery {
        guard_told: Option<AuthoritativeState>,
        compensated: bool,
        state_unknown: bool,
        #[cfg(not(target_os = "linux"))]
        message: String,
    }

    async fn record_recovery(error: anyhow::Error, earlier_step_completed: bool, compensation_works: bool) -> Recovery {
        let guard_told = Mutex::new(None);
        let compensated = Mutex::new(false);
        let recovered = recover_from_failed_write(
            error,
            earlier_step_completed,
            |state| *guard_told.lock() = Some(state),
            || {
                *compensated.lock() = true;
                async move {
                    if compensation_works {
                        Ok(())
                    } else {
                        anyhow::bail!("the compensation was refused too")
                    }
                }
            },
        )
        .await;

        Recovery {
            guard_told: *guard_told.lock(),
            compensated: *compensated.lock(),
            state_unknown: SystemProxyStateUnknown::is_in(&recovered),
            #[cfg(not(target_os = "linux"))]
            message: format!("{recovered:#}"),
        }
    }

    fn refused() -> anyhow::Error {
        anyhow::Error::new(sysproxy::Error::ProxyWrite {
            progress: sysproxy::WriteProgress::new(0, 7),
            source: Box::new(sysproxy::Error::RequiresAdminPrivileges),
        })
    }

    fn partly_written() -> anyhow::Error {
        anyhow::Error::new(sysproxy::Error::ProxyWrite {
            progress: sysproxy::WriteProgress::new(3, 7),
            source: Box::new(sysproxy::Error::RequiresAdminPrivileges),
        })
    }

    #[tokio::test]
    async fn a_failure_that_wrote_nothing_is_not_compensated_for() {
        let recovery = record_recovery(refused(), false, true).await;

        assert!(!recovery.compensated);
        assert_eq!(recovery.guard_told, Some(AuthoritativeState::Unchanged));
        assert!(!recovery.state_unknown);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn nothing_on_linux_ever_reaches_the_destructive_row() {
        for earlier_step_completed in [false, true] {
            let recovery = record_recovery(partly_written(), earlier_step_completed, true).await;

            assert!(!recovery.compensated, "{earlier_step_completed}");
            assert_eq!(recovery.guard_told, Some(AuthoritativeState::Unchanged));
            assert!(!recovery.state_unknown);
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn a_failure_that_wrote_something_forces_the_proxy_off() {
        let recovery = record_recovery(partly_written(), false, true).await;

        assert!(recovery.compensated);
        assert_eq!(recovery.guard_told, Some(AuthoritativeState::Unknown));
        assert!(recovery.state_unknown);
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn a_compensation_that_fails_does_not_replace_the_diagnosis() {
        let recovery = record_recovery(partly_written(), false, false).await;

        assert!(recovery.compensated);
        assert!(recovery.message.contains("admin privileges"));
        assert!(!recovery.message.contains("the compensation was refused too"));
        assert!(recovery.state_unknown);
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn an_earlier_setter_that_finished_reaches_the_second_row_too() {
        let recovery = record_recovery(refused(), true, true).await;

        assert!(recovery.compensated);
        assert_eq!(recovery.guard_told, Some(AuthoritativeState::Unknown));
        assert!(recovery.state_unknown);
    }

    #[tokio::test]
    async fn a_drained_guard_needs_only_one_write() {
        assert_eq!(
            record_disable_sequence(true, true, &[true]).await,
            (vec!["disable"], true)
        );
    }

    #[tokio::test]
    async fn a_write_that_raced_the_guard_is_repeated_after_it_finishes() {
        assert_eq!(
            record_disable_sequence(false, true, &[true, true]).await,
            (vec!["disable", "drain", "disable"], true)
        );
    }

    #[tokio::test]
    async fn a_second_write_that_fails_on_its_own_is_still_reported() {
        assert_eq!(
            record_disable_sequence(false, true, &[true, false]).await,
            (vec!["disable", "drain", "disable"], false)
        );
    }

    #[tokio::test]
    async fn a_guard_that_never_finishes_still_gets_the_proxy_disabled() {
        assert_eq!(
            record_disable_sequence(false, false, &[true, true]).await,
            (vec!["disable", "drain", "disable"], true)
        );
    }

    #[tokio::test]
    async fn a_refused_write_stops_before_waiting_on_anything() {
        assert_eq!(
            record_disable_sequence(false, true, &[false]).await,
            (vec!["disable"], false)
        );
    }

    #[test]
    fn a_failure_with_nothing_written_leaves_the_old_guard_worth_restoring() {
        let refused = anyhow::Error::new(sysproxy::Error::RequiresAdminPrivileges);

        assert_eq!(authoritative_state(&refused, false), AuthoritativeState::Unchanged);
    }

    #[test]
    fn where_a_successful_setter_proves_nothing_no_failure_is_destructive() {
        let strongest_evidence = anyhow::Error::new(sysproxy::Error::ProxyWrite {
            progress: sysproxy::WriteProgress::new(3, 7),
            source: Box::new(sysproxy::Error::RequiresAdminPrivileges),
        });

        for earlier_step_completed in [false, true] {
            assert_eq!(
                authoritative_state_from(false, &strongest_evidence, earlier_step_completed),
                AuthoritativeState::Unchanged,
                "{earlier_step_completed}"
            );
        }
    }

    fn holding_global(port: u16) -> sysproxy::ProxySnapshot {
        let endpoint = || sysproxy::ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port,
            enable: true,
            switched_on: true,
        };
        sysproxy::ProxySnapshot {
            socks: endpoint(),
            http: endpoint(),
            https: endpoint(),
            auto: sysproxy::Autoproxy {
                url: std::string::String::new(),
                enable: false,
            },
            auto_switched_on: false,
            bypass: "localhost".to_owned(),
        }
    }

    fn holding_nothing() -> sysproxy::ProxySnapshot {
        let off = || sysproxy::ProxyEndpoint {
            host: std::string::String::new(),
            port: 0,
            enable: false,
            switched_on: false,
        };
        sysproxy::ProxySnapshot {
            socks: off(),
            http: off(),
            https: off(),
            auto: sysproxy::Autoproxy {
                url: std::string::String::new(),
                enable: false,
            },
            auto_switched_on: false,
            bypass: std::string::String::new(),
        }
    }

    fn global_target(port: u16) -> Sysproxy {
        Sysproxy {
            enable: true,
            host: "127.0.0.1".to_owned(),
            port,
            bypass: "localhost".to_owned(),
        }
    }

    fn pac_mode_target() -> Sysproxy {
        Sysproxy {
            enable: false,
            ..global_target(7897)
        }
    }

    fn pac_off() -> Autoproxy {
        Autoproxy {
            url: std::string::String::new(),
            enable: false,
        }
    }

    #[test]
    fn a_proxy_the_os_already_points_at_needs_no_write() {
        assert!(target_is_already_in_place(
            &holding_global(7897),
            &global_target(7897),
            &pac_off()
        ));
    }

    #[test]
    fn a_proxy_pointing_at_a_different_port_still_has_to_be_written() {
        assert!(!target_is_already_in_place(
            &holding_global(7897),
            &global_target(7898),
            &pac_off()
        ));
    }

    #[test]
    fn a_pac_target_asks_the_pac_question_and_not_the_global_one() {
        let pac = Autoproxy {
            url: "http://127.0.0.1:33333/commands/pac".to_owned(),
            enable: true,
        };
        let mut os_holds_pac = holding_nothing();
        os_holds_pac.auto = pac.clone();
        os_holds_pac.auto_switched_on = true;
        os_holds_pac.bypass = "localhost".to_owned();

        assert!(target_is_already_in_place(&os_holds_pac, &pac_mode_target(), &pac));
    }

    #[test]
    fn a_pac_target_whose_bypass_changed_still_has_to_be_written() {
        let pac = Autoproxy {
            url: "http://127.0.0.1:33333/commands/pac".to_owned(),
            enable: true,
        };
        let mut os_holds_pac = holding_nothing();
        os_holds_pac.auto = pac.clone();
        os_holds_pac.auto_switched_on = true;
        os_holds_pac.bypass = "localhost,example.com".to_owned();

        assert!(!target_is_already_in_place(&os_holds_pac, &pac_mode_target(), &pac));
    }

    #[test]
    fn a_switch_left_on_over_nothing_is_not_already_disabled() {
        let mut stranded = holding_nothing();
        stranded.http = sysproxy::ProxyEndpoint {
            host: std::string::String::new(),
            port: 0,
            enable: false,
            switched_on: true,
        };

        assert!(!target_is_already_in_place(
            &stranded,
            &Sysproxy {
                enable: false,
                ..global_target(7897)
            },
            &pac_off()
        ));
    }

    #[test]
    fn a_target_of_nothing_does_not_ask_about_the_bypass_list() {
        let mut os_holds_nothing = holding_nothing();
        os_holds_nothing.bypass = "something.else".to_owned();

        assert!(target_is_already_in_place(
            &os_holds_nothing,
            &Sysproxy {
                enable: false,
                ..global_target(7897)
            },
            &pac_off()
        ));
    }

    #[test]
    fn a_target_of_nothing_asks_whether_the_os_holds_nothing() {
        let nothing_wanted = Sysproxy {
            enable: false,
            ..global_target(7897)
        };

        assert!(target_is_already_in_place(
            &holding_nothing(),
            &nothing_wanted,
            &pac_off()
        ));
        assert!(!target_is_already_in_place(
            &holding_global(7897),
            &nothing_wanted,
            &pac_off()
        ));
    }

    #[test]
    fn only_a_snapshot_that_agrees_with_the_target_skips_the_write() {
        assert_eq!(classify_os_proxy_state(Ok(true)), OsProxyState::AlreadyApplied);
        assert_eq!(classify_os_proxy_state(Ok(false)), OsProxyState::DifferentOrUnknown);
    }

    #[test]
    fn a_failed_read_never_counts_as_agreement() {
        assert_eq!(
            classify_os_proxy_state(Err(anyhow::anyhow!("read failed"))),
            OsProxyState::DifferentOrUnknown
        );
    }

    #[test]
    fn pure_sysproxy_mode_clears_pac_before_enabling_global_proxy() {
        assert_eq!(
            proxy_apply_steps(true, false),
            [ProxyApplyStep::Autoproxy, ProxyApplyStep::Sysproxy]
        );
    }

    #[test]
    fn pac_mode_clears_global_proxy_before_enabling_pac() {
        assert_eq!(
            proxy_apply_steps(false, true),
            [ProxyApplyStep::Sysproxy, ProxyApplyStep::Autoproxy]
        );
    }

    #[test]
    fn disabled_mode_clears_global_proxy_before_pac() {
        assert_eq!(
            proxy_apply_steps(false, false),
            [ProxyApplyStep::Sysproxy, ProxyApplyStep::Autoproxy]
        );
    }
}
