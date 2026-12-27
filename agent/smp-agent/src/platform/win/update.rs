// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Installing an agent update on Windows (the checks happen before: capabilities/update.rs).
//!
//! Windows can't overwrite a running exe, but it can rename one. So, in
//! C:\Program Files\SMP (only administrators can write there; we run as SYSTEM):
//!
//!   1. smp-agent.exe (running) -> smp-agent.old.exe, the checked download -> smp-agent.exe
//!   2. start `smp-agent.old.exe update-watch --to <version>`: the watcher, our own (old)
//!      code, outside the service. It stops the service and starts it again: the new exe
//!      now runs, with a new session helper (tray icon) too.
//!   3. the new version confirms in update.json once it reached the server; the watcher
//!      sees that and ends. Later the new version deletes smp-agent.old.exe (clean_up).
//!   4. no confirmation within 3 minutes (or the service couldn't be restarted with the new
//!      exe): the watcher stops the service, moves the new exe aside (smp-agent.failed.exe,
//!      until the next clean-up) and puts a copy of the old one in its place, records the
//!      failure (that version waits 6 hours, longer if it fails again) and starts the
//!      service again. A copy, so the old exe is still there if anything goes wrong; if the
//!      copy fails the new exe goes back, so smp-agent.exe always exists. Whatever fails on
//!      the way, the watcher ends by starting the service.
//!
//! Left alone (e.g. the PC was switched off or restarted during steps 1 to 4, which ends
//! the watcher): the new exe runs at the next start, and clean_up sees its update still
//! unconfirmed from an earlier boot. It starts the watcher again (step 2 onwards: one more
//! service restart, then 3 minutes to confirm), so a version that can't reach the server is
//! still undone. If the watcher never restarted the service, clean_up notices the stale
//! pending update after 10 minutes and restarts it. Boots are told apart by the boot time
//! of platform/win/mod.rs and the 10 minutes are counted on a monotonic clock: a correction
//! of the PC's clock changes neither. Only the moment between the two renames of step 1
//! leaves no smp-agent.exe; the domain's repair script (samba-dc/gpo) reinstalls an agent
//! whose program is missing.

use std::ffi::OsStr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use windows_service::service::{Service, ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::service::{stop_and_wait, SERVICE_NAME};
use crate::core::api::AGENT_VERSION;
use crate::core::update::{self, unix_now, UpdateState};

const OLD: &str = "smp-agent.old.exe";
const FAILED: &str = "smp-agent.failed.exe";
const DOWNLOAD: &str = "smp-agent.download.exe";
const CONFIRM_WITHIN: Duration = Duration::from_secs(180);
const STALE_AFTER: Duration = Duration::from_secs(600);

const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

fn program_dir() -> Result<PathBuf> {
    crate::platform::exe_path().parent().map(Path::to_path_buf).context("the agent's folder")
}

/// Next to the exe (Program Files: not writable by users), so the swap is a rename.
pub fn staging_path(_state_dir: &Path) -> Result<PathBuf> {
    Ok(program_dir()?.join(DOWNLOAD))
}

pub fn install(staging: &Path, to: &str, state_dir: &Path) -> Result<()> {
    let dir = program_dir()?;
    let exe = dir.join("smp-agent.exe");
    let old = dir.join(OLD);
    if old.exists() {
        std::fs::remove_file(&old).context("an earlier update's smp-agent.old.exe is still in use")?;
    }
    // The boot this happens in: a restart before the new version confirms is recognised by
    // it (clean_up), whatever the PC's clock does meanwhile.
    let update_path = update::path_in(state_dir);
    let mut state = UpdateState::load(&update_path);
    if let Some(p) = state.pending.as_mut().filter(|p| p.to == to) {
        p.boot = super::boot_time();
        state.save(&update_path).context("recording the update's boot")?;
    }
    std::fs::rename(&exe, &old).context("moving the running agent aside")?;
    if let Err(e) = std::fs::rename(staging, &exe) {
        let _ = std::fs::rename(&old, &exe);
        return Err(e).context("putting the new agent in place");
    }
    if let Err(e) = spawn_watcher(&old, state_dir, to) {
        let _ = std::fs::rename(&exe, staging);
        let _ = std::fs::rename(&old, &exe);
        return Err(e).context("starting the update watcher");
    }
    log::info!("agent {to} is in place; the watcher restarts the service with it");
    Ok(())
}

/// Start `old` (the previous version's exe) as the watcher of the update to `to`.
fn spawn_watcher(old: &Path, state_dir: &Path, to: &str) -> std::io::Result<()> {
    // The watcher must outlive this service process: its own process group, no console,
    // and out of any job the service runs in (if that job allows it).
    let state = state_dir.join("agent.json");
    let spawn = |flags: u32| {
        Command::new(old)
            .arg("--state")
            .arg(&state)
            .args(["update-watch", "--to", to])
            .creation_flags(flags)
            .spawn()
    };
    spawn(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB)
        .or_else(|_| spawn(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP))
        .map(|_| ())
}

/// When this boot of Windows began (unix seconds; see platform/win/mod.rs, boot_time).
fn boot_unix() -> u64 {
    super::boot_time().unwrap_or(0)
}

/// `smp-agent update-watch --to <version>` (started by `install` or `clean_up`, never by hand).
pub fn watch(to: &str, state_path: &Path) -> Result<()> {
    let state_dir = state_path.parent().context("state folder")?;
    let update_path = update::path_in(state_dir);
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::START)?;

    log::info!("update {AGENT_VERSION} -> {to}: restarting the service");
    let restarted = stop_and_wait(&service)
        .and_then(|()| service.start(&[] as &[&OsStr]).context("starting the service with the new agent"));
    if let Err(e) = restarted {
        log::error!("couldn't restart the service with agent {to}: {e:#}; going back to {AGENT_VERSION}");
        return roll_back(&service, to, &update_path, &format!("the service couldn't be restarted with it: {e:#}"));
    }

    let deadline = Instant::now() + CONFIRM_WITHIN;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(2));
        if UpdateState::load(&update_path).pending.is_some_and(|p| p.to == to && p.confirmed) {
            log::info!("update to {to} done: the new agent reached the server");
            return Ok(());
        }
    }

    log::error!("agent {to} didn't reach the server within {} s; going back to {AGENT_VERSION}", CONFIRM_WITHIN.as_secs());
    roll_back(&service, to, &update_path, &format!("didn't reach the server within {} s", CONFIRM_WITHIN.as_secs()))
}

/// Back to this (the old) version. Whatever fails on the way, an smp-agent.exe stays in
/// place and the service is started again at the end.
fn roll_back(service: &Service, to: &str, update_path: &Path, reason: &str) -> Result<()> {
    if let Err(e) = stop_and_wait(service) {
        log::warn!("{e:#}; going back anyway"); // renaming a running exe works
    }
    let put_back = put_old_back();
    match &put_back {
        Ok(()) => {
            let mut state = UpdateState::load(update_path);
            let pause = state.record_failure(to, reason, unix_now());
            if let Err(e) = state.save(update_path) {
                log::warn!("couldn't record the failed update: {e:#}");
            }
            if state.failed.as_ref().is_some_and(update::Failed::gave_up) {
                log::error!("back at agent {AGENT_VERSION}; this build of {to} failed {} times and isn't tried again (only another build or version the server offers is)",
                            update::FAILED_GIVE_UP_AFTER);
            } else {
                log::info!("back at agent {AGENT_VERSION}; {to} is tried again in {} hours (or when the server offers another version)",
                           pause / 3600);
            }
        }
        // the new version stays, still unconfirmed: the next boot watches it again (clean_up)
        Err(e) => log::error!("couldn't put agent {AGENT_VERSION} back: {e:#}; agent {to} stays"),
    }
    let started = start(service);
    if let Err(e) = &started {
        log::error!("{e:#}");
    }
    put_back.and(started)
}

/// smp-agent.exe (the new version) -> smp-agent.failed.exe, and a copy of this exe (the old
/// version, running as smp-agent.old.exe) in its place. If the copy fails, the new version
/// goes back: there is always an smp-agent.exe for the service to start.
fn put_old_back() -> Result<()> {
    let dir = program_dir()?; // we run as smp-agent.old.exe, in the same folder
    let exe = dir.join("smp-agent.exe");
    let failed = dir.join(FAILED);
    let _ = std::fs::remove_file(&failed);
    std::fs::rename(&exe, &failed).context("moving the new agent aside")?;
    // on the disk before the service starts it: a power cut right after must not leave an empty program
    let copied = std::fs::copy(crate::platform::exe_path(), &exe)
        .and_then(|_| std::fs::OpenOptions::new().write(true).open(&exe)?.sync_all());
    if let Err(e) = copied {
        let _ = std::fs::remove_file(&exe); // half a copy
        if let Err(back) = std::fs::rename(&failed, &exe) {
            log::error!("couldn't put the new agent back either: {back}");
        }
        return Err(e).context("putting the old agent back");
    }
    Ok(())
}

/// Start the service (a few tries: it may still be stopping); running already is fine.
fn start(service: &Service) -> Result<()> {
    let mut last = None;
    for _ in 0..5 {
        match service.start(&[] as &[&OsStr]) {
            Ok(()) => return Ok(()),
            Err(e) => {
                if service.query_status().is_ok_and(|s| s.current_state == ServiceState::Running) {
                    return Ok(());
                }
                last = Some(e);
                std::thread::sleep(Duration::from_secs(3));
            }
        }
    }
    Err(anyhow::anyhow!("couldn't start the service again: {}", last.map(|e| e.to_string()).unwrap_or_default()))
}

/// Has the update to `to`, started by this version, been pending without a restart for
/// STALE_AFTER? Counted on a monotonic clock, from when this process first saw it pending.
fn stale(to: &str) -> bool {
    static SEEN: Mutex<Option<(String, Instant)>> = Mutex::new(None);
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    match seen.as_ref() {
        Some((version, at)) if version == to => at.elapsed() > STALE_AFTER,
        _ => {
            *seen = Some((to.to_string(), Instant::now()));
            false
        }
    }
}

/// Every 30 s from the update thread: remove leftovers once nothing needs them, finish an
/// update the watcher never restarted us for, and watch again an update whose watcher a
/// restart of the computer ended.
pub fn clean_up(state_dir: &Path, state_path: &Path) {
    let Ok(dir) = program_dir() else { return };
    let mut state = UpdateState::load(state_path);
    if state.unwatched(boot_unix()) {
        let Some(p) = state.pending.as_mut() else { return };
        let to = p.to.clone();
        // Recorded first: the watcher restarts the service, and the next start must not see
        // this update as unwatched again (it is, from now, in this boot).
        p.since = unix_now();
        p.boot = super::boot_time();
        if let Err(e) = state.save(state_path) {
            log::warn!("couldn't record the new watch of the update to {to}: {e:#}");
            return;
        }
        let old = dir.join(OLD);
        if !old.exists() {
            log::warn!("the update to {to} hasn't reached the server yet, and the previous version is gone: it can't be undone");
            return;
        }
        log::warn!("a restart interrupted the update to {to} before it reached the server; watching it again (back to the previous version if it doesn't within {} s)",
                   CONFIRM_WITHIN.as_secs());
        if let Err(e) = spawn_watcher(&old, state_dir, &to) {
            log::warn!("couldn't start the update watcher again: {e}");
        }
        return;
    }
    match &state.pending {
        Some(p) if p.confirmed && p.to == AGENT_VERSION => {
            // The watcher may still be running from smp-agent.old.exe for a moment.
            let gone = |name: &str| std::fs::remove_file(dir.join(name)).is_ok() || !dir.join(name).exists();
            if gone(OLD) && gone(FAILED) && gone(DOWNLOAD) {
                state.pending = None;
                let _ = state.save(state_path);
            }
        }
        Some(p) if !p.confirmed && p.from == AGENT_VERSION && stale(&p.to) => {
            log::warn!("the update to {} didn't restart the agent; restarting it now", p.to);
            super::restart_self();
        }
        Some(_) => {}
        None => {
            for name in [OLD, FAILED, DOWNLOAD] {
                let _ = std::fs::remove_file(dir.join(name));
            }
        }
    }
}
