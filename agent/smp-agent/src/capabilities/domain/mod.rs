// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Joining the school's Active Directory domain by itself (docs/agent.md,
//! "Domain join"; docs/domainjoin.md). Off unless the server's config has a
//! `domainjoin` section with `"enabled": true` (config.rs has the format).
//!
//! The flow, for an approved PC the server wants in the domain:
//!   1. the server's config says `blob: true` (it has made this PC's computer account and
//!      the offline-join data);
//!   2. the agent fetches the data once (`POST /api/v1/domainjoin/agent/blob`), applies it
//!      to the running Windows *in memory* (`NetRequestOfflineDomainJoin`; nothing is ever
//!      written to disk, the buffers are wiped) and sets SyncForegroundPolicy = 1;
//!   3. it restarts Windows when that disturbs nobody (rules.rs: nobody logged on, or at
//!      the nightly time with every session locked or abandoned);
//!   4. after the restart the PC is `joined`.
//!
//! Every change of state is reported (`POST /api/v1/domainjoin/agent/report`).
//!
//! The reverse (`leave: true` in the section: a retired PC, or the Domain module switched
//! off) is the same dance: unjoin locally (the computer account stays), restart, `left`.
//!
//! What it never does: join Windows Home (it can't), rename the PC (a name that is no
//! valid NetBIOS name is reported as `invalid_name`), touch a PC that is in another
//! domain, restart without a successful join, or write the join data anywhere.
//!
//!   config.rs   the section, parsed strictly
//!   blob.rs     the join data (savefile -> binary), wiped after use
//!   rules.rs    plain decisions: editions, names, when a restart is allowed, restart detection
//!   store.rs    domainjoin.json: a join (or leave) that waits for its restart (survives agent restarts)
//!   api.rs      the two signed requests, behind a trait
//!   backend.rs  the operating system, behind a trait (Windows: platform/win/domain.rs)
//!   engine.rs   the state machine; tested with fakes (tests.rs)
//!
//! `leave_on_uninstall` (below) is the one thing outside the engine: a manual
//! `smp-agent uninstall` leaves the domain too, but only one this agent joined the PC to.

pub mod api;
pub mod backend;
pub mod blob;
pub mod config;
pub mod engine;
pub mod rules;
pub mod store;

#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;

use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Instant;

use serde_json::Value;

use crate::core::api::Client;
use crate::core::capability::Capability;
use api::{JoinApi, Report, ServerApi, State};
use backend::{DomainBackend, Membership};
use config::Parsed;
use engine::Engine;
use store::{Saved, Store};

enum Message {
    Config(Parsed),
    Stop,
}

pub struct Domain {
    to_worker: Option<Sender<Message>>,
    worker: Option<JoinHandle<()>>,
}

impl Domain {
    /// `state_dir`: where domainjoin.json is kept. `backend`: `platform::domain_backend()`.
    pub fn new(client: Arc<Client>, state_dir: &Path, backend: Box<dyn DomainBackend>) -> Self {
        Self::with_parts(Arc::new(ServerApi(client)), backend, state_dir)
    }

    pub fn with_parts(api: Arc<dyn JoinApi>, backend: Box<dyn DomainBackend>, state_dir: &Path) -> Self {
        if !backend.available() {
            return Self { to_worker: None, worker: None }; // no domains here: no thread either
        }
        let (to_worker, inbox) = mpsc::channel();
        let engine = Engine::new(api, backend, Store::new(state_dir));
        let worker = std::thread::Builder::new()
            .name("domain".into())
            .spawn(move || run(engine, inbox))
            .map_err(|e| log::error!("domain: can't start its thread: {e}"))
            .ok();
        Self { to_worker: Some(to_worker), worker }
    }
}

/// What a manual uninstall did about the PC's domain.
#[cfg_attr(not(any(windows, test)), allow(dead_code))] // only `smp-agent uninstall` (Windows) calls it
#[derive(Debug, PartialEq, Eq)]
pub enum UninstallLeave {
    /// A workgroup (or no domain support here): nothing to do.
    NotInDomain,
    /// The PC stays in `domain`: SMP didn't join it (`by_older_agent`: nothing says who did,
    /// so a PC joined before this note existed ends up here until the service has seen its domain config).
    Stays { domain: String, by_older_agent: bool },
    /// A join to `domain` waits for the PC's restart: Windows still shows a workgroup, so
    /// nothing can be unjoined, and after the restart the PC is in the domain without the agent.
    JoinWaiting(String),
    /// An earlier leave already waits for the restart.
    AlreadyLeaving(String),
    /// Unjoined; takes effect at the next restart. `report`: whether SMP was told.
    Left { domain: String, report: Result<(), String> },
    /// Reading the membership or leaving failed (the uninstall goes on).
    Failed(String),
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))] // only `smp-agent uninstall` (Windows) calls it
enum Decision {
    NotInDomain,
    JoinWaiting(String),
    AlreadyLeaving(String),
    Leave,
    Stays { domain: String, by_older_agent: bool },
}

/// Pure: leave only a domain this agent joined the PC to (SMP's own DC), never twice.
#[cfg_attr(not(any(windows, test)), allow(dead_code))] // only `smp-agent uninstall` (Windows) calls it
/// `waiting_join`: the domain of a join that has not had its restart yet.
fn decide(membership: &Membership, saved: &Saved, waiting_join: Option<String>) -> Decision {
    match membership {
        Membership::NotJoined => waiting_join.map_or(Decision::NotInDomain, Decision::JoinWaiting),
        Membership::Domain(d) if saved.leave_pending.is_some() => Decision::AlreadyLeaving(d.clone()),
        Membership::Domain(d) if saved.joined_by_us(d) => Decision::Leave,
        Membership::Domain(d) => Decision::Stays { domain: d.clone(), by_older_agent: saved.joined_domain.is_none() },
    }
}

/// Manual `smp-agent uninstall` (the service is stopped): leave the domain if this agent
/// joined the PC to it, write the engine's leave note (an agent that is still there finishes
/// the report after the restart) and tell the server `left_pending_reboot`, best effort.
/// Never restarts the PC. `api` is None when the agent has no identity to sign with.
#[cfg_attr(not(any(windows, test)), allow(dead_code))] // only `smp-agent uninstall` (Windows) calls it
pub fn leave_on_uninstall(backend: &dyn DomainBackend, api: Option<&dyn JoinApi>, state_dir: &Path) -> UninstallLeave {
    if !backend.available() {
        return UninstallLeave::NotInDomain;
    }
    let membership = match backend.membership() {
        Ok(m) => m,
        Err(e) => return UninstallLeave::Failed(format!("can't read the domain membership: {e:#}")),
    };
    let store = Store::new(state_dir);
    let saved = store.load();
    let up = backend.uptime();
    let waiting_join = saved
        .pending
        .as_ref()
        .filter(|p| !up.is_some_and(|up| rules::restarted_since(p, up, backend.unix_now(), backend.boot_time())))
        .map(|p| p.domain.clone());
    match decide(&membership, &saved, waiting_join) {
        Decision::NotInDomain => UninstallLeave::NotInDomain,
        Decision::JoinWaiting(d) => UninstallLeave::JoinWaiting(d),
        Decision::AlreadyLeaving(d) => UninstallLeave::AlreadyLeaving(d),
        Decision::Stays { domain, by_older_agent } => UninstallLeave::Stays { domain, by_older_agent },
        Decision::Leave => {
            if let Err(e) = backend.leave() {
                return UninstallLeave::Failed(format!("leaving the domain failed: {e:#}"));
            }
            let domain = saved.joined_domain.clone().unwrap_or_default();
            let pending = engine::pending_now(backend, &domain);
            if let Err(e) = store.save(&Saved { leave_pending: Some(pending), ..saved }) {
                log::warn!("domain: can't write domainjoin.json: {e}");
            }
            let report = Report { state: State::LeftPendingReboot, domain: Some(domain.clone()), edition: backend.edition(), error: None };
            let report = match api {
                Some(api) => api.report(&report).map_err(|e| e.to_string()),
                None => Err("this agent has no identity".into()),
            };
            UninstallLeave::Left { domain, report }
        }
    }
}

fn run(mut engine: Engine, inbox: Receiver<Message>) {
    loop {
        let wait = engine.tick(Instant::now());
        match inbox.recv_timeout(wait) {
            Ok(Message::Config(parsed)) => engine.apply(parsed),
            Ok(Message::Stop) | Err(RecvTimeoutError::Disconnected) => return,
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

impl Capability for Domain {
    fn name(&self) -> &'static str {
        "domain"
    }

    /// The server module that sends the config is called "domainjoin".
    fn section(&self) -> &'static str {
        "domainjoin"
    }

    fn apply_config(&mut self, section: Option<&Value>) {
        if let Some(tx) = &self.to_worker {
            let _ = tx.send(Message::Config(config::parse(section)));
        }
    }

    /// The server only asks a PC to leave the domain when it sees this marker.
    fn features(&self) -> &'static [&'static str] {
        &["domain_leave"]
    }

    /// Ends the thread. A join or restart that is already under way is not undone.
    fn stop(&mut self) {
        if let Some(tx) = self.to_worker.take() {
            let _ = tx.send(Message::Stop);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
