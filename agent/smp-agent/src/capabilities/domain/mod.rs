// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Joining the school's Active Directory domain by itself (Phase 9 of
//! docs/plans/domain-tunnel-roadmap.md). Off unless the server's config has a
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
use api::{JoinApi, ServerApi};
use backend::DomainBackend;
use config::Parsed;
use engine::Engine;
use store::Store;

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
