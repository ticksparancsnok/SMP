// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The agent's DNS resolver: a forwarding resolver on 127.0.0.1:53 and [::1]:53 (UDP and
//! TCP) that sends every lookup of the PC to the school's sinkhole, so that site blocking
//! works at school and away from it (docs/agent.md, "DNS resolver").
//! It tries the sinkhole directly on the LAN, then through the device tunnel, then over
//! DNS-over-HTTPS to the SMP server, and keeps a cache.
//!
//! Off unless the server's config has an `agentdns` section with `"enabled": true`
//! (config.rs has the format). The last good section is kept as `dns.json` in the state
//! folder, so the resolver starts at boot before the first heartbeat.
//!
//! On Windows (`platform/win/dns.rs`) the backend also points the physical adapters at the
//! resolver (with a snapshot to restore, `adapters.rs`) and switches the browsers' own
//! secure DNS off and writes the school's block list into theirs (`policies.rs`); elsewhere a
//! fake backend only records what would happen.
//!
//!   packet.rs     DNS wire format: parsing untrusted messages, building answers
//!   cache.rs      the answer cache, TTL rules
//!   resolver.rs   one query -> one answer: rules, cache, routes, blocked-answer rewrite
//!   upstream.rs   the routes' transports: UDP/TCP to a server, DoH through `Client`
//!   server.rs     the UDP/TCP listeners with their limits
//!   worker.rs     the control thread: bind, self-test, adapters, restore, status, the
//!                 state report to the server, the session guard
//!   backend.rs    the operating-system hooks (+ a fake for tests and for Linux)
//!   adapters.rs   which adapters, what to set, the snapshot and the restore (plain logic)
//!   policies.rs   the browsers' policy values: secure DNS off, the block lists (plain logic)
//!   config.rs     the section, parsed strictly, and dns.json

#[cfg(any(windows, test))]
pub mod adapters;
pub mod backend;
pub mod cache;
pub mod config;
pub mod packet;
#[cfg_attr(not(windows), allow(dead_code))] // registry_values reads its names on every platform
pub mod policies;
pub mod resolver;
pub mod server;
pub mod upstream;
pub mod worker;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Sender};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::core::api::Client;
use crate::core::capability::Capability;
use crate::core::session_guard::SessionGuard;
use backend::DnsBackend;
use config::Parsed;
use packet::Name;
use resolver::PublicHost;
use upstream::Connector;
use worker::{Parts, SharedStatus, Worker};

pub(crate) enum Message {
    Config(Box<Parsed>),
    Stop,
}

/// The SMP server's own name and the addresses the agent last connected to it at
/// (core/route.rs): what the resolver answers for that name when nothing else can.
struct ClientPublic(Arc<Client>);

impl PublicHost for ClientPublic {
    fn name(&self) -> Option<Name> {
        Name::from_text(&self.0.routes().public_host()?)
    }

    fn addrs(&self) -> Vec<IpAddr> {
        self.0.routes().known_ips()
    }
}

pub struct Dns {
    to_worker: Sender<Message>,
    worker: Option<JoinHandle<()>>,
    state_dir: PathBuf,
    /// The section dns.json holds now.
    saved: Option<Value>,
    status: SharedStatus,
}

impl Dns {
    /// `state_dir`: where dns.json is kept. `backend`: sockets and adapters
    /// (`platform::dns_backend()`).
    pub fn new(client: Arc<Client>, state_dir: &Path, backend: Box<dyn DnsBackend>) -> Self {
        let epoch_client = client.clone();
        let report_client = client.clone();
        let parts = Parts {
            backend,
            connector: Connector::real(client.clone()),
            public: Arc::new(ClientPublic(client)),
            clock: Arc::new(Instant::now),
            epoch: Arc::new(move || epoch_client.net_epoch()),
            resolver_timing: resolver::Timing::default(),
            timing: worker::Timing::default(),
            limits: server::Limits::default(),
            kill_listeners: Arc::new(AtomicBool::new(false)),
            guard: SessionGuard::real(Duration::from_secs(1)),
            report: Arc::new(move |report| report_client.post_no_answer(worker::REPORT_PATH, report)),
        };
        Self::with_parts(parts, state_dir)
    }

    pub fn with_parts(parts: Parts, state_dir: &Path) -> Self {
        // Start from the saved config: the resolver runs from boot, before any heartbeat.
        let (saved, initial) = config::load_saved(state_dir);
        let status = worker::new_status();
        let (to_worker, inbox) = mpsc::channel();
        let worker = Worker::new(parts, status.clone());
        let handle = std::thread::Builder::new()
            .name("dns".into())
            .spawn(move || worker.run(inbox, initial))
            .map_err(|e| log::error!("dns: can't start its thread: {e}"))
            .ok();
        Self { to_worker, worker: handle, state_dir: state_dir.to_path_buf(), saved, status }
    }

    /// What the resolver reports about itself (for the heartbeat, in a later step).
    #[allow(dead_code)] // read by tests; the heartbeat will use it
    pub fn status(&self) -> SharedStatus {
        self.status.clone()
    }

    fn end(&mut self) {
        let _ = self.to_worker.send(Message::Stop);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Capability for Dns {
    fn name(&self) -> &'static str {
        "dns"
    }

    fn section(&self) -> &'static str {
        "agentdns"
    }

    /// The server sends `allow_only` only to an agent that has this marker.
    fn features(&self) -> &'static [&'static str] {
        &["dns_allow_only"]
    }

    /// The server's answer for this PC. Only an answer that really came from the server
    /// gets here (see `suspend` for the other case), so a missing or disabled section
    /// means "no resolver": dns.json is removed. A section we can't use leaves dns.json
    /// as it is (the last good one) but the resolver stays off.
    fn apply_config(&mut self, section: Option<&Value>) {
        let parsed = config::parse(section);
        match (&parsed, section) {
            (Parsed::Off, _) => {
                config::remove_saved(&self.state_dir);
                self.saved = None;
            }
            (Parsed::On(_), Some(section)) if self.saved.as_ref() != Some(section) => match config::save(&self.state_dir, section) {
                Ok(()) => self.saved = Some(section.clone()),
                Err(e) => log::warn!("dns: can't save {}: {e:#}", config::STORE_FILE),
            },
            _ => {}
        }
        let _ = self.to_worker.send(Message::Config(Box::new(parsed)));
    }

    /// The server doesn't accept this device (removed, identity reset) and so says
    /// nothing about DNS: stop the resolver and put the PC's DNS back, but keep dns.json,
    /// so that nothing the server never said is taken as "no resolver" (the agent
    /// starts from it again at the next boot, until the server answers).
    fn suspend(&mut self) {
        let _ = self.to_worker.send(Message::Config(Box::new(Parsed::Off)));
    }

    /// Puts the PC's DNS back and stops the listeners before it returns.
    fn stop(&mut self) {
        self.end();
    }
}

impl Drop for Dns {
    fn drop(&mut self) {
        self.end();
    }
}

#[cfg(test)]
mod tests;
