// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The device tunnel: a WireGuard tunnel (boringtun, in this process) from this PC to the
//! school's `wg` gateway, over a virtual network adapter (Wintun on Windows). Approved
//! PCs reach the domain controller, DNS and the block page through it, from the school
//! network or from anywhere (Phase 4 of docs/plans/domain-tunnel-roadmap.md; the
//! gateway is docs/tunnel-gateway.md).
//!
//! Off unless the server's config has a `tunnel` section with `"enabled": true`
//! (config.rs has the format). With no section: the tunnel is stopped, the adapter
//! removed, and nothing runs but a thread waiting for a config.
//!
//!   config.rs     the section, parsed strictly (anything doubtful = off)
//!   keys.rs       this PC's WireGuard key (tunnel.json in the state folder, DPAPI on Windows)
//!   register.rs   POST /api/v1/tunnel/agent/register: key in, tunnel address out
//!   endpoint.rs   LAN or public endpoint: follows the HTTPS route, alternates on silence
//!   tun.rs        the adapter as a trait (+ a fake for tests and for Linux)
//!   session.rs    the tunnel: UDP socket, Tunn, the adapter's packets, timers
//!   worker.rs     the control thread: key -> registration -> adapter -> session, retries
//!   wintun_file.rs  the embedded wintun.dll written to disk, byte for byte
//!
//! Split tunnel only: the adapter gets this PC's address and one route per `allowed_ips`
//! entry, never a default route, and no other adapter or its DNS is touched.

pub mod config;
pub mod endpoint;
pub mod keys;
pub mod register;
pub mod session;
pub mod tun;
#[cfg(any(windows, test))]
pub mod wintun_file;
pub mod worker;


use std::path::Path;
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;

use serde_json::Value;

use crate::core::api::Client;
use crate::core::capability::Capability;
use config::{Kind, Parsed};
use register::{Registrar, ServerRegistrar};
use tun::TunBackend;
use worker::{Timing, Worker};

pub(crate) enum Message {
    Config(Parsed),
    Stop,
}

pub struct Tunnel {
    to_worker: Sender<Message>,
    worker: Option<JoinHandle<()>>,
}

impl Tunnel {
    /// `state_dir`: where tunnel.json (the WireGuard key) is kept. `backend`: makes the
    /// adapter (`platform::tun_backend()`).
    pub fn new(client: Arc<Client>, state_dir: &Path, backend: Box<dyn TunBackend>) -> Self {
        let device = client.identity().fingerprint();
        let route_client = client.clone();
        let route = Arc::new(move || Kind::from_route_label(route_client.route_label()));
        Self::with_parts(Arc::new(ServerRegistrar(client)), backend, state_dir, device, route, Timing::default())
    }

    pub fn with_parts(
        registrar: Arc<dyn Registrar>,
        backend: Box<dyn TunBackend>,
        state_dir: &Path,
        device: String,
        route: Arc<dyn Fn() -> Option<Kind> + Send + Sync>,
        timing: Timing,
    ) -> Self {
        let (to_worker, inbox) = mpsc::channel();
        let worker = Worker::new(registrar, backend, state_dir, device, route, timing);
        let handle = std::thread::Builder::new()
            .name("tunnel".into())
            .spawn(move || worker.run(inbox))
            .map_err(|e| log::error!("tunnel: can't start its thread: {e}"))
            .ok();
        Self { to_worker, worker: handle }
    }
}

impl Capability for Tunnel {
    fn name(&self) -> &'static str {
        "tunnel"
    }

    fn apply_config(&mut self, section: Option<&Value>) {
        let _ = self.to_worker.send(Message::Config(config::parse(section)));
    }

    /// Ends the tunnel and removes the adapter before it returns (a registration request
    /// still waiting for the server is left to finish on its own).
    fn stop(&mut self) {
        let _ = self.to_worker.send(Message::Stop);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests;
