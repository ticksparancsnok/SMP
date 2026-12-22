// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The agent's main loop: join (wait for an admin's approval), then heartbeats.
//!
//! Heartbeats long-poll: the agent sends the config version it has, and the server
//! answers when something changes (or after ~25 s). So a teacher opening a room
//! reaches its PCs within a second, with one idle HTTPS request per PC in between.
//!
//! The other direction is quick too: while a heartbeat waits, the loop checks every
//! second whether someone logged on/off or the network address changed, and if so
//! reports it right away with a new heartbeat (the waiting one is left to finish on
//! its own thread; its answer is ignored).
//!
//! Getting back after the server was away: every error is retried (after
//! 1, 2, 4, ... up to 30 s), a heartbeat that doesn't answer in time counts as an error
//! instead of being waited for, network errors drop the pooled connections (they may be
//! dead), and the watchdog (watchdog.rs) restarts the process if nothing gets through
//! for 15 minutes anyway.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::core::api::{ApiError, Client, HeartbeatIn, HeartbeatOut, AGENT_VERSION, PLATFORM};
use crate::core::capability::Registry;
use crate::core::identity::Identity;
use crate::core::state::{normalize_building, State};
use crate::core::presence::{Presence, PresenceProbe};
use crate::core::route;
use crate::core::sysinfo::{console_user_local_admin, SysInfo};
use crate::core::update;
use crate::core::watchdog::Contact;

/// Retries after errors wait a random time up to 1, 2, 4, ... seconds, up to at most this
/// long (`retry_pause`).
const MAX_RETRY_DELAY_S: u64 = 30;
/// After a network error, up to this much more (`retry_pause`).
const TRANSPORT_JITTER: Duration = Duration::from_secs(5);
/// How often a rejected computer checks whether it was allowed again (seconds).
const REJECTED_CHECK_EVERY_S: u64 = 600;
/// How often a retired computer asks again (seconds): a Reactivate brings it back within this.
const RETIRED_CHECK_EVERY_S: u64 = 600;
/// A heartbeat's answer is given up on after this (its own timeout is 40 s).
const ANSWER_DEADLINE: Duration = Duration::from_secs(60);

pub struct Agent {
    /// Shared with the capabilities (they upload too, e.g. screen frames).
    pub client: Arc<Client>,
    pub state: State,
    state_path: PathBuf,
    /// When the server last answered (the watchdog reads it).
    pub contact: Contact,
    /// How long a retired computer waits between asks (a field only so that a test needn't wait 10 minutes).
    retired_check_every_s: u64,
}

impl Agent {
    /// Load the saved identity, or (first run, `server` given) create a new one.
    ///
    /// `server` is given by the commands an admin runs at the PC (`install`, `join`): only
    /// those may trust the server's certificate on first use, while nothing is pinned yet
    /// (tls.rs, rule 3). Everything else (the service) accepts only a certificate a trusted
    /// CA vouches for or the pinned one, so an unattended first contact, hours after an
    /// install that couldn't reach SMP, can't pin an impostor.
    pub fn open(state_path: &Path, server: Option<&str>) -> Result<Self> {
        let state = match State::load(state_path)? {
            Some(state) => {
                if let Some(server) = server {
                    if server.trim_end_matches('/') != state.server {
                        bail!(
                            "this computer already belongs to {}; to move it, delete {} first",
                            state.server,
                            state_path.display()
                        );
                    }
                }
                state
            }
            None => {
                let server = server.context("not set up yet: run `smp-agent join --server https://<smp address>` first")?;
                if !server.starts_with("https://") {
                    bail!("the server address must start with https://");
                }
                let state = State::new(server, &Identity::generate())?;
                state.save(state_path)?;
                log::info!("created this computer's identity key ({})", state_path.display());
                state
            }
        };
        let client = Arc::new(Client::new(&state.server, state.identity()?, state.server_cert_sha256.clone()));
        client.set_trust_on_first_use(server.is_some());
        client.set_building(state.building.clone());
        // Hybrid HTTPS: the LAN address the server named last time, tried before the first
        // config arrives (it is replaced or cleared by every config, see `apply_routes`).
        client.set_lan_route(state.lan());
        client.routes().set_known_ips(state.public_addrs());
        Ok(Self { client, state, state_path: state_path.to_path_buf(), contact: Contact::new(), retired_check_every_s: RETIRED_CHECK_EVERY_S })
    }

    /// After a successful request: pin the server's certificate (first contact), or
    /// follow it when it changed to one this computer trusts (see tls.rs).
    pub fn remember_certificate(&mut self) {
        let seen = self.client.certificate_seen();
        if seen.is_some() && seen != self.state.server_cert_sha256 {
            if self.state.server_cert_sha256.is_none() {
                log::info!("pinned the server's certificate {}", seen.as_deref().unwrap_or(""));
            } else {
                log::info!("the server's certificate changed to a trusted one; pin updated");
            }
            self.state.server_cert_sha256 = seen.clone();
            self.client.pin_certificate(seen);
            if let Err(e) = self.state.save(&self.state_path) {
                log::warn!("couldn't save the certificate pin: {e:#}");
            }
        }
    }

    /// Hybrid HTTPS: take the server's LAN address from a config (`agent.routes.lan`).
    /// A config that names none (or an unusable one) means "no hybrid": the LAN address
    /// is forgotten, also the copy in agent.json. Cheap when nothing changed.
    fn apply_routes(&mut self, config: &serde_json::Value) {
        let lan = self.client.set_lan_route(route::lan_from_config(config));
        if self.state.set_lan(lan) {
            if let Err(e) = self.state.save(&self.state_path) {
                log::warn!("couldn't save the server's LAN address: {e:#}");
            }
        }
    }

    /// Where agent.json is: update.json goes next to it.
    pub fn state_dir(&self) -> PathBuf {
        self.state_path.parent().map(Path::to_path_buf).unwrap_or_default()
    }

    /// Remember the building the installer named and send it with the join requests
    /// (also those of the service, which loads it from the state file). An empty
    /// value changes nothing. Validated before anything is stored.
    pub fn set_building(&mut self, building: &str) -> Result<()> {
        let Some(building) = normalize_building(building)? else {
            return Ok(());
        };
        if self.state.building.as_deref() != Some(building.as_str()) {
            self.state.building = Some(building);
            self.state.save(&self.state_path).context("saving the building")?;
        }
        self.client.set_building(self.state.building.clone());
        Ok(())
    }

    /// Keep the addresses the server's name last resolved to in agent.json (when they changed),
    /// for the time the system can't resolve it (core/route.rs).
    fn save_public_ips(&mut self) {
        if let Some(ips) = self.client.routes().take_dirty_ips() {
            if self.state.set_public_addrs(&ips) {
                if let Err(e) = self.state.save(&self.state_path) {
                    log::warn!("couldn't save the server's addresses: {e:#}");
                }
            }
        }
    }

    fn save_device_id(&mut self, device_id: &str) {
        if self.state.device_id.as_deref() != Some(device_id) {
            self.state.device_id = Some(device_id.to_string());
            if let Err(e) = self.state.save(&self.state_path) {
                log::warn!("couldn't save the device id: {e:#}");
            }
        }
    }

    /// Ask to be managed and wait until an admin approves (or `stop` is set).
    /// `on_pending` is called with the fingerprint to show while waiting: this computer's own
    /// (an answer about another key is refused by the client and retried).
    pub fn wait_until_approved(&mut self, stop: &AtomicBool, mut on_pending: impl FnMut(&str)) -> Result<bool> {
        let mine = self.client.identity().display_fingerprint();
        let mut asked = false;
        let mut delay = 5;
        while !stop.load(Ordering::Relaxed) {
            let mut pause = None; // after an error: a random part of `delay`
            let status = self.client.join_status();
            if let Ok(s) = &status {
                self.contact.touch();
                // a retired device's periodic reports would only be refused (401); any other answer lifts that
                self.client.set_retired(s.status == "retired");
            }
            match status {
                Ok(s) if s.status == "approved" => {
                    self.remember_certificate();
                    return Ok(true);
                }
                Ok(s) if s.status == "pending" => {
                    self.remember_certificate();
                    if !asked {
                        on_pending(&mine);
                        asked = true;
                    }
                    delay = 5;
                }
                Ok(s) if s.status == "rejected" => {
                    // An admin said no. Asking again wouldn't change it (the server
                    // remembers this key and MAC); check now and then whether someone
                    // chose "allow again" in SMP.
                    if delay != REJECTED_CHECK_EVERY_S {
                        log::warn!("an admin rejected this computer in SMP (Devices); waiting");
                    }
                    delay = REJECTED_CHECK_EVERY_S;
                }
                Ok(s) if s.status == "retired" => {
                    // The device was retired in SMP: its heartbeats would be refused. Don't join
                    // or heartbeat in a loop; look again in 10 minutes (an older server never says this).
                    if delay != self.retired_check_every_s {
                        log::warn!("this computer was retired in SMP (Devices); checking again every 10 minutes");
                    }
                    delay = self.retired_check_every_s;
                }
                Ok(_) | Err(ApiError::Unauthorized) => {
                    // Never asked, expired, forgotten or reset: (re)send the join request.
                    match self.client.join(&SysInfo::collect()) {
                        Ok(r) if r.status == "rejected" => {
                            // e.g. reinstalled with a new key, but this machine was rejected
                            self.remember_certificate();
                            self.client.set_retired(false);
                            log::warn!("an admin rejected this computer in SMP (Devices); waiting");
                            delay = REJECTED_CHECK_EVERY_S;
                        }
                        Ok(r) if r.status == "retired" => {
                            self.remember_certificate();
                            self.client.set_retired(true);
                            log::warn!("this computer was retired in SMP (Devices); checking again every 10 minutes");
                            delay = self.retired_check_every_s;
                        }
                        Ok(r) => {
                            self.remember_certificate();
                            self.client.set_retired(false);
                            on_pending(&mine);
                            asked = true;
                            delay = 5;
                            if r.status == "approved" {
                                return Ok(true);
                            }
                        }
                        Err(e) => log::warn!("join request failed: {e}"),
                    }
                }
                Err(e) => {
                    log::warn!("{e}");
                    let transport = matches!(e, ApiError::Transport(_));
                    if transport {
                        self.client.transport_failed();
                    }
                    delay = (delay * 2).min(MAX_RETRY_DELAY_S);
                    pause = Some(retry_pause(delay, transport));
                }
            }
            self.client.route_tick(); // (the next request uses the route it finds)
            sleep_for(stop, pause.unwrap_or(Duration::from_secs(delay)));
        }
        Ok(false)
    }

    /// Heartbeats until `stop` is set; capabilities get every config change.
    pub fn run(&mut self, registry: &mut Registry, stop: &AtomicBool) -> Result<()> {
        log::info!("smp-agent {AGENT_VERSION}, capabilities: {:?}", registry.names());
        if self.state.server_cert_sha256.is_none() {
            log::warn!(
                "no server certificate is pinned yet: only a certificate this computer trusts is accepted. \
                 For a self-signed one, run `smp-agent install` again while SMP is reachable"
            );
        }
        let mut version: Option<String> = None; // the config we're running with
        let mut last_config: Option<Value> = None; // (only to log what changed)
        let mut approved = false; // checked with the server since this run started
        let mut delay = 1; // retry delay after errors, doubles up to MAX_RETRY_DELAY_S
        let mut confirmed = false; // a pending update to this version is confirmed once per run
        let mut probe = PresenceProbe::with_routes(&self.state.server, self.client.routes());
        // Heartbeats run on their own threads and send (number, answer) back here.
        let (answers_tx, answers) = mpsc::channel::<(u64, Result<HeartbeatOut, ApiError>)>();
        let mut sent = 0u64;
        while !stop.load(Ordering::Relaxed) {
            if !approved {
                let shown = |fp: &str| {
                    log::warn!("waiting for an admin to approve this computer in SMP (Devices). Fingerprint: {fp}")
                };
                if !self.wait_until_approved(stop, shown)? {
                    break; // stopped while waiting
                }
                approved = true;
                log::info!("approved (fingerprint {})", self.client.identity().display_fingerprint());
            }
            let presence = probe.sample();
            let info = SysInfo::collect();
            let request = HeartbeatIn {
                hostname: info.hostname,
                agent_version: AGENT_VERSION.to_string(),
                os_name: info.os_name,
                os_version: info.os_version,
                user: presence.user.clone(),
                config_version: version.clone(),
                wait: version.is_some(),
                platform: PLATFORM,
                address: presence.address.map(|a| a.to_string()),
                capabilities: registry.names(),
                user_sid: presence.sid.clone(),
                user_local_admin: presence.user.as_ref().and_then(|_| console_user_local_admin()),
                route: self.client.route_label(),
                update_failed: update::failure_report(&self.state_dir()),
            };
            sent += 1;
            let (client, answers_tx, number) = (self.client.clone(), answers_tx.clone(), sent);
            std::thread::spawn(move || {
                let _ = answers_tx.send((number, client.heartbeat(&request)));
            });
            let Some(answer) = wait_for_answer(&self.client, &answers, sent, stop, &mut probe, &presence) else {
                continue; // stopping, or something changed: report it now
            };
            match answer {
                Ok(resp) => {
                    self.contact.touch();
                    self.remember_certificate();
                    self.save_device_id(&resp.device_id);
                    self.save_public_ips();
                    self.apply_routes(&resp.config);
                    if !confirmed {
                        update::confirm(&self.state_dir()); // we got through: an update to us worked
                        confirmed = true;
                    }
                    if version.as_deref() != Some(resp.config_version.as_str()) {
                        // Configs change with every lock, staff logon or teacher action and can be
                        // large (the browsers' block lists): the sections that changed, in full only
                        // with RUST_LOG=debug.
                        log::info!("config {}: {}", resp.config_version, changed_sections(last_config.as_ref(), &resp.config));
                        log::debug!("config {}: {}", resp.config_version, resp.config);
                        registry.apply(&resp.config);
                        last_config = Some(resp.config.clone());
                        version = Some(resp.config_version);
                    } else {
                        registry.tick();
                    }
                    delay = 1;
                }
                Err(ApiError::Unauthorized) => {
                    log::warn!("the server no longer accepts this computer (removed or identity reset); asking to join again");
                    registry.suspend(); // stop every capability (no config came from the server)
                    version = None;
                    approved = false;
                }
                Err(e) => {
                    let transport = matches!(e, ApiError::Transport(_));
                    let pause = retry_pause(delay, transport);
                    log::warn!("{e}; retrying in {:.1} s", pause.as_secs_f64());
                    if transport {
                        // pooled connections may be dead (server restarted, network changed);
                        // and the LAN may be worth another try (only quickly probed)
                        self.client.transport_failed();
                    }
                    // ...or as soon as the network comes back with a (new) address
                    sleep_until_change(&self.client, stop, pause, &mut probe, &presence);
                    delay = (delay * 2).min(MAX_RETRY_DELAY_S);
                }
            }
        }
        registry.stop();
        Ok(())
    }
}

/// The answer to heartbeat number `number`, or None when we should stop or when the
/// user / network address changed meanwhile (then a new heartbeat reports it). A
/// heartbeat that hasn't answered within ANSWER_DEADLINE is an error: its thread may
/// hang on something the HTTP timeout doesn't cover (e.g. a name lookup), and waiting
/// for it forever is how an agent would never reconnect.
fn wait_for_answer(
    client: &Client,
    answers: &Receiver<(u64, Result<HeartbeatOut, ApiError>)>,
    number: u64,
    stop: &AtomicBool,
    probe: &mut PresenceProbe,
    presence: &Presence,
) -> Option<Result<HeartbeatOut, ApiError>> {
    let started = Instant::now();
    loop {
        match answers.recv_timeout(Duration::from_secs(1)) {
            Ok((n, answer)) if n == number => return Some(answer),
            Ok(_) => {} // a heartbeat we stopped waiting for finished
            Err(_) => {
                if stop.load(Ordering::Relaxed) {
                    return None;
                }
                if started.elapsed() > ANSWER_DEADLINE {
                    return Some(Err(ApiError::Transport(format!(
                        "no answer within {} s", ANSWER_DEADLINE.as_secs()
                    ))));
                }
                let now = probe.sample();
                if now != *presence {
                    log::info!("{}; reporting it now", now.describe_change(presence));
                    if now.address != presence.address {
                        client.network_changed(); // the old connections went with the old address
                    }
                    return None;
                }
                if client.route_tick() {
                    log::info!("the route changed; reporting it now");
                    return None;
                }
            }
        }
    }
}

/// For the log: which sections of the config are new, changed or gone since `before`
/// (the first config: all of them), e.g. "changed: classroom, lock; gone: software".
fn changed_sections(before: Option<&Value>, after: &Value) -> String {
    let empty = serde_json::Map::new();
    let old = before.and_then(Value::as_object).unwrap_or(&empty);
    let new = after.as_object().unwrap_or(&empty);
    let mut changed: Vec<&str> = new.iter().filter(|(k, v)| old.get(*k) != Some(*v)).map(|(k, _)| k.as_str()).collect();
    let gone: Vec<&str> = old.keys().filter(|k| !new.contains_key(*k)).map(String::as_str).collect();
    changed.sort_unstable();
    let mut parts = Vec::new();
    if !changed.is_empty() {
        parts.push(format!("{}: {}", if before.is_none() { "sections" } else { "changed" }, changed.join(", ")));
    }
    if !gone.is_empty() {
        parts.push(format!("gone: {}", gone.join(", ")));
    }
    if parts.is_empty() { "no section changed".into() } else { parts.join("; ") }
}

/// How long to wait before retrying after an error, with `ceiling_s` the backoff (1, 2, 4, ...
/// 30 s): a random time up to it, plus up to `TRANSPORT_JITTER` after a network error. An outage
/// starts at the same moment for every PC; without the random part they would all come back in
/// the same second, again and again, until each got through.
fn retry_pause(ceiling_s: u64, transport: bool) -> Duration {
    use rand_core::{OsRng, RngCore};
    let random_up_to = |max: Duration| Duration::from_millis(OsRng.next_u64() % (max.as_millis() as u64 + 1));
    let extra = if transport { random_up_to(TRANSPORT_JITTER) } else { Duration::ZERO };
    random_up_to(Duration::from_secs(ceiling_s)) + extra
}

/// Sleep up to `pause`, waking early on `stop` or when the user/address changes.
fn sleep_until_change(client: &Client, stop: &AtomicBool, pause: Duration, probe: &mut PresenceProbe, presence: &Presence) {
    let until = Instant::now() + pause;
    while let Some(left) = until.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
        sleep_for(stop, left.min(Duration::from_secs(1)));
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let now = probe.sample();
        if now != *presence {
            if now.address != presence.address {
                client.network_changed();
            }
            return;
        }
        if client.route_tick() {
            return;
        }
    }
}

/// Sleep `pause`, waking up early when `stop` is set.
fn sleep_for(stop: &AtomicBool, pause: Duration) {
    let until = Instant::now() + pause;
    while let Some(left) = until.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(left.min(Duration::from_millis(100)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_names_the_sections_that_changed() {
        let first = serde_json::json!({"lock": {"on": false}, "dns": {"blocklist": ["a.example"]}});
        assert_eq!(changed_sections(None, &first), "sections: dns, lock");
        let next = serde_json::json!({"lock": {"on": true}, "dns": {"blocklist": ["a.example"]}, "software": {}});
        assert_eq!(changed_sections(Some(&first), &next), "changed: lock, software");
        assert_eq!(changed_sections(Some(&next), &first), "changed: lock; gone: software");
        assert_eq!(changed_sections(Some(&first), &first), "no section changed");
    }

    #[test]
    fn retries_after_errors_wait_a_random_time_up_to_the_backoff() {
        let pauses: Vec<Duration> = (0..200).map(|_| retry_pause(8, false)).collect();
        assert!(pauses.iter().all(|p| *p <= Duration::from_secs(8)), "{pauses:?}");
        let distinct: std::collections::HashSet<u128> = pauses.iter().map(Duration::as_millis).collect();
        assert!(distinct.len() > 50, "spread out, not in lockstep: {distinct:?}");
        assert!(pauses.iter().any(|p| *p < Duration::from_secs(4)) && pauses.iter().any(|p| *p > Duration::from_secs(4)));
        // a network error: up to 5 s more
        let pauses: Vec<Duration> = (0..200).map(|_| retry_pause(1, true)).collect();
        assert!(pauses.iter().all(|p| *p <= Duration::from_secs(6)), "{pauses:?}");
        assert!(pauses.iter().any(|p| *p > Duration::from_secs(1)));
    }

    #[test]
    fn a_pause_ends_early_when_stopping() {
        let stop = AtomicBool::new(false);
        let started = Instant::now();
        sleep_for(&stop, Duration::from_millis(250));
        assert!(started.elapsed() >= Duration::from_millis(250));
        stop.store(true, Ordering::Relaxed);
        let started = Instant::now();
        sleep_for(&stop, Duration::from_secs(30));
        assert!(started.elapsed() < Duration::from_secs(1));
    }
    use crate::core::route::Route;
    use serde_json::json;

    fn open(dir: &Path) -> Agent {
        Agent::open(&dir.join("agent.json"), Some("https://smp.example")).unwrap()
    }

    #[test]
    fn the_certificate_seen_on_the_lan_route_is_not_pinned() {
        let dir = tempfile::tempdir().unwrap();
        let mut agent = open(dir.path());
        agent.client.test_set_last_seen("abc");
        agent.client.routes().set_lan(Some("192.168.1.10:443".parse().unwrap()));

        agent.client.test_set_route(Route::Lan);
        agent.remember_certificate();
        assert_eq!(agent.state.server_cert_sha256, None, "LAN route: nothing is pinned");
        assert_eq!(State::load(&dir.path().join("agent.json")).unwrap().unwrap().server_cert_sha256, None);

        agent.client.test_set_route(Route::Public);
        agent.remember_certificate();
        assert_eq!(agent.state.server_cert_sha256.as_deref(), Some("abc"), "the public route pins as before");
    }

    /// Installed while SMP was unreachable: the service must not pin whatever answers
    /// later. The installer, run again while SMP is reachable, pins it; then the service
    /// accepts it.
    #[test]
    fn only_install_and_join_trust_a_certificate_on_first_use() {
        use crate::core::tls::testpki;
        let server = testpki::serve(testpki::SELF_CERT, testpki::SELF_KEY, r#"{"status":"pending","fingerprint_display":"AA"}"#);
        let url = format!("https://localhost:{}", server.addr.port());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.json");
        Agent::open(&path, Some(&url)).unwrap(); // the identity, but no contact

        let service = Agent::open(&path, None).unwrap();
        assert!(service.client.join_status().is_err(), "the service doesn't trust a self-signed certificate on first use");
        assert_eq!(service.client.certificate_seen(), None);
        assert_eq!(server.answered(), 0);

        let mut installer = Agent::open(&path, Some(&url)).unwrap();
        installer.client.join_status().unwrap();
        installer.remember_certificate();
        let pinned = installer.state.server_cert_sha256.clone();
        assert!(pinned.is_some(), "the installer pins it");
        assert_eq!(State::load(&path).unwrap().unwrap().server_cert_sha256, pinned, "and saves it");

        let service = Agent::open(&path, None).unwrap();
        assert!(service.client.join_status().is_ok(), "the service accepts the pinned certificate");
    }

    #[test]
    fn a_retired_computer_asks_again_slowly_without_joining_and_is_let_back_in() {
        use crate::core::tls::{testpki, PinningVerifier};
        let dir = tempfile::tempdir().unwrap();
        let mut agent = open(dir.path());
        let server = testpki::serve(testpki::GOOD_CERT, testpki::GOOD_KEY, r#"{"status":"retired","fingerprint_display":"AA"}"#);
        let verifier = PinningVerifier::with_roots(None, testpki::roots());
        let url = format!("https://localhost:{}", server.addr.port());
        agent.client = Arc::new(Client::test_with_verifier(&url, Identity::generate(), verifier));
        agent.retired_check_every_s = 1;
        let status_asks = || server.paths.lock().unwrap().iter().filter(|p| p.contains("/join/status")).count();
        let stop = AtomicBool::new(false);
        // nothing asserts inside the scope and `stop` is set on a timeout, so a failure fails instead of hanging
        let client = agent.client.clone();
        let (asked_again, still_waiting, reports_refused, approved) = std::thread::scope(|scope| {
            let waiting = scope.spawn(|| agent.wait_until_approved(&stop, |_| {}));
            let wait_for = |what: &dyn Fn() -> bool| {
                let deadline = Instant::now() + Duration::from_secs(15);
                while !what() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(50));
                }
            };
            wait_for(&|| status_asks() >= 2);
            let (asked_again, still_waiting) = (status_asks() >= 2, !waiting.is_finished());
            let reports_refused = matches!(client.post_no_answer("/api/v1/agent/x", &json!({})), Err(ApiError::Unauthorized));
            *server.body.lock().unwrap() = r#"{"status":"approved","fingerprint_display":"AA"}"#.into();
            wait_for(&|| waiting.is_finished());
            stop.store(true, Ordering::Relaxed);
            let approved = waiting.join().unwrap().unwrap();
            (asked_again, still_waiting, reports_refused, approved)
        });
        assert!(asked_again, "it asks again after the retired delay");
        assert!(still_waiting, "retired: it keeps waiting");
        assert!(approved, "approved again: it goes on");
        assert!(reports_refused, "while retired, the periodic reports are not sent (they would get a 401)");
        assert!(
            !matches!(client.post_no_answer("/api/v1/agent/x", &json!({})), Err(ApiError::Unauthorized)),
            "reactivated: the reports are sent again"
        );
        assert!(!server.paths.lock().unwrap().iter().any(|p| p.ends_with("/join")), "a retired computer sends no join request");
    }

    #[test]
    fn the_lan_address_follows_the_config_and_is_saved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.json");
        let mut agent = open(dir.path());
        // somewhere to probe (loopback, answers at once)
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        agent.apply_routes(&json!({"agent": {"routes": {"lan": {"host": "127.0.0.1", "port": port}}}}));
        assert_eq!(agent.client.route_label(), Some("lan"));
        let saved = State::load(&path).unwrap().unwrap();
        assert_eq!((saved.lan_host.as_deref(), saved.lan_port), (Some("127.0.0.1"), Some(port)));

        // an agent that starts again tries the remembered address before any config arrives
        let again = open(dir.path());
        assert_eq!(again.client.route_label(), Some("lan"));

        // malformed config = absent: no hybrid, and the remembered copy is cleared
        agent.apply_routes(&json!({"agent": {"routes": {"lan": {"host": "not an address", "port": port}}}}));
        assert_eq!(agent.client.route_label(), None);
        assert!(State::load(&path).unwrap().unwrap().lan_host.is_none());

        agent.apply_routes(&json!({"agent": {"routes": {"lan": {"host": "127.0.0.1", "port": port}}}}));
        assert_eq!(agent.client.route_label(), Some("lan"));
        agent.apply_routes(&json!({"agent": {}}));
        assert_eq!(agent.client.route_label(), None, "no routes in the config: public only");
        let saved = State::load(&path).unwrap().unwrap();
        assert_eq!((saved.lan_host, saved.lan_port), (None, None));
        assert_eq!(open(dir.path()).client.route_label(), None);
    }
}
