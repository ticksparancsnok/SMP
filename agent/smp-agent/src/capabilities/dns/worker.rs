// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The control thread: config in, resolver (and the PC's DNS settings) up or down.
//!
//! For a usable config, in this order:
//!  1. bind 127.0.0.1:<port> (UDP and TCP; both are needed) and, when the PC has IPv6,
//!     [::1]:<port>; a failure is `bind_failed`, the adapters are left alone, and it is
//!     tried again every 60 s;
//!  2. start the listeners and send one query (`*.invalid`, answered by the resolver
//!     itself) through the real UDP socket: any answer, even SERVFAIL, shows it is alive;
//!  3. only then `point_adapters` (retried with a growing pause, 5 s ... 5 minutes, while
//!     the resolver keeps serving), and `browser_policies(true)`;
//!  4. every 60 s (and when the network changed) `adapters_ok()`, else point them again.
//!
//! The school's block list for the browsers (`browser_blocklist` in the config) is handed to
//! the backend while the listeners run, whenever it differs from what was handed over last
//! (a failure is tried again every `adapters_check`); stopping takes it away again.
//!
//! Stopping (config off, agent stop, Drop) puts the PC's DNS back FIRST, then stops the
//! listeners. If the listeners die later (or can't be bound again) and the mode is
//! `fail_open`, the DNS settings are restored at once, so the PC isn't left without
//! DNS; `fail_closed` leaves them as they are (that is what it is for).
//!
//! Also here: the network-change hook (`epoch`: a counter of the network/route changes
//! the HTTPS client saw, see `Client::net_epoch`) and the route re-probe thread.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use super::backend::DnsBackend;
use super::cache::Clock;
use super::config::{BrowserBlock, DnsConfig, FailureMode, Parsed};
use super::packet::{self, TYPE_A};
use super::resolver::{PublicHost, Resolver};
use super::server::{Limits, Listeners, Sockets, SharedResolver};
use super::upstream::{Connector, Route};
use super::Message;

/// All the waiting times, so that tests needn't wait for minutes.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// How often the thread looks around (also how long a stop may take to be noticed
    /// when nothing else wakes it: a message wakes it at once).
    pub tick: Duration,
    /// Between bind attempts after a failure.
    pub bind_retry: Duration,
    /// Before the first rebind after the listeners died.
    pub rebind_first: Duration,
    /// Between `adapters_ok()` checks.
    pub adapters_check: Duration,
    /// The pause after a failed `point_adapters`: first, then doubling up to the maximum.
    pub adapter_backoff_min: Duration,
    pub adapter_backoff_max: Duration,
    pub selftest_timeout: Duration,
    /// Before the next try after the self-test failed.
    pub selftest_retry: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            tick: Duration::from_millis(100),
            bind_retry: Duration::from_secs(60),
            rebind_first: Duration::from_secs(5),
            adapters_check: Duration::from_secs(60),
            adapter_backoff_min: Duration::from_secs(5),
            adapter_backoff_max: Duration::from_secs(300),
            selftest_timeout: Duration::from_millis(800),
            selftest_retry: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// No usable config: nothing runs.
    Off,
    /// Binding / self-test / waiting to point the adapters.
    Starting,
    /// Listening, and the adapters are ours.
    Active,
    /// Listening, but the adapters aren't (yet) ours (or the self-test failed).
    Degraded,
    /// The sockets can't be bound (something else owns port 53), or the listeners died.
    BindFailed,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::Off => "off",
            State::Starting => "starting",
            State::Active => "active",
            State::Degraded => "degraded",
            State::BindFailed => "bind_failed",
        }
    }
}

/// What the resolver reports about itself (for a later step: the heartbeat).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    /// The route the last answer came over.
    pub route: Option<Route>,
    pub adapters_set: bool,
    pub last_error: Option<String>,
}

pub type SharedStatus = Arc<Mutex<Status>>;

pub fn new_status() -> SharedStatus {
    Arc::new(Mutex::new(Status { state: State::Off, route: None, adapters_set: false, last_error: None }))
}

/// Everything the worker is made of (so tests can swap each part).
pub struct Parts {
    pub backend: Box<dyn DnsBackend>,
    pub connector: Connector,
    pub public: Arc<dyn PublicHost>,
    /// The resolver's clock (TTLs, route timing).
    pub clock: Clock,
    /// A counter that changes whenever the network or the route to the server changed.
    pub epoch: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub resolver_timing: super::resolver::Timing,
    pub timing: Timing,
    pub limits: Limits,
    /// Set to make the worker behave as if the listeners had died (a test of that path).
    pub kill_listeners: Arc<AtomicBool>,
}

enum Adapters {
    /// Not ours (yet): try `point_adapters` at this time.
    Pending(Instant),
    /// Ours: look again at this time.
    Set(Instant),
}

struct Live {
    cfg: DnsConfig,
    shared: SharedResolver,
    listeners: Option<Listeners>,
    listen_ips: Vec<IpAddr>,
    /// When the next bind attempt is due while there are no listeners.
    next_bind: Instant,
    adapters: Adapters,
    /// `point_adapters` was called (so `restore_adapters` has something to undo).
    pointed_once: bool,
    adapters_set: bool,
    browser_on: bool,
    /// What the backend was last given as the browsers' block list (None: nothing yet).
    browser_list: Option<Vec<BrowserBlock>>,
    /// The backend was asked to write a list: it must be asked to take it away at the end.
    browser_list_touched: bool,
    /// Not before this: after a failure.
    browser_list_retry: Instant,
    backoff: Duration,
}

pub struct Worker {
    parts: Parts,
    status: SharedStatus,
    last_epoch: u64,
    probing: Arc<AtomicBool>,
    /// Problems already said at warn level (the same one again goes to debug).
    said: HashSet<String>,
}

impl Worker {
    pub fn new(parts: Parts, status: SharedStatus) -> Self {
        let last_epoch = (parts.epoch)();
        Self { parts, status, last_epoch, probing: Arc::new(AtomicBool::new(false)), said: HashSet::new() }
    }

    pub fn run(mut self, inbox: Receiver<Message>, initial: Parsed) {
        let mut desired = initial;
        let mut live: Option<Live> = None;
        self.note_invalid(&desired);
        if !matches!(desired, Parsed::On(_)) {
            // nothing will start a resolver: adapters a crashed run left pointing at it go back
            self.parts.backend.restore_leftovers();
        }
        loop {
            match inbox.recv_timeout(self.parts.timing.tick) {
                Ok(Message::Config(new)) => {
                    if new != desired {
                        self.note_invalid(&new);
                        desired = new;
                    }
                }
                Ok(Message::Stop) | Err(RecvTimeoutError::Disconnected) => {
                    if let Some(l) = live.take() {
                        self.teardown(l);
                    }
                    self.set_state(State::Off, None);
                    return;
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            self.step(&desired, &mut live);
        }
    }

    fn note_invalid(&mut self, parsed: &Parsed) {
        if let Parsed::Invalid(why) = parsed {
            self.warn_once(format!("the server's DNS settings can't be used ({why}); the resolver stays off"));
        }
    }

    /// A problem is logged at warn level once, and at debug level when it repeats.
    fn warn_once(&mut self, message: String) {
        if self.said.insert(message.clone()) {
            log::warn!("dns: {message}");
        } else {
            log::debug!("dns: {message}");
        }
    }

    fn set_state(&self, state: State, error: Option<String>) {
        let mut status = self.status.lock().unwrap();
        if status.state != state {
            log::info!("dns: {} -> {}{}", status.state.label(), state.label(), error.as_deref().map(|e| format!(" ({e})")).unwrap_or_default());
        }
        status.state = state;
        if error.is_some() || state == State::Active || state == State::Off {
            status.last_error = error;
        }
    }

    fn set_adapters_set(&self, set: bool) {
        self.status.lock().unwrap().adapters_set = set;
    }

    fn build_resolver(&self, cfg: &DnsConfig) -> Arc<Resolver> {
        let p = &self.parts;
        Arc::new(Resolver::new(cfg, &p.connector, p.public.clone(), p.clock.clone(), p.resolver_timing))
    }

    fn step(&mut self, desired: &Parsed, live: &mut Option<Live>) {
        let Parsed::On(cfg) = desired else {
            if let Some(l) = live.take() {
                self.teardown(l);
            }
            self.set_state(State::Off, None);
            return;
        };
        if live.as_ref().is_some_and(|l| l.cfg.listen_port != cfg.listen_port) {
            if let Some(l) = live.take() {
                self.teardown(l);
            }
        }
        match live {
            None => {
                self.set_state(State::Starting, None);
                *live = Some(Live {
                    cfg: cfg.clone(),
                    shared: Arc::new(RwLock::new(self.build_resolver(cfg))),
                    listeners: None,
                    listen_ips: Vec::new(),
                    next_bind: Instant::now(),
                    adapters: Adapters::Pending(Instant::now()),
                    pointed_once: false,
                    adapters_set: false,
                    browser_on: false,
                    browser_list: None,
                    browser_list_touched: false,
                    browser_list_retry: Instant::now(),
                    backoff: self.parts.timing.adapter_backoff_min,
                });
            }
            Some(l) if l.cfg != *cfg => {
                log::info!("dns: the server's DNS settings changed; applying them");
                let mode_changed = l.cfg.failure_mode != cfg.failure_mode;
                l.cfg = cfg.clone();
                *l.shared.write().unwrap() = self.build_resolver(cfg);
                if mode_changed && l.listeners.is_some() {
                    l.adapters = Adapters::Pending(Instant::now());
                }
            }
            Some(_) => {}
        }
        if let Some(l) = live.as_mut() {
            self.drive(l);
        }
    }

    /// One look around while a config is wanted.
    fn drive(&mut self, l: &mut Live) {
        let now = Instant::now();
        let Some(listeners) = l.listeners.as_ref() else {
            if now >= l.next_bind {
                self.try_start(l, now);
            }
            return;
        };
        if !listeners.healthy() || self.parts.kill_listeners.swap(false, Ordering::SeqCst) {
            self.listener_died(l, now);
            return;
        }
        let resolver = l.shared.read().unwrap().clone();

        let epoch = (self.parts.epoch)();
        if epoch != self.last_epoch {
            self.last_epoch = epoch;
            log::info!("dns: the network changed; forgetting the cached answers and looking at the routes again");
            resolver.network_changed();
            if let Adapters::Set(next) = &mut l.adapters {
                *next = now;
            }
        }
        if resolver.probe_due() && !self.probing.swap(true, Ordering::SeqCst) {
            let (probe, flag, abort) = (resolver.clone(), self.probing.clone(), listeners.stop_flag());
            let flag_after = flag.clone();
            let spawned = std::thread::Builder::new().name("dns-probe".into()).spawn(move || {
                probe.probe(&abort);
                flag.store(false, Ordering::SeqCst);
            });
            if spawned.is_err() {
                flag_after.store(false, Ordering::SeqCst);
            }
        }
        self.sync_browser_list(l, now);
        self.status.lock().unwrap().route = resolver.current_route();

        match l.adapters {
            Adapters::Pending(at) if now >= at => self.point(l, now),
            Adapters::Set(at) if now >= at => {
                if self.parts.backend.adapters_ok() {
                    l.adapters = Adapters::Set(now + self.parts.timing.adapters_check);
                } else {
                    log::warn!("dns: the PC's DNS settings were changed by something else; setting them again");
                    l.adapters_set = false;
                    self.set_adapters_set(false);
                    self.set_state(State::Degraded, Some("the adapters' DNS settings changed".into()));
                    l.adapters = Adapters::Pending(now);
                }
            }
            _ => {}
        }
    }

    fn point(&mut self, l: &mut Live, now: Instant) {
        l.pointed_once = true;
        let timing = self.parts.timing;
        match self.parts.backend.point_adapters(&l.listen_ips, l.cfg.failure_mode) {
            Ok(report) => {
                if !l.adapters_set {
                    log::info!("dns: the PC's DNS now goes to the local resolver ({}; adapters: {:?})", l.cfg.failure_mode.label(), report.adapters);
                }
                l.adapters_set = true;
                l.adapters = Adapters::Set(now + timing.adapters_check);
                l.backoff = timing.adapter_backoff_min;
                self.set_adapters_set(true);
                self.set_state(State::Active, None);
                self.try_browser(l);
            }
            Err(why) => {
                self.warn_once(format!("can't point the PC's DNS at the resolver: {why}; trying again in {} s", l.backoff.as_secs()));
                l.adapters_set = false;
                self.set_adapters_set(false);
                self.set_state(State::Degraded, Some(why));
                l.adapters = Adapters::Pending(now + l.backoff);
                l.backoff = (l.backoff * 2).min(timing.adapter_backoff_max);
            }
        }
    }

    fn try_browser(&mut self, l: &mut Live) {
        if l.browser_on {
            return;
        }
        match self.parts.backend.browser_policies(true) {
            Ok(()) => l.browser_on = true,
            Err(why) => self.warn_once(format!("can't set the browsers' DNS policies: {why}")),
        }
    }

    /// Give the backend the browsers' block list when it isn't the one it has.
    fn sync_browser_list(&mut self, l: &mut Live, now: Instant) {
        if l.browser_list.as_ref() == Some(&l.cfg.browser_blocklist) || now < l.browser_list_retry {
            return;
        }
        if let Some(why) = l.cfg.browser_list_problem.clone() {
            self.warn_once(format!("the server's block list for the browsers can't be used ({why}); the browsers get none"));
        }
        if l.cfg.browser_blocklist_truncated {
            self.warn_once("the school's block list is longer than the browsers' policies take; the server sent only part of it".into());
        }
        let list = l.cfg.browser_blocklist.clone();
        l.browser_list_touched |= !list.is_empty();
        match self.parts.backend.browser_blocklist(&list) {
            Ok(()) => {
                if !list.is_empty() || l.browser_list.as_ref().is_some_and(|old| !old.is_empty()) {
                    log::info!("dns: the browsers' block list is now {} domain(s)", list.len());
                }
                l.browser_list = Some(list);
            }
            Err(why) => {
                self.warn_once(format!("can't set the browsers' block list: {why}; trying again in {} s", self.parts.timing.adapters_check.as_secs()));
                l.browser_list_retry = now + self.parts.timing.adapters_check;
            }
        }
    }

    fn try_start(&mut self, l: &mut Live, now: Instant) {
        let port = l.cfg.listen_port;
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        let backend = &self.parts.backend;
        let (udp4, tcp4) = match backend.bind_udp(v4).and_then(|u| backend.bind_tcp(v4).map(|t| (u, t))) {
            Ok(pair) => pair,
            Err(e) => {
                self.bind_failed(l, now, format!("can't listen on {v4}: {e}"));
                return;
            }
        };
        let mut sockets = Sockets { udp: vec![udp4], tcp: vec![tcp4] };
        let mut listen_ips: Vec<IpAddr> = vec![v4.ip()];
        match backend.bind_udp(v6).and_then(|u| backend.bind_tcp(v6).map(|t| (u, t))) {
            Ok((udp6, tcp6)) => {
                sockets.udp.push(udp6);
                sockets.tcp.push(tcp6);
                listen_ips.push(v6.ip());
            }
            Err(e) => log::debug!("dns: not listening on {v6}: {e}"),
        }
        let test_addr = sockets.udp[0].local_addr().unwrap_or(v4);
        let listeners = match Listeners::start(sockets, l.shared.clone(), self.parts.limits) {
            Ok(listeners) => listeners,
            Err(e) => {
                self.bind_failed(l, now, format!("can't start the listeners: {e}"));
                return;
            }
        };
        if !self_test(test_addr, self.parts.timing.selftest_timeout) {
            drop(listeners); // closes the sockets again
            l.next_bind = now + self.parts.timing.selftest_retry;
            self.warn_once("the resolver didn't answer its own test query; the PC's DNS is left alone".into());
            self.set_state(State::Degraded, Some("the resolver didn't answer its own test query".into()));
            return;
        }
        log::info!("dns: listening on {listen_ips:?}, port {port}");
        l.listeners = Some(listeners);
        l.listen_ips = listen_ips;
        l.adapters = Adapters::Pending(now);
        l.backoff = self.parts.timing.adapter_backoff_min;
        self.set_state(State::Starting, None);
        self.try_browser(l);
    }

    fn bind_failed(&mut self, l: &mut Live, now: Instant, why: String) {
        self.warn_once(format!("{why}; the PC's DNS is left alone, trying again in {} s", self.parts.timing.bind_retry.as_secs()));
        l.next_bind = now + self.parts.timing.bind_retry;
        // A resolver of an earlier run may have left the adapters pointing at nobody: with
        // fail_open that must not stay so.
        if l.cfg.failure_mode == FailureMode::FailOpen && self.parts.backend.adapters_ok() {
            log::warn!("dns: the adapters still point at a resolver that isn't running; restoring them");
            self.parts.backend.restore_adapters();
            l.pointed_once = false;
        }
        l.adapters_set = false;
        self.set_adapters_set(false);
        self.set_state(State::BindFailed, Some(why));
    }

    fn listener_died(&mut self, l: &mut Live, now: Instant) {
        log::warn!("dns: the resolver's listener stopped");
        l.listeners = None; // closes whatever is left
        l.next_bind = now + self.parts.timing.rebind_first;
        if l.cfg.failure_mode == FailureMode::FailOpen {
            if l.pointed_once || self.parts.backend.adapters_ok() {
                log::warn!("dns: putting the PC's DNS back so that it isn't left without any");
                self.parts.backend.restore_adapters();
                l.pointed_once = false;
            }
            l.adapters_set = false;
            self.set_adapters_set(false);
        }
        self.set_state(State::BindFailed, Some("the listener stopped".into()));
    }

    /// Off: the PC's DNS back first, then the listeners.
    fn teardown(&mut self, mut l: Live) {
        if l.pointed_once || self.parts.backend.adapters_ok() {
            self.parts.backend.restore_adapters();
        }
        if l.browser_on {
            if let Err(why) = self.parts.backend.browser_policies(false) {
                log::warn!("dns: can't take the browsers' DNS policies away: {why}");
            }
        }
        if l.browser_list_touched {
            if let Err(why) = self.parts.backend.browser_blocklist(&[]) {
                log::warn!("dns: can't take the browsers' block list away: {why}");
            }
        }
        if let Some(mut listeners) = l.listeners.take() {
            listeners.stop();
        }
        self.set_adapters_set(false);
        self.status.lock().unwrap().route = None;
        log::info!("dns: the resolver is stopped");
    }
}

/// Ask the resolver itself (over the real socket) a question it answers without help.
fn self_test(addr: SocketAddr, timeout: Duration) -> bool {
    let Some(query) = packet::simple_query(0x5E1F, "selftest.smp-agent.invalid", TYPE_A) else { return false };
    let Ok(socket) = UdpSocket::bind((addr.ip(), 0)) else { return false };
    if socket.connect(addr).is_err() || socket.send(&query).is_err() || socket.set_read_timeout(Some(timeout)).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    matches!(socket.recv(&mut buf), Ok(n) if n >= 12 && buf[..2] == query[..2])
}
