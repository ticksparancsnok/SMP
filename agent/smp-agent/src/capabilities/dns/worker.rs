// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The control thread: config in, resolver (and the PC's DNS settings) up or down.
//!
//! For a usable config, in this order:
//!  1. bind 127.0.0.1:<port> (UDP and TCP; both are needed) and, when the PC has IPv6,
//!     [::1]:<port>; a failure (on either: [::1] that another program holds counts too, a PC
//!     without an IPv6 loopback doesn't) is `bind_failed`, the adapters are left alone, and it is
//!     tried again every 60 s (in the first 30 s after the agent started: every 1.5 s, and
//!     only then `bind_failed`, because after an agent update the old process may hold the port
//!     for a moment);
//!  2. start the listeners and send one query (`*.invalid`, answered by the resolver
//!     itself) through the real UDP socket: any answer, even SERVFAIL, shows it is alive;
//!  3. only then `point_adapters` (retried with a growing pause, 5 s ... 5 minutes, while
//!     the resolver keeps serving), and `browser_policies(true)`;
//!  4. every 60 s (and when the network changed) `adapters_ok()`, else point them again.
//!
//! The adapters get the resolver's address alone, in both failure modes (adapters.rs): never
//! the servers they had as a second one, which Windows would go to whenever one name is slow.
//! What `fail_open` means instead: while the resolver can't work, the PC's own DNS settings are
//! put back. That is when the listeners die or can't be bound (below), and when no route to the
//! sinkhole has replied to anything for `fallback_after`, not even to the resolver's probe of
//! every route (`Resolver::unreachable_for`: a reply of any kind, SERVFAIL too, counts, so a
//! slow name can't bring this about). The probe goes on meanwhile, and the adapters are pointed
//! at the resolver again as soon as a route replies (or the network or the config changes).
//!
//! The school's block list for the browsers (`browser_blocklist` in the config) is handed to
//! the backend while the listeners run, whenever it differs from what was handed over last
//! (a failure is tried again every `adapters_check`); stopping takes it away again.
//! Stopping also always asks the backend to take the browsers' policies and lists away, whether or
//! not this run got to set them (it removes only what it wrote), and so does a switch to a config
//! that isn't `On` while no resolver is running.
//!
//! Stopping (config off, agent stop, Drop) puts the PC's DNS back FIRST, then stops the
//! listeners. If the listeners die later (or can't be bound again) and the mode is
//! `fail_open`, the DNS settings are restored at once, so the PC isn't left without
//! DNS; `fail_closed` leaves them as they are (that is what it is for), except for adapters an
//! earlier, crashed run left on 127.0.0.1 when the port still can't be bound one retry later
//! (`bind_failed`: not at the first failure, an agent update's old process may hold the port).
//!
//! The state is reported to the server (`StateReport`, POST `REPORT_PATH`) whenever it
//! changes and every `report_every`, from a short-lived thread so a slow server never holds
//! the control thread (stopping, restoring the adapters) up; a 404 (an older server) stops
//! the reports until the config changes.
//!
//! The session guard (core/session_guard.rs): a section that names a `session_user` is
//! applied only while that user is logged in (`pick`). Until then the config in use stays,
//! and when the console user changes away from the section's user, the last section without
//! a `session_user` takes over again.
//!
//! Also here: the network-change hook (`epoch`: a counter of the network/route changes
//! the HTTPS client saw, see `Client::net_epoch`) and the route re-probe thread.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::Serialize;

use super::backend::DnsBackend;
use crate::core::api::ApiError;
use crate::core::session_guard::SessionGuard;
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
    /// For this long after the agent started, a failed bind is just tried again after
    /// `startup_retry` (see `startup_retry_delay`).
    pub startup_grace: Duration,
    pub startup_retry: Duration,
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
    /// Between repeats of an unchanged state report (the server keeps it in memory only).
    pub report_every: Duration,
    /// `fail_open`: how long no route may have replied before the PC's own DNS settings are put
    /// back (see the top of this file).
    pub fallback_after: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            tick: Duration::from_millis(100),
            bind_retry: Duration::from_secs(60),
            startup_grace: Duration::from_secs(30),
            startup_retry: Duration::from_millis(1500),
            rebind_first: Duration::from_secs(5),
            adapters_check: Duration::from_secs(60),
            adapter_backoff_min: Duration::from_secs(5),
            adapter_backoff_max: Duration::from_secs(300),
            selftest_timeout: Duration::from_millis(800),
            selftest_retry: Duration::from_secs(5),
            report_every: Duration::from_secs(600),
            fallback_after: Duration::from_secs(45),
        }
    }
}

/// How long to wait before the next bind attempt when one failed `since_start` after the agent
/// started: right after an agent update the old process may hold the port for a few seconds,
/// so for the first `startup_grace` the bind is tried again quickly, as if nothing had failed
/// (no `bind_failed`, the PC's DNS settings untouched). None: the normal bind-failure path.
pub(super) fn startup_retry_delay(timing: &Timing, since_start: Duration) -> Option<Duration> {
    (since_start < timing.startup_grace).then_some(timing.startup_retry)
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

/// Where the state goes (an older server answers 404).
pub const REPORT_PATH: &str = "/api/v1/agentdns/agent/state";

/// The body of the report: what the server shows about this PC's resolver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StateReport {
    /// "active" | "bind_failed" | "adapter_failed" | "off"
    pub state: &'static str,
    pub error: Option<String>,
    /// "lan" | "tunnel" | "doh"
    pub route: Option<&'static str>,
    pub unfiltered: bool,
    pub config_version: Option<String>,
    /// Entries of the browsers' block list that were dropped, and why (config.rs). Left out when
    /// there is nothing to say; an older server ignores it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser_list_problem: Option<String>,
}

/// Sends a report to the server (`Client::post_no_answer`; a test double in tests).
pub type ReportFn = Arc<dyn Fn(&StateReport) -> Result<(), ApiError> + Send + Sync>;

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
    /// Who is logged in at the console (a section for another user is held back).
    pub guard: SessionGuard,
    pub report: ReportFn,
}

enum Adapters {
    /// Not ours (yet): try `point_adapters` at this time.
    Pending(Instant),
    /// Ours: look again at this time.
    Set(Instant),
    /// `fail_open` and no route replies: the PC's own settings are back until one does.
    Fallback,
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
    /// Bind attempts that failed in a row (0 once the listeners are up).
    bind_failures: u32,
    adapters_set: bool,
    browser_on: bool,
    /// What the backend was last given as the browsers' block list (None: nothing yet).
    browser_list: Option<Vec<BrowserBlock>>,
    /// Not before this: after a failure.
    browser_list_retry: Instant,
    backoff: Duration,
}

pub struct Worker {
    parts: Parts,
    /// When this worker (the agent) started: see `startup_retry_delay`.
    started: Instant,
    status: SharedStatus,
    last_epoch: u64,
    probing: Arc<AtomicBool>,
    /// Problems already said at warn level (the same one again goes to debug).
    said: HashSet<String>,
    /// The last report tried (sent or not) and when.
    last_report: Option<(StateReport, Instant)>,
    report_busy: Arc<AtomicBool>,
    /// The server answered 404: no reports until the config changes.
    report_unsupported: Arc<AtomicBool>,
}

impl Worker {
    pub fn new(parts: Parts, status: SharedStatus) -> Self {
        let last_epoch = (parts.epoch)();
        Self { parts, started: Instant::now(), status, last_epoch, probing: Arc::new(AtomicBool::new(false)), said: HashSet::new(),
            last_report: None, report_busy: Arc::new(AtomicBool::new(false)), report_unsupported: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn run(mut self, inbox: Receiver<Message>, initial: Parsed) {
        let mut desired = initial.clone();
        // `latest`: what the server said last. `plain`: the last of it without a
        // `session_user` (what to fall back to). `desired`: what is applied.
        let mut plain = (initial.session_user().is_none()).then(|| initial.clone());
        let mut latest = initial;
        let mut live: Option<Live> = None;
        self.note_invalid(&desired);
        if !matches!(desired, Parsed::On(_)) {
            // nothing will start a resolver: adapters a crashed run left pointing at it go back
            self.parts.backend.restore_leftovers();
        }
        loop {
            match inbox.recv_timeout(self.parts.timing.tick) {
                Ok(Message::Config(new)) => {
                    let new = *new;
                    if new != latest {
                        self.note_invalid(&new);
                        if new.session_user().is_none() {
                            plain = Some(new.clone());
                        }
                        latest = new;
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
            let want = self.pick(&latest, &plain, &desired);
            if want != desired {
                if live.is_none() && !matches!(want, Parsed::On(_)) {
                    // nothing running to undo it: whatever policy values an earlier run left go now
                    self.drop_browser_policies();
                }
                desired = want;
                self.report_unsupported.store(false, Ordering::SeqCst);
            }
            self.step(&desired, &mut live);
            self.report(&desired);
        }
    }

    /// The section to apply: the server's latest, unless it was made for somebody else
    /// than the console user. Then the one in use stays (unless that is also for somebody
    /// else: then the last one without a user), and with none of those the latest is applied
    /// as it is: its routes are DoH only and the server's proxy checks who asks every time.
    fn pick(&mut self, latest: &Parsed, plain: &Option<Parsed>, desired: &Parsed) -> Parsed {
        if !self.parts.guard.holds_off(latest.session_user()) {
            latest.clone()
        } else if !self.parts.guard.holds_off(desired.session_user()) {
            desired.clone()
        } else {
            plain.clone().unwrap_or_else(|| latest.clone())
        }
    }

    /// Tell the server what the resolver is doing now (see the top of this file).
    fn report(&mut self, desired: &Parsed) {
        let (state, last_error, route) = {
            let s = self.status.lock().unwrap();
            (s.state, s.last_error.clone(), s.route)
        };
        let text = match state {
            State::Active => "active",
            State::Off => "off",
            State::BindFailed => "bind_failed",
            State::Degraded => "adapter_failed",
            State::Starting => return,
        };
        let (unfiltered, config_version, browser_list_problem) = match desired {
            Parsed::On(cfg) => (cfg.unfiltered, Some(cfg.version.clone()), cfg.browser_list_problem.clone()),
            _ => (false, None, None),
        };
        let error = match desired {
            Parsed::Invalid(why) => Some(why.clone()),
            _ => last_error,
        };
        let report = StateReport {
            state: text,
            error: error.map(|e| e.chars().take(500).collect()),
            route: route.map(Route::label),
            unfiltered,
            config_version,
            browser_list_problem: browser_list_problem.map(|e| e.chars().take(500).collect()),
        };
        // an agent whose resolver was never on has nothing to say
        let nothing_yet = self.last_report.is_none() && state == State::Off;
        let unchanged = self.last_report.as_ref().is_some_and(|(old, at)| *old == report && at.elapsed() < self.parts.timing.report_every);
        if nothing_yet || unchanged || self.report_unsupported.load(Ordering::SeqCst) || self.report_busy.swap(true, Ordering::SeqCst) {
            return;
        }
        self.last_report = Some((report.clone(), Instant::now()));
        let (send, busy, unsupported) = (self.parts.report.clone(), self.report_busy.clone(), self.report_unsupported.clone());
        let busy_after = busy.clone();
        let spawned = std::thread::Builder::new().name("dns-report".into()).spawn(move || {
            match send(&report) {
                Ok(()) => {}
                Err(ApiError::Http { status: 404, .. }) => {
                    log::debug!("dns: the server doesn't take state reports; not sending them until the config changes");
                    unsupported.store(true, Ordering::SeqCst);
                }
                Err(e) => log::debug!("dns: can't report the state to the server: {e}"),
            }
            busy.store(false, Ordering::SeqCst);
        });
        if spawned.is_err() {
            busy_after.store(false, Ordering::SeqCst);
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
                    bind_failures: 0,
                    adapters_set: false,
                    browser_on: false,
                    browser_list: None,
                    browser_list_retry: Instant::now(),
                    backoff: self.parts.timing.adapter_backoff_min,
                });
            }
            Some(l) if l.cfg != *cfg => {
                log::info!("dns: the server's DNS settings changed; applying them");
                l.cfg = cfg.clone();
                // a new resolver has an empty cache: an answer cached under the old settings (a
                // student's blocked one, a teacher's unfiltered one) is never served under these
                *l.shared.write().unwrap() = self.build_resolver(cfg);
                // and Windows' own DNS cache may hold them too (until their TTL runs out)
                log::info!("dns: flushing Windows' DNS cache");
                self.parts.backend.flush_dns_cache();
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
            log::info!("dns: flushing Windows' DNS cache");
            self.parts.backend.flush_dns_cache();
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
        self.fallback(l, &resolver, now);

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

    /// `fail_open`: the PC's own DNS settings while no route replies, the resolver's again as
    /// soon as one does (see the top of this file).
    fn fallback(&mut self, l: &mut Live, resolver: &Resolver, now: Instant) {
        let fail_open = l.cfg.failure_mode == FailureMode::FailOpen;
        let unreachable = resolver.unreachable_for();
        if matches!(l.adapters, Adapters::Fallback) {
            // (a new resolver, after a config or network change, starts with nothing unreachable)
            if !fail_open || unreachable.is_none() {
                log::info!("dns: a route to the sinkhole replies again; pointing the PC's DNS at the resolver");
                l.adapters = Adapters::Pending(now);
            }
        } else if fail_open && l.pointed_once && unreachable.is_some_and(|d| d >= self.parts.timing.fallback_after) {
            log::warn!("dns: no route to the sinkhole replies; fail_open: the PC uses its own DNS servers until one does");
            self.parts.backend.restore_adapters();
            l.pointed_once = false;
            l.adapters_set = false;
            l.adapters = Adapters::Fallback;
            self.set_adapters_set(false);
            self.set_state(State::Degraded, Some("no route to the sinkhole replies; the PC uses its own DNS servers (fail_open)".into()));
        }
    }

    fn point(&mut self, l: &mut Live, now: Instant) {
        l.pointed_once = true;
        let timing = self.parts.timing;
        match self.parts.backend.point_adapters(&l.listen_ips) {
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
            // also in the state report (`browser_list_problem`), for the school's admins
            self.warn_once(format!("the server's block list for the browsers has entries that can't be used ({why}); the browsers get the others"));
        }
        if l.cfg.browser_blocklist_truncated {
            self.warn_once("the school's block list is longer than the browsers' policies take; the server sent only part of it".into());
        }
        let list = l.cfg.browser_blocklist.clone();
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
        let (udp4, tcp4) = match self.bind_pair(v4, l.cfg.stop_port_holders) {
            Ok(pair) => pair,
            Err(e) => {
                self.bind_failed(l, now, format!("can't listen on {v4}: {e}"));
                return;
            }
        };
        let mut sockets = Sockets { udp: vec![udp4], tcp: vec![tcp4] };
        let mut listen_ips: Vec<IpAddr> = vec![v4.ip()];
        match self.bind_pair(v6, l.cfg.stop_port_holders) {
            Ok((udp6, tcp6)) => {
                sockets.udp.push(udp6);
                sockets.tcp.push(tcp6);
                listen_ips.push(v6.ip());
            }
            // Somebody else has [::1]:<port>: as with 127.0.0.1 (Windows asks the adapters' IPv6
            // servers too, so they can't be left to a program of a user's, nor to the router's).
            Err(e) if taken(&e) => {
                self.bind_failed(l, now, format!("can't listen on {v6}: {e}"));
                return; // (the IPv4 sockets close here)
            }
            // No IPv6 loopback on this PC: nobody can listen there. `point_adapters` then puts the
            // adapters' IPv6 servers on ::1 too, where nothing answers (adapters.rs).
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
        l.bind_failures = 0;
        l.listeners = Some(listeners);
        l.listen_ips = listen_ips;
        l.adapters = Adapters::Pending(now);
        l.backoff = self.parts.timing.adapter_backoff_min;
        self.set_state(State::Starting, None);
        self.try_browser(l);
    }

    /// A UDP socket and a TCP listener on `addr`. When the address is taken (or refused: an
    /// exclusive bind against a shared holder fails with "access denied" on Windows), a signed-in
    /// user's program may hold it, to keep the filter off while the agent restarts. The policy
    /// decides: stop it and try again at once, or name it in the error the server is told, so the
    /// school's admins see who holds the port.
    fn bind_pair(&self, addr: SocketAddr, stop_holders: bool) -> io::Result<(UdpSocket, TcpListener)> {
        let backend = &self.parts.backend;
        let bind = || backend.bind_udp(addr).and_then(|u| backend.bind_tcp(addr).map(|t| (u, t)));
        match bind() {
            Err(e) if taken(&e) => match backend.port_holder(addr.port(), stop_holders) {
                Some(h) if h.stopped => {
                    log::warn!("dns: stopped {}, which held port {} (DNS filter tampering?)", h.what, addr.port());
                    bind()
                }
                Some(h) => Err(io::Error::new(e.kind(), format!("{e}; the port is held by {}", h.what))),
                None => Err(e),
            },
            other => other,
        }
    }

    fn bind_failed(&mut self, l: &mut Live, now: Instant, why: String) {
        if let Some(retry) = startup_retry_delay(&self.parts.timing, now.saturating_duration_since(self.started)) {
            self.warn_once(format!("{why}; an old agent process may still hold the port, trying again every {} ms", retry.as_millis()));
            l.next_bind = now + retry;
            return;
        }
        self.warn_once(format!("{why}; the PC's DNS is left alone, trying again in {} s", self.parts.timing.bind_retry.as_secs()));
        l.next_bind = now + self.parts.timing.bind_retry;
        // A resolver of an earlier run may have left the adapters pointing at nobody. fail_open:
        // that must not stay so, restore at once (the old servers were a fallback anyway).
        // fail_closed: only for adapters a run before this one left (`!pointed_once`; our own
        // run's are left on purpose, see `listener_died`), and only from the second failure on:
        // right after an agent update the old process may still hold the port (os error 10048)
        // for a moment, and its adapters are not to be torn down while it is being replaced. A
        // port that is still not ours one `bind_retry` later is not an old process shutting down.
        l.bind_failures += 1;
        let stale_closed = l.cfg.failure_mode == FailureMode::FailClosed && !l.pointed_once && l.bind_failures >= 2;
        if (l.cfg.failure_mode == FailureMode::FailOpen || stale_closed) && self.parts.backend.adapters_ok() {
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

    /// Take back the browsers' policy values and block lists. Always asked, even when this run
    /// never got to write them (a half-done `on`, adapters still failing): the backend removes
    /// only what its own marks say it wrote, and says nothing when there is none.
    fn drop_browser_policies(&mut self) {
        if let Err(why) = self.parts.backend.browser_policies(false) {
            log::warn!("dns: can't take the browsers' DNS policies away: {why}");
        }
        if let Err(why) = self.parts.backend.browser_blocklist(&[]) {
            log::warn!("dns: can't take the browsers' block list away: {why}");
        }
    }

    /// Off: the PC's DNS back first, then the listeners.
    fn teardown(&mut self, mut l: Live) {
        if l.pointed_once || self.parts.backend.adapters_ok() {
            self.parts.backend.restore_adapters();
        }
        self.drop_browser_policies();
        if let Some(mut listeners) = l.listeners.take() {
            listeners.stop();
        }
        self.set_adapters_set(false);
        self.status.lock().unwrap().route = None;
        log::info!("dns: the resolver is stopped");
    }
}

/// The bind failed because something else has the address (see `Worker::bind_pair`).
fn taken(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied)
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
