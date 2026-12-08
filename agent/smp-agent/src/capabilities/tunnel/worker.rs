// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The tunnel's control thread: config in, tunnel up or down.
//!
//! For a usable config it tries, in this order: this PC's WireGuard key (keys.rs), the
//! registration when the server doesn't know the key yet (register.rs; it runs on a
//! thread of its own so that stopping never waits for a slow server), the adapter
//! (tun.rs), and then the tunnel itself (session.rs). Whatever fails is logged and tried
//! again later with a growing pause (5 s, 10 s, ... 5 minutes); a failure never reaches
//! the rest of the agent. A new config (or stop) ends whatever is going on promptly.
//!
//! No usable config (section missing, not enabled, or malformed) = the adapter is
//! removed (a session's adapter lives and dies with the session) and the thread waits.

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::config::{decode_key, Kind, Parsed, TunnelConfig};
use super::keys::{KeyStore, Loaded};
use super::register::{RegisterFailure, Registrar};
use super::session::{self, End, SessionParams};
use super::tun::{TunBackend, TunError, TunSpec, TUN_MTU};
use super::Message;

/// All the waiting times, so that tests needn't wait for minutes.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// The first pause after a failure; it doubles up to `retry_max`.
    pub retry_min: Duration,
    pub retry_max: Duration,
    /// Pause when the server doesn't want the tunnel / has no address left / refuses the key.
    pub slow_retry: Duration,
    /// A run that lasted this long was a good one: the pauses start over.
    pub healthy_run: Duration,
    /// How long an endpoint gets before the other one is tried.
    pub first_attempt: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            retry_min: Duration::from_secs(5),
            retry_max: Duration::from_secs(300),
            slow_retry: Duration::from_secs(300),
            healthy_run: Duration::from_secs(60),
            first_attempt: super::endpoint::FIRST_ATTEMPT,
        }
    }
}

/// Why a run (or a wait) was interrupted.
enum Interrupt {
    Stop,
    Config(Parsed),
}

enum Attempt {
    Interrupted(Interrupt),
    /// Nothing more to do until the config changes (this PC can't do tunnels).
    Idle,
    /// Try again after this long (or when the config changes).
    Retry(Duration),
}

enum Registered {
    Address(Ipv4Addr),
    Stopped(Interrupt),
    Failed(Attempt),
}

pub struct Worker {
    pub registrar: Arc<dyn Registrar>,
    pub backend: Box<dyn TunBackend>,
    pub keys: KeyStore,
    /// The device identity's fingerprint: the key belongs to it.
    pub device: String,
    pub route: Arc<dyn Fn() -> Option<Kind> + Send + Sync>,
    pub timing: Timing,
    pub backoff: Duration,
    /// "No adapter possible here" is said once, not at every config.
    unavailable_said: bool,
}

impl Worker {
    pub fn new(
        registrar: Arc<dyn Registrar>,
        backend: Box<dyn TunBackend>,
        state_dir: &Path,
        device: String,
        route: Arc<dyn Fn() -> Option<Kind> + Send + Sync>,
        timing: Timing,
    ) -> Self {
        Self {
            registrar,
            backend,
            keys: KeyStore::new(state_dir),
            device,
            route,
            timing,
            backoff: timing.retry_min,
            unavailable_said: false,
        }
    }

    pub fn run(mut self, inbox: Receiver<Message>) {
        let mut desired = Parsed::Off;
        let mut said_invalid: Option<String> = None;
        loop {
            let interrupt = match &desired {
                Parsed::Off => self.wait(&inbox, &desired, None),
                Parsed::Invalid(why) => {
                    if said_invalid.as_deref() != Some(why) {
                        log::warn!("tunnel: the server's tunnel settings can't be used ({why}); the tunnel stays off");
                        said_invalid = Some(why.clone());
                    }
                    self.wait(&inbox, &desired, None)
                }
                Parsed::On(config) => match self.attempt(config, &inbox) {
                    Attempt::Interrupted(i) => Some(i),
                    Attempt::Idle => self.wait(&inbox, &desired, None),
                    Attempt::Retry(pause) => {
                        log::debug!("tunnel: trying again in {} s", pause.as_secs());
                        self.wait(&inbox, &desired, Some(pause))
                    }
                },
            };
            match interrupt {
                Some(Interrupt::Stop) => return,
                Some(Interrupt::Config(new)) => {
                    if !matches!(new, Parsed::Invalid(_)) {
                        said_invalid = None;
                    }
                    if desired != new {
                        if matches!(new, Parsed::Off) && matches!(desired, Parsed::On(_)) {
                            log::info!("tunnel: switched off by the server's config");
                        }
                        desired = new;
                        self.backoff = self.timing.retry_min;
                    }
                }
                None => {} // the pause is over: try again
            }
        }
    }

    /// Wait for a different config or stop; `pause`: or until it is over (then None).
    fn wait(&self, inbox: &Receiver<Message>, current: &Parsed, pause: Option<Duration>) -> Option<Interrupt> {
        let deadline = pause.map(|p| Instant::now() + p);
        loop {
            let message = match deadline {
                Some(deadline) => inbox.recv_timeout(deadline.saturating_duration_since(Instant::now())),
                None => inbox.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match message {
                Ok(Message::Config(new)) if &new != current => return Some(Interrupt::Config(new)),
                Ok(Message::Config(_)) => {} // the same as before: nothing to do
                Ok(Message::Stop) | Err(RecvTimeoutError::Disconnected) => return Some(Interrupt::Stop),
                Err(RecvTimeoutError::Timeout) => return None,
            }
        }
    }

    fn next_pause(&mut self) -> Duration {
        let pause = self.backoff;
        self.backoff = (self.backoff * 2).min(self.timing.retry_max);
        pause
    }

    fn attempt(&mut self, config: &TunnelConfig, inbox: &Receiver<Message>) -> Attempt {
        let mut ctl = Control { inbox, interrupt: None };

        let mut loaded = match self.keys.load_or_create(&self.device) {
            Ok(loaded) => loaded,
            Err(e) => {
                log::warn!("tunnel: can't prepare the WireGuard key: {e:#}");
                return Attempt::Retry(self.next_pause());
            }
        };

        // The server holds another key for us (a backup restored from before a key rotation, say):
        // register again, which replaces it. An older server names no key: as before.
        let server_has_ours = config.peer_public_key.is_none_or(|k| decode_key(&loaded.key.public_b64()) == Some(k));
        if !server_has_ours {
            log::info!("tunnel: the server holds another WireGuard key for this computer; registering ours again");
        }
        let address = match config.address.filter(|_| loaded.registered && server_has_ours) {
            Some(address) => address,
            None => match self.register(config, &mut loaded, &mut ctl) {
                Registered::Address(address) => address,
                Registered::Stopped(i) => return Attempt::Interrupted(i),
                Registered::Failed(next) => return next,
            },
        };
        // From here on the server has our key (it said so, or we just registered it): what the running
        // config holds, so that a later config naming another key is news (config.rs, compatible_with).
        let ours = decode_key(&loaded.key.public_b64());
        let running = TunnelConfig { address: Some(address), peer_public_key: ours, ..config.clone() };

        let spec = TunSpec { address, routes: config.allowed_ips.clone(), mtu: TUN_MTU };
        let tun = match self.backend.open(&spec) {
            Ok(tun) => tun,
            Err(TunError::Unavailable(why)) => {
                if !std::mem::replace(&mut self.unavailable_said, true) {
                    log::warn!("tunnel: not available on this computer: {why}. The tunnel stays off.");
                }
                return Attempt::Idle;
            }
            Err(TunError::Failed(why)) => {
                log::warn!("tunnel: can't set up the network adapter: {why}");
                return Attempt::Retry(self.next_pause());
            }
        };
        log::info!("tunnel: adapter is up with {address}; connecting to the gateway");

        let params = SessionParams {
            config: running.clone(),
            secret: loaded.key.secret(),
            route: self.route.clone(),
            first_attempt: self.timing.first_attempt,
        };
        let started = Instant::now();
        let end = session::run(&params, &*tun, &mut || ctl.should_end(&running));
        drop(tun); // removes the adapter and its routes
        log::info!("tunnel: stopped; the adapter is removed");
        match end {
            End::Stopped => match ctl.interrupt.take() {
                Some(i) => Attempt::Interrupted(i),
                None => Attempt::Retry(self.next_pause()),
            },
            End::Failed(why) => {
                log::warn!("tunnel: stopped by an error: {why}");
                if started.elapsed() >= self.timing.healthy_run {
                    self.backoff = self.timing.retry_min;
                }
                Attempt::Retry(self.next_pause())
            }
        }
    }

    fn register(&mut self, config: &TunnelConfig, loaded: &mut Loaded, ctl: &mut Control) -> Registered {
        let public = loaded.key.public_b64();
        log::info!("tunnel: registering this computer's WireGuard key with the server");
        let (to_here, answer) = mpsc::channel();
        let registrar = self.registrar.clone();
        let key = public.clone();
        // Its own thread: a slow server must not delay stopping. (It ends by itself when
        // the request does; its answer is then dropped.)
        if let Err(e) = std::thread::Builder::new().name("tunnel-register".into()).spawn(move || {
            let _ = to_here.send(registrar.register(&key));
        }) {
            log::warn!("tunnel: can't start the registration: {e}");
            return Registered::Failed(Attempt::Retry(self.next_pause()));
        }
        let result = loop {
            match answer.recv_timeout(Duration::from_millis(50)) {
                Ok(result) => break result,
                Err(RecvTimeoutError::Timeout) => {
                    if ctl.should_end(config) {
                        return Registered::Stopped(ctl.interrupt.take().unwrap_or(Interrupt::Stop));
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break Err(RegisterFailure::Other("the registration thread ended".into())),
            }
        };
        match result {
            Ok(address) => {
                log::info!("tunnel: registered; this computer's tunnel address is {address}");
                if let Err(e) = self.keys.mark_registered(&self.device, &public) {
                    log::warn!("tunnel: can't remember the registration ({e:#}); it will be repeated at the next start");
                }
                self.backoff = self.timing.retry_min;
                loaded.registered = true;
                Registered::Address(address)
            }
            Err(failure) => Registered::Failed(self.after_failure(failure)),
        }
    }

    fn after_failure(&mut self, failure: RegisterFailure) -> Attempt {
        let slow = self.timing.slow_retry;
        match failure {
            RegisterFailure::NotEnabled => {
                log::info!("tunnel: {failure}; waiting");
                Attempt::Retry(slow)
            }
            RegisterFailure::PoolExhausted | RegisterFailure::BadKey => {
                log::warn!("tunnel: can't register: {failure}");
                Attempt::Retry(slow)
            }
            RegisterFailure::KeyInUse => {
                log::warn!("tunnel: can't register: {failure}; making a new key");
                if let Err(e) = self.keys.rotate(&self.device) {
                    log::warn!("tunnel: can't make a new key: {e:#}");
                }
                Attempt::Retry(self.next_pause())
            }
            RegisterFailure::Unauthorized => {
                log::debug!("tunnel: can't register: {failure}");
                Attempt::Retry(self.timing.retry_max.min(Duration::from_secs(60)))
            }
            RegisterFailure::Busy | RegisterFailure::Other(_) => {
                log::warn!("tunnel: can't register: {failure}");
                Attempt::Retry(self.next_pause())
            }
        }
    }
}

/// Looks at the inbox while something else is busy: a stop, or a config that needs a
/// new run, ends it (and is kept here for the main loop).
struct Control<'a> {
    inbox: &'a Receiver<Message>,
    interrupt: Option<Interrupt>,
}

impl Control<'_> {
    /// True when what is running (`running`) must end. A new config that only adds the
    /// address this PC is about to get doesn't count; one that drops it does (the PC
    /// registers again: the answer is its old address if the server still has it).
    fn should_end(&mut self, running: &TunnelConfig) -> bool {
        if self.interrupt.is_some() {
            return true;
        }
        loop {
            match self.inbox.try_recv() {
                Ok(Message::Stop) | Err(mpsc::TryRecvError::Disconnected) => {
                    self.interrupt = Some(Interrupt::Stop);
                    return true;
                }
                Ok(Message::Config(Parsed::On(new))) if new.compatible_with(running) => {}
                Ok(Message::Config(new)) => {
                    self.interrupt = Some(Interrupt::Config(new));
                    return true;
                }
                Err(mpsc::TryRecvError::Empty) => return false,
            }
        }
    }
}
