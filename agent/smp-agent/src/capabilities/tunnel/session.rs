// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! One run of the tunnel: the adapter is open and this PC has an address. It ends when
//! `should_end` says so (stop, or a config that needs a new run) or the adapter fails.
//!
//! Three threads, all joined before `run` returns (no packet is handled after that):
//!   * this one: the clock. Every 250 ms Tunn's timers (handshake retries, keep-alive),
//!     the choice of endpoint (endpoint.rs), the periodic re-key, and the question
//!     whether to end;
//!   * the adapter reader: IP packet from the adapter -> Tunn::encapsulate -> UDP;
//!   * the UDP reader: UDP -> Tunn::decapsulate -> adapter (and the replies Tunn wants
//!     sent: handshake answers, queued packets).
//!
//! Only boringtun's `noise::Tunn` is used: the sockets and the loop are ours.
//!
//! Like WireGuard's cryptokey routing, packets are checked against `allowed_ips`: a
//! packet from the adapter to an address outside them is dropped (Windows only routes
//! those prefixes to the adapter, but broadcasts and multicasts arrive there too), and
//! so is a packet from the gateway whose source address is outside them.
//!
//! Never panics: the agent is built with panic = "abort", so a panic would end it.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand_core::RngCore;

use super::config::{allowed, Cidr4, Kind, TunnelConfig};
use super::endpoint::Chooser;
use super::tun::TunDevice;
use crate::platform::wait_readable;

/// How long a blocking read waits, and so how long the threads take to notice the end.
const READ_TIMEOUT: Duration = Duration::from_millis(100);
/// How often this thread looks at everything.
const TICK: Duration = Duration::from_millis(50);
/// Tunn's timers are run about this often.
const TIMERS_EVERY: Duration = Duration::from_millis(250);
/// WireGuard re-keys after this (REKEY_AFTER_TIME). boringtun does it only after data
/// was sent, so an idle tunnel (keep-alives only) would run out of keys: do it here.
const REKEY_AFTER: Duration = Duration::from_secs(120);
/// A handshake this recent means the tunnel works (keys are good for 180 s).
const CONNECTED_WITHIN: Duration = Duration::from_secs(150);
/// An endpoint that didn't resolve is tried again this often.
const RESOLVE_RETRY: Duration = Duration::from_secs(10);
/// A host name is looked up again this often (the gateway's public address may change).
const RESOLVE_REFRESH: Duration = Duration::from_secs(600);
/// The biggest IP packet (Wintun's limit), plus room for WireGuard's header and padding.
const MAX_PACKET: usize = 65535;
const BUFFER: usize = MAX_PACKET + 256;

pub struct SessionParams {
    /// With this PC's address filled in.
    pub config: TunnelConfig,
    pub secret: StaticSecret,
    /// The HTTPS route right now (lan / public / unknown): where the tunnel starts.
    pub route: Arc<dyn Fn() -> Option<Kind> + Send + Sync>,
    /// How long an endpoint gets before the other one is tried (endpoint.rs).
    pub first_attempt: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub enum End {
    /// `should_end` said so.
    Stopped,
    /// The adapter or something else broke (why).
    Failed(String),
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct Shared {
    tunn: Mutex<Tunn>,
    socket: RwLock<Arc<UdpSocket>>,
    endpoint: Mutex<Option<SocketAddr>>,
    done: AtomicBool,
    failure: Mutex<Option<String>>,
    allowed: Vec<Cidr4>,
    secret: StaticSecret,
    gateway: PublicKey,
    keepalive: u16,
}

fn new_tunn(secret: &StaticSecret, gateway: PublicKey, keepalive: u16) -> Tunn {
    let index = rand_core::OsRng.next_u32() & 0x00FF_FFFF; // Tunn shifts it left by 8
    Tunn::new(secret.clone(), gateway, None, Some(keepalive), index, None)
}

fn bind_for(addr: &SocketAddr) -> std::io::Result<Arc<UdpSocket>> {
    let local: SocketAddr = if addr.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
    let socket = UdpSocket::bind(local)?;
    socket.set_read_timeout(Some(READ_TIMEOUT))?;
    Ok(Arc::new(socket))
}

impl Shared {
    fn send(&self, packet: &[u8]) {
        let Some(to) = *lock(&self.endpoint) else { return };
        let socket = self.socket.read().unwrap_or_else(|p| p.into_inner()).clone();
        if let Err(e) = socket.send_to(packet, to) {
            log::debug!("tunnel: sending to {to} failed: {e}"); // offline: normal, and the timers retry
        }
    }

    fn fail(&self, why: String) {
        lock(&self.failure).get_or_insert(why);
        self.done.store(true, Ordering::SeqCst);
    }

    /// Adapter -> gateway.
    fn adapter_loop(&self, tun: &dyn TunDevice) {
        let (mut packet, mut out) = (vec![0u8; BUFFER], vec![0u8; BUFFER]);
        while !self.done.load(Ordering::SeqCst) {
            let n = match tun.read(&mut packet, READ_TIMEOUT) {
                Ok(Some(n)) => n,
                Ok(None) => continue,
                Err(e) => {
                    self.fail(format!("reading the adapter failed: {e}"));
                    return;
                }
            };
            let packet = &packet[..n.min(MAX_PACKET)];
            match Tunn::dst_address(packet) {
                Some(dst) if allowed(&self.allowed, dst) => {}
                _ => continue, // not for the gateway's networks (broadcast, multicast, IPv6...)
            }
            let result = lock(&self.tunn).encapsulate(packet, &mut out);
            match result {
                TunnResult::WriteToNetwork(datagram) => self.send(datagram),
                TunnResult::Err(e) => log::debug!("tunnel: encapsulate: {e:?}"),
                _ => {}
            }
        }
    }

    /// Gateway -> adapter.
    fn network_loop(&self, tun: &dyn TunDevice) {
        let (mut datagram, mut out) = (vec![0u8; BUFFER], vec![0u8; BUFFER]);
        while !self.done.load(Ordering::SeqCst) {
            let socket = self.socket.read().unwrap_or_else(|p| p.into_inner()).clone();
            let (n, from) = match wait_readable(&*socket, READ_TIMEOUT).and_then(|()| socket.recv_from(&mut datagram)) {
                Ok(received) => received,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                Err(e) => {
                    // Windows reports an ICMP "port unreachable" for an earlier send as an error here.
                    log::debug!("tunnel: receiving failed: {e}");
                    std::thread::sleep(TICK);
                    continue;
                }
            };
            let mut result = lock(&self.tunn).decapsulate(Some(from.ip()), &datagram[..n], &mut out);
            loop {
                match result {
                    TunnResult::WriteToNetwork(reply) => self.send(reply),
                    TunnResult::WriteToTunnelV4(packet, source) => {
                        if allowed(&self.allowed, IpAddr::V4(source)) {
                            if let Err(e) = tun.write(packet) {
                                self.fail(format!("writing to the adapter failed: {e}"));
                                return;
                            }
                        } else {
                            log::debug!("tunnel: dropped a packet from {source} (outside allowed_ips)");
                        }
                        break;
                    }
                    TunnResult::WriteToTunnelV6(..) => break, // not routed
                    TunnResult::Done => break,
                    TunnResult::Err(e) => {
                        log::debug!("tunnel: decapsulate: {e:?}"); // garbage on the port, a stale session...
                        break;
                    }
                }
                // After a datagram that made Tunn write to the network, ask again until it is done.
                result = lock(&self.tunn).decapsulate(None, &[], &mut out);
            }
        }
    }

    /// Start a handshake now (to a new endpoint, or after the old Tunn expired).
    fn handshake(&self, force: bool) {
        let mut out = vec![0u8; 512];
        let result = lock(&self.tunn).format_handshake_initiation(&mut out, force);
        if let TunnResult::WriteToNetwork(datagram) = result {
            self.send(datagram);
        }
    }

    fn run_timers(&self) {
        let mut out = vec![0u8; 512];
        let result = lock(&self.tunn).update_timers(&mut out);
        match result {
            TunnResult::WriteToNetwork(datagram) => self.send(datagram),
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                // Handshakes went unanswered for 90 s, or the keys ran out: start over.
                log::debug!("tunnel: the connection expired; starting a new handshake");
                *lock(&self.tunn) = new_tunn(&self.secret, self.gateway, self.keepalive);
                self.handshake(true);
            }
            TunnResult::Err(e) => log::debug!("tunnel: timers: {e:?}"),
            _ => {}
        }
    }

    fn handshake_age(&self) -> Option<Duration> {
        lock(&self.tunn).time_since_last_handshake()
    }
}

/// The addresses of an endpoint, IPv4 first. IP literals don't touch the resolver. 0.0.0.0 and :: are what a DNS filter
/// answers for a blocked name: no address.
fn resolve(host: &str, port: u16) -> Result<SocketAddr, String> {
    let mut found: Vec<SocketAddr> = (host, port).to_socket_addrs().map_err(|e| e.to_string())?.filter(|a| !a.ip().is_unspecified()).collect();
    found.sort_by_key(|a| a.is_ipv6());
    found.into_iter().next().ok_or_else(|| "no address".to_string())
}

/// Runs the tunnel until `should_end` returns true (asked about every 50 ms) or the
/// adapter fails. Everything it started is stopped when this returns.
pub fn run(params: &SessionParams, tun: &dyn TunDevice, should_end: &mut dyn FnMut() -> bool) -> End {
    let config = &params.config;
    let gateway = PublicKey::from(config.gateway_public_key);
    let now = Instant::now();
    let mut chooser =
        Chooser::new(config.lan.is_some(), config.public.is_some(), (params.route)(), now, params.first_attempt);

    // The socket is replaced when an endpoint of the other IP family is used.
    let placeholder: SocketAddr = ([0, 0, 0, 0], 0).into();
    let socket = match bind_for(&placeholder) {
        Ok(s) => s,
        Err(e) => return End::Failed(format!("can't open a UDP socket: {e}")),
    };
    let shared = Shared {
        tunn: Mutex::new(new_tunn(&params.secret, gateway, config.keepalive)),
        socket: RwLock::new(socket),
        endpoint: Mutex::new(None),
        done: AtomicBool::new(false),
        failure: Mutex::new(None),
        allowed: config.allowed_ips.clone(),
        secret: params.secret.clone(),
        gateway,
        keepalive: config.keepalive,
    };

    let mut ended = End::Stopped;
    std::thread::scope(|scope| {
        scope.spawn(|| shared.adapter_loop(tun));
        scope.spawn(|| shared.network_loop(tun));

        let mut endpoint = Endpoints { shared: &shared, config, chooser: &mut chooser, resolve_at: now + RESOLVE_REFRESH, retry_at: None };
        endpoint.start_current(now);

        let mut next_timers = now;
        let mut was_connected = false;
        while !shared.done.load(Ordering::SeqCst) && !should_end() {
            std::thread::sleep(TICK);
            let now = Instant::now();
            if now >= next_timers {
                next_timers = now + TIMERS_EVERY;
                shared.run_timers();
            }
            let age = shared.handshake_age();
            if age.is_some_and(|a| a >= REKEY_AFTER) {
                shared.handshake(false); // does nothing while one is in progress
            }
            let connected = age.is_some_and(|a| a < CONNECTED_WITHIN);
            if connected != was_connected {
                was_connected = connected;
                let kind = endpoint.chooser.current().label();
                match *lock(&shared.endpoint) {
                    Some(addr) if connected => log::info!("tunnel: up, handshake with the {kind} endpoint {addr}"),
                    _ => log::warn!("tunnel: no recent handshake with the {kind} endpoint"),
                }
            }
            endpoint.tick(now, (params.route)(), connected);
        }
        shared.done.store(true, Ordering::SeqCst); // the readers notice within READ_TIMEOUT
        if let Some(why) = lock(&shared.failure).take() {
            ended = End::Failed(why);
        }
    });
    ended
}

/// Keeps `Shared::endpoint` (where datagrams go) in line with the chooser.
struct Endpoints<'a> {
    shared: &'a Shared,
    config: &'a TunnelConfig,
    chooser: &'a mut Chooser,
    /// When the current endpoint's name is looked up again while there is no connection.
    resolve_at: Instant,
    /// The current endpoint didn't resolve: when to try again.
    retry_at: Option<Instant>,
}

impl Endpoints<'_> {
    /// Use the chooser's endpoint (and the other one if it can't be used).
    fn start_current(&mut self, now: Instant) {
        let mut kind = self.chooser.current();
        for _ in 0..2 {
            match self.use_endpoint(kind, now) {
                Ok(()) => return,
                Err(why) => {
                    log::warn!("tunnel: the {} endpoint can't be used: {why}", kind.label());
                    match self.chooser.current_unusable(now) {
                        Some(other) => kind = other,
                        None => break,
                    }
                }
            }
        }
        *lock(&self.shared.endpoint) = None;
        self.retry_at = Some(now + RESOLVE_RETRY);
    }

    fn use_endpoint(&mut self, kind: Kind, now: Instant) -> Result<(), String> {
        let Some(endpoint) = self.config.endpoint(kind) else { return Err("not in the config".into()) };
        let addr = resolve(&endpoint.host, endpoint.port)?;
        if allowed(&self.shared.allowed, addr.ip()) {
            // It would go through the tunnel itself.
            return Err(format!("{addr} is inside allowed_ips"));
        }
        {
            let mut socket = self.shared.socket.write().unwrap_or_else(|p| p.into_inner());
            if socket.local_addr().map(|l| l.is_ipv4() != addr.is_ipv4()).unwrap_or(true) {
                *socket = bind_for(&addr).map_err(|e| format!("can't open a UDP socket: {e}"))?;
            }
        }
        let changed = lock(&self.shared.endpoint).replace(addr) != Some(addr);
        self.resolve_at = now + RESOLVE_REFRESH;
        self.retry_at = None;
        if changed {
            log::info!("tunnel: using the {} endpoint {addr}", kind.label());
            self.shared.handshake(true);
        }
        Ok(())
    }

    fn tick(&mut self, now: Instant, route: Option<Kind>, connected: bool) {
        if let Some(kind) = self.chooser.update(now, route, connected) {
            log::info!("tunnel: trying the {} endpoint", kind.label());
            self.start_current(now);
        } else if self.retry_at.is_some_and(|t| now >= t) {
            self.start_current(now);
        } else if !connected && self.retry_at.is_none() && now >= self.resolve_at {
            self.resolve_at = now + RESOLVE_RETRY; // if it fails: the old address stays in use until then
            let kind = self.chooser.current();
            // the same name can have a new address
            if let Err(why) = self.use_endpoint(kind, now) {
                log::debug!("tunnel: looking up the {} endpoint again: {why}", kind.label());
            }
        }
    }
}
