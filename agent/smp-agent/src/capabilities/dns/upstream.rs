// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Where queries go: a DNS server over UDP (and TCP), or the SMP server's DNS-over-HTTPS
//! endpoint. Each is an `Upstream`; the resolver only sees the trait, so tests plug in
//! fakes (see `Connector`).
//!
//! An upstream gets a complete query message and returns the complete answer message.
//! It checks only what belongs to the transport (the ID, that it is an answer); whether
//! the answer is the right one for the question is the resolver's business.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::core::api::Client;
use crate::platform::wait_readable;

use super::packet::FLAG_TC;

/// The three ways to the sinkhole, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Route {
    /// The sinkhole's address on the school LAN.
    Lan,
    /// The same through the device tunnel (the gateway answers on its tunnel address).
    Tunnel,
    /// DNS over HTTPS to the SMP server, through whatever route reaches it.
    Doh,
}

impl Route {
    pub fn label(self) -> &'static str {
        match self {
            Route::Lan => "lan",
            Route::Tunnel => "tunnel",
            Route::Doh => "doh",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamError {
    Timeout,
    /// The resolver is stopping.
    Aborted,
    Failed(String),
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpstreamError::Timeout => write!(f, "no answer in time"),
            UpstreamError::Aborted => write!(f, "stopped"),
            UpstreamError::Failed(why) => write!(f, "{why}"),
        }
    }
}

pub trait Upstream: Send + Sync {
    /// Send `query` and wait up to `timeout` for the answer. `tcp`: the client asked over
    /// TCP, so ask the same way (over UDP a truncated answer is repeated over TCP anyway).
    /// `abort` is polled while waiting.
    fn query(&self, query: &[u8], tcp: bool, timeout: Duration, abort: &AtomicBool) -> Result<Vec<u8>, UpstreamError>;
}

type MakeDns = Arc<dyn Fn(SocketAddr) -> Arc<dyn Upstream> + Send + Sync>;
type MakeDoh = Arc<dyn Fn(&str) -> Arc<dyn Upstream> + Send + Sync>;

/// Makes the upstreams of one config. Production: `Connector::real`; tests: fakes.
#[derive(Clone)]
pub struct Connector {
    /// A DNS server at this address (the LAN or tunnel sinkhole, or a rule's server).
    pub dns: MakeDns,
    /// DNS over HTTPS to this path of the SMP server.
    pub doh: MakeDoh,
}

impl Connector {
    pub fn real(client: Arc<Client>) -> Self {
        Self {
            dns: Arc::new(|addr| Arc::new(NetUpstream { addr })),
            doh: Arc::new(move |path| Arc::new(DohUpstream { poster: client.clone(), path: path.to_string() })),
        }
    }
}

/// How long the waits between looks at the abort flag are.
const POLL: Duration = Duration::from_millis(50);

/// A DNS server on the network: UDP first (a fresh socket, so a fresh random source port,
/// for every query), TCP for a truncated answer and for clients that came over TCP.
pub struct NetUpstream {
    pub addr: SocketAddr,
}

impl Upstream for NetUpstream {
    fn query(&self, query: &[u8], tcp: bool, timeout: Duration, abort: &AtomicBool) -> Result<Vec<u8>, UpstreamError> {
        if tcp {
            return self.over_tcp(query, timeout, abort);
        }
        let answer = self.over_udp(query, timeout, abort)?;
        if answer.get(2).is_some_and(|b| (u16::from(*b) << 8) & FLAG_TC != 0) {
            return self.over_tcp(query, timeout, abort);
        }
        Ok(answer)
    }
}

fn failed(what: &str, e: io::Error) -> UpstreamError {
    UpstreamError::Failed(format!("{what}: {e}"))
}

impl NetUpstream {
    fn over_udp(&self, query: &[u8], timeout: Duration, abort: &AtomicBool) -> Result<Vec<u8>, UpstreamError> {
        let any: SocketAddr = if self.addr.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
        let socket = UdpSocket::bind(any).map_err(|e| failed("udp socket", e))?;
        socket.connect(self.addr).map_err(|e| failed("udp connect", e))?;
        socket.send(query).map_err(|e| failed("udp send", e))?;
        let deadline = Instant::now() + timeout;
        let mut buf = vec![0u8; 65535];
        loop {
            if abort.load(Ordering::Relaxed) {
                return Err(UpstreamError::Aborted);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(UpstreamError::Timeout);
            }
            socket.set_read_timeout(Some(left.min(POLL))).map_err(|e| failed("udp", e))?;
            match wait_readable(&socket, left.min(POLL)).and_then(|()| socket.recv(&mut buf)) {
                // the connected socket only hears our server; the ID must be ours, and it must be an answer
                Ok(n) if n >= 12 && buf[..2] == query[..2.min(query.len())] && buf[2] & 0x80 != 0 => return Ok(buf[..n].to_vec()),
                Ok(_) => {}
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
                Err(e) => return Err(failed("udp receive", e)),
            }
        }
    }

    fn over_tcp(&self, query: &[u8], timeout: Duration, abort: &AtomicBool) -> Result<Vec<u8>, UpstreamError> {
        let deadline = Instant::now() + timeout;
        let mut stream = TcpStream::connect_timeout(&self.addr, timeout).map_err(|e| failed("tcp connect", e))?;
        let _ = stream.set_nodelay(true);
        let len = u16::try_from(query.len()).map_err(|_| UpstreamError::Failed("the query is too long for TCP".into()))?;
        let mut framed = len.to_be_bytes().to_vec();
        framed.extend_from_slice(query);
        stream.set_write_timeout(Some(timeout.max(POLL))).map_err(|e| failed("tcp", e))?;
        stream.write_all(&framed).map_err(|e| failed("tcp send", e))?;
        let mut head = [0u8; 2];
        read_until(&mut stream, &mut head, deadline, abort)?;
        let mut answer = vec![0u8; u16::from_be_bytes(head) as usize];
        read_until(&mut stream, &mut answer, deadline, abort)?;
        if answer.len() < 12 || answer.get(..2) != query.get(..2) {
            return Err(UpstreamError::Failed("a TCP answer that isn't ours".into()));
        }
        Ok(answer)
    }
}

/// Fill `buf` before `deadline`, looking at `abort` every `POLL`.
fn read_until(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant, abort: &AtomicBool) -> Result<(), UpstreamError> {
    let mut filled = 0;
    while filled < buf.len() {
        if abort.load(Ordering::Relaxed) {
            return Err(UpstreamError::Aborted);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(UpstreamError::Timeout);
        }
        stream.set_read_timeout(Some(left.min(POLL))).map_err(|e| failed("tcp", e))?;
        match wait_readable(stream, left.min(POLL)).and_then(|()| stream.read(&mut buf[filled..])) {
            Ok(0) => return Err(UpstreamError::Failed("tcp: the server closed the connection".into())),
            Ok(n) => filled += n,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
            Err(e) => return Err(failed("tcp receive", e)),
        }
    }
    Ok(())
}

/// What a DoH upstream sends its request with (`Client::post_bytes`; a fake in tests).
pub trait Poster: Send + Sync {
    fn post(&self, path: &str, body: &[u8], timeout: Duration) -> Result<Vec<u8>, String>;
}

impl Poster for Client {
    fn post(&self, path: &str, body: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        self.post_bytes(path, body, "application/dns-message", timeout).map_err(|e| e.to_string())
    }
}

/// DNS over HTTPS to the SMP server: the query, ID 0 as RFC 8484 recommends (so identical
/// questions are identical requests), is the body of a signed POST; the answer is the
/// raw DNS message. The signature names this device (so the server knows whose lookup it
/// is), and the request goes over whichever route (LAN, public) reaches the server.
pub struct DohUpstream<P: ?Sized> {
    pub poster: Arc<P>,
    pub path: String,
}

impl<P: Poster + ?Sized> Upstream for DohUpstream<P> {
    fn query(&self, query: &[u8], _tcp: bool, timeout: Duration, abort: &AtomicBool) -> Result<Vec<u8>, UpstreamError> {
        if abort.load(Ordering::Relaxed) {
            return Err(UpstreamError::Aborted);
        }
        let id = query.get(..2).map(|b| [b[0], b[1]]).ok_or_else(|| UpstreamError::Failed("an empty query".into()))?;
        let mut body = query.to_vec();
        body[..2].copy_from_slice(&[0, 0]);
        let mut answer = self.poster.post(&self.path, &body, timeout).map_err(UpstreamError::Failed)?;
        if answer.len() < 12 || answer[2] & 0x80 == 0 {
            return Err(UpstreamError::Failed("the server's DNS answer is not a DNS answer".into()));
        }
        answer[..2].copy_from_slice(&id);
        Ok(answer)
    }
}
