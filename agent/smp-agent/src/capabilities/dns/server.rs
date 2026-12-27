// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The resolver's sockets: UDP and TCP on the loopback addresses it was given.
//!
//! Safe against floods from the PC itself:
//!   * UDP: one receiving thread per socket puts each datagram on a bounded queue
//!     (`Limits::udp_queue`; when it is full the datagram is dropped, as a network would)
//!     and a fixed pool of worker threads (`udp_workers`) answers them. A burst can't
//!     make more threads, only a longer queue's worth of waiting.
//!   * TCP: one thread per connection, at most `tcp_conns` at once (more are closed at
//!     once), each dropped after `tcp_idle` without a new query and after
//!     `tcp_message` for a half-sent one.
//!   * Only loopback peers are answered (the sockets are bound to loopback anyway).
//!
//! `stop()` ends the receiving and accepting threads and closes their sockets (within
//! about 150 ms). The UDP workers hold the sockets only through a weak reference and
//! the TCP connection threads own just their own stream, so none of them keeps a port
//! bound; they finish what they are doing (upstream waits end at the abort flag) and exit.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::resolver::{Resolver, Transport};
use crate::platform::wait_readable;

/// The resolver the threads use; replaced as a whole when the config changes.
pub type SharedResolver = Arc<RwLock<Arc<Resolver>>>;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub udp_workers: usize,
    pub udp_queue: usize,
    pub tcp_conns: usize,
    pub tcp_idle: Duration,
    pub tcp_message: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            udp_workers: 16,
            udp_queue: 128,
            tcp_conns: 64,
            tcp_idle: Duration::from_secs(10),
            tcp_message: Duration::from_secs(5),
        }
    }
}

/// How often the receiving threads look at the stop flag.
const POLL: Duration = Duration::from_millis(100);

pub struct Sockets {
    pub udp: Vec<UdpSocket>,
    pub tcp: Vec<TcpListener>,
}

struct Job {
    socket: Weak<UdpSocket>,
    peer: SocketAddr,
    data: Vec<u8>,
}

pub struct Listeners {
    stop: Arc<AtomicBool>,
    dead: Arc<AtomicBool>,
    /// The receiving and accepting threads (the workers aren't tracked: they leave by themselves).
    threads: Vec<JoinHandle<()>>,
    tcp_active: Arc<AtomicUsize>,
}

impl Listeners {
    pub fn start(sockets: Sockets, resolver: SharedResolver, limits: Limits) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let dead = Arc::new(AtomicBool::new(false));
        let tcp_active = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();

        let (queue, jobs) = mpsc::sync_channel::<Job>(limits.udp_queue.max(1));
        let jobs = Arc::new(Mutex::new(jobs));
        for i in 0..limits.udp_workers.max(1) {
            let (jobs, resolver, stop) = (jobs.clone(), resolver.clone(), stop.clone());
            std::thread::Builder::new().name(format!("dns-worker-{i}")).spawn(move || udp_worker(&jobs, &resolver, &stop))?;
        }
        for socket in sockets.udp {
            socket.set_read_timeout(Some(POLL))?;
            let (queue, stop, dead) = (queue.clone(), stop.clone(), dead.clone());
            threads.push(std::thread::Builder::new().name("dns-udp".into()).spawn(move || udp_receiver(socket, &queue, &stop, &dead))?);
        }
        drop(queue); // only the receivers' copies are left: when they end, the workers do
        for listener in sockets.tcp {
            listener.set_nonblocking(true)?;
            let (resolver, stop, dead, active) = (resolver.clone(), stop.clone(), dead.clone(), tcp_active.clone());
            threads.push(
                std::thread::Builder::new().name("dns-tcp".into()).spawn(move || tcp_acceptor(&listener, &resolver, &stop, &dead, &active, limits))?,
            );
        }
        Ok(Self { stop, dead, threads, tcp_active })
    }

    /// The flag that tells waiting upstream queries to give up (set by `stop`).
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }

    /// All receiving and accepting threads are running (none ended by an error).
    pub fn healthy(&self) -> bool {
        !self.dead.load(Ordering::Relaxed) && self.threads.iter().all(|t| !t.is_finished())
    }

    /// Close the sockets and wait (briefly) for the threads.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        // open TCP connections notice the flag within 100 ms
        let end = Instant::now() + Duration::from_millis(400);
        while self.tcp_active.load(Ordering::SeqCst) > 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        self.stop();
    }
}

const WSAEMSGSIZE: i32 = 10_040;
/// What a read whose timeout expired just as data came can end with on Windows (see `wait_readable`): no broken socket.
const WSA_IO_PENDING: i32 = 997;

fn is_wait(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted)
        || e.raw_os_error() == Some(WSA_IO_PENDING)
}

fn udp_receiver(socket: UdpSocket, queue: &SyncSender<Job>, stop: &AtomicBool, dead: &AtomicBool) {
    let socket = Arc::new(socket);
    let mut buf = vec![0u8; 65_535]; // the largest datagram there is
    let mut dropped = 0u64;
    while !stop.load(Ordering::Relaxed) {
        match wait_readable(&*socket, POLL).and_then(|()| socket.recv_from(&mut buf)) {
            Ok((n, peer)) => {
                if !peer.ip().is_loopback() {
                    continue;
                }
                let job = Job { socket: Arc::downgrade(&socket), peer, data: buf[..n].to_vec() };
                match queue.try_send(job) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        dropped += 1;
                        if dropped == 1 || dropped.is_power_of_two() {
                            log::warn!("dns: too many queries at once; dropped {dropped} so far");
                        }
                    }
                    Err(TrySendError::Disconnected(_)) => break,
                }
            }
            Err(e) if is_wait(&e) => {}
            // Windows makes an error of a datagram larger than the buffer. Any program may send one here, and it must
            // never count as a broken listener: with `fail_open` that would switch the filter off.
            Err(e) if e.raw_os_error() == Some(WSAEMSGSIZE) => {}
            // Windows reports an ICMP "port unreachable" from an earlier send as an error of the next receive
            Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted) => {}
            Err(e) => {
                log::warn!("dns: the UDP listener failed: {e}");
                dead.store(true, Ordering::SeqCst);
                return;
            }
        }
    }
}

fn udp_worker(jobs: &Mutex<Receiver<Job>>, resolver: &SharedResolver, stop: &AtomicBool) {
    loop {
        let job = match jobs.lock().unwrap().recv_timeout(POLL) {
            Ok(job) => job,
            Err(RecvTimeoutError::Timeout) => {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => return,
        };
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let current = resolver.read().unwrap().clone();
        if let Some(reply) = current.handle(&job.data, Transport::Udp, stop) {
            if let Some(socket) = job.socket.upgrade() {
                let _ = socket.send_to(&reply, job.peer);
            }
        }
    }
}

struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn tcp_acceptor(listener: &TcpListener, resolver: &SharedResolver, stop: &Arc<AtomicBool>, dead: &AtomicBool, active: &Arc<AtomicUsize>, limits: Limits) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                if !peer.ip().is_loopback() {
                    continue;
                }
                if active.fetch_add(1, Ordering::SeqCst) >= limits.tcp_conns {
                    active.fetch_sub(1, Ordering::SeqCst);
                    continue; // over the limit: closed at once
                }
                let guard = ActiveGuard(active.clone());
                let (resolver, stop) = (resolver.clone(), stop.clone());
                let spawned = std::thread::Builder::new().name("dns-tcp-conn".into()).spawn(move || {
                    let _guard = guard;
                    let _ = serve_connection(stream, &resolver, &stop, limits);
                });
                if let Err(e) = spawned {
                    log::warn!("dns: can't start a thread for a TCP connection: {e}");
                }
            }
            Err(e) if is_wait(&e) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted) => {}
            Err(e) => {
                log::warn!("dns: the TCP listener failed: {e}");
                dead.store(true, Ordering::SeqCst);
                return;
            }
        }
    }
}

/// Queries on one connection, one after the other, until the client is quiet for
/// `tcp_idle`, closes it, or sends something broken.
fn serve_connection(mut stream: TcpStream, resolver: &SharedResolver, stop: &AtomicBool, limits: Limits) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    let _ = stream.set_nodelay(true);
    stream.set_write_timeout(Some(limits.tcp_message))?;
    while let Some(query) = read_frame(&mut stream, limits, stop)? {
        let current = resolver.read().unwrap().clone();
        let Some(reply) = current.handle(&query, Transport::Tcp, stop) else { return Ok(()) };
        let Ok(len) = u16::try_from(reply.len()) else { return Ok(()) };
        let mut framed = len.to_be_bytes().to_vec();
        framed.extend_from_slice(&reply);
        stream.write_all(&framed)?;
    }
    Ok(())
}

/// The next length-prefixed message: None at a clean end (closed, idle for too long, or
/// stopping). Errors for a half-sent message that doesn't finish in time.
fn read_frame(stream: &mut TcpStream, limits: Limits, stop: &AtomicBool) -> io::Result<Option<Vec<u8>>> {
    let mut head = [0u8; 2];
    let idle_end = Instant::now() + limits.tcp_idle;
    // the first byte: wait for it as long as the connection may be idle
    loop {
        if stop.load(Ordering::Relaxed) || Instant::now() >= idle_end {
            return Ok(None);
        }
        stream.set_read_timeout(Some(POLL))?;
        match wait_readable(stream, POLL).and_then(|()| stream.read(&mut head[..1])) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if is_wait(&e) => {}
            Err(e) => return Err(e),
        }
    }
    let message_end = Instant::now() + limits.tcp_message;
    read_exact_until(stream, &mut head[1..], message_end, stop)?;
    let len = u16::from_be_bytes(head) as usize;
    if len == 0 {
        return Ok(None);
    }
    let mut body = vec![0u8; len];
    read_exact_until(stream, &mut body, message_end, stop)?;
    Ok(Some(body))
}

fn read_exact_until(stream: &mut TcpStream, buf: &mut [u8], end: Instant, stop: &AtomicBool) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        if stop.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "stopping"));
        }
        if Instant::now() >= end {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "a message that doesn't finish"));
        }
        stream.set_read_timeout(Some(POLL))?;
        match wait_readable(stream, POLL).and_then(|()| stream.read(&mut buf[filled..])) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled += n,
            Err(e) if is_wait(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
