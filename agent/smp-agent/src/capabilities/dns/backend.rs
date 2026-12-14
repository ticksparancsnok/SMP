// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! What the resolver needs from the operating system, behind one trait (made by
//! `platform::dns_backend()`): binding its sockets, pointing the PC's network adapters
//! at it, switching the browsers' own secure DNS off, and giving them the school's block list. Windows' implementation is
//! `platform/win/dns.rs`; everything else gets `fake::FakeBackend`, which records what it was asked and
//! keeps an in-memory "adapter", so the whole lifecycle is testable on Linux.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};

use super::config::BrowserBlock;

/// What `point_adapters` did, for the log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdapterReport {
    /// Names of the adapters whose DNS servers are now ours.
    pub adapters: Vec<String>,
}

/// What `DnsBackend::port_holder` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortHolder {
    /// The program(s), as "C:\\path\\x.exe (pid 4242, session 1)".
    pub what: String,
    /// They were stopped (the port should be free now).
    pub stopped: bool,
}

/// What one process the IP Helper tables name as the owner of the port is (`classify_holder`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))] // made by the Windows backend
pub enum Holder {
    /// This process.
    Us,
    /// A service (session 0): left alone, it may be a DNS server the PC's admins chose.
    Service,
    /// A signed-in user's program: named, and stopped when the policy says so.
    User,
    /// Not known for sure: the process is gone (the socket may have been handed to another
    /// program before it exited), or its id now belongs to a newer process. Named, never stopped.
    Unknown,
}

/// The table names the process that CREATED a socket, by id. That process may have exited
/// (its socket handed to a child, which keeps the port), and its id may since be another
/// process's. So: `session` is ProcessIdToSessionId's answer (None: it failed),
/// `process_created` the process's start time (None: it couldn't be opened or asked), and
/// `socket_created` the socket's timestamp from the table (both FILETIME; 0: not given). A
/// process that started after the socket was made can't have made it.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn classify_holder(pid: u32, own_pid: u32, session: Option<u32>, process_created: Option<i64>, socket_created: i64) -> Holder {
    if pid == own_pid {
        return Holder::Us;
    }
    let (Some(session), Some(started)) = (session, process_created) else { return Holder::Unknown };
    if socket_created != 0 && started > socket_created {
        return Holder::Unknown;
    }
    if session == 0 { Holder::Service } else { Holder::User }
}

pub trait DnsBackend: Send {
    /// A UDP socket bound to `addr` (always a loopback address). The generic version is a
    /// plain std socket; Windows adds SO_EXCLUSIVEADDRUSE so nobody else can bind next to it.
    fn bind_udp(&self, addr: SocketAddr) -> io::Result<UdpSocket>;

    fn bind_tcp(&self, addr: SocketAddr) -> io::Result<TcpListener>;

    /// Called when the resolver can't bind its loopback `port`: which program of a signed-in user
    /// holds it? A student can keep the filter off by taking the port while the agent restarts
    /// (Windows lets any user bind port 53). With `stop` (the policy's `stop_port_holders`) such a
    /// program is stopped; without, it is only named, for the report the school's admins see.
    /// Services (session 0) are left alone: one may be a DNS server the PC's admins chose. A
    /// holder that can't be told for sure (`Holder::Unknown`) is named but never stopped.
    /// None when no such program was found.
    fn port_holder(&self, _port: u16, _stop: bool) -> Option<PortHolder> {
        None
    }

    /// Set the physical adapters' DNS servers to `listen` (our loopback addresses) and nothing
    /// else: the servers they had are never kept behind ours (adapters.rs). The first call
    /// takes a snapshot of the previous settings (which `restore_adapters` puts back); calling
    /// it again changes nothing that is already right.
    fn point_adapters(&mut self, listen: &[IpAddr]) -> Result<AdapterReport, String>;

    /// Are the adapters' settings still the ones `point_adapters` made? (DHCP renewals,
    /// group policy or another tool may have changed them.)
    fn adapters_ok(&self) -> bool;

    /// Put the snapshot back (settings changed by someone else since are left alone).
    /// Does nothing without a snapshot.
    fn restore_adapters(&mut self);

    /// Switch the browsers' own DNS-over-HTTPS off by policy (`on`), or take the policy
    /// away again.
    fn browser_policies(&mut self, on: bool) -> Result<(), String>;

    /// Put these domains into the browsers' own block lists (policies.rs), replacing what
    /// we put there before; an empty slice takes our lists away. A list that already exists
    /// and isn't ours is left alone. Only while the resolver runs (the worker's business).
    fn browser_blocklist(&mut self, blocks: &[BrowserBlock]) -> Result<(), String>;

    /// Empty Windows' own DNS Client cache, so an answer it kept under the old settings (a
    /// blocked name, a teacher's unfiltered one) isn't served any more. Does nothing off Windows.
    fn flush_dns_cache(&self);

    /// A resolver that crashed may have left the adapters pointing at nothing. Called when
    /// the agent starts with no resolver config to start from: puts the snapshot back if
    /// there is one, and does nothing otherwise.
    fn restore_leftovers(&mut self) {}
}

/// Plain std sockets (the fake backend; Windows binds with SO_EXCLUSIVEADDRUSE instead).
#[cfg(any(not(windows), test))]
pub fn bind_udp_std(addr: SocketAddr) -> io::Result<UdpSocket> {
    UdpSocket::bind(addr)
}

#[cfg(any(not(windows), test))]
pub fn bind_tcp_std(addr: SocketAddr) -> io::Result<TcpListener> {
    TcpListener::bind(addr)
}

/// A stand-in for the operating system: for tests, and for the agent on Linux (where the
/// resolver listens, on the port the config names, but no adapter is ever touched).
#[cfg(any(not(windows), test))]
pub mod fake {
    use std::io;
    use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
    use std::sync::{Arc, Mutex};

    use super::{bind_tcp_std, bind_udp_std, AdapterReport, DnsBackend, PortHolder};
    use crate::capabilities::dns::config::BrowserBlock;

    /// What the backend was asked, in order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Call {
        BindUdp(SocketAddr),
        BindTcp(SocketAddr),
        PortHolder(u16, bool),
        Point(Vec<IpAddr>),
        Restore,
        Browser(bool),
        BrowserBlocklist(Vec<BrowserBlock>),
    }

    /// The in-memory "adapter": its DNS servers.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AdapterState {
        pub servers: Vec<IpAddr>,
    }

    /// The servers the PC had before us.
    pub const ORIGINAL_SERVERS: [IpAddr; 1] = [IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 53))];

    #[derive(Debug)]
    pub struct FakeState {
        pub calls: Vec<Call>,
        pub adapter: AdapterState,
        /// The snapshot `point_adapters` took.
        snapshot: Option<Vec<IpAddr>>,
        /// Binding these (loopback) ports fails, as if something else owned them.
        pub busy_ports: Vec<u16>,
        /// Binding these addresses fails the same way (one family only, e.g. [::1]:53).
        pub busy_addrs: Vec<SocketAddr>,
        /// Of those, the ones a signed-in user's program holds: `port_holder` names it, and stops it
        /// (freeing the port) when asked to.
        pub squatted_ports: Vec<u16>,
        /// `point_adapters` fails with this.
        pub fail_point: Option<String>,
        pub fail_browser: Option<String>,
        /// `browser_blocklist` fails with this.
        pub fail_browser_list: Option<String>,
        /// When set, `restore_adapters` notes whether this loopback port was still bound (the
        /// restore must come before the listeners stop).
        pub probe_port: Option<u16>,
        pub restore_saw_listener: Option<bool>,
        /// How often `flush_dns_cache` was called.
        pub flushes: usize,
    }

    impl Default for FakeState {
        fn default() -> Self {
            Self {
                calls: Vec::new(),
                adapter: AdapterState { servers: ORIGINAL_SERVERS.to_vec() },
                snapshot: None,
                busy_ports: Vec::new(),
                busy_addrs: Vec::new(),
                squatted_ports: Vec::new(),
                fail_point: None,
                fail_browser: None,
                fail_browser_list: None,
                probe_port: None,
                restore_saw_listener: None,
                flushes: 0,
            }
        }
    }

    #[derive(Clone, Default)]
    pub struct FakeBackend {
        state: Arc<Mutex<FakeState>>,
    }

    impl FakeBackend {
        /// For tests: look at (or change) what the backend recorded.
        #[cfg(test)]
        pub fn with<R>(&self, f: impl FnOnce(&mut FakeState) -> R) -> R {
            f(&mut self.state.lock().unwrap())
        }

        #[cfg(test)]
        pub fn calls(&self) -> Vec<Call> {
            self.state.lock().unwrap().calls.clone()
        }

        #[cfg(test)]
        pub fn servers(&self) -> Vec<IpAddr> {
            self.state.lock().unwrap().adapter.servers.clone()
        }

        /// Pretend a DHCP renewal reset the adapter.
        #[cfg(test)]
        pub fn drift(&self) {
            let mut s = self.state.lock().unwrap();
            s.adapter.servers = ORIGINAL_SERVERS.to_vec();
        }
    }

    impl DnsBackend for FakeBackend {
        fn bind_udp(&self, addr: SocketAddr) -> io::Result<UdpSocket> {
            let mut s = self.state.lock().unwrap();
            s.calls.push(Call::BindUdp(addr));
            if s.busy_ports.contains(&addr.port()) || s.busy_addrs.contains(&addr) {
                return Err(io::Error::new(io::ErrorKind::AddrInUse, "address in use (fake)"));
            }
            bind_udp_std(addr)
        }

        fn bind_tcp(&self, addr: SocketAddr) -> io::Result<TcpListener> {
            let mut s = self.state.lock().unwrap();
            s.calls.push(Call::BindTcp(addr));
            if s.busy_ports.contains(&addr.port()) || s.busy_addrs.contains(&addr) {
                return Err(io::Error::new(io::ErrorKind::AddrInUse, "address in use (fake)"));
            }
            bind_tcp_std(addr)
        }

        fn port_holder(&self, port: u16, stop: bool) -> Option<PortHolder> {
            let mut s = self.state.lock().unwrap();
            s.calls.push(Call::PortHolder(port, stop));
            if !s.squatted_ports.contains(&port) {
                return None;
            }
            if stop {
                s.squatted_ports.retain(|p| *p != port);
                s.busy_ports.retain(|p| *p != port);
                s.busy_addrs.retain(|a| a.port() != port);
            }
            Some(PortHolder { what: "squatter.exe (pid 4242, session 1)".into(), stopped: stop })
        }

        fn point_adapters(&mut self, listen: &[IpAddr]) -> Result<AdapterReport, String> {
            let mut s = self.state.lock().unwrap();
            s.calls.push(Call::Point(listen.to_vec()));
            if let Some(why) = s.fail_point.clone() {
                return Err(why);
            }
            let current = s.adapter.servers.clone();
            s.snapshot.get_or_insert(current);
            s.adapter.servers = listen.to_vec();
            log::info!("dns: fake adapter now uses {:?} (no real adapter on this platform)", s.adapter.servers);
            Ok(AdapterReport { adapters: vec!["fake0".into()] })
        }

        fn adapters_ok(&self) -> bool {
            let s = self.state.lock().unwrap();
            s.snapshot.is_some() && s.adapter.servers.first().is_some_and(|first| first.is_loopback())
        }

        fn restore_adapters(&mut self) {
            let mut s = self.state.lock().unwrap();
            s.calls.push(Call::Restore);
            if let Some(port) = s.probe_port {
                s.restore_saw_listener = Some(UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_err());
            }
            if let Some(original) = s.snapshot.take() {
                s.adapter.servers = original;
            }
        }

        fn flush_dns_cache(&self) {
            self.state.lock().unwrap().flushes += 1; // a counter, not a Call: tests of the call order stay as they are
        }

        fn restore_leftovers(&mut self) {
            if self.state.lock().unwrap().snapshot.is_some() {
                self.restore_adapters();
            }
        }

        fn browser_blocklist(&mut self, blocks: &[BrowserBlock]) -> Result<(), String> {
            let mut s = self.state.lock().unwrap();
            s.calls.push(Call::BrowserBlocklist(blocks.to_vec()));
            match s.fail_browser_list.clone() {
                Some(why) => Err(why),
                None => Ok(()),
            }
        }

        fn browser_policies(&mut self, on: bool) -> Result<(), String> {
            let mut s = self.state.lock().unwrap();
            s.calls.push(Call::Browser(on));
            match s.fail_browser.clone() {
                Some(why) => Err(why),
                None => Ok(()),
            }
        }
    }
}
