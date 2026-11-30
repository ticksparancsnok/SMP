// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The virtual network adapter the tunnel reads IP packets from and writes them to.
//! `TunBackend::open` makes it (the OS-specific part, behind `platform::tun_backend()`:
//! Windows is Wintun, platform/win/tunnel.rs; elsewhere a fake, `fake` below), and
//! dropping the `TunDevice` removes it again, routes and all.

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use super::config::Cidr4;

/// What the adapter must look like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunSpec {
    /// The PC's tunnel address.
    pub address: Ipv4Addr,
    /// One route per entry, through the adapter and nothing else: never a default route.
    pub routes: Vec<Cidr4>,
    /// The adapter's MTU: the link's 1500 minus WireGuard's overhead.
    pub mtu: u16,
}

/// The MTU of a WireGuard interface over an IPv4 link of 1500 (the usual 1420).
pub const TUN_MTU: u16 = 1420;

#[derive(Debug)]
pub enum TunError {
    /// This PC can't do tunnels (no wintun.dll in this build, or it won't load): said
    /// once, and the tunnel stays idle; trying again won't help. (Windows only.)
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    Unavailable(String),
    /// Making the adapter failed this time (driver busy, no rights...): worth a retry.
    Failed(String),
}

impl std::fmt::Display for TunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TunError::Unavailable(m) | TunError::Failed(m) => write!(f, "{m}"),
        }
    }
}

/// An open adapter. Used from two threads at once (one reads, one writes).
pub trait TunDevice: Send + Sync {
    /// The next IP packet from the OS into `buf`: Some(length), or None when nothing
    /// came within `timeout`. An error ends the tunnel session (the adapter is gone).
    fn read(&self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<usize>>;

    /// One IP packet to the OS. A packet that doesn't fit (the adapter's queue is full)
    /// is dropped: that's what a network does.
    fn write(&self, packet: &[u8]) -> io::Result<()>;
}

/// Makes adapters. Created once per agent (`platform::tun_backend()`).
pub trait TunBackend: Send {
    fn open(&self, spec: &TunSpec) -> Result<Box<dyn TunDevice>, TunError>;
}

/// An in-process stand-in for the adapter: for tests, and for the agent on Linux (where
/// the tunnel then goes up and keeps its handshake with the gateway, which is what test
/// PCs are for, but no packet reaches an operating system).
#[cfg(any(not(windows), test))]
pub mod fake {
    use std::io;
    use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{TunBackend, TunDevice, TunError, TunSpec};

    /// The adapter's side that the tunnel uses.
    pub struct FakeTun {
        from_os: Mutex<Receiver<Vec<u8>>>,
        to_os: Sender<Vec<u8>>,
    }

    /// The operating system's side: what a test (or nobody) does with the adapter.
    #[cfg_attr(not(test), allow(dead_code))]
    pub struct FakeOs {
        /// Packets "sent by programs", to be read by the tunnel.
        pub send: Sender<Vec<u8>>,
        /// Packets the tunnel delivered "to programs".
        pub received: Receiver<Vec<u8>>,
    }

    pub fn pair() -> (FakeTun, FakeOs) {
        let (send, from_os) = channel();
        let (to_os, received) = channel();
        (FakeTun { from_os: Mutex::new(from_os), to_os }, FakeOs { send, received })
    }

    impl TunDevice for FakeTun {
        fn read(&self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<usize>> {
            match self.from_os.lock().unwrap().recv_timeout(timeout) {
                Ok(packet) => {
                    let n = packet.len().min(buf.len());
                    buf[..n].copy_from_slice(&packet[..n]);
                    Ok(Some(n))
                }
                Err(RecvTimeoutError::Timeout) => Ok(None),
                Err(RecvTimeoutError::Disconnected) => {
                    // Nobody plays the operating system: an adapter that stays quiet.
                    std::thread::sleep(timeout);
                    Ok(None)
                }
            }
        }

        fn write(&self, packet: &[u8]) -> io::Result<()> {
            let _ = self.to_os.send(packet.to_vec()); // nobody listening: dropped, like a real queue
            Ok(())
        }
    }

    /// Hands out fake adapters and remembers each one's operating-system side (the
    /// agent on Linux drops it at once; tests keep it).
    #[derive(Clone, Default)]
    pub struct FakeBackend {
        opened: Arc<Mutex<Vec<(TunSpec, FakeOs)>>>,
        keep_os_side: bool,
        /// Opening fails with this (a test of the retry).
        fail_with: Arc<Mutex<Option<String>>>,
    }

    impl FakeBackend {
        /// For tests: remembers each adapter's OS side, see `take_os`.
        #[cfg(test)]
        pub fn recording() -> Self {
            Self { keep_os_side: true, ..Self::default() }
        }

        /// The OS side and spec of the adapter opened last (None: none open so far).
        #[cfg(test)]
        pub fn take_os(&self) -> Option<(TunSpec, FakeOs)> {
            self.opened.lock().unwrap().pop()
        }

        #[cfg(test)]
        pub fn fail_next_opens_with(&self, message: Option<&str>) {
            *self.fail_with.lock().unwrap() = message.map(str::to_string);
        }
    }

    impl TunBackend for FakeBackend {
        fn open(&self, spec: &TunSpec) -> Result<Box<dyn TunDevice>, TunError> {
            if let Some(message) = self.fail_with.lock().unwrap().clone() {
                return Err(TunError::Failed(message));
            }
            log::info!(
                "tunnel: fake adapter {} with {} route(s) (no real adapter on this platform)",
                spec.address,
                spec.routes.len()
            );
            let (tun, os) = pair();
            if self.keep_os_side {
                self.opened.lock().unwrap().push((spec.clone(), os));
            }
            Ok(Box::new(tun))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn packets_pass_both_ways_and_a_quiet_adapter_times_out() {
            let (tun, os) = pair();
            let mut buf = [0u8; 64];
            assert_eq!(tun.read(&mut buf, Duration::from_millis(5)).unwrap(), None);
            os.send.send(vec![1, 2, 3]).unwrap();
            assert_eq!(tun.read(&mut buf, Duration::from_millis(50)).unwrap(), Some(3));
            assert_eq!(&buf[..3], [1, 2, 3]);
            tun.write(&[9, 9]).unwrap();
            assert_eq!(os.received.recv().unwrap(), vec![9, 9]);
            drop(os);
            assert_eq!(tun.read(&mut buf, Duration::from_millis(5)).unwrap(), None, "no OS side: just quiet");
            tun.write(&[1]).unwrap();
        }
    }
}
