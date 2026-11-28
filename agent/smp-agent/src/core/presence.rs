// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Changes the server should hear about at once, not at the next regular heartbeat:
//! who is logged in, and this computer's network address (a laptop moved to another
//! Wi-Fi/VLAN, the DHCP lease changed). The main loop checks every second.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::core::route::{Route, Routes};
use crate::core::sysinfo::console_account;

#[derive(Debug, Clone, PartialEq)]
pub struct Presence {
    pub user: Option<String>,
    /// The user's Windows SID (None: unknown, or nobody logged in). Part of the
    /// comparison, so a different user with the same name is reported at once too.
    pub sid: Option<String>,
    /// The local address used to reach the server (None: no network).
    pub address: Option<IpAddr>,
}

pub struct PresenceProbe {
    /// "host:port" of the SMP server
    server: String,
    /// The server's resolved address (looked up again after a failure).
    target: Option<SocketAddr>,
    /// The last name lookup. While the server is away its name may not resolve (often
    /// SMP itself is the school's DNS), and each try can block for seconds; the main
    /// loop samples every second, so look it up again at most every LOOKUP_EVERY.
    last_lookup: Option<Instant>,
    /// The route the HTTP client takes (core/route.rs). On the LAN route the address we
    /// report is the one that reaches the LAN address, not the public name.
    routes: Option<Arc<Routes>>,
}

const LOOKUP_EVERY: Duration = Duration::from_secs(30);

impl PresenceProbe {
    pub fn new(server_url: &str) -> Self {
        Self { server: host_port(server_url), target: None, last_lookup: None, routes: None }
    }

    /// A probe whose target follows the route in use.
    pub fn with_routes(server_url: &str, routes: Arc<Routes>) -> Self {
        Self { routes: Some(routes), ..Self::new(server_url) }
    }

    pub fn sample(&mut self) -> Presence {
        let (user, sid) = console_account();
        Presence { user, sid, address: self.local_address() }
    }

    /// Which of our addresses the system would use to reach the server. A UDP
    /// "connect" only picks the route; no packet is sent. This is also the address the
    /// agent reports as the computer's own: right even behind a NAT (e.g. a lab with its
    /// own router), where the server only sees the router.
    ///
    /// On the LAN route (hybrid, route.rs) the target is the LAN address itself: no name
    /// lookup, and the public name is never resolved to an address the connection
    /// doesn't use.
    pub fn local_address(&mut self) -> Option<IpAddr> {
        let lan = self.routes.as_ref().filter(|r| r.current() == Route::Lan).and_then(|r| r.lan());
        let target = match lan {
            Some(lan) => lan,
            None => self.public_target()?,
        };
        let on_lan = lan.is_some();
        let any: SocketAddr = if target.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
        let socket = UdpSocket::bind(any).ok()?;
        if socket.connect(target).is_err() {
            if !on_lan {
                self.target = None; // no route (network down?): resolve the name again next time
            }
            return None;
        }
        socket.local_addr().ok().map(|a| a.ip())
    }

    /// The public server's address (looked up at most every LOOKUP_EVERY).
    fn public_target(&mut self) -> Option<SocketAddr> {
        if self.target.is_none() {
            if self.last_lookup.is_some_and(|t| t.elapsed() < LOOKUP_EVERY) {
                return None;
            }
            self.last_lookup = Some(Instant::now());
            let resolved = self.server.to_socket_addrs().ok().and_then(|mut addrs| addrs.next());
            // The name doesn't resolve (the PC's DNS is the agent's own resolver, which needs the
            // server): the addresses it had last time.
            let remembered = || self.routes.as_ref().and_then(|r| r.known_addrs().into_iter().next());
            self.target = resolved.or_else(remembered);
        }
        self.target
    }
}

impl Presence {
    /// For the log: what changed.
    pub fn describe_change(&self, before: &Presence) -> String {
        let mut parts = vec![];
        if self.user != before.user {
            parts.push(format!("user {:?} -> {:?}", before.user, self.user));
        }
        if self.sid != before.sid {
            parts.push(format!("user SID {:?} -> {:?}", before.sid, self.sid));
        }
        if self.address != before.address {
            let show = |a: &Option<IpAddr>| a.map(|a| a.to_string()).unwrap_or_else(|| "none".into());
            parts.push(format!("address {} -> {}", show(&before.address), show(&self.address)));
        }
        parts.join(", ")
    }
}

/// "https://smp.school:8443/x" -> "smp.school:8443"; "https://10.0.0.5" -> "10.0.0.5:443"
fn host_port(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or(rest);
    let has_port = match authority.rfind(']') {
        Some(end) => authority[end..].contains(':'), // [IPv6]:port
        None => authority.contains(':'),
    };
    if has_port { authority.to_string() } else { format!("{authority}:443") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_addresses() {
        assert_eq!(host_port("https://192.168.1.10:8443"), "192.168.1.10:8443");
        assert_eq!(host_port("https://smp.iskola.hu/"), "smp.iskola.hu:443");
        assert_eq!(host_port("https://[fd00::5]"), "[fd00::5]:443");
        assert_eq!(host_port("https://[fd00::5]:8443/x"), "[fd00::5]:8443");
    }

    #[test]
    fn finds_the_local_address() {
        let mut probe = PresenceProbe::new("https://127.0.0.1:9");
        assert_eq!(probe.local_address(), Some(IpAddr::from([127, 0, 0, 1])));
        let a = Presence { user: Some("anna".into()), sid: None, address: None };
        let b = Presence { user: None, sid: None, address: Some(IpAddr::from([10, 0, 0, 7])) };
        assert_eq!(b.describe_change(&a), "user Some(\"anna\") -> None, address none -> 10.0.0.7");
    }

    #[test]
    fn the_address_follows_the_route() {
        use std::time::Instant;
        // The routes belong to a name nobody resolves (a lookup could be slow); the probe's
        // own public target is an address from the documentation range (never loopback).
        let routes = Routes::new("https://smp.invalid");
        let mut probe = PresenceProbe::with_routes("https://192.0.2.1", routes.clone());
        let loopback = Some(IpAddr::from([127, 0, 0, 1]));
        assert_ne!(probe.local_address(), loopback, "public route: the public target is used");

        let lan: SocketAddr = "127.0.0.1:443".parse().unwrap();
        routes.set_lan(Some(lan));
        assert_ne!(probe.local_address(), loopback, "still the public route until the LAN is chosen");
        assert_eq!(routes.evaluate(crate::core::route::Why::LanKnown, Instant::now(), &|_| true), Some(Route::Lan));
        assert_eq!(probe.local_address(), loopback, "LAN route: the NIC toward the LAN address");

        routes.lan_failed(Instant::now());
        assert_ne!(probe.local_address(), loopback, "back on the public route");
    }

    #[test]
    fn a_new_sid_is_a_change() {
        let anna = Presence { user: Some("anna".into()), sid: Some("S-1-5-21-1-2-3-1001".into()), address: None };
        assert_eq!(anna, anna.clone());
        // the same name, another account (a local "anna" and a domain "anna"): reported at once
        let other = Presence { sid: Some("S-1-5-21-9-9-9-1105".into()), ..anna.clone() };
        assert_ne!(other, anna);
        assert_eq!(other.describe_change(&anna), "user SID Some(\"S-1-5-21-1-2-3-1001\") -> Some(\"S-1-5-21-9-9-9-1105\")");
        // the SID becoming known after the name (the token isn't ready during logon)
        let early = Presence { sid: None, ..anna.clone() };
        assert_ne!(early, anna);
    }
}
