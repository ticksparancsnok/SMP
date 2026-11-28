// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Hybrid HTTPS: the LAN route first, the public route as the fallback.
//!
//! The agent always talks to the server's public hostname (`State::server`). In hybrid
//! mode the server's config also names the server's LAN address
//! (`agent.routes.lan = {host, port}`). While the LAN route is chosen, the agent
//! *connects* to that address but still uses the public hostname for TLS (SNI and
//! the certificate's name check), so the one Let's Encrypt certificate is valid on
//! both routes and no split DNS is needed. The HTTP client does this with a custom
//! resolver (`RouteResolver`): ureq connects to the address the resolver returns while
//! the URL's host stays the TLS server name.
//!
//! Decision rules (`Routes`):
//!   * The LAN route is chosen when a TCP connect to the LAN address succeeds within
//!     `PROBE_TIMEOUT`; otherwise the public route is used.
//!   * The decision is cached. The LAN address is probed again when it becomes known
//!     (config, or the copy in agent.json at startup), on a network change (the
//!     presence probe), after a transport error, and every `REPROBE_EVERY` while on
//!     the public route. Requests never wait for a probe.
//!   * A LAN request that fails (or whose certificate the strict verifier refuses,
//!     tls.rs) switches back to the public route and blocks the LAN for `LAN_BLOCK`,
//!     so a broken LAN is not retried on every error. A new LAN address or a network
//!     change lifts the block.
//!   * Without routes in the config (local mode, online mode) or when `State::server`
//!     is an IP address there is nothing to decide: the public route, as before.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A TCP connect to the LAN address that takes longer than this counts as "no LAN".
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
/// Connect timeout of requests on the LAN route (the public route's is 10 s): a LAN
/// that stopped answering sends the agent back to the public route quickly.
pub const LAN_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// While on the public route, the LAN is tried again this often.
pub const REPROBE_EVERY: Duration = Duration::from_secs(300);
/// After the LAN route failed, it isn't tried again for this long.
pub const LAN_BLOCK: Duration = Duration::from_secs(300);
/// A transport error starts another probe only this long after the previous one.
pub const MIN_REPROBE_GAP: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Lan,
    Public,
}

impl Route {
    /// What the heartbeat reports.
    pub fn label(self) -> &'static str {
        match self {
            Route::Lan => "lan",
            Route::Public => "public",
        }
    }
}

/// Why the LAN address is probed (see the module comment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The LAN address became known (config, or agent.json at startup).
    LanKnown,
    /// This computer's network address changed.
    NetworkChange,
    /// A request failed to get through.
    TransportError,
    /// The regular re-check while on the public route.
    Periodic,
}

#[derive(Debug)]
struct Inner {
    lan: Option<SocketAddr>,
    current: Route,
    last_probe: Option<Instant>,
    blocked_until: Option<Instant>,
}

impl Inner {
    fn blocked(&self, now: Instant) -> bool {
        self.blocked_until.is_some_and(|until| now < until)
    }

    fn probe_due(&self, why: Why, now: Instant) -> bool {
        match why {
            Why::LanKnown | Why::NetworkChange => true,
            Why::TransportError | Why::Periodic => {
                if self.current != Route::Public || self.blocked(now) {
                    return false;
                }
                let gap = if why == Why::Periodic { REPROBE_EVERY } else { MIN_REPROBE_GAP };
                self.last_probe.is_none_or(|t| now.saturating_duration_since(t) >= gap)
            }
        }
    }
}

/// The route decision, shared (in an `Arc`) by the HTTP client, the presence probe and
/// the runner. All methods take the current time or a connect function where it
/// matters, so the timing rules are testable.
#[derive(Debug)]
pub struct Routes {
    /// The public hostname (lowercase) and port of `State::server`; None when that is
    /// an IP address (or unparsable): then there is nothing to route.
    public: Option<(String, u16)>,
    inner: Mutex<Inner>,
}

impl Routes {
    pub fn new(server_url: &str) -> Arc<Self> {
        Arc::new(Self {
            public: public_host_port(server_url),
            inner: Mutex::new(Inner { lan: None, current: Route::Public, last_probe: None, blocked_until: None }),
        })
    }

    /// "host:port" of the public server as ureq asks the resolver for it.
    pub fn public_netloc(&self) -> Option<String> {
        self.public.as_ref().map(|(host, port)| format!("{host}:{port}"))
    }

    pub fn lan(&self) -> Option<SocketAddr> {
        self.inner.lock().unwrap().lan
    }

    pub fn current(&self) -> Route {
        self.inner.lock().unwrap().current
    }

    /// Set (or clear) the LAN address. Returns the address now in effect (None when
    /// there's no hybrid: nothing given, or the server is an IP address) and whether it
    /// changed. A change starts from the public route with the block lifted; the
    /// caller probes (`evaluate` with `Why::LanKnown`) and rebuilds its connections.
    pub fn set_lan(&self, lan: Option<SocketAddr>) -> (Option<SocketAddr>, bool) {
        let lan = if self.public.is_some() { lan } else { None };
        let mut s = self.inner.lock().unwrap();
        if s.lan == lan {
            return (lan, false);
        }
        *s = Inner { lan, current: Route::Public, last_probe: None, blocked_until: None };
        (lan, true)
    }

    /// Probe the LAN address if `why` calls for it (see the module comment) and adopt
    /// the result: the LAN route when `connect` reached it, else the public route.
    /// Returns the new route when it changed. The lock isn't held while probing.
    pub fn evaluate(&self, why: Why, now: Instant, connect: &dyn Fn(SocketAddr) -> bool) -> Option<Route> {
        let lan = {
            let mut s = self.inner.lock().unwrap();
            let lan = s.lan?;
            if matches!(why, Why::LanKnown | Why::NetworkChange) {
                s.blocked_until = None; // a new network: the old failure says nothing about it
            }
            if !s.probe_due(why, now) {
                return None;
            }
            s.last_probe = Some(now);
            lan
        };
        let route = if connect(lan) { Route::Lan } else { Route::Public };
        let mut s = self.inner.lock().unwrap();
        if s.lan != Some(lan) {
            return None; // the config changed meanwhile; its own probe decides
        }
        let changed = s.current != route;
        s.current = route;
        changed.then_some(route)
    }

    /// A request on the LAN route failed: back to the public route, and no LAN for
    /// `LAN_BLOCK`. True when the route changed (false: someone else already did).
    pub fn lan_failed(&self, now: Instant) -> bool {
        let mut s = self.inner.lock().unwrap();
        if s.current != Route::Lan {
            return false;
        }
        s.current = Route::Public;
        s.blocked_until = Some(now + LAN_BLOCK);
        true
    }

    #[cfg(test)]
    pub(crate) fn force_current(&self, route: Route) {
        self.inner.lock().unwrap().current = route;
    }
}

/// Can we open a TCP connection to `addr` quickly? (Only the route is tested: the
/// certificate is checked by the first real request, strictly.)
pub fn tcp_reachable(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).is_ok()
}

/// For the public name, the address to connect to on the LAN route; None: the name
/// resolves as usual. The decision of `RouteResolver`, as a function of its inputs.
pub fn lan_override(public_netloc: &str, lan: Option<SocketAddr>, netloc: &str) -> Option<Vec<SocketAddr>> {
    match lan {
        Some(addr) if netloc.eq_ignore_ascii_case(public_netloc) => Some(vec![addr]),
        _ => None,
    }
}

/// ureq's name resolver of one HTTP client. A client is built for one route (see
/// api.rs): on the LAN route the public hostname resolves to the LAN address, so the
/// connection and its TLS verification can't disagree about the route; every other
/// name, and every name on the public route, resolves through the system.
pub struct RouteResolver {
    public_netloc: String,
    /// Some: this client is for the LAN route.
    lan: Option<SocketAddr>,
}

impl RouteResolver {
    pub fn new(public_netloc: String, lan: Option<SocketAddr>) -> Self {
        Self { public_netloc, lan }
    }
}

impl ureq::Resolver for RouteResolver {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        match lan_override(&self.public_netloc, self.lan, netloc) {
            Some(addrs) => Ok(addrs),
            None => netloc.to_socket_addrs().map(Iterator::collect),
        }
    }
}

/// The LAN address from a heartbeat config: `config.agent.routes.lan = {host, port}`.
/// None when it's absent or malformed (not an IP address, a port outside 1-65535, a
/// wrong type...): then there's no hybrid. Only IP addresses are accepted: a name
/// would need a lookup that may block (and the LAN may have no DNS of its own).
pub fn lan_from_config(config: &serde_json::Value) -> Option<SocketAddr> {
    let lan = config.get("agent")?.get("routes")?.get("lan")?;
    let host = lan.get("host")?.as_str()?;
    let port = u16::try_from(lan.get("port")?.as_u64()?).ok()?;
    lan_addr(host, port)
}

/// A LAN address from the pieces stored in agent.json (same rules as the config).
pub fn lan_addr(host: &str, port: u16) -> Option<SocketAddr> {
    let ip: IpAddr = host.trim().trim_start_matches('[').trim_end_matches(']').parse().ok()?;
    if port == 0 || ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    Some(SocketAddr::new(ip, port))
}

/// "https://Smp.School:8443/x" -> ("smp.school", 8443); None for an IP address or
/// something that isn't a host name.
fn public_host_port(url: &str) -> Option<(String, u16)> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains(['@', '[', ']']) {
        return None; // credentials or an IPv6 literal
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok()?),
        None => (authority, 443),
    };
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::Cell;
    use std::net::TcpListener;
    use ureq::Resolver;

    fn lan() -> SocketAddr {
        "192.168.1.10:443".parse().unwrap()
    }

    #[test]
    fn the_public_host_comes_from_the_server_url() {
        let host = |u: &str| public_host_port(u);
        assert_eq!(host("https://Smp.School"), Some(("smp.school".into(), 443)));
        assert_eq!(host("https://smp.school:8443/x?y"), Some(("smp.school".into(), 8443)));
        assert_eq!(host("https://192.168.1.10"), None, "an IP address: no routing");
        assert_eq!(host("https://[fd00::5]:8443"), None);
        assert_eq!(host("https://user@smp.school"), None);
        assert_eq!(host("smp.school"), None);
        assert_eq!(host("https://smp.school:notaport"), None);
        assert_eq!(Routes::new("https://smp.school:8443").public_netloc().as_deref(), Some("smp.school:8443"));
    }

    #[test]
    fn the_lan_route_resolves_only_the_public_name() {
        let netloc = "smp.school:443";
        assert_eq!(lan_override(netloc, Some(lan()), "smp.school:443"), Some(vec![lan()]));
        assert_eq!(lan_override(netloc, Some(lan()), "SMP.School:443"), Some(vec![lan()]), "names are case-insensitive");
        // the public route (no LAN address in this client), another host, another port
        assert_eq!(lan_override(netloc, None, "smp.school:443"), None);
        assert_eq!(lan_override(netloc, Some(lan()), "other.school:443"), None);
        assert_eq!(lan_override(netloc, Some(lan()), "smp.school:8443"), None);
        assert_eq!(lan_override(netloc, Some(lan()), "10.0.0.1:443"), None);
    }

    #[test]
    fn the_resolver_uses_the_system_for_everything_else() {
        let lan_client = RouteResolver::new("smp.school:443".into(), Some(lan()));
        assert_eq!(lan_client.resolve("smp.school:443").unwrap(), vec![lan()]);
        // an IP literal needs no DNS: the system resolver answers it as is
        let other: SocketAddr = "127.0.0.1:4443".parse().unwrap();
        assert_eq!(lan_client.resolve("127.0.0.1:4443").unwrap(), vec![other]);
        let public_client = RouteResolver::new("127.0.0.1:4443".into(), None);
        assert_eq!(public_client.resolve("127.0.0.1:4443").unwrap(), vec![other], "no LAN: the system answers");
    }

    #[test]
    fn config_routes_are_read_strictly() {
        let cfg = |lan: serde_json::Value| json!({"agent": {"routes": {"lan": lan}}});
        let ok = lan_from_config(&cfg(json!({"host": "192.168.1.10", "port": 443})));
        assert_eq!(ok, Some(lan()));
        assert_eq!(
            lan_from_config(&cfg(json!({"host": "[fd00::5]", "port": 8443}))),
            Some("[fd00::5]:8443".parse().unwrap())
        );
        // absent
        assert_eq!(lan_from_config(&json!({})), None);
        assert_eq!(lan_from_config(&json!({"agent": {}})), None);
        assert_eq!(lan_from_config(&json!({"agent": {"routes": {}}})), None);
        // malformed: no hybrid, never an error
        for bad in [
            json!({"host": "smp.local", "port": 443}),   // a name, not an address
            json!({"host": "192.168.1.10"}),             // no port
            json!({"host": "192.168.1.10", "port": 0}),
            json!({"host": "192.168.1.10", "port": 70000}),
            json!({"host": "192.168.1.10", "port": "443"}),
            json!({"host": 5, "port": 443}),
            json!({"host": "0.0.0.0", "port": 443}),
            json!({"host": "224.0.0.1", "port": 443}),
            json!("192.168.1.10:443"),
            json!(null),
        ] {
            assert_eq!(lan_from_config(&cfg(bad.clone())), None, "{bad}");
        }
        assert_eq!(lan_from_config(&json!({"agent": {"routes": "lan"}})), None);
        assert_eq!(lan_from_config(&json!({"agent": 3})), None);
    }

    #[test]
    fn a_set_lan_address_is_ignored_for_an_ip_server_and_changes_are_reported() {
        let by_ip = Routes::new("https://192.168.1.10");
        assert_eq!(by_ip.set_lan(Some(lan())), (None, false), "no hostname to present to TLS: no hybrid");

        let routes = Routes::new("https://smp.school");
        assert_eq!(routes.set_lan(Some(lan())), (Some(lan()), true));
        assert_eq!(routes.set_lan(Some(lan())), (Some(lan()), false), "the same address: nothing to do");
        assert_eq!(routes.current(), Route::Public, "a new address starts on the public route");
        assert_eq!(routes.set_lan(None), (None, true));
        assert_eq!(routes.set_lan(None), (None, false));
        assert_eq!(routes.lan(), None);
    }

    #[test]
    fn probing_decides_the_route() {
        let routes = Routes::new("https://smp.school");
        let t0 = Instant::now();
        assert_eq!(routes.evaluate(Why::LanKnown, t0, &|_| true), None, "no LAN address: nothing to probe");
        routes.set_lan(Some(lan()));

        assert_eq!(routes.evaluate(Why::LanKnown, t0, &|_| true), Some(Route::Lan));
        assert_eq!(routes.current(), Route::Lan);
        assert_eq!(routes.evaluate(Why::NetworkChange, t0, &|_| true), None, "still the LAN: no change");
        // another network: the LAN address doesn't answer there
        assert_eq!(routes.evaluate(Why::NetworkChange, t0, &|_| false), Some(Route::Public));
        assert_eq!(routes.current(), Route::Public);
        // and back
        assert_eq!(routes.evaluate(Why::NetworkChange, t0, &|_| true), Some(Route::Lan));
    }

    #[test]
    fn probe_timing_rules() {
        let routes = Routes::new("https://smp.school");
        routes.set_lan(Some(lan()));
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let probes = Cell::new(0);
        let dead = |_: SocketAddr| {
            probes.set(probes.get() + 1);
            false
        };

        // startup: a failed probe leaves us on the public route
        assert_eq!(routes.evaluate(Why::LanKnown, at(0), &dead), None);
        assert_eq!(probes.get(), 1);
        // an error right after: too soon to probe again; a bit later: allowed
        routes.evaluate(Why::TransportError, at(5), &dead);
        assert_eq!(probes.get(), 1, "within MIN_REPROBE_GAP");
        routes.evaluate(Why::TransportError, at(10), &dead);
        assert_eq!(probes.get(), 2);
        // the regular re-check: not before REPROBE_EVERY since the last probe
        routes.evaluate(Why::Periodic, at(200), &dead);
        assert_eq!(probes.get(), 2);
        routes.evaluate(Why::Periodic, at(310), &dead);
        assert_eq!(probes.get(), 3);
        // the LAN comes up: the periodic probe finds it
        assert_eq!(routes.evaluate(Why::Periodic, at(610), &|_| true), Some(Route::Lan));
        // while on the LAN, errors and the timer don't probe
        routes.evaluate(Why::Periodic, at(2000), &dead);
        routes.evaluate(Why::TransportError, at(2000), &dead);
        assert_eq!(probes.get(), 3);
        assert_eq!(routes.current(), Route::Lan);
    }

    #[test]
    fn a_failed_lan_is_not_retried_for_a_while() {
        let routes = Routes::new("https://smp.school");
        routes.set_lan(Some(lan()));
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert_eq!(routes.evaluate(Why::LanKnown, at(0), &|_| true), Some(Route::Lan));

        assert!(routes.lan_failed(at(100)), "was on the LAN");
        assert!(!routes.lan_failed(at(101)), "already on the public route");
        assert_eq!(routes.current(), Route::Public);

        // the port still answers (it's the certificate that failed): errors and the
        // timer must not send us back before the block ends
        assert_eq!(routes.evaluate(Why::TransportError, at(150), &|_| true), None);
        assert_eq!(routes.evaluate(Why::Periodic, at(399), &|_| true), None);
        assert_eq!(routes.current(), Route::Public);
        assert_eq!(routes.evaluate(Why::Periodic, at(401), &|_| true), Some(Route::Lan), "block over");

        // a network change lifts the block at once
        assert!(routes.lan_failed(at(500)));
        assert_eq!(routes.evaluate(Why::NetworkChange, at(501), &|_| true), Some(Route::Lan));
        // so does a new LAN address
        assert!(routes.lan_failed(at(600)));
        routes.set_lan(Some("192.168.2.10:443".parse().unwrap()));
        assert_eq!(routes.evaluate(Why::LanKnown, at(601), &|_| true), Some(Route::Lan));
    }

    #[test]
    fn removing_the_lan_address_returns_to_the_public_route() {
        let routes = Routes::new("https://smp.school");
        routes.set_lan(Some(lan()));
        routes.evaluate(Why::LanKnown, Instant::now(), &|_| true);
        assert_eq!(routes.current(), Route::Lan);
        routes.set_lan(None);
        assert_eq!(routes.current(), Route::Public);
        assert_eq!(routes.evaluate(Why::NetworkChange, Instant::now(), &|_| true), None);
    }

    #[test]
    fn the_probe_connects_with_a_short_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap();
        assert!(tcp_reachable(open));
        // a port nobody listens on: refused at once
        let closed = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        assert!(!tcp_reachable(closed));

        // end to end through Routes, with the real probe
        let routes = Routes::new("https://smp.school");
        routes.set_lan(Some(open));
        assert_eq!(routes.evaluate(Why::LanKnown, Instant::now(), &tcp_reachable), Some(Route::Lan));
        routes.set_lan(Some(closed));
        routes.force_current(Route::Lan);
        assert_eq!(routes.evaluate(Why::NetworkChange, Instant::now(), &tcp_reachable), Some(Route::Public));
    }
}
