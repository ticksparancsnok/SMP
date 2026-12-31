// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The resolver end to end: the routing, caching and rewriting rules with fake upstreams
//! (no network at all), the real UDP/TCP listeners on loopback, the real network upstream
//! against small servers on loopback, and the whole capability (config -> sockets ->
//! self-test -> adapters -> restore) against the fake backend.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::backend::fake::{Call, FakeBackend, ORIGINAL_SERVERS};
use super::cache::{self, Clock};
use super::config::{self, DnsConfig, FailureMode, Rule};
use super::packet::{self, Name, Parsed, FLAG_AA, FLAG_QR, FLAG_RA, FLAG_RD, FLAG_TC};
use super::resolver::{self, PublicHost, Resolver, Transport};
use super::server::{Limits, Listeners, Sockets};
use super::upstream::{Connector, DohUpstream, NetUpstream, Poster, Route, Upstream, UpstreamError};
use super::worker::{self, Parts, SharedStatus, State};
use super::Dns;
use crate::core::api::ApiError;
use crate::core::capability::{Capability, Registry};
use crate::core::session_guard::SessionGuard;

// ---- helpers ----------------------------------------------------------------------------

fn eventually<T>(what: &str, within: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + within;
    loop {
        if let Some(found) = f() {
            return found;
        }
        assert!(Instant::now() < end, "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A port that is free for both UDP and TCP on 127.0.0.1.
fn free_port() -> u16 {
    loop {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

type Rec = (u16, u32, Vec<u8>);

fn a(ip: [u8; 4], ttl: u32) -> Rec {
    (packet::TYPE_A, ttl, ip.to_vec())
}

fn aaaa(ip: std::net::Ipv6Addr, ttl: u32) -> Rec {
    (packet::TYPE_AAAA, ttl, ip.octets().to_vec())
}

fn soa(ttl: u32, minimum: u32) -> Rec {
    let mut rdata = vec![0, 0];
    for v in [1u32, 2, 3, 4, minimum] {
        rdata.extend_from_slice(&v.to_be_bytes());
    }
    (packet::TYPE_SOA, ttl, rdata)
}

/// An answer to `query` as a server makes it: the same ID and question, then the records
/// (owner = the question's name) and an OPT record like a server that speaks EDNS.
fn answer_msg(query: &[u8], rcode: u8, flags: u16, answers: &[Rec], authority: &[Rec], opt: bool) -> Vec<u8> {
    let q = packet::parse_message(query).unwrap();
    let mut out = query[..2].to_vec();
    out.extend_from_slice(&(FLAG_QR | FLAG_RD | FLAG_RA | flags | u16::from(rcode)).to_be_bytes());
    for count in [1, answers.len() as u16, authority.len() as u16, u16::from(opt)] {
        out.extend_from_slice(&count.to_be_bytes());
    }
    out.extend_from_slice(&query[12..q.qend]);
    for (rtype, ttl, rdata) in answers.iter().chain(authority) {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    if opt {
        out.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    }
    out
}

fn qtype_of(query: &[u8]) -> u16 {
    packet::parse_query(query).map(|q| q.question.qtype).unwrap_or(0)
}

type Behave = Box<dyn FnMut(&[u8], bool) -> Result<Vec<u8>, UpstreamError> + Send>;

/// An upstream that counts and records what it is asked and answers as told.
struct Fake {
    calls: AtomicUsize,
    seen: Mutex<Vec<Vec<u8>>>,
    behave: Mutex<Behave>,
}

impl Fake {
    fn new(f: impl FnMut(&[u8], bool) -> Result<Vec<u8>, UpstreamError> + Send + 'static) -> Arc<Fake> {
        Arc::new(Fake { calls: AtomicUsize::new(0), seen: Mutex::new(Vec::new()), behave: Mutex::new(Box::new(f)) })
    }

    /// Answers every A query with `ip` (TTL 300) and everything else with NODATA.
    fn serving(ip: [u8; 4]) -> Arc<Fake> {
        Fake::new(move |q, _| {
            let answers = if qtype_of(q) == packet::TYPE_A { vec![a(ip, 300)] } else { vec![] };
            Ok(answer_msg(q, 0, 0, &answers, &[], true))
        })
    }

    fn dead() -> Arc<Fake> {
        Fake::new(|_, _| Err(UpstreamError::Failed("down".into())))
    }

    fn timing_out() -> Arc<Fake> {
        Fake::new(|_, _| Err(UpstreamError::Timeout))
    }

    fn set(&self, f: impl FnMut(&[u8], bool) -> Result<Vec<u8>, UpstreamError> + Send + 'static) {
        *self.behave.lock().unwrap() = Box::new(f);
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn seen(&self) -> Vec<Vec<u8>> {
        self.seen.lock().unwrap().clone()
    }
}

impl Upstream for Fake {
    fn query(&self, query: &[u8], tcp: bool, _timeout: Duration, _abort: &AtomicBool) -> Result<Vec<u8>, UpstreamError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen.lock().unwrap().push(query.to_vec());
        (self.behave.lock().unwrap())(query, tcp)
    }
}

const LAN: &str = "10.0.0.2:53";
const TUNNEL: &str = "10.77.0.1:53";
const ZONE_SERVER: &str = "10.77.0.2:53";

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn connector(by_addr: Vec<(&str, Arc<Fake>)>, doh: Arc<Fake>) -> Connector {
    let map: HashMap<SocketAddr, Arc<Fake>> = by_addr.into_iter().map(|(a, f)| (addr(a), f)).collect();
    Connector {
        dns: Arc::new(move |a| map.get(&a).cloned().unwrap_or_else(Fake::dead) as Arc<dyn Upstream>),
        doh: Arc::new(move |_| doh.clone() as Arc<dyn Upstream>),
    }
}

#[derive(Clone)]
struct TestClock {
    base: Instant,
    offset: Arc<Mutex<Duration>>,
}

impl TestClock {
    fn new() -> Self {
        Self { base: Instant::now(), offset: Arc::new(Mutex::new(Duration::ZERO)) }
    }

    fn clock(&self) -> Clock {
        let (base, offset) = (self.base, self.offset.clone());
        Arc::new(move || base + *offset.lock().unwrap())
    }

    fn advance(&self, by: Duration) {
        *self.offset.lock().unwrap() += by;
    }
}

struct FakePublic {
    name: Option<Name>,
    addrs: Mutex<Vec<IpAddr>>,
}

impl PublicHost for FakePublic {
    fn name(&self) -> Option<Name> {
        self.name.clone()
    }

    fn addrs(&self) -> Vec<IpAddr> {
        self.addrs.lock().unwrap().clone()
    }
}

fn no_public() -> Arc<FakePublic> {
    Arc::new(FakePublic { name: None, addrs: Mutex::new(vec![]) })
}

fn base_config() -> DnsConfig {
    DnsConfig {
        failure_mode: FailureMode::FailOpen,
        lan: Some(addr(LAN)),
        tunnel: Some(addr(TUNNEL)),
        doh_path: Some("/q".into()),
        block_ip: Some("10.0.0.9".parse().unwrap()),
        block_ttl: 60,
        listen_port: 0,
        rules: vec![],
        browser_blocklist: vec![],
        browser_blocklist_truncated: false,
        browser_list_problem: None,
        place_blocklist: vec![],
        unfiltered: false,
        allow_only: config::AllowOnly::Off,
        stop_port_holders: false,
        lists_version: String::new(),
        session_user: None,
        version: "v".into(),
    }
}

/// A resolver over fake LAN, tunnel and DoH upstreams (and a rule zone's server) with a clock
/// the test moves.
struct Env {
    lan: Arc<Fake>,
    tunnel: Arc<Fake>,
    doh: Arc<Fake>,
    zone: Arc<Fake>,
    clock: TestClock,
    resolver: Resolver,
    abort: AtomicBool,
}

impl Env {
    fn new(lan: Arc<Fake>, tunnel: Arc<Fake>, doh: Arc<Fake>) -> Env {
        Env::with(lan, tunnel, doh, base_config(), no_public())
    }

    fn with(lan: Arc<Fake>, tunnel: Arc<Fake>, doh: Arc<Fake>, config: DnsConfig, public: Arc<FakePublic>) -> Env {
        let zone = Fake::dead();
        let clock = TestClock::new();
        let conn = connector(vec![(LAN, lan.clone()), (TUNNEL, tunnel.clone()), (ZONE_SERVER, zone.clone())], doh.clone());
        let resolver = Resolver::new(&config, &conn, public, clock.clock(), resolver::Timing::default());
        Env { lan, tunnel, doh, zone, clock, resolver, abort: AtomicBool::new(false) }
    }

    fn ask(&self, name: &str, qtype: u16) -> Reply {
        self.ask_wire(&packet::simple_query(0x4242, name, qtype).unwrap(), Transport::Udp)
    }

    fn ask_wire(&self, wire: &[u8], transport: Transport) -> Reply {
        let bytes = self.resolver.handle(wire, transport, &self.abort).expect("an answer");
        let parsed = packet::parse_message(&bytes).expect("a parsable answer");
        Reply { bytes, parsed }
    }

    fn advance(&self, secs: u64) {
        self.clock.advance(Duration::from_secs(secs));
    }
}

struct Reply {
    bytes: Vec<u8>,
    parsed: Parsed,
}

impl Reply {
    fn rcode(&self) -> u8 {
        self.parsed.header.rcode()
    }

    fn flags(&self) -> u16 {
        self.parsed.header.flags
    }

    fn rdata(&self, rtype: u16) -> Vec<Vec<u8>> {
        self.parsed
            .rrs
            .iter()
            .filter(|r| r.rtype == rtype && r.section == packet::Section::Answer)
            .map(|r| self.bytes[r.rd_off..r.rd_off + r.rd_len].to_vec())
            .collect()
    }

    fn ttls(&self) -> Vec<u32> {
        self.parsed.rrs.iter().filter(|r| r.rtype != packet::TYPE_OPT).map(|r| r.ttl).collect()
    }

    fn has_opt(&self) -> bool {
        self.parsed.rrs.iter().any(|r| r.rtype == packet::TYPE_OPT)
    }
}

const A: u16 = packet::TYPE_A;
const AAAA: u16 = packet::TYPE_AAAA;

// ---- routes and stickiness ----------------------------------------------------------------

#[test]
fn the_lan_answers_first_and_its_answer_is_returned_with_the_clients_id() {
    let env = Env::new(Fake::serving([1, 2, 3, 4]), Fake::serving([5, 5, 5, 5]), Fake::serving([6, 6, 6, 6]));
    let r = env.ask("www.example.org", A);
    assert_eq!(r.parsed.header.id, 0x4242, "the client's ID, not the one used upstream");
    assert_eq!(r.rdata(A), vec![vec![1, 2, 3, 4]]);
    assert_ne!(r.flags() & FLAG_RA, 0);
    assert_eq!((env.lan.calls(), env.tunnel.calls(), env.doh.calls()), (1, 0, 0));
    assert_eq!(env.resolver.current_route(), Some(Route::Lan));
}

#[test]
fn a_dead_lan_falls_through_to_the_tunnel_and_the_choice_sticks() {
    let env = Env::new(Fake::timing_out(), Fake::serving([5, 5, 5, 5]), Fake::serving([6, 6, 6, 6]));
    assert_eq!(env.ask("one.example.org", A).rdata(A), vec![vec![5, 5, 5, 5]]);
    assert_eq!((env.lan.calls(), env.tunnel.calls(), env.doh.calls()), (2, 1, 0), "LAN timed out (and so did the probe query), then the tunnel");
    assert_eq!(env.resolver.current_route(), Some(Route::Tunnel));

    // the next name goes straight to the tunnel: the LAN isn't asked while it is "down", nor
    // after that, because the sticky route goes first
    env.ask("two.example.org", A);
    assert_eq!((env.lan.calls(), env.tunnel.calls()), (2, 2));
    env.advance(10);
    env.ask("three.example.org", A);
    assert_eq!((env.lan.calls(), env.tunnel.calls()), (2, 3), "sticky: the tunnel first, no LAN attempt");
}

#[test]
fn doh_is_the_last_resort() {
    let env = Env::new(Fake::timing_out(), Fake::dead(), Fake::serving([6, 6, 6, 6]));
    assert_eq!(env.ask("x.example.org", A).rdata(A), vec![vec![6, 6, 6, 6]]);
    assert_eq!((env.lan.calls(), env.tunnel.calls(), env.doh.calls()), (2, 1, 1), "the LAN's timeout is checked with the probe query");
    assert_eq!(env.resolver.current_route(), Some(Route::Doh));
}

#[test]
fn all_routes_dead_is_a_servfail_that_does_not_hang_and_is_remembered_for_a_moment() {
    let env = Env::new(Fake::dead(), Fake::timing_out(), Fake::dead());
    let r = env.ask("x.example.org", A);
    assert_eq!((r.rcode(), r.parsed.header.id), (packet::RCODE_SERVFAIL, 0x4242));
    assert_eq!((env.lan.calls(), env.tunnel.calls(), env.doh.calls()), (1, 2, 1), "the tunnel's timeout is checked with the probe query");
    // the same name again: from the short negative cache
    env.ask("x.example.org", A);
    // another name: every route is skipped while it is "down": no new attempts, SERVFAIL at once
    let r = env.ask("y.example.org", A);
    assert_eq!(r.rcode(), packet::RCODE_SERVFAIL);
    assert_eq!((env.lan.calls(), env.tunnel.calls(), env.doh.calls()), (1, 2, 1));
    // after the pause the routes are tried again (and now one works)
    env.advance(6);
    env.lan.set(|q, _| Ok(answer_msg(q, 0, 0, &[a([1, 1, 1, 1], 60)], &[], true)));
    assert_eq!(env.ask("y.example.org", A).rcode(), packet::RCODE_NOERROR);
    assert_eq!(env.resolver.current_route(), Some(Route::Lan));
}

#[test]
fn the_better_routes_are_tried_again_after_a_failover_and_then_every_five_minutes() {
    let env = Env::new(Fake::dead(), Fake::serving([5, 5, 5, 5]), Fake::serving([6, 6, 6, 6]));
    env.ask("x.example.org", A);
    assert_eq!(env.resolver.current_route(), Some(Route::Tunnel));
    assert!(!env.resolver.probe_due(), "just failed over: not yet");
    env.advance(31);
    assert!(env.resolver.probe_due(), "30 s after a failover");
    // the LAN is still dead: the probe fails and the next one is five minutes away
    let before = env.lan.calls();
    env.resolver.probe(&env.abort);
    assert_eq!(env.lan.calls(), before + 1);
    assert_eq!(env.resolver.current_route(), Some(Route::Tunnel));
    env.advance(120);
    assert!(!env.resolver.probe_due());
    env.advance(200);
    assert!(env.resolver.probe_due(), "five minutes after the last probe");
    // the LAN is back: the probe returns to it, and the probe query is for a name that can't exist
    env.lan.set(|q, _| Ok(answer_msg(q, packet::RCODE_NXDOMAIN, 0, &[], &[soa(60, 60)], true)));
    env.resolver.probe(&env.abort);
    assert_eq!(env.resolver.current_route(), Some(Route::Lan));
    let probe = packet::parse_query(env.lan.seen().last().unwrap()).unwrap();
    assert_eq!(probe.question.name.to_text(), "probe.smp-agent.test");
    env.advance(1000);
    assert!(!env.resolver.probe_due(), "on the best route: nothing to look for");
}

#[test]
fn a_probe_that_gets_servfail_does_not_count_and_dead_routes_are_marked() {
    let env = Env::new(Fake::new(|q, _| Ok(answer_msg(q, packet::RCODE_SERVFAIL, 0, &[], &[], false))), Fake::serving([5, 5, 5, 5]), Fake::dead());
    env.ask("x.example.org", A);
    assert_eq!(env.resolver.current_route(), Some(Route::Tunnel), "a SERVFAIL isn't an answer");
    env.advance(31);
    env.resolver.probe(&env.abort);
    assert_eq!(env.resolver.current_route(), Some(Route::Tunnel));
}

fn name_of(query: &[u8]) -> String {
    packet::parse_query(query).map(|q| q.question.name.to_text()).unwrap_or_default()
}

/// A sinkhole-like upstream that answers every name except those under `slow.example`, whose
/// own name servers never answer: it times out for them.
fn slow_for_one_domain() -> Arc<Fake> {
    Fake::new(|q, _| {
        if name_of(q).ends_with("slow.example") {
            return Err(UpstreamError::Timeout);
        }
        let answers = if qtype_of(q) == packet::TYPE_A { vec![a([1, 2, 3, 4], 300)] } else { vec![] };
        Ok(answer_msg(q, 0, 0, &answers, &[], true))
    })
}

#[test]
fn one_name_that_times_out_does_not_take_the_routes_away_from_the_other_names() {
    let env = Env::new(slow_for_one_domain(), slow_for_one_domain(), slow_for_one_domain());
    assert_eq!(env.ask("www.example.org", A).rcode(), packet::RCODE_NOERROR);
    // a program asks for names under the slow domain over and over, the PC idle otherwise
    for i in 0..8 {
        assert_eq!(env.ask(&format!("n{i}.slow.example"), A).rcode(), packet::RCODE_SERVFAIL, "that name fails");
        env.advance(2);
    }
    // every other name is still asked of the LAN and answered: no route was given up
    let before = env.lan.calls();
    let r = env.ask("www.youtube.com", A);
    assert_eq!(r.rcode(), packet::RCODE_NOERROR);
    assert_eq!(r.rdata(A), vec![vec![1, 2, 3, 4]]);
    assert_eq!(env.lan.calls(), before + 1, "asked of the LAN at once");
    assert_eq!(env.resolver.current_route(), Some(Route::Lan));
    assert!(!env.resolver.probe_due(), "nothing to look into: the LAN works");
    assert_eq!(env.resolver.unreachable_for(), None);
}

#[test]
fn the_default_timeouts_outlast_the_sinkholes_own() {
    // the sinkhole gives up on a name's servers after 2 s per server and answers SERVFAIL: a
    // route timeout longer than that gets its answer instead of giving up first
    let timing = resolver::Timing::default();
    assert!(timing.route_timeout > Duration::from_secs(2), "{timing:?}");
    assert!(timing.doh_timeout >= timing.route_timeout, "{timing:?}");
}

#[test]
fn routes_count_as_unreachable_only_while_none_replies_not_even_to_the_probe() {
    let env = Env::new(Fake::timing_out(), Fake::dead(), Fake::dead());
    assert_eq!(env.resolver.unreachable_for(), None, "nothing was tried yet");
    assert_eq!(env.ask("x.example.org", A).rcode(), packet::RCODE_SERVFAIL);
    assert!(env.resolver.probe_due());
    env.resolver.probe(&env.abort);
    assert_eq!(env.resolver.unreachable_for(), Some(Duration::ZERO));
    assert!(!env.resolver.probe_due());
    env.advance(31);
    assert!(env.resolver.probe_due(), "every 30 s while none replies");
    env.resolver.probe(&env.abort);
    assert_eq!(env.resolver.unreachable_for(), Some(Duration::from_secs(31)));
    // a SERVFAIL is a reply: the route is there, only what is behind it isn't
    env.tunnel.set(|q, _| Ok(answer_msg(q, packet::RCODE_SERVFAIL, 0, &[], &[], false)));
    env.advance(31);
    env.resolver.probe(&env.abort);
    assert_eq!(env.resolver.unreachable_for(), None);
    // and a real answer to the probe makes that route the one in use
    env.lan.set(|q, _| Ok(answer_msg(q, packet::RCODE_NXDOMAIN, 0, &[], &[soa(60, 60)], true)));
    env.advance(301);
    env.resolver.probe(&env.abort);
    assert_eq!(env.resolver.current_route(), Some(Route::Lan));
    assert_eq!(env.resolver.unreachable_for(), None);
}

#[test]
fn a_network_change_forgets_the_route_and_the_cache() {
    let env = Env::new(Fake::dead(), Fake::serving([5, 5, 5, 5]), Fake::dead());
    env.ask("x.example.org", A);
    env.ask("x.example.org", A);
    assert_eq!(env.tunnel.calls(), 1, "cached");
    env.resolver.network_changed();
    assert_eq!(env.resolver.current_route(), None);
    assert!(env.resolver.probe_due(), "look at the routes again at once");
    env.ask("x.example.org", A);
    assert_eq!(env.tunnel.calls(), 2, "the cache was cleared");
    assert!(env.lan.calls() >= 2, "and the LAN was given another chance");
}

#[test]
fn servfail_and_refused_from_a_route_move_on_and_are_the_answer_only_as_a_last_resort() {
    let refused = Fake::new(|q, _| Ok(answer_msg(q, packet::RCODE_REFUSED, 0, &[], &[], false)));
    let env = Env::new(refused, Fake::serving([5, 5, 5, 5]), Fake::dead());
    assert_eq!(env.ask("x.example.org", A).rdata(A), vec![vec![5, 5, 5, 5]], "the tunnel answered what the LAN refused");

    let env = Env::new(
        Fake::new(|q, _| Ok(answer_msg(q, packet::RCODE_REFUSED, 0, &[], &[], false))),
        Fake::new(|q, _| Ok(answer_msg(q, packet::RCODE_SERVFAIL, 0, &[], &[], false))),
        Fake::dead(),
    );
    let r = env.ask("x.example.org", A);
    assert_eq!(r.rcode(), packet::RCODE_REFUSED, "the first of the failures");
    assert_eq!(env.resolver.current_route(), None, "a refusal doesn't make a route the sticky one");
}

#[test]
fn bad_answers_count_as_a_failed_route() {
    // wrong ID, an answer for another name, garbage, not an answer
    let env = Env::new(
        Fake::new(|q, _| {
            let mut m = answer_msg(q, 0, 0, &[a([9, 9, 9, 9], 60)], &[], false);
            m[0] ^= 0xFF;
            Ok(m)
        }),
        Fake::new(|q, _| {
            let other = packet::simple_query(0, "other.example.org", A).unwrap();
            let mut m = answer_msg(&other, 0, 0, &[a([9, 9, 9, 9], 60)], &[], false);
            m[..2].copy_from_slice(&q[..2]);
            Ok(m)
        }),
        Fake::new(|_, _| Ok(vec![1, 2, 3])),
    );
    let r = env.ask("x.example.org", A);
    assert_eq!(r.rcode(), packet::RCODE_SERVFAIL);
    assert_eq!((env.lan.calls(), env.tunnel.calls(), env.doh.calls()), (1, 1, 1));
    // a query (not an answer) as the answer
    let env = Env::new(Fake::new(|q, _| Ok(q.to_vec())), Fake::serving([5, 5, 5, 5]), Fake::dead());
    assert_eq!(env.ask("x.example.org", A).rdata(A), vec![vec![5, 5, 5, 5]]);
}

#[test]
fn a_server_that_rejects_edns_is_asked_again_without_it() {
    let lan = Fake::new(|q, _| {
        let has_opt = packet::parse_message(q).unwrap().header.ar > 0;
        Ok(if has_opt {
            answer_msg(q, packet::RCODE_FORMERR, 0, &[], &[], false)
        } else {
            answer_msg(q, 0, 0, &[a([1, 2, 3, 4], 60)], &[], false)
        })
    });
    let env = Env::new(lan, Fake::dead(), Fake::dead());
    let r = env.ask("x.example.org", A);
    assert_eq!(r.rdata(A), vec![vec![1, 2, 3, 4]]);
    assert_eq!(env.lan.calls(), 2);
    let seen = env.lan.seen();
    assert_eq!(packet::parse_message(&seen[1]).unwrap().header.ar, 0, "the repeat has no OPT");
    assert_eq!(&seen[0][..2], &seen[1][..2], "and the same ID");
}

// ---- what is sent upstream and what comes back -----------------------------------------------

#[test]
fn upstream_gets_a_clean_edns_query_and_a_client_without_edns_gets_no_opt() {
    let env = Env::new(Fake::serving([1, 2, 3, 4]), Fake::dead(), Fake::dead());
    // the client has no EDNS: the answer (which carries the server's OPT) is stripped of it
    let r = env.ask("x.example.org", A);
    assert!(!r.has_opt());
    assert_eq!(r.parsed.header.ar, 0);
    let sent = packet::parse_message(&env.lan.seen()[0]).unwrap();
    assert_eq!(sent.rrs.len(), 1, "but we asked with EDNS");
    assert_eq!((sent.rrs[0].class, sent.rrs[0].rd_len), (packet::EDNS_UDP_SIZE, 0));

    // a client with EDNS and a client-subnet option: the option is not forwarded, DO is
    let mut wire = packet::simple_query(7, "y.example.org", A).unwrap();
    wire[11] = 1;
    wire.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 8, 0, 8, 0, 4, 0, 1, 24, 0]);
    let n = wire.len();
    wire[n - 10..n - 8].copy_from_slice(&8u16.to_be_bytes());
    let r = env.ask_wire(&wire, Transport::Udp);
    assert!(r.has_opt(), "it asked for EDNS: it gets the OPT");
    let sent = packet::parse_message(env.lan.seen().last().unwrap()).unwrap();
    assert_eq!((sent.rrs.len(), sent.rrs[0].rd_len), (1, 0), "no client-subnet option upstream");
    assert_eq!(sent.rrs[0].ttl & 0x8000, 0x8000, "the DO bit is the client's");
}

#[test]
fn the_do_bit_is_part_of_the_cache_key() {
    let env = Env::new(Fake::serving([1, 2, 3, 4]), Fake::dead(), Fake::dead());
    let with_do = |name: &str| {
        let mut wire = packet::simple_query(7, name, A).unwrap();
        wire[11] = 1;
        wire.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
        wire
    };
    env.ask("x.example.org", A);
    env.ask("x.example.org", A);
    assert_eq!(env.lan.calls(), 1);
    env.ask_wire(&with_do("x.example.org"), Transport::Udp);
    assert_eq!(env.lan.calls(), 2, "another key");
    env.ask_wire(&with_do("x.example.org"), Transport::Udp);
    assert_eq!(env.lan.calls(), 2);
    env.ask("X.Example.ORG", A);
    assert_eq!(env.lan.calls(), 2, "names are case-insensitive");
}

#[test]
fn big_answers_are_truncated_over_udp_and_whole_over_tcp() {
    let many: Vec<Rec> = (0..60).map(|i| a([10, 0, 0, i], 300)).collect();
    let big = Fake::new(move |q, _| Ok(answer_msg(q, 0, 0, &many, &[], true)));
    let env = Env::new(big, Fake::dead(), Fake::dead());
    let r = env.ask("big.example.org", A);
    assert_ne!(r.flags() & FLAG_TC, 0, "more than 512 bytes for a client without EDNS");
    assert_eq!((r.parsed.header.an, r.parsed.questions.len()), (0, 1));
    assert!(r.bytes.len() <= 512);
    // over TCP, and over UDP for a client that takes 4096 bytes, it is whole
    let r = env.ask_wire(&packet::simple_query(1, "big.example.org", A).unwrap(), Transport::Tcp);
    assert_eq!((r.flags() & FLAG_TC, r.parsed.header.an), (0, 60));
    let mut edns = packet::simple_query(1, "big.example.org", A).unwrap();
    edns[11] = 1;
    edns.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
    let r = env.ask_wire(&edns, Transport::Udp);
    assert_eq!((r.flags() & FLAG_TC, r.parsed.header.an), (0, 60));
    assert_eq!(env.lan.calls(), 1, "all from one cached answer (the TC was made here)");
}

#[test]
fn a_truncated_upstream_answer_is_never_cached() {
    let lan = Fake::new(|q, _| Ok(answer_msg(q, 0, FLAG_TC, &[a([1, 2, 3, 4], 300)], &[], false)));
    let env = Env::new(lan, Fake::dead(), Fake::dead());
    env.ask("x.example.org", A);
    env.ask("x.example.org", A);
    assert_eq!(env.lan.calls(), 2);
}

#[test]
fn tcp_clients_are_forwarded_over_tcp() {
    let seen_tcp = Arc::new(AtomicBool::new(false));
    let flag = seen_tcp.clone();
    let lan = Fake::new(move |q, tcp| {
        flag.store(tcp, Ordering::SeqCst);
        Ok(answer_msg(q, 0, 0, &[a([1, 2, 3, 4], 60)], &[], false))
    });
    let env = Env::new(lan, Fake::dead(), Fake::dead());
    env.ask_wire(&packet::simple_query(1, "x.example.org", A).unwrap(), Transport::Tcp);
    assert!(seen_tcp.load(Ordering::SeqCst));
    env.ask("y.example.org", A);
    assert!(!seen_tcp.load(Ordering::SeqCst), "and UDP clients over UDP");
}

// ---- the cache ----------------------------------------------------------------------------------

#[test]
fn cached_answers_count_their_ttls_down_and_expire() {
    let env = Env::new(Fake::serving([1, 2, 3, 4]), Fake::dead(), Fake::dead());
    assert_eq!(env.ask("x.example.org", A).ttls(), vec![30], "the upstream's 300 s, cut to the ceiling");
    env.advance(10);
    let r = env.ask("x.example.org", A);
    assert_eq!(r.ttls(), vec![20], "counted down");
    assert_eq!(r.parsed.header.id, 0x4242);
    assert_eq!(env.lan.calls(), 1);
    env.advance(19);
    assert_eq!(env.ask("x.example.org", A).ttls(), vec![1]);
    assert_eq!(env.lan.calls(), 1);
    env.advance(2);
    env.ask("x.example.org", A);
    assert_eq!(env.lan.calls(), 2, "expired: asked again");
}

#[test]
fn short_ttls_are_floored_and_long_ones_capped() {
    let lan = Fake::new(|q, _| {
        let name = packet::parse_query(q).unwrap().question.name.to_text();
        let ttl = if name.starts_with("short") { 1 } else { 86_400 };
        Ok(answer_msg(q, 0, 0, &[a([1, 2, 3, 4], ttl)], &[], false))
    });
    let env = Env::new(lan, Fake::dead(), Fake::dead());
    env.ask("short.example.org", A);
    env.advance(4);
    env.ask("short.example.org", A);
    assert_eq!(env.lan.calls(), 1, "kept 5 s although its TTL was 1");
    env.advance(2);
    env.ask("short.example.org", A);
    assert_eq!(env.lan.calls(), 2);

    env.ask("long.example.org", A);
    env.advance(29);
    assert_eq!(env.ask("long.example.org", A).ttls(), vec![1], "capped at 30 s");
    env.advance(2);
    env.ask("long.example.org", A);
    assert_eq!(env.lan.calls(), 4);
}

#[test]
fn negative_answers_are_cached_by_the_soa() {
    let lan = Fake::new(|q, _| Ok(answer_msg(q, packet::RCODE_NXDOMAIN, FLAG_AA, &[], &[soa(900, 60)], false)));
    let env = Env::new(lan, Fake::dead(), Fake::dead());
    assert_eq!(env.ask("nope.example.org", A).rcode(), packet::RCODE_NXDOMAIN);
    env.advance(29);
    let r = env.ask("nope.example.org", A);
    assert_eq!((r.rcode(), env.lan.calls()), (packet::RCODE_NXDOMAIN, 1));
    assert_eq!(r.ttls(), vec![1], "the SOA's TTL counts down too");
    env.advance(2);
    env.ask("nope.example.org", A);
    assert_eq!(env.lan.calls(), 2, "min(SOA ttl, SOA minimum) = 60 s, capped at 30 s");
}

#[test]
fn the_cache_is_bounded() {
    let env = Env::new(Fake::serving([1, 2, 3, 4]), Fake::dead(), Fake::dead());
    for i in 0..(super::cache::MAX_ENTRIES + 50) {
        env.ask(&format!("n{i}.example.org"), A);
    }
    // the oldest are gone, the newest are still there
    let calls = env.lan.calls();
    env.ask("n0.example.org", A);
    assert_eq!(env.lan.calls(), calls + 1);
    env.ask(&format!("n{}.example.org", super::cache::MAX_ENTRIES + 49), A);
    assert_eq!(env.lan.calls(), calls + 1);
}

// ---- blocked answers away from the LAN ------------------------------------------------------------

fn sinkhole() -> Arc<Fake> {
    // a blocked name: A = the block page, AAAA = ::1 (authoritative); HTTPS: an empty NOERROR
    Fake::new(|q, _| {
        let (answers, flags) = match qtype_of(q) {
            packet::TYPE_A => (vec![a([10, 0, 0, 9], 60), a([93, 184, 216, 34], 60)], FLAG_AA),
            packet::TYPE_AAAA => (vec![aaaa(std::net::Ipv6Addr::LOCALHOST, 60)], FLAG_AA),
            _ => (vec![], FLAG_AA),
        };
        Ok(answer_msg(q, 0, flags, &answers, &[], false))
    })
}

#[test]
fn on_the_lan_blocked_answers_are_left_alone() {
    let env = Env::new(sinkhole(), Fake::dead(), Fake::dead());
    assert_eq!(env.ask("bad.example.org", A).rdata(A), vec![vec![10, 0, 0, 9], vec![93, 184, 216, 34]]);
    assert_eq!(env.ask("bad.example.org", AAAA).rdata(AAAA), vec![std::net::Ipv6Addr::LOCALHOST.octets().to_vec()]);
}

#[test]
fn off_the_lan_blocked_answers_become_unusable() {
    for env in [
        Env::new(Fake::dead(), sinkhole(), Fake::dead()),      // over the tunnel
        Env::new(Fake::dead(), Fake::dead(), sinkhole()),      // over DoH
    ] {
        let r = env.ask("bad.example.org", A);
        assert_eq!(r.rdata(A), vec![vec![0, 0, 0, 0], vec![93, 184, 216, 34]], "block_ip -> 0.0.0.0, another address untouched");
        assert_eq!(r.rdata(A).len(), 2);
        assert_eq!(r.ttls(), vec![30, 30], "the first answer is capped too");
        assert_eq!(env.ask("bad.example.org", AAAA).rdata(AAAA), vec![vec![0u8; 16]], "::1 -> ::");
        let https = env.ask("bad.example.org", 65);
        assert_eq!((https.rcode(), https.parsed.header.an), (packet::RCODE_NOERROR, 0), "HTTPS: the empty NOERROR as it is");
        // the rewritten form is what the cache keeps
        let calls = env.tunnel.calls() + env.doh.calls();
        assert_eq!(env.ask("bad.example.org", A).rdata(A)[0], vec![0, 0, 0, 0]);
        assert_eq!(env.tunnel.calls() + env.doh.calls(), calls, "from the cache");
    }
}

#[test]
fn the_block_ttl_caps_rewritten_answers_and_no_block_ip_means_no_rewrite() {
    let mut config = base_config();
    config.block_ttl = 20;
    let env = Env::with(Fake::dead(), sinkhole(), Fake::dead(), config, no_public());
    assert_eq!(env.ask("bad.example.org", A).ttls(), vec![20, 30], "the rewritten record is capped by block_ttl, the others by the ceiling");

    let mut config = base_config();
    config.block_ip = None;
    let env = Env::with(Fake::dead(), sinkhole(), Fake::dead(), config, no_public());
    assert_eq!(env.ask("bad.example.org", A).rdata(A)[0], vec![10, 0, 0, 9]);
}

#[test]
fn a_non_authoritative_aaaa_loopback_is_a_real_answer() {
    let tunnel = Fake::new(|q, _| Ok(answer_msg(q, 0, 0, &[aaaa(std::net::Ipv6Addr::LOCALHOST, 60)], &[], false)));
    let env = Env::new(Fake::dead(), tunnel, Fake::dead());
    assert_eq!(env.ask("localhost.example.org", AAAA).rdata(AAAA), vec![std::net::Ipv6Addr::LOCALHOST.octets().to_vec()]);
}

#[test]
fn changing_between_the_lan_and_another_route_empties_the_cache() {
    let env = Env::new(sinkhole(), sinkhole_via_tunnel(), Fake::dead());
    // learned on the LAN: block_ip as it is
    assert_eq!(env.ask("bad.example.org", A).rdata(A)[0], vec![10, 0, 0, 9]);
    // the LAN dies; another name makes the resolver switch to the tunnel...
    env.lan.set(|_, _| Err(UpstreamError::Timeout));
    env.ask("other.example.org", A);
    assert_eq!(env.resolver.current_route(), Some(Route::Tunnel));
    // ...and the LAN-form answer is not served any more: the tunnel's rewritten one is
    assert_eq!(env.ask("bad.example.org", A).rdata(A)[0], vec![0, 0, 0, 0]);
}

// ---- the block list answered here, on every route ---------------------------------------------

fn listed(entries: &[&str]) -> DnsConfig {
    let mut config = base_config();
    config.browser_blocklist = entries
        .iter()
        .map(|e| match e.strip_prefix('.') {
            Some(host) => config::BrowserBlock { host: host.into(), exact: true, allow: false, bookmark: false },
            None => config::BrowserBlock { host: (*e).into(), exact: false, allow: false, bookmark: false },
        })
        .collect();
    config
}

#[test]
fn a_listed_name_and_its_subdomains_are_answered_here_with_the_block_page_on_the_lan() {
    let env = Env::with(Fake::serving([1, 2, 3, 4]), Fake::dead(), Fake::dead(), listed(&["friv.com"]), no_public());
    // the LAN route must be the sticky one for the block page address to be handed out
    assert_eq!(env.ask("www.example.org", A).rdata(A), vec![vec![1, 2, 3, 4]]);
    let before = env.lan.calls();
    for name in ["friv.com", "Games.FRIV.com", "a.b.friv.com"] {
        let r = env.ask(name, A);
        assert_eq!((r.rcode(), r.rdata(A)), (packet::RCODE_NOERROR, vec![vec![10, 0, 0, 9]]), "{name}");
        assert_eq!(r.ttls(), vec![30], "block_ttl 60, capped like every answer");
        assert_eq!(env.ask(name, AAAA).rdata(AAAA), vec![std::net::Ipv6Addr::LOCALHOST.octets().to_vec()]);
        let https = env.ask(name, 65);
        assert_eq!((https.rcode(), https.parsed.header.an), (packet::RCODE_NOERROR, 0));
    }
    assert_eq!(env.lan.calls(), before, "nobody was asked");
    // not a label-wise match, and a type the sinkhole forwards
    assert_eq!(env.ask("notfriv.com", A).rdata(A), vec![vec![1, 2, 3, 4]]);
    let mx = env.ask("friv.com", 15);
    assert_eq!(mx.parsed.header.an, 0);
    assert_eq!(env.lan.calls(), before + 2, "notfriv.com and the MX query went upstream");
}

#[test]
fn off_the_lan_and_before_any_route_answered_a_listed_name_gets_the_unusable_answer() {
    let env = Env::with(Fake::dead(), Fake::dead(), Fake::serving([6, 6, 6, 6]), listed(&["friv.com"]), no_public());
    assert_eq!(env.ask("friv.com", A).rdata(A), vec![vec![0, 0, 0, 0]], "no route yet");
    assert_eq!(env.ask("www.example.org", A).rdata(A), vec![vec![6, 6, 6, 6]]);
    assert_eq!(env.resolver.current_route(), Some(Route::Doh));
    assert_eq!(env.ask("x.friv.com", A).rdata(A), vec![vec![0, 0, 0, 0]]);
    assert_eq!(env.ask("x.friv.com", AAAA).rdata(AAAA), vec![vec![0u8; 16]]);
    assert_eq!(env.doh.calls(), 1, "only www.example.org was asked");
}

#[test]
fn an_exact_entry_does_not_block_its_subdomains() {
    let env = Env::with(Fake::serving([1, 2, 3, 4]), Fake::dead(), Fake::dead(), listed(&[".exact.example.org"]), no_public());
    assert_eq!(env.ask("exact.example.org", A).rdata(A), vec![vec![0, 0, 0, 0]], "no route yet: unusable");
    assert_eq!(env.lan.calls(), 0);
    assert_eq!(env.ask("sub.exact.example.org", A).rdata(A), vec![vec![1, 2, 3, 4]], "a subdomain goes upstream");
    assert_eq!(env.ask("exact.example.org", A).rdata(A), vec![vec![10, 0, 0, 9]], "and now the block page");
    assert_eq!(env.ask("example.org", A).rdata(A), vec![vec![1, 2, 3, 4]], "the parent isn't blocked either");
}

#[test]
fn an_empty_list_or_an_unfiltered_session_changes_nothing() {
    let env = Env::with(Fake::serving([1, 2, 3, 4]), Fake::dead(), Fake::dead(), listed(&[]), no_public());
    assert_eq!(env.ask("friv.com", A).rdata(A), vec![vec![1, 2, 3, 4]]);
    let mut config = listed(&["friv.com"]);
    config.unfiltered = true;
    let env = Env::with(Fake::serving([1, 2, 3, 4]), Fake::dead(), Fake::dead(), config, no_public());
    assert_eq!(env.ask("friv.com", A).rdata(A), vec![vec![1, 2, 3, 4]]);
}

#[test]
fn the_servers_own_name_and_rule_zones_are_never_blocked_here() {
    let public = Arc::new(FakePublic { name: Name::from_text("smp.example.org"), addrs: Mutex::new(vec![]) });
    let mut config = listed(&["example.org"]);
    config.rules = zone_config().rules;
    let env = Env::with(Fake::serving([1, 2, 3, 4]), Fake::dead(), Fake::dead(), config, public);
    assert_eq!(env.ask("smp.example.org", A).rdata(A), vec![vec![1, 2, 3, 4]]);
    assert_eq!(env.ask("www.example.org", A).rdata(A), vec![vec![10, 0, 0, 9]]);
    assert_eq!(env.ask("dc1.ad.example.org", A).rcode(), packet::RCODE_SERVFAIL, "the zone's (dead) server was asked");
    assert!(env.zone.calls() > 0);
}

#[test]
fn a_new_list_takes_effect_for_a_name_already_cached() {
    let lan = Fake::serving([1, 2, 3, 4]);
    let mut env = Env::with(lan.clone(), Fake::dead(), Fake::dead(), base_config(), no_public());
    assert_eq!(env.ask("friv.com", A).rdata(A), vec![vec![1, 2, 3, 4]]);
    assert_eq!(env.ask("friv.com", A).rdata(A), vec![vec![1, 2, 3, 4]]);
    assert_eq!(lan.calls(), 1, "cached");
    // what the worker does on a new lists_version: a new resolver (empty cache) from the new config
    let mut config = listed(&["friv.com"]);
    config.lists_version = "v2".into();
    let conn = connector(vec![(LAN, lan.clone()), (TUNNEL, env.tunnel.clone()), (ZONE_SERVER, env.zone.clone())], env.doh.clone());
    env.resolver = Resolver::new(&config, &conn, no_public(), env.clock.clock(), resolver::Timing::default());
    assert_eq!(env.ask("friv.com", A).rdata(A), vec![vec![0, 0, 0, 0]], "no route known yet in the new resolver");
    assert_eq!(lan.calls(), 1);
}

/// A server that answers every name as an alias of `target` (a CNAME, then its address).
fn aliasing(target: &'static str) -> Arc<Fake> {
    Fake::new(move |q, _| {
        let cname = (5u16, 60u32, Name::from_text(target).unwrap().wire().to_vec());
        let answers = match qtype_of(q) {
            packet::TYPE_A => vec![cname, a([5, 6, 7, 8], 60)],
            _ => vec![cname],
        };
        Ok(answer_msg(q, 0, 0, &answers, &[], false))
    })
}

#[test]
fn an_alias_of_a_place_blocked_name_is_blocked_and_not_cached() {
    let mut config = listed(&["games.example.org"]);
    config.place_blocklist = vec![config::BrowserBlock { host: "games.example.org".into(), exact: false, allow: false, bookmark: false }];
    let env = Env::with(aliasing("cdn.games.example.org"), Fake::dead(), Fake::dead(), config, no_public());
    for _ in 0..2 {
        let r = env.ask("mirror.example.net", A);
        assert_eq!((r.rcode(), r.rdata(A)), (packet::RCODE_NOERROR, vec![vec![10, 0, 0, 9]]), "the block page, no CNAME");
        assert_eq!(r.parsed.header.an, 1);
    }
    assert_eq!(env.lan.calls(), 2, "never cached: asked again (a list change applies at once)");
    let mx = env.ask("mirror.example.net", 15);
    assert_eq!((mx.rcode(), mx.parsed.header.an), (packet::RCODE_NOERROR, 0), "any other type: empty");
}

#[test]
fn an_alias_of_a_school_listed_name_is_left_to_the_sinkhole() {
    // only the place's own names are checked here: the school's allowlist, which the agent
    // doesn't get, may let the alias through, and the sinkhole has checked it already
    let env = Env::with(aliasing("cdn.friv.com"), Fake::dead(), Fake::dead(), listed(&["friv.com"]), no_public());
    assert_eq!(env.ask("mirror.example.net", A).rdata(A), vec![vec![5, 6, 7, 8]]);
    // and an unfiltered session has no list at all
    let mut config = listed(&["games.example.org"]);
    config.place_blocklist = vec![config::BrowserBlock { host: "games.example.org".into(), exact: false, allow: false, bookmark: false }];
    config.unfiltered = true;
    let env = Env::with(aliasing("cdn.games.example.org"), Fake::dead(), Fake::dead(), config, no_public());
    assert_eq!(env.ask("mirror.example.net", A).rdata(A), vec![vec![5, 6, 7, 8]]);
}

fn sinkhole_via_tunnel() -> Arc<Fake> {
    sinkhole()
}

// ---- rule zones -------------------------------------------------------------------------------------

fn zone_config() -> DnsConfig {
    let mut config = base_config();
    config.rules = vec![
        Rule { zone: Name::from_text("ad.example.org").unwrap(), servers: vec![addr(ZONE_SERVER)] },
        Rule { zone: Name::from_text("deep.ad.example.org").unwrap(), servers: vec![addr("10.77.0.3:53")] },
    ];
    config
}

#[test]
fn names_in_a_rule_zone_go_to_its_servers_and_matching_is_label_aware() {
    let env = Env::with(Fake::serving([1, 1, 1, 1]), Fake::dead(), Fake::dead(), zone_config(), no_public());
    env.zone.set(|q, _| Ok(answer_msg(q, 0, 0, &[a([10, 77, 0, 5], 600)], &[], false)));

    assert_eq!(env.ask("dc1.ad.example.org", A).rdata(A), vec![vec![10, 77, 0, 5]]);
    assert_eq!(env.ask("ad.example.org", A).rdata(A), vec![vec![10, 77, 0, 5]], "the zone itself");
    assert_eq!(env.zone.calls(), 2);
    assert_eq!(env.lan.calls(), 0, "not the sinkhole");
    // 'bad.example.org' is not in 'ad.example.org'; neither is a sibling
    assert_eq!(env.ask("bad.example.org", A).rdata(A), vec![vec![1, 1, 1, 1]]);
    assert_eq!(env.ask("notad.example.org", A).rdata(A), vec![vec![1, 1, 1, 1]]);
    assert_eq!((env.zone.calls(), env.lan.calls()), (2, 2));
    // the longest zone wins: this one's server (10.77.0.3) isn't wired, so it fails; it is not the first rule's server
    let r = env.ask("x.deep.ad.example.org", A);
    assert_eq!(r.rcode(), packet::RCODE_SERVFAIL);
    assert_eq!(env.zone.calls(), 2);
}

#[test]
fn a_rule_zone_fails_fast_while_its_server_is_unreachable_and_never_caches_a_failure() {
    let env = Env::with(Fake::serving([1, 1, 1, 1]), Fake::dead(), Fake::dead(), zone_config(), no_public());
    // the zone's server is down (the tunnel isn't up yet): SERVFAIL, the sinkhole isn't asked
    assert_eq!(env.ask("dc1.ad.example.org", A).rcode(), packet::RCODE_SERVFAIL);
    assert_eq!(env.zone.calls(), 1);
    assert_eq!(env.ask("dc2.ad.example.org", A).rcode(), packet::RCODE_SERVFAIL);
    assert_eq!(env.zone.calls(), 1, "skipped for a moment: instant failure");
    assert_eq!(env.lan.calls(), 0);
    // the tunnel comes up: the same name works right after the pause (the failure was not cached)
    env.advance(3);
    env.zone.set(|q, _| Ok(answer_msg(q, 0, 0, &[a([10, 77, 0, 5], 600)], &[], false)));
    assert_eq!(env.ask("dc1.ad.example.org", A).rdata(A), vec![vec![10, 77, 0, 5]]);
}

#[test]
fn no_answer_leaves_with_a_ttl_above_the_ceiling_not_even_the_first_one() {
    // the first (uncached) answers, as Windows gets them: positive, negative and a rule zone's
    let lan = Fake::new(|q, _| match qtype_of(q) {
        packet::TYPE_A => Ok(answer_msg(q, 0, 0, &[a([1, 2, 3, 4], 3600)], &[], false)),
        _ => Ok(answer_msg(q, 3, 0, &[], &[soa(900, 900)], false)),
    });
    let env = Env::with(lan, Fake::dead(), Fake::dead(), zone_config(), no_public());
    env.zone.set(|q, _| Ok(answer_msg(q, 0, 0, &[a([10, 77, 0, 5], 600)], &[], false)));
    let max = cache::MAX_TTL_S;
    assert_eq!(env.ask("www.example.org", A).ttls(), vec![max], "positive, uncached");
    assert_eq!(env.ask("www.example.org", A).ttls(), vec![max], "positive, cached (just stored)");
    assert_eq!(env.ask("nx.example.org", AAAA).ttls(), vec![max], "negative: the SOA's TTL");
    assert_eq!(env.ask("dc1.ad.example.org", A).ttls(), vec![max], "rule zone");
    env.advance(10);
    assert_eq!(env.ask("www.example.org", A).ttls(), vec![max - 10], "a hit counts down from the ceiling");
}

#[test]
fn rule_zone_answers_have_no_ttl_floor() {
    let env = Env::with(Fake::dead(), Fake::dead(), Fake::dead(), zone_config(), no_public());
    env.zone.set(|q, _| Ok(answer_msg(q, 0, 0, &[a([10, 77, 0, 5], 0)], &[], false)));
    env.ask("dc1.ad.example.org", A);
    env.ask("dc1.ad.example.org", A);
    assert_eq!(env.zone.calls(), 2, "TTL 0 means not cached, unlike for other names");
    env.zone.set(|q, _| Ok(answer_msg(q, 0, 0, &[a([10, 77, 0, 5], 2)], &[], false)));
    env.ask("dc1.ad.example.org", A);
    env.advance(1);
    env.ask("dc1.ad.example.org", A);
    assert_eq!(env.zone.calls(), 3, "TTL 2: kept for 2 s, not floored to 5");
    env.advance(2);
    env.ask("dc1.ad.example.org", A);
    assert_eq!(env.zone.calls(), 4);
}

// ---- the SMP server's own name ---------------------------------------------------------------------

#[test]
fn the_servers_name_is_answered_from_its_last_addresses_when_no_route_works() {
    let public = Arc::new(FakePublic {
        name: Name::from_text("smp.example.org"),
        addrs: Mutex::new(vec!["203.0.113.7".parse().unwrap(), "2001:db8::7".parse().unwrap()]),
    });
    let env = Env::with(Fake::dead(), Fake::timing_out(), Fake::serving([6, 6, 6, 6]), base_config(), public.clone());
    let r = env.ask("SMP.example.org", A);
    assert_eq!((r.rcode(), r.rdata(A)), (packet::RCODE_NOERROR, vec![vec![203, 0, 113, 7]]));
    assert_eq!(r.ttls(), vec![30], "60 s made, cut to the ceiling");
    assert_eq!(env.ask("smp.example.org", AAAA).rdata(AAAA).len(), 1);
    let txt = env.ask("smp.example.org", 16);
    assert_eq!((txt.rcode(), txt.parsed.header.an), (packet::RCODE_NOERROR, 0), "other types: empty, not a failure");
    assert_eq!(env.doh.calls(), 0, "DoH needs this very name: never asked for it");
    // any other name does use DoH
    assert_eq!(env.ask("other.example.org", A).rdata(A), vec![vec![6, 6, 6, 6]]);
    assert_eq!(env.doh.calls(), 1);
    // a working route is preferred to the memory
    env.lan.set(|q, _| Ok(answer_msg(q, 0, 0, &[a([192, 168, 1, 10], 300)], &[], false)));
    env.advance(10);
    env.resolver.network_changed();
    assert_eq!(env.ask("smp.example.org", A).rdata(A), vec![vec![192, 168, 1, 10]]);
    // without any remembered address it is an ordinary failure
    public.addrs.lock().unwrap().clear();
    let env = Env::with(Fake::dead(), Fake::dead(), Fake::dead(), base_config(), public);
    assert_eq!(env.ask("smp.example.org", A).rcode(), packet::RCODE_SERVFAIL);
}

// ---- odds and ends -----------------------------------------------------------------------------------

#[test]
fn queries_that_cant_be_forwarded_are_answered_here() {
    let env = Env::new(Fake::serving([1, 1, 1, 1]), Fake::dead(), Fake::dead());
    assert_eq!(env.ask("selftest.smp-agent.invalid", A).rcode(), packet::RCODE_NXDOMAIN);
    assert_eq!(env.ask("anything.INVALID", 1).rcode(), packet::RCODE_NXDOMAIN);
    assert_eq!(env.ask("x.example.org", packet::TYPE_AXFR).rcode(), packet::RCODE_REFUSED);
    assert_eq!(env.ask("x.example.org", packet::TYPE_IXFR).rcode(), packet::RCODE_REFUSED);
    let mut chaos = packet::simple_query(1, "version.bind", 16).unwrap();
    let n = chaos.len();
    chaos[n - 2..].copy_from_slice(&3u16.to_be_bytes());
    assert_eq!(env.ask_wire(&chaos, Transport::Udp).rcode(), packet::RCODE_REFUSED);
    assert_eq!(env.lan.calls(), 0);
}

#[test]
fn garbage_gets_an_error_or_nothing_and_never_a_panic() {
    let env = Env::new(Fake::serving([1, 1, 1, 1]), Fake::dead(), Fake::dead());
    let ask = |wire: &[u8]| env.resolver.handle(wire, Transport::Udp, &env.abort);
    assert_eq!(ask(&[]), None);
    assert_eq!(ask(&[1, 2, 3]), None);
    let mut answer = packet::simple_query(1, "x.example.org", A).unwrap();
    answer[2] |= 0x80;
    assert_eq!(ask(&answer), None, "an answer isn't a query: no reflection loops");
    let formerr = ask(&packet::simple_query(1, "x.example.org", A).unwrap()[..15]).unwrap();
    assert_eq!(packet::parse_header(&formerr).unwrap().rcode(), packet::RCODE_FORMERR);
    let mut opcode = packet::simple_query(1, "x.example.org", A).unwrap();
    opcode[2] |= 4 << 3;
    assert_eq!(packet::parse_header(&ask(&opcode).unwrap()).unwrap().rcode(), packet::RCODE_NOTIMP);
    // every prefix and every single-byte change of a good query: any answer is fine, no panic
    let good = packet::simple_query(1, "www.example.org", A).unwrap();
    for cut in 0..good.len() {
        let _ = ask(&good[..cut]);
    }
    for i in 0..good.len() {
        for value in [0u8, 0x40, 0xC0, 0xFF] {
            let mut bad = good.clone();
            bad[i] = value;
            let _ = ask(&bad);
        }
    }
    assert!(env.lan.calls() <= 400);
}

#[test]
fn doh_requests_carry_id_zero_and_the_answer_gets_the_queries_id_back() {
    struct Echo(Mutex<Vec<(String, Vec<u8>)>>);
    impl Poster for Echo {
        fn post(&self, path: &str, body: &[u8], _timeout: Duration) -> Result<Vec<u8>, String> {
            self.0.lock().unwrap().push((path.to_string(), body.to_vec()));
            let mut answer = answer_msg(body, 0, 0, &[a([1, 2, 3, 4], 60)], &[], false);
            answer[..2].copy_from_slice(&[0, 0]); // the server answers with ID 0, as it was asked
            Ok(answer)
        }
    }
    let poster = Arc::new(Echo(Mutex::new(vec![])));
    let doh = DohUpstream { poster: poster.clone(), path: "/api/v1/agentdns/agent/query".into() };
    let query = packet::simple_query(0xABCD, "x.example.org", A).unwrap();
    let answer = doh.query(&query, false, Duration::from_secs(1), &AtomicBool::new(false)).unwrap();
    assert_eq!(&answer[..2], &[0xAB, 0xCD]);
    let sent = poster.0.lock().unwrap();
    assert_eq!(sent[0].0, "/api/v1/agentdns/agent/query");
    assert_eq!(&sent[0].1[..2], &[0, 0], "ID 0 in the body");
    assert_eq!(&sent[0].1[2..], &query[2..]);

    struct Broken(Result<Vec<u8>, String>);
    impl Poster for Broken {
        fn post(&self, _: &str, _: &[u8], _: Duration) -> Result<Vec<u8>, String> {
            self.0.clone()
        }
    }
    for result in [Err("server error 503".to_string()), Ok(vec![1, 2, 3]), Ok(query.clone())] {
        let doh = DohUpstream { poster: Arc::new(Broken(result)), path: "/q".into() };
        assert!(matches!(doh.query(&query, false, Duration::from_secs(1), &AtomicBool::new(false)), Err(UpstreamError::Failed(_))));
    }
    let stopped = AtomicBool::new(true);
    assert_eq!(DohUpstream { poster: poster.clone(), path: "/q".into() }.query(&query, false, Duration::from_secs(1), &stopped), Err(UpstreamError::Aborted));
}

// ---- the real network upstream, on loopback ---------------------------------------------------------

/// A little DNS server on `port` (UDP and TCP): `reply` makes the answer to a query; None
/// = say nothing. Stops when dropped.
struct MiniServer {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
    udp_queries: Arc<AtomicUsize>,
    tcp_queries: Arc<AtomicUsize>,
}

impl MiniServer {
    fn start(port: u16, reply: impl Fn(&[u8], bool) -> Option<Vec<u8>> + Send + Sync + 'static) -> MiniServer {
        let reply = Arc::new(reply);
        let stop = Arc::new(AtomicBool::new(false));
        let (udp_queries, tcp_queries) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let udp = UdpSocket::bind(("127.0.0.1", port)).unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        let tcp = TcpListener::bind(("127.0.0.1", port)).unwrap();
        tcp.set_nonblocking(true).unwrap();
        let (r1, s1, c1) = (reply.clone(), stop.clone(), udp_queries.clone());
        let t1 = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !s1.load(Ordering::SeqCst) {
                if let Ok((n, peer)) = udp.recv_from(&mut buf) {
                    c1.fetch_add(1, Ordering::SeqCst);
                    if let Some(answer) = r1(&buf[..n], false) {
                        let _ = udp.send_to(&answer, peer);
                    }
                }
            }
        });
        let (s2, c2) = (stop.clone(), tcp_queries.clone());
        let t2 = std::thread::spawn(move || {
            while !s2.load(Ordering::SeqCst) {
                match tcp.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                        let mut len = [0u8; 2];
                        if stream.read_exact(&mut len).is_err() {
                            continue;
                        }
                        let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
                        if stream.read_exact(&mut query).is_err() {
                            continue;
                        }
                        c2.fetch_add(1, Ordering::SeqCst);
                        if let Some(answer) = reply(&query, true) {
                            let mut framed = (answer.len() as u16).to_be_bytes().to_vec();
                            framed.extend_from_slice(&answer);
                            let _ = stream.write_all(&framed);
                        }
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        MiniServer { stop, threads: vec![t1, t2], udp_queries, tcp_queries }
    }
}

impl Drop for MiniServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

#[test]
fn the_network_upstream_speaks_udp_and_falls_back_to_tcp_for_truncated_answers() {
    let port = free_port();
    let many: Vec<Rec> = (0..60).map(|i| a([10, 0, 0, i], 300)).collect();
    let server = MiniServer::start(port, move |q, tcp| {
        Some(if tcp { answer_msg(q, 0, 0, &many, &[], false) } else { answer_msg(q, 0, FLAG_TC, &[], &[], false) })
    });
    let upstream = NetUpstream { addr: SocketAddr::from(([127, 0, 0, 1], port)) };
    let abort = AtomicBool::new(false);
    let query = packet::simple_query(0x1111, "big.example.org", A).unwrap();
    let answer = upstream.query(&query, false, Duration::from_secs(2), &abort).unwrap();
    assert_eq!(packet::parse_header(&answer).unwrap().an, 60, "the TCP answer, after the truncated UDP one");
    assert_eq!((server.udp_queries.load(Ordering::SeqCst), server.tcp_queries.load(Ordering::SeqCst)), (1, 1));
    // a TCP client is forwarded over TCP straight away
    let answer = upstream.query(&query, true, Duration::from_secs(2), &abort).unwrap();
    assert_eq!(packet::parse_header(&answer).unwrap().an, 60);
    assert_eq!(server.udp_queries.load(Ordering::SeqCst), 1);
}

#[test]
fn the_network_upstream_times_out_ignores_wrong_ids_and_stops_when_told() {
    let port = free_port();
    let silent = MiniServer::start(port, |_, _| None);
    let upstream = NetUpstream { addr: SocketAddr::from(([127, 0, 0, 1], port)) };
    let abort = AtomicBool::new(false);
    let query = packet::simple_query(0x1111, "x.example.org", A).unwrap();
    let started = Instant::now();
    assert_eq!(upstream.query(&query, false, Duration::from_millis(200), &abort), Err(UpstreamError::Timeout));
    assert!(started.elapsed() < Duration::from_secs(1));
    // an answer with someone else's ID is not ours: waited out as a timeout
    let port = free_port();
    let _spoof = MiniServer::start(port, |q, _| {
        let mut m = answer_msg(q, 0, 0, &[a([6, 6, 6, 6], 60)], &[], false);
        m[0] ^= 0xFF;
        Some(m)
    });
    let upstream2 = NetUpstream { addr: SocketAddr::from(([127, 0, 0, 1], port)) };
    assert_eq!(upstream2.query(&query, false, Duration::from_millis(200), &abort), Err(UpstreamError::Timeout));
    // stopping ends a wait at once
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        flag.store(true, Ordering::SeqCst);
    });
    let started = Instant::now();
    assert_eq!(upstream.query(&query, false, Duration::from_secs(10), &stop), Err(UpstreamError::Aborted));
    assert!(started.elapsed() < Duration::from_secs(2));
    drop(silent);
    // nothing listens at all: refused quickly (UDP: ICMP) or timed out, never a hang
    let gone = NetUpstream { addr: SocketAddr::from(([127, 0, 0, 1], free_port())) };
    let started = Instant::now();
    assert!(gone.query(&query, false, Duration::from_millis(300), &abort).is_err());
    assert!(gone.query(&query, true, Duration::from_millis(300), &abort).is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
}

// ---- the real listeners --------------------------------------------------------------------------------

fn shared(resolver: Resolver) -> Arc<RwLock<Arc<Resolver>>> {
    Arc::new(RwLock::new(Arc::new(resolver)))
}

fn start_listeners(port: u16, resolver: Resolver, limits: Limits) -> Listeners {
    let sockets = Sockets {
        udp: vec![UdpSocket::bind(("127.0.0.1", port)).unwrap()],
        tcp: vec![TcpListener::bind(("127.0.0.1", port)).unwrap()],
    };
    Listeners::start(sockets, shared(resolver), limits).unwrap()
}

fn udp_ask(port: u16, wire: &[u8]) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    socket.send_to(wire, ("127.0.0.1", port)).unwrap();
    let mut buf = vec![0u8; 8192];
    socket.recv(&mut buf).ok().map(|n| buf[..n].to_vec())
}

#[test]
fn a_query_that_comes_just_as_a_wait_ends_is_answered() {
    let port = free_port();
    let _listeners = start_listeners(port, clone_resolver(&big_env()), Limits::default());
    let query = packet::simple_query(7, "x.example.org", A).unwrap();
    let mut lost = 0;
    for _ in 0..20 {
        lost += u32::from(udp_ask(port, &query).is_none());
        std::thread::sleep(Duration::from_millis(100)); // the listener's POLL
    }
    assert_eq!(lost, 0);
}

#[test]
fn an_oversized_datagram_does_not_stop_the_listener() {
    let port = free_port();
    let listeners = start_listeners(port, clone_resolver(&big_env()), Limits::default());
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    for size in [8193, 20_000, 65_507] {
        socket.send_to(&vec![0u8; size], ("127.0.0.1", port)).unwrap();
    }
    std::thread::sleep(Duration::from_millis(300));
    assert!(listeners.healthy());
}

fn tcp_exchange(stream: &mut TcpStream, wire: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(wire);
    stream.write_all(&framed)?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len)?;
    let mut answer = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut answer)?;
    Ok(answer)
}

fn big_env() -> Env {
    let many: Vec<Rec> = (0..60).map(|i| a([10, 0, 0, i], 300)).collect();
    let lan = Fake::new(move |q, _| {
        let answers = if packet::parse_query(q).unwrap().question.name.to_text().starts_with("big") { many.clone() } else { vec![a([1, 2, 3, 4], 300)] };
        Ok(answer_msg(q, 0, 0, &answers, &[], true))
    });
    Env::new(lan, Fake::dead(), Fake::dead())
}

fn clone_resolver(env: &Env) -> Resolver {
    // a second resolver over the same fakes (the env keeps its own for the counters)
    let conn = connector(vec![(LAN, env.lan.clone())], env.doh.clone());
    Resolver::new(&base_config(), &conn, no_public(), TestClock::new().clock(), resolver::Timing::default())
}

#[test]
fn udp_and_tcp_queries_are_answered_on_loopback() {
    let env = big_env();
    let port = free_port();
    let mut listeners = start_listeners(port, clone_resolver(&env), Limits::default());

    let small = packet::simple_query(0x0101, "x.example.org", A).unwrap();
    let r = udp_ask(port, &small).expect("a UDP answer");
    assert_eq!((packet::parse_header(&r).unwrap().id, packet::parse_header(&r).unwrap().an), (0x0101, 1));

    // a big answer: truncated over UDP (a client without EDNS), whole over TCP
    let big = packet::simple_query(0x0202, "big.example.org", A).unwrap();
    let r = udp_ask(port, &big).unwrap();
    assert_ne!(packet::parse_header(&r).unwrap().flags & FLAG_TC, 0);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let r = tcp_exchange(&mut stream, &big).unwrap();
    let header = packet::parse_header(&r).unwrap();
    assert_eq!((header.id, header.an, header.flags & FLAG_TC), (0x0202, 60, 0));
    // several queries on one connection
    for id in 1..4u16 {
        let r = tcp_exchange(&mut stream, &packet::simple_query(id, "x.example.org", A).unwrap()).unwrap();
        assert_eq!(packet::parse_header(&r).unwrap().id, id);
    }
    // garbage on UDP: an error or nothing; the server goes on
    let _ = udp_ask(port, &[1, 2, 3]);
    assert!(udp_ask(port, &small).is_some());
    drop(stream);

    let started = Instant::now();
    listeners.stop();
    assert!(started.elapsed() < Duration::from_secs(1), "stop() took {:?}", started.elapsed());
    // the ports are free again at once
    UdpSocket::bind(("127.0.0.1", port)).unwrap();
    TcpListener::bind(("127.0.0.1", port)).unwrap();
}

#[test]
fn tcp_connections_are_capped_and_idle_ones_dropped() {
    let env = big_env();
    let port = free_port();
    let limits = Limits { tcp_conns: 2, tcp_idle: Duration::from_millis(400), ..Limits::default() };
    let mut listeners = start_listeners(port, clone_resolver(&env), limits);
    let query = packet::simple_query(1, "x.example.org", A).unwrap();
    let connect = || {
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s
    };
    let (mut a1, mut a2) = (connect(), connect());
    tcp_exchange(&mut a1, &query).unwrap();
    tcp_exchange(&mut a2, &query).unwrap();
    // a third is accepted by the OS but closed by us at once
    let mut a3 = connect();
    assert!(tcp_exchange(&mut a3, &query).is_err(), "over the limit");
    // idle connections are dropped after tcp_idle, which makes room again
    std::thread::sleep(Duration::from_millis(900));
    let mut a4 = connect();
    assert!(tcp_exchange(&mut a4, &query).is_ok());
    // a message that starts and doesn't finish is dropped too
    let mut slow = connect();
    slow.write_all(&[0, 40, 1, 2]).unwrap();
    let mut byte = [0u8; 1];
    let end = Instant::now() + Duration::from_secs(8);
    let closed = loop {
        match slow.read(&mut byte) {
            Ok(0) => break true,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break true,
            Err(_) if Instant::now() < end => {}
            _ => break false,
        }
    };
    assert!(closed, "the half-sent message must not hold the connection forever");
    listeners.stop();
}

#[test]
fn a_flood_is_bounded_and_the_resolver_recovers() {
    // slow upstream, few workers, a short queue: most datagrams are dropped, and nothing breaks
    let lan = Fake::new(|q, _| {
        std::thread::sleep(Duration::from_millis(150));
        Ok(answer_msg(q, 0, 0, &[a([1, 2, 3, 4], 300)], &[], false))
    });
    let env = Env::new(lan, Fake::dead(), Fake::dead());
    let port = free_port();
    let limits = Limits { udp_workers: 2, udp_queue: 4, ..Limits::default() };
    let mut listeners = start_listeners(port, clone_resolver(&env), limits);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    for i in 0..300u16 {
        let q = packet::simple_query(i, &format!("n{i}.example.org"), A).unwrap();
        socket.send_to(&q, ("127.0.0.1", port)).unwrap();
    }
    socket.set_read_timeout(Some(Duration::from_millis(1500))).unwrap();
    let mut answers = 0;
    let mut buf = [0u8; 600];
    while socket.recv(&mut buf).is_ok() {
        answers += 1;
        if answers >= 300 {
            break;
        }
    }
    assert!(answers < 300, "the excess was dropped instead of queued without bound ({answers} answered)");
    // it still works afterwards
    let r = eventually("an answer after the flood", Duration::from_secs(10), || udp_ask(port, &packet::simple_query(9, "after.example.org", A).unwrap()));
    assert_eq!(packet::parse_header(&r).unwrap().id, 9);
    let started = Instant::now();
    listeners.stop();
    assert!(started.elapsed() < Duration::from_secs(1));
}

// ---- the capability: config -> sockets -> self-test -> adapters -> restore ---------------------------------

struct Rig {
    dns: Dns,
    fake: FakeBackend,
    port: u16,
    epoch: Arc<AtomicU64>,
    kill: Arc<AtomicBool>,
    lan: Arc<Fake>,
    dir: tempfile::TempDir,
    status: SharedStatus,
    /// Who is logged in at the console.
    console: Arc<Mutex<Option<String>>>,
    /// The state reports "sent" to the server, as JSON; `report_404`: it answers like an older server.
    reports: Arc<Mutex<Vec<Value>>>,
    report_404: Arc<AtomicBool>,
}

fn fast() -> worker::Timing {
    worker::Timing {
        tick: Duration::from_millis(20),
        bind_retry: Duration::from_millis(250),
        startup_grace: Duration::ZERO, // (the tests of the grace period set their own)
        startup_retry: Duration::from_millis(40),
        rebind_first: Duration::from_millis(100),
        adapters_check: Duration::from_millis(150),
        adapter_backoff_min: Duration::from_millis(40),
        adapter_backoff_max: Duration::from_millis(200),
        selftest_timeout: Duration::from_millis(800),
        selftest_retry: Duration::from_millis(100),
        report_every: Duration::from_millis(300),
        fallback_after: Duration::from_secs(60),
    }
}

fn section(port: u16, mode: &str) -> Value {
    json!({
        "enabled": true, "failure_mode": mode,
        "lan": {"host": "10.0.0.2", "port": 53},
        "block_ip": "10.0.0.9", "block_ttl": 60,
        "listen": {"port": port},
    })
}

impl Rig {
    fn new() -> Rig {
        Rig::in_dir(tempfile::tempdir().unwrap(), free_port(), |_| {})
    }

    fn in_dir(dir: tempfile::TempDir, port: u16, setup: impl FnOnce(&FakeBackend)) -> Rig {
        Rig::in_dir_timed(dir, port, fast(), setup)
    }

    fn in_dir_timed(dir: tempfile::TempDir, port: u16, timing: worker::Timing, setup: impl FnOnce(&FakeBackend)) -> Rig {
        Rig::in_dir_full(dir, port, timing, resolver::Timing::default(), setup)
    }

    fn in_dir_full(dir: tempfile::TempDir, port: u16, timing: worker::Timing, resolver_timing: resolver::Timing, setup: impl FnOnce(&FakeBackend)) -> Rig {
        let fake = FakeBackend::default();
        fake.with(|s| s.probe_port = Some(port));
        setup(&fake);
        let lan = Fake::serving([1, 2, 3, 4]);
        let (epoch, kill) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)));
        let epoch_for_parts = epoch.clone();
        let console = Arc::new(Mutex::new(None));
        let console_for_guard = console.clone();
        let (reports, report_404) = (Arc::new(Mutex::new(Vec::new())), Arc::new(AtomicBool::new(false)));
        let (reports_for_parts, not_found) = (reports.clone(), report_404.clone());
        let parts = Parts {
            backend: Box::new(fake.clone()),
            connector: connector(vec![(LAN, lan.clone())], Fake::dead()),
            public: no_public(),
            clock: Arc::new(Instant::now),
            epoch: Arc::new(move || epoch_for_parts.load(Ordering::SeqCst)),
            resolver_timing,
            timing,
            limits: Limits::default(),
            kill_listeners: kill.clone(),
            guard: SessionGuard::new(Box::new(move || console_for_guard.lock().unwrap().clone()), Duration::ZERO),
            report: Arc::new(move |report| {
                reports_for_parts.lock().unwrap().push(serde_json::to_value(report).unwrap());
                if not_found.load(Ordering::SeqCst) {
                    return Err(ApiError::Http { status: 404, code: None, message: "not found".into(), retry_after: None });
                }
                Ok(())
            }),
        };
        let dns = Dns::with_parts(parts, dir.path());
        let status = dns.status();
        Rig { dns, fake, port, epoch, kill, lan, dir, status, console, reports, report_404 }
    }

    fn state(&self) -> State {
        self.status.lock().unwrap().state
    }

    fn wait_state(&self, state: State) {
        eventually(&format!("state {state:?} (now {:?})", self.state()), Duration::from_secs(5), || (self.state() == state).then_some(()));
    }

    fn ask(&self, name: &str) -> Option<Vec<u8>> {
        udp_ask(self.port, &packet::simple_query(0x77, name, A).unwrap())
    }

    fn points(&self) -> usize {
        self.fake.calls().iter().filter(|c| matches!(c, Call::Point(..))).count()
    }

    fn restores(&self) -> usize {
        self.fake.calls().iter().filter(|c| matches!(c, Call::Restore)).count()
    }

    fn reports(&self) -> Vec<Value> {
        self.reports.lock().unwrap().clone()
    }

    fn saved(&self) -> bool {
        self.dir.path().join(config::STORE_FILE).exists()
    }
}

fn loopback_first(servers: &[IpAddr]) -> bool {
    servers.first().is_some_and(|ip| ip.is_loopback())
}

#[test]
fn the_adapters_are_set_only_after_the_resolver_listens_and_answers() {
    let mut rig = Rig::new();
    assert_eq!(rig.state(), State::Off);
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);

    let calls = rig.fake.calls();
    let first_point = calls.iter().position(|c| matches!(c, Call::Point(..))).expect("adapters were set");
    let binds: Vec<usize> = calls.iter().enumerate().filter(|(_, c)| matches!(c, Call::BindUdp(_) | Call::BindTcp(_))).map(|(i, _)| i).collect();
    assert!(binds.len() >= 2 && binds.iter().filter(|i| **i > first_point).count() == 0, "every bind before the first point: {calls:?}");
    assert!(calls.iter().all(|c| match c {
        Call::BindUdp(a) | Call::BindTcp(a) => a.ip().is_loopback() && a.port() == rig.port,
        _ => true,
    }), "only loopback addresses, never 0.0.0.0");
    assert!(calls.contains(&Call::Browser(true)));
    // fail_open too: ours alone, never the old servers behind (Windows would go there when one name is slow)
    let servers = rig.fake.servers();
    assert!(servers.iter().all(|ip| ip.is_loopback()), "{servers:?}");
    // it really answers (a forwarded query and the self-test's kind)
    assert!(rig.ask("www.example.org").is_some());
    assert!(rig.saved(), "dns.json is written");
    assert!(rig.status.lock().unwrap().adapters_set);
    rig.dns.stop();
}

#[test]
fn fail_closed_leaves_no_fallback_server() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&section(rig.port, "fail_closed")));
    rig.wait_state(State::Active);
    let servers = rig.fake.servers();
    assert!(servers.iter().all(|ip| ip.is_loopback()), "{servers:?}");
    rig.dns.stop();
}

#[test]
fn stopping_restores_the_adapters_first_and_then_closes_the_listeners_promptly() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    let started = Instant::now();
    rig.dns.stop();
    assert!(started.elapsed() < Duration::from_secs(1), "stop() took {:?}", started.elapsed());
    assert_eq!(rig.fake.servers(), ORIGINAL_SERVERS.to_vec(), "the PC's DNS is back");
    assert_eq!(rig.fake.with(|s| s.restore_saw_listener), Some(true), "the listeners were still up when the adapters were restored");
    assert!(rig.fake.calls().contains(&Call::Browser(false)));
    assert!(UdpSocket::bind(("127.0.0.1", rig.port)).is_ok(), "the socket is closed");
    assert!(TcpListener::bind(("127.0.0.1", rig.port)).is_ok());
    assert!(rig.saved(), "stopping the agent keeps dns.json for the next boot");
    assert_eq!(rig.state(), State::Off);
}

#[test]
fn turning_off_takes_away_browser_policies_this_run_never_set() {
    // the resolver can't start this time (its port is taken), so this run sets no browser policy;
    // an earlier run's may still be there, and turning the resolver off must take them away
    let port = free_port();
    let mut rig = Rig::in_dir(tempfile::tempdir().unwrap(), port, |fake| fake.with(|s| s.busy_ports.push(port)));
    rig.dns.apply_config(Some(&section(port, "fail_closed")));
    rig.wait_state(State::BindFailed);
    assert!(!rig.fake.calls().contains(&Call::Browser(true)));
    rig.dns.apply_config(None);
    eventually("the policies are taken away", Duration::from_secs(5), || rig.fake.calls().contains(&Call::Browser(false)).then_some(()));
    rig.dns.stop();
}

#[test]
fn dropping_the_capability_restores_too() {
    let rig = Rig::new();
    let (fake, port) = (rig.fake.clone(), rig.port);
    let mut rig = rig;
    rig.dns.apply_config(Some(&section(port, "fail_open")));
    rig.wait_state(State::Active);
    let Rig { dns, .. } = rig;
    drop(dns);
    assert_eq!(fake.servers(), ORIGINAL_SERVERS.to_vec());
}

#[test]
fn a_bind_failure_leaves_the_adapters_alone_and_is_retried() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let mut rig = Rig::in_dir(dir, port, |fake| fake.with(|s| s.busy_ports.push(port)));
    rig.dns.apply_config(Some(&section(port, "fail_open")));
    rig.wait_state(State::BindFailed);
    std::thread::sleep(Duration::from_millis(100));
    assert!(rig.status.lock().unwrap().last_error.as_deref().unwrap_or("").contains("can't listen"));
    assert_eq!(rig.points(), 0, "nothing was pointed at a resolver that isn't there");
    assert_eq!(rig.restores(), 0);
    assert_eq!(rig.fake.servers(), ORIGINAL_SERVERS.to_vec());
    assert!(!rig.fake.calls().contains(&Call::Browser(true)));
    // the port frees up: the next attempt (every bind_retry) succeeds
    rig.fake.with(|s| s.busy_ports.clear());
    rig.wait_state(State::Active);
    assert!(loopback_first(&rig.fake.servers()));
    rig.dns.stop();
}

fn squatted_rig(port: u16) -> Rig {
    Rig::in_dir(tempfile::tempdir().unwrap(), port, |fake| {
        fake.with(|s| {
            s.busy_ports.push(port);
            s.squatted_ports.push(port);
        })
    })
}

#[test]
fn a_users_program_on_the_port_is_stopped_when_the_policy_says_so() {
    let port = free_port();
    let mut rig = squatted_rig(port);
    let mut cfg = section(port, "fail_open");
    cfg["stop_port_holders"] = json!(true);
    rig.dns.apply_config(Some(&cfg));
    // without waiting for bind_retry (60 s by default)
    rig.wait_state(State::Active);
    assert!(rig.fake.calls().contains(&Call::PortHolder(port, true)));
    assert!(loopback_first(&rig.fake.servers()));
    rig.dns.stop();
}

#[test]
fn by_default_a_users_program_on_the_port_is_only_named_in_the_report() {
    let port = free_port();
    let mut rig = squatted_rig(port);
    rig.dns.apply_config(Some(&section(port, "fail_open")));
    rig.wait_state(State::BindFailed);
    assert!(rig.fake.calls().contains(&Call::PortHolder(port, false)));
    assert!(!rig.fake.calls().contains(&Call::PortHolder(port, true)), "never stopped without the policy");
    let error = rig.status.lock().unwrap().last_error.clone().unwrap_or_default();
    assert!(error.contains("held by squatter.exe (pid 4242, session 1)"), "{error}");
    assert_eq!(rig.points(), 0);
    rig.dns.stop();
}

#[test]
fn a_program_on_the_ipv6_loopback_port_is_handled_like_one_on_ipv4() {
    let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0));
    // only [::1]:<port> is taken: without the policy, bind_failed naming it, the adapters untouched
    let port = free_port();
    let mut rig = Rig::in_dir(tempfile::tempdir().unwrap(), port, |fake| {
        fake.with(|s| {
            s.busy_addrs.push(SocketAddr::new(v6.ip(), port));
            s.squatted_ports.push(port);
        })
    });
    rig.dns.apply_config(Some(&section(port, "fail_closed")));
    rig.wait_state(State::BindFailed);
    let error = rig.status.lock().unwrap().last_error.clone().unwrap_or_default();
    assert!(error.contains(&format!("[::1]:{port}")) && error.contains("held by squatter.exe"), "{error}");
    assert!(rig.fake.calls().contains(&Call::PortHolder(port, false)));
    assert_eq!(rig.points(), 0, "the adapters (their IPv6 servers too) are not pointed at a port somebody else has");
    rig.dns.stop();
    // with the policy: stopped, and the resolver starts
    let port = free_port();
    let mut rig = Rig::in_dir(tempfile::tempdir().unwrap(), port, |fake| {
        fake.with(|s| {
            s.busy_addrs.push(SocketAddr::new(v6.ip(), port));
            s.squatted_ports.push(port);
        })
    });
    let mut cfg = section(port, "fail_closed");
    cfg["stop_port_holders"] = json!(true);
    rig.dns.apply_config(Some(&cfg));
    rig.wait_state(State::Active);
    assert!(rig.fake.calls().contains(&Call::PortHolder(port, true)));
    rig.dns.stop();
}

#[test]
fn a_port_holder_is_stopped_only_when_it_is_surely_a_users_program() {
    use super::backend::{classify_holder, Holder};
    let (me, socket) = (100, 5_000);
    assert_eq!(classify_holder(me, me, Some(0), Some(1), socket), Holder::Us);
    assert_eq!(classify_holder(7, me, Some(1), Some(4_000), socket), Holder::User);
    assert_eq!(classify_holder(7, me, Some(0), Some(4_000), socket), Holder::Service);
    assert_eq!(classify_holder(7, me, Some(1), Some(socket), socket), Holder::User, "made the socket as it started");
    // the process that made the socket is gone (the socket may live on in a child): not a service
    assert_eq!(classify_holder(7, me, None, None, socket), Holder::Unknown);
    assert_eq!(classify_holder(7, me, Some(1), None, socket), Holder::Unknown, "can't be opened");
    assert_eq!(classify_holder(7, me, Some(0), None, socket), Holder::Unknown);
    // its id now belongs to a process that started after the socket was made: never stopped
    assert_eq!(classify_holder(7, me, Some(2), Some(6_000), socket), Holder::Unknown);
    assert_eq!(classify_holder(7, me, Some(0), Some(6_000), socket), Holder::Unknown);
    // no timestamp in the table: the session decides, as before
    assert_eq!(classify_holder(7, me, Some(1), Some(6_000), 0), Holder::User);
}

#[test]
fn a_port_held_by_a_service_is_left_to_it() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let mut rig = Rig::in_dir(dir, port, |fake| fake.with(|s| s.busy_ports.push(port)));
    let mut cfg = section(port, "fail_open");
    cfg["stop_port_holders"] = json!(true);
    rig.dns.apply_config(Some(&cfg));
    rig.wait_state(State::BindFailed);
    assert!(rig.fake.calls().contains(&Call::PortHolder(port, true)), "it asked");
    assert_eq!(rig.points(), 0);
    rig.dns.stop();
}

#[test]
fn a_failing_point_is_retried_with_backoff_while_the_resolver_serves() {
    let mut rig = Rig::new();
    rig.fake.with(|s| s.fail_point = Some("access denied".into()));
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Degraded);
    assert!(rig.ask("www.example.org").is_some(), "the resolver serves although the adapters aren't ours");
    eventually("several attempts", Duration::from_secs(5), || (rig.points() >= 3).then_some(()));
    assert_eq!(rig.status.lock().unwrap().last_error.as_deref(), Some("access denied"));
    assert!(!rig.status.lock().unwrap().adapters_set);
    rig.fake.with(|s| s.fail_point = None);
    rig.wait_state(State::Active);
    rig.dns.stop();
}

#[test]
fn settings_changed_by_someone_else_are_applied_again() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    let before = rig.points();
    rig.fake.drift(); // a DHCP renewal puts the old servers back
    eventually("pointed again", Duration::from_secs(5), || (rig.points() > before).then_some(()));
    rig.wait_state(State::Active);
    assert!(loopback_first(&rig.fake.servers()));
    rig.dns.stop();
}

#[test]
fn switching_the_config_off_restores_and_forgets_it() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    assert!(rig.saved());
    rig.dns.apply_config(None);
    rig.wait_state(State::Off);
    assert_eq!(rig.fake.servers(), ORIGINAL_SERVERS.to_vec());
    assert!(!rig.saved(), "an authoritative 'no resolver' removes dns.json");
    eventually("the socket is closed", Duration::from_secs(2), || UdpSocket::bind(("127.0.0.1", rig.port)).ok());
    // disabled (not absent) is the same
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    let mut off = section(rig.port, "fail_open");
    off["enabled"] = json!(false);
    rig.dns.apply_config(Some(&off));
    rig.wait_state(State::Off);
    assert!(!rig.saved());
    rig.dns.stop();
}

#[test]
fn a_rejected_device_stops_the_resolver_but_keeps_what_it_would_start_from() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    rig.dns.suspend(); // the server says 401: it said nothing about DNS
    rig.wait_state(State::Off);
    assert_eq!(rig.fake.servers(), ORIGINAL_SERVERS.to_vec());
    assert!(rig.saved(), "no answer from the server is not 'no resolver'");
    // approved again: the same config starts it again
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    rig.dns.stop();
}

#[test]
fn a_config_we_cannot_use_stops_the_resolver_and_keeps_the_last_good_file() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    let mut bad = section(rig.port, "fail_open");
    bad["failure_mode"] = json!("fail_sometimes");
    rig.dns.apply_config(Some(&bad));
    rig.wait_state(State::Off);
    assert_eq!(rig.fake.servers(), ORIGINAL_SERVERS.to_vec());
    let (saved, _) = config::load_saved(rig.dir.path());
    assert_eq!(saved, Some(section(rig.port, "fail_open")), "the last good section is untouched");
    rig.dns.stop();
}

#[test]
fn the_saved_config_starts_the_resolver_at_boot_before_any_config_arrives() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    config::save(dir.path(), &section(port, "fail_open")).unwrap();
    let mut rig = Rig::in_dir(dir, port, |_| {});
    rig.wait_state(State::Active); // no apply_config at all
    assert!(rig.ask("www.example.org").is_some());
    assert!(rig.saved(), "and nothing removes the file while no answer from the server came");
    // the first config is the same: nothing changes, nothing restarts
    let binds = |rig: &Rig| rig.fake.calls().iter().filter(|c| matches!(c, Call::BindUdp(_))).count();
    let before = binds(&rig);
    rig.dns.apply_config(Some(&section(port, "fail_open")));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(rig.state(), State::Active);
    assert_eq!(binds(&rig), before);
    rig.dns.stop();
    assert!(rig.saved());
}

#[test]
fn a_changed_config_is_applied_without_restarting_the_sockets_and_a_new_port_rebinds() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    let binds = |rig: &Rig| rig.fake.calls().iter().filter(|c| matches!(c, Call::BindUdp(_))).count();
    let before = binds(&rig);
    // the failure mode changed: same sockets, the adapters stay as they are (ours alone either way)
    let flushes = rig.fake.with(|s| s.flushes);
    rig.dns.apply_config(Some(&section(rig.port, "fail_closed")));
    eventually("applied", Duration::from_secs(5), || (rig.fake.with(|s| s.flushes) > flushes).then_some(()));
    assert_eq!(binds(&rig), before, "no rebind");
    assert!(rig.fake.servers().iter().all(|ip| ip.is_loopback()), "fail_closed now: {:?}", rig.fake.servers());
    // another port: restore, close, bind the new one
    let new_port = free_port();
    rig.fake.with(|s| s.probe_port = Some(rig.port));
    rig.dns.apply_config(Some(&section(new_port, "fail_closed")));
    eventually("the new port answers", Duration::from_secs(5), || udp_ask(new_port, &packet::simple_query(1, "x.example.org", A).unwrap()));
    assert!(binds(&rig) > before);
    assert!(UdpSocket::bind(("127.0.0.1", rig.port)).is_ok(), "the old port is closed");
    rig.dns.stop();
}

#[test]
fn if_the_listeners_die_fail_open_restores_at_once_and_it_comes_back() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    rig.kill.store(true, Ordering::SeqCst);
    rig.wait_state(State::BindFailed);
    assert_eq!(rig.fake.servers(), ORIGINAL_SERVERS.to_vec(), "the PC isn't left without DNS");
    assert!(rig.restores() >= 1);
    // it rebinds by itself and takes the adapters again
    rig.wait_state(State::Active);
    assert!(loopback_first(&rig.fake.servers()));
    assert!(rig.ask("www.example.org").is_some());
    rig.dns.stop();
}

/// A rig whose resolver probes every 100 ms while no route replies, and whose `fail_open` gives
/// up on the routes after 300 ms; its LAN route works until the test breaks it.
fn fallback_rig() -> Rig {
    let timing = worker::Timing { fallback_after: Duration::from_millis(300), ..fast() };
    let resolver_timing = resolver::Timing { failover_reprobe: Duration::from_millis(100), ..resolver::Timing::default() };
    Rig::in_dir_full(tempfile::tempdir().unwrap(), free_port(), timing, resolver_timing, |_| {})
}

#[test]
fn fail_open_gives_the_pc_its_own_dns_while_no_route_replies_and_takes_it_back_after() {
    let mut rig = fallback_rig();
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    assert!(rig.ask("www.example.org").is_some());
    // the network to the sinkhole is gone
    rig.lan.set(|_, _| Err(UpstreamError::Failed("network unreachable".into())));
    let restores = rig.restores();
    assert!(rig.ask("other.example.org").is_some(), "a SERVFAIL");
    rig.wait_state(State::Degraded);
    assert_eq!(rig.fake.servers(), ORIGINAL_SERVERS.to_vec(), "the PC's own DNS servers while no route replies");
    assert!(rig.restores() > restores);
    // back: the resolver is the PC's DNS again
    rig.lan.set(|q, _| Ok(answer_msg(q, packet::RCODE_NXDOMAIN, 0, &[], &[soa(60, 60)], true)));
    rig.wait_state(State::Active);
    assert!(rig.fake.servers().iter().all(|ip| ip.is_loopback()), "{:?}", rig.fake.servers());
    rig.dns.stop();
}

#[test]
fn fail_closed_keeps_the_resolver_as_the_only_dns_even_when_no_route_replies() {
    let mut rig = fallback_rig();
    rig.dns.apply_config(Some(&section(rig.port, "fail_closed")));
    rig.wait_state(State::Active);
    rig.lan.set(|_, _| Err(UpstreamError::Failed("network unreachable".into())));
    let restores = rig.restores();
    assert!(rig.ask("other.example.org").is_some());
    std::thread::sleep(Duration::from_millis(800));
    assert!(rig.fake.servers().iter().all(|ip| ip.is_loopback()), "{:?}", rig.fake.servers());
    assert_eq!(rig.restores(), restores);
    assert_eq!(rig.state(), State::Active);
    rig.dns.stop();
}

#[test]
fn if_the_listeners_die_fail_closed_leaves_the_adapters_as_they_are() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&section(rig.port, "fail_closed")));
    rig.wait_state(State::Active);
    let restores = rig.restores();
    rig.kill.store(true, Ordering::SeqCst);
    rig.wait_state(State::BindFailed);
    assert!(loopback_first(&rig.fake.servers()), "still ours: no DNS is the point of fail_closed");
    assert_eq!(rig.restores(), restores);
    rig.wait_state(State::Active);
    rig.dns.stop();
}

#[test]
fn a_leftover_from_a_crashed_run_is_restored_when_fail_open_cannot_bind() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    // a saved config makes the worker start with it, so the restore at start (no config) is not what restores
    config::save(dir.path(), &section(port, "fail_open")).unwrap();
    let mut rig = Rig::in_dir(dir, port, |fake| {
        fake.with(|s| s.busy_ports.push(port));
        use super::backend::DnsBackend;
        let mut os = fake.clone();
        os.point_adapters(&["127.0.0.1".parse().unwrap()]).unwrap();
        assert!(os.adapters_ok());
    });
    rig.wait_state(State::BindFailed);
    eventually("restored", Duration::from_secs(2), || (rig.fake.servers() == ORIGINAL_SERVERS.to_vec()).then_some(()));
    rig.dns.stop();
}

#[test]
fn startup_retry_delay_applies_only_in_the_grace_period() {
    let timing = worker::Timing { startup_grace: Duration::from_secs(30), startup_retry: Duration::from_millis(1500), ..worker::Timing::default() };
    let delay = |secs: u64| worker::startup_retry_delay(&timing, Duration::from_secs(secs));
    assert_eq!(delay(0), Some(Duration::from_millis(1500)));
    assert_eq!(delay(29), Some(Duration::from_millis(1500)));
    assert_eq!(delay(30), None, "the grace is over: the normal bind-failure path");
    assert_eq!(delay(600), None);
    let none = worker::Timing { startup_grace: Duration::ZERO, ..timing };
    assert_eq!(worker::startup_retry_delay(&none, Duration::ZERO), None, "no grace configured");
    // the default is what the README says
    let d = worker::Timing::default();
    assert_eq!((d.startup_grace, d.startup_retry), (Duration::from_secs(30), Duration::from_millis(1500)));
}

fn grace_timing() -> worker::Timing {
    worker::Timing { startup_grace: Duration::from_secs(30), ..fast() }
}

#[test]
fn an_old_process_that_lets_go_of_the_port_soon_after_the_start_never_makes_it_bind_failed() {
    let port = free_port();
    let mut rig = Rig::in_dir_timed(tempfile::tempdir().unwrap(), port, grace_timing(), |fake| fake.with(|s| s.busy_ports.push(port)));
    rig.dns.apply_config(Some(&section(port, "fail_open")));
    std::thread::sleep(Duration::from_millis(400)); // longer than bind_retry (250 ms): the normal path would have failed by now
    assert_ne!(rig.state(), State::BindFailed, "an update's old process may still hold the port");
    assert_eq!(rig.restores(), 0);
    assert_eq!(rig.points(), 0);
    rig.fake.with(|s| s.busy_ports.clear());
    rig.wait_state(State::Active);
    assert!(loopback_first(&rig.fake.servers()));
    assert_eq!(rig.restores(), 0, "nothing was torn down");
    rig.dns.stop();
}

#[test]
fn a_leftover_is_kept_during_the_grace_period_and_restored_after_it_with_fail_open() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    config::save(dir.path(), &section(port, "fail_open")).unwrap();
    let timing = worker::Timing { startup_grace: Duration::from_millis(600), ..fast() };
    let mut rig = Rig::in_dir_timed(dir, port, timing, |fake| {
        fake.with(|s| s.busy_ports.push(port));
        use super::backend::DnsBackend;
        let mut os = fake.clone();
        os.point_adapters(&["127.0.0.1".parse().unwrap()]).unwrap();
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(loopback_first(&rig.fake.servers()), "within the grace the old process's adapters are left alone");
    assert_ne!(rig.state(), State::BindFailed);
    rig.wait_state(State::BindFailed);
    eventually("restored", Duration::from_secs(2), || (rig.fake.servers() == ORIGINAL_SERVERS.to_vec()).then_some(()));
    rig.dns.stop();
}

/// A rig whose adapter already points at us (a run that crashed), whose port is taken, and that starts
/// from a saved fail_closed config (without one, the leftovers are restored at start, see below).
fn crashed_run_rig(port: u16) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    config::save(dir.path(), &section(port, "fail_closed")).unwrap();
    Rig::in_dir(dir, port, |fake| {
        fake.with(|s| s.busy_ports.push(port));
        use super::backend::DnsBackend;
        let mut os = fake.clone();
        os.point_adapters(&["127.0.0.1".parse().unwrap()]).unwrap();
        assert!(os.adapters_ok());
    })
}

#[test]
fn a_leftover_from_a_crashed_run_is_restored_when_fail_closed_still_cannot_bind_one_retry_later() {
    let port = free_port();
    let mut rig = crashed_run_rig(port);
    rig.wait_state(State::BindFailed);
    assert!(loopback_first(&rig.fake.servers()), "not at the first failure: an old process may be shutting down");
    eventually("restored", Duration::from_secs(3), || (rig.fake.servers() == ORIGINAL_SERVERS.to_vec()).then_some(()));
    assert_eq!(rig.points(), 1, "only the leftover's own call: nothing is pointed at a resolver that isn't there");
    rig.dns.stop();
}

#[test]
fn an_old_process_still_holding_the_port_for_a_moment_keeps_its_adapters_with_fail_closed() {
    let port = free_port();
    let mut rig = crashed_run_rig(port);
    rig.wait_state(State::BindFailed);
    rig.fake.with(|s| s.busy_ports.clear()); // the old process let go before the retry
    rig.wait_state(State::Active);
    assert_eq!(rig.restores(), 0, "the adapters were never torn down");
    assert!(loopback_first(&rig.fake.servers()));
    rig.dns.stop();
}

#[test]
fn a_network_change_resets_the_resolvers_routes_and_rechecks_the_adapters() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    rig.ask("cached.example.org").unwrap();
    rig.ask("cached.example.org").unwrap();
    let calls = rig.lan.calls();
    rig.epoch.fetch_add(1, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(150));
    rig.ask("cached.example.org").unwrap();
    assert!(rig.lan.calls() > calls, "the cache was cleared by the network change");
    rig.dns.stop();
}

#[test]
fn the_capability_reads_the_agentdns_section_and_suspend_reaches_it_through_the_registry() {
    let rig = Rig::new();
    let (fake, port, dir) = (rig.fake.clone(), rig.port, rig.dir.path().to_path_buf());
    let status = rig.status.clone();
    let mut registry = Registry::new(vec![Box::new(rig.dns)]);
    assert_eq!(registry.names(), ["dns", "dns_allow_only"]);
    // a config where the resolver is called "dns" instead of "agentdns" is not for it
    registry.apply(&json!({"dns": section(port, "fail_open")}));
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(status.lock().unwrap().state, State::Off);
    registry.apply(&json!({"agentdns": section(port, "fail_open")}));
    eventually("active", Duration::from_secs(5), || (status.lock().unwrap().state == State::Active).then_some(()));
    // the rejected-device path keeps the saved file
    registry.suspend();
    eventually("off", Duration::from_secs(5), || (status.lock().unwrap().state == State::Off).then_some(()));
    assert!(dir.join(config::STORE_FILE).exists());
    // a real answer without the section removes it
    registry.apply(&json!({"agent": {}}));
    std::thread::sleep(Duration::from_millis(100));
    assert!(!dir.join(config::STORE_FILE).exists());
    registry.stop();
    assert_eq!(fake.servers(), ORIGINAL_SERVERS.to_vec());
}

#[test]
fn stop_is_prompt_even_while_the_adapters_cannot_be_set() {
    let mut rig = Rig::new();
    rig.fake.with(|s| s.fail_point = Some("nope".into()));
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Degraded);
    let started = Instant::now();
    rig.dns.stop();
    assert!(started.elapsed() < Duration::from_secs(1), "stop() took {:?}", started.elapsed());
}

// ---- Client::post_bytes against the TLS test server ---------------------------------------------------------

#[test]
fn post_bytes_signs_posts_and_returns_the_raw_answer() {
    use crate::core::api::Client;
    use crate::core::identity::Identity;
    use crate::core::tls::testpki::{self, serve};
    use crate::core::tls::PinningVerifier;

    let server = serve(testpki::GOOD_CERT, testpki::GOOD_KEY, "an answer of bytes");
    let verifier = PinningVerifier::with_roots(None, testpki::roots());
    let client = Client::test_with_verifier(&format!("https://localhost:{}", server.addr.port()), Identity::generate(), verifier);
    let body = packet::simple_query(0, "x.example.org", A).unwrap();
    let answer = client.post_bytes("/api/v1/agentdns/agent/query", &body, "application/dns-message", Duration::from_secs(10)).unwrap();
    assert_eq!(answer, b"an answer of bytes");
    assert_eq!(server.answered(), 1);
    // identical queries are identical requests: the same call twice just works
    client.post_bytes("/api/v1/agentdns/agent/query", &body, "application/dns-message", Duration::from_secs(10)).unwrap();

    // an answer over 64 KiB is refused
    let huge: &'static str = Box::leak("x".repeat(70_000).into_boxed_str());
    let server = serve(testpki::GOOD_CERT, testpki::GOOD_KEY, huge);
    let verifier = PinningVerifier::with_roots(None, testpki::roots());
    let client = Client::test_with_verifier(&format!("https://localhost:{}", server.addr.port()), Identity::generate(), verifier);
    assert!(client.post_bytes("/q", &body, "application/dns-message", Duration::from_secs(10)).is_err());
    // the epoch counts network and route changes
    let before = client.net_epoch();
    client.network_changed();
    assert_eq!(client.net_epoch(), before + 1);
}

// ---- leftovers of a crashed run (step 2's restore hook) ---------------------------------------------------

fn pointed_before_start(fake: &FakeBackend) {
    use super::backend::DnsBackend;
    let mut os = fake.clone();
    os.point_adapters(&["127.0.0.1".parse().unwrap()]).unwrap();
    assert!(os.adapters_ok());
}

#[test]
fn adapters_left_pointing_at_a_resolver_that_nothing_will_start_are_restored_at_construction() {
    let rig = Rig::in_dir(tempfile::tempdir().unwrap(), free_port(), pointed_before_start);
    eventually("restored at start", Duration::from_secs(5), || (rig.fake.servers() == ORIGINAL_SERVERS.to_vec()).then_some(()));
    assert_eq!(rig.restores(), 1);
    assert_eq!(rig.state(), State::Off);
    // an agent without any leftovers touches nothing
    let clean = Rig::new();
    std::thread::sleep(Duration::from_millis(100));
    assert!(clean.fake.calls().is_empty());
}

#[test]
fn with_a_saved_config_the_resolver_starts_instead_and_nothing_is_restored_first() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    config::save(dir.path(), &section(port, "fail_open")).unwrap();
    let mut rig = Rig::in_dir(dir, port, pointed_before_start);
    rig.wait_state(State::Active);
    assert_eq!(rig.restores(), 0, "{:?}", rig.fake.calls());
    assert!(loopback_first(&rig.fake.servers()));
    rig.dns.stop();
}

#[test]
fn switching_off_takes_the_browser_policies_away_although_this_run_never_set_them() {
    let mut rig = Rig::new();
    // `on` fails partway (some values may be written): the worker never counts the policies as set
    rig.fake.with(|s| s.fail_browser = Some("access denied".into()));
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    rig.dns.apply_config(None);
    rig.wait_state(State::Off);
    let calls = rig.fake.calls();
    assert!(calls.contains(&Call::Browser(false)), "{calls:?}");
    assert!(calls.contains(&Call::BrowserBlocklist(vec![])), "{calls:?}");
}

#[test]
fn a_config_that_isnt_on_cleans_up_once_when_no_resolver_runs() {
    let mut rig = Rig::new();
    std::thread::sleep(Duration::from_millis(100));
    assert!(rig.fake.calls().is_empty());
    // enabled, but unusable: Off -> Invalid is a change, and nothing runs to take policies away
    rig.dns.apply_config(Some(&json!({"enabled": true})));
    let browser_off = |rig: &Rig| rig.fake.calls().iter().filter(|c| **c == Call::Browser(false)).count();
    eventually("cleaned up", Duration::from_secs(5), || (browser_off(&rig) == 1).then_some(()));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(browser_off(&rig), 1, "once, not on every step: {:?}", rig.fake.calls());
}

// ---- the school's block list for the browsers ----------------------------------------------

fn block_calls(rig: &Rig) -> Vec<Vec<String>> {
    rig.fake
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::BrowserBlocklist(list) => Some(list.into_iter().map(|b| if b.exact { format!(".{}", b.host) } else { b.host }).collect()),
            _ => None,
        })
        .collect()
}

fn with_list(port: u16, list: Value) -> Value {
    let mut s = section(port, "fail_open");
    s["browser_blocklist"] = list;
    s
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn the_browsers_block_list_follows_the_config_and_goes_when_the_resolver_stops() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&with_list(rig.port, json!(["friv.com", ".exact.example.org"]))));
    rig.wait_state(State::Active);
    eventually("the list is handed over", Duration::from_secs(5), || (block_calls(&rig).len() == 1).then_some(()));
    assert_eq!(block_calls(&rig), vec![names(&["friv.com", ".exact.example.org"])]);
    // the same list again: nothing new is asked
    rig.dns.apply_config(Some(&with_list(rig.port, json!(["friv.com", ".exact.example.org"]))));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(block_calls(&rig).len(), 1);
    // a different one replaces it
    rig.dns.apply_config(Some(&with_list(rig.port, json!(["poki.com"]))));
    eventually("the new list", Duration::from_secs(5), || (block_calls(&rig).len() == 2).then_some(()));
    assert_eq!(block_calls(&rig)[1], names(&["poki.com"]));
    // the field gone: an empty list (ours are taken away)
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    eventually("the empty list", Duration::from_secs(5), || (block_calls(&rig).len() == 3).then_some(()));
    assert!(block_calls(&rig)[2].is_empty());
    // and with a list again, then the resolver stops: the list is taken away with it
    rig.dns.apply_config(Some(&with_list(rig.port, json!(["a.example"]))));
    eventually("a list again", Duration::from_secs(5), || (block_calls(&rig).len() == 4).then_some(()));
    rig.dns.stop();
    let calls = block_calls(&rig);
    assert_eq!(calls.len(), 5);
    assert!(calls[4].is_empty(), "taken away at the end: {calls:?}");
}

#[test]
fn a_resolver_that_never_had_a_list_asks_for_the_lists_to_be_taken_away_only_as_a_clean_up_at_the_end() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    rig.dns.stop();
    assert!(block_calls(&rig).iter().all(|l| l.is_empty()), "{:?}", block_calls(&rig));
    assert_eq!(block_calls(&rig).len(), 2, "the start-up's clean-up call and the stop's, no list ever set: {:?}", block_calls(&rig));
}

#[test]
fn entries_the_agent_cannot_use_are_dropped_one_by_one_and_reported() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&with_list(rig.port, json!(["friv.com", "not a domain", "*.evil.com", "poki.com", "friv.com"]))));
    rig.wait_state(State::Active);
    assert!(rig.ask("www.example.org").is_some());
    let lists = eventually("the browsers get a list", Duration::from_secs(5), || Some(block_calls(&rig)).filter(|l| !l.is_empty()));
    assert_eq!(lists[0], ["friv.com", "poki.com"], "the good ones are used, once each");
    // the school's admins see what was dropped
    let report = eventually("a report naming them", Duration::from_secs(5), || rig.reports().into_iter().find(|r| r["browser_list_problem"].is_string()));
    let problem = report["browser_list_problem"].as_str().unwrap();
    assert!(problem.contains("2 entries dropped") && problem.contains("\"not a domain\"") && problem.contains("\"*.evil.com\""), "{problem}");
    rig.dns.stop();
}

#[test]
fn a_failing_policy_write_is_retried_and_does_not_disturb_the_resolver() {
    let mut rig = Rig::new();
    rig.fake.with(|s| s.fail_browser_list = Some("access denied".into()));
    rig.dns.apply_config(Some(&with_list(rig.port, json!(["friv.com"]))));
    rig.wait_state(State::Active);
    eventually("tried again", Duration::from_secs(5), || (block_calls(&rig).len() >= 3).then_some(()));
    assert!(rig.ask("www.example.org").is_some());
    rig.fake.with(|s| s.fail_browser_list = None);
    let tried = block_calls(&rig).len();
    eventually("one more, now working", Duration::from_secs(5), || (block_calls(&rig).len() > tried).then_some(()));
    let after = block_calls(&rig).len();
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(block_calls(&rig).len(), after, "once it worked, no more asking");
    rig.dns.stop();
}

#[test]
fn the_saved_config_brings_the_list_back_at_boot() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    config::save(dir.path(), &with_list(port, json!(["friv.com"]))).unwrap();
    let mut rig = Rig::in_dir(dir, port, |_| {});
    rig.wait_state(State::Active);
    eventually("the list", Duration::from_secs(5), || (block_calls(&rig) == vec![names(&["friv.com"])]).then_some(()));
    rig.dns.stop();
}

// ---- the state report, the staff-unfiltered section, the session guard -----------------------------------------

#[test]
fn the_state_is_reported_when_it_changes_and_again_after_a_while() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    // exactly the body the server takes (the route follows once the first probe is through)
    let first = eventually("an active report", Duration::from_secs(5), || rig.reports().into_iter().find(|r| r["state"] == "active"));
    let keys: Vec<&str> = first.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys, ["config_version", "error", "route", "state", "unfiltered"]);
    assert!(first["config_version"].is_string() && first["error"].is_null() && first["unfiltered"] == false);
    // the same state again is the periodic resend
    eventually("a resend", Duration::from_secs(5), || rig.reports().windows(2).any(|w| w[0] == w[1]).then_some(()));
    rig.dns.apply_config(None);
    eventually("an off report", Duration::from_secs(5), || rig.reports().iter().any(|r| r["state"] == "off").then_some(()));
    rig.dns.stop();
}

#[test]
fn a_bind_failure_is_reported_as_bind_failed_with_the_error() {
    let port = free_port();
    let mut rig = Rig::in_dir(tempfile::tempdir().unwrap(), port, |fake| fake.with(|s| s.busy_ports.push(port)));
    rig.dns.apply_config(Some(&section(port, "fail_open")));
    let report = eventually("a bind_failed report", Duration::from_secs(5), || rig.reports().into_iter().find(|r| r["state"] == "bind_failed"));
    assert!(report["error"].as_str().unwrap().contains("can't listen"), "{report}");
    assert_eq!(rig.fake.servers(), ORIGINAL_SERVERS.to_vec(), "the adapters stay as they were");
    rig.dns.stop();
}

#[test]
fn a_404_stops_the_reports_until_the_config_changes() {
    let mut rig = Rig::new();
    rig.report_404.store(true, Ordering::SeqCst);
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    eventually("a first try", Duration::from_secs(5), || (!rig.reports().is_empty()).then_some(()));
    std::thread::sleep(Duration::from_millis(900)); // three report_every periods
    assert_eq!(rig.reports().len(), 1, "an older server: it is not asked again");
    let mut changed = section(rig.port, "fail_open");
    changed["block_ttl"] = json!(30);
    rig.dns.apply_config(Some(&changed));
    eventually("a try after the change", Duration::from_secs(5), || (rig.reports().len() >= 2).then_some(()));
    rig.dns.stop();
}

#[test]
fn the_whole_cache_is_cleared_whenever_the_config_changes() {
    let mut rig = Rig::new();
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    // (the route probe asks the LAN too: count only this name)
    let asked = |rig: &Rig| rig.lan.seen().iter().filter(|q| packet::parse_query(q).is_ok_and(|q| q.question.name.to_text().starts_with("www."))).count();
    assert!(rig.ask("www.example.org").is_some());
    assert!(rig.ask("www.example.org").is_some());
    assert_eq!(asked(&rig), 1, "the second answer came from the cache");
    // the teacher's section differs in nothing but `unfiltered`: still no answer may be reused
    let mut teacher = section(rig.port, "fail_open");
    teacher["unfiltered"] = json!(true);
    rig.dns.apply_config(Some(&teacher));
    eventually("the teacher's section reported", Duration::from_secs(5), || rig.reports().iter().any(|r| r["unfiltered"] == true).then_some(()));
    assert!(rig.ask("www.example.org").is_some());
    assert_eq!(asked(&rig), 2, "asked again, not served from the old cache");
    rig.dns.stop();
}

#[test]
fn windows_dns_cache_is_flushed_when_the_config_changes_and_on_a_network_change_only() {
    let mut rig = Rig::new();
    let flushes = |rig: &Rig| rig.fake.with(|s| s.flushes);
    let plain = section(rig.port, "fail_open");
    rig.dns.apply_config(Some(&plain));
    rig.wait_state(State::Active);
    assert_eq!(flushes(&rig), 0, "starting is not a change");
    // the same section again and again (every heartbeat sends it): nothing to flush
    for _ in 0..3 {
        rig.dns.apply_config(Some(&plain));
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(flushes(&rig), 0, "an unchanged config doesn't flush");
    // a staff switch, then a list edit (only lists_version differs)
    let mut teacher = plain.clone();
    teacher["unfiltered"] = json!(true);
    rig.dns.apply_config(Some(&teacher));
    eventually("a flush for the teacher's config", Duration::from_secs(5), || (flushes(&rig) == 1).then_some(()));
    let mut edited = teacher.clone();
    edited["lists_version"] = json!("v2");
    rig.dns.apply_config(Some(&edited));
    eventually("a flush for the list edit", Duration::from_secs(5), || (flushes(&rig) == 2).then_some(()));
    // a network change
    rig.epoch.fetch_add(1, Ordering::SeqCst);
    eventually("a flush for the network change", Duration::from_secs(5), || (flushes(&rig) == 3).then_some(()));
    rig.dns.stop();
}

#[test]
fn a_section_for_another_user_is_held_back_until_that_user_is_logged_on() {
    let mut rig = Rig::new();
    *rig.console.lock().unwrap() = Some("bela".into());
    rig.dns.apply_config(Some(&section(rig.port, "fail_open")));
    rig.wait_state(State::Active);
    let mut teacher = section(rig.port, "fail_open");
    teacher["unfiltered"] = json!(true);
    teacher["session_user"] = json!("anna");
    rig.dns.apply_config(Some(&teacher));
    std::thread::sleep(Duration::from_millis(400));
    assert!(rig.reports().iter().all(|r| r["unfiltered"] == false), "bela is logged on: anna's section is not applied");
    *rig.console.lock().unwrap() = Some("Anna".into());
    eventually("anna's section applied", Duration::from_secs(5), || rig.reports().iter().any(|r| r["unfiltered"] == true).then_some(()));
    // anna logs off, bela logs on: back to the section without a user
    *rig.console.lock().unwrap() = Some("bela".into());
    eventually("back to the plain section", Duration::from_secs(5), || (rig.reports().last().unwrap()["unfiltered"] == false).then_some(()));
    rig.dns.stop();
}

// ---- allow only ---------------------------------------------------------------------------------

fn allow_only(names: &[&str]) -> DnsConfig {
    let mut config = base_config();
    config.allow_only = config::AllowOnly::Names(names.iter().map(|n| n.to_string()).collect());
    config
}

const HTTPS_TYPE: u16 = 65;

#[test]
fn allow_only_answers_a_name_outside_the_set_like_a_blocked_one_and_lets_the_set_and_its_subdomains_through() {
    let env = Env::with(Fake::serving([1, 2, 3, 4]), Fake::dead(), Fake::dead(), allow_only(&["school.example.org", "allowed.com"]), no_public());
    // the LAN becomes the sticky route, so the block page address is handed out
    for name in ["school.example.org", "www.school.example.org", "a.b.allowed.com", "ALLOWED.com"] {
        assert_eq!(env.ask(name, A).rdata(A), vec![vec![1, 2, 3, 4]], "{name}");
    }
    let asked = env.lan.calls();
    for name in ["other.org", "notallowed.com", "com", "school.example.org.evil.net", "example.org"] {
        let r = env.ask(name, A);
        assert_eq!((r.rcode(), r.rdata(A)), (packet::RCODE_NOERROR, vec![vec![10, 0, 0, 9]]), "{name}");
        assert_eq!(env.ask(name, AAAA).rdata(AAAA), vec![std::net::Ipv6Addr::LOCALHOST.octets().to_vec()], "{name}");
        let r = env.ask(name, HTTPS_TYPE);
        assert_eq!((r.rcode(), r.parsed.rrs.iter().filter(|x| x.section == packet::Section::Answer).count()), (packet::RCODE_NOERROR, 0), "{name}");
    }
    assert_eq!(env.lan.calls(), asked, "never asked of a route, never cached");
    // other query types go on as before
    env.ask("other.org", 16);
    assert_eq!(env.lan.calls(), asked + 1);
}

#[test]
fn allow_only_keeps_the_blocked_names_blocked_and_the_smp_name_and_the_rule_zones_open() {
    let mut config = zone_config();
    config.allow_only = config::AllowOnly::Names(vec!["example.com".into()]);
    config.browser_blocklist = vec![config::BrowserBlock { host: "ads.example.com".into(), exact: false, allow: false, bookmark: false }];
    let public = Arc::new(FakePublic { name: Name::from_text("smp.example.net"), addrs: Mutex::new(vec![]) });
    let env = Env::with(Fake::serving([1, 1, 1, 1]), Fake::dead(), Fake::dead(), config, public);
    env.zone.set(|q, _| Ok(answer_msg(q, 0, 0, &[a([10, 77, 0, 5], 600)], &[], false)));
    assert_eq!(env.ask("www.example.com", A).rdata(A), vec![vec![1, 1, 1, 1]]);
    // block wins where a name is both allowed and blocked
    assert_eq!(env.ask("x.ads.example.com", A).rdata(A), vec![vec![10, 0, 0, 9]]);
    // not in the set, but SMP's own name and the AD zone are always resolved
    assert_eq!(env.ask("smp.example.net", A).rdata(A), vec![vec![1, 1, 1, 1]]);
    assert_eq!(env.ask("dc1.ad.example.org", A).rdata(A), vec![vec![10, 77, 0, 5]]);
    assert_eq!(env.ask("elsewhere.example.net", A).rdata(A), vec![vec![10, 0, 0, 9]]);
}

#[test]
fn an_unusable_allow_only_lets_nothing_but_the_smp_name_and_the_rule_zones_through() {
    let mut config = zone_config();
    config.allow_only = config::AllowOnly::FailClosed("test".into());
    let public = Arc::new(FakePublic { name: Name::from_text("smp.example.net"), addrs: Mutex::new(vec![]) });
    let env = Env::with(Fake::serving([1, 1, 1, 1]), Fake::dead(), Fake::dead(), config, public);
    env.zone.set(|q, _| Ok(answer_msg(q, 0, 0, &[a([10, 77, 0, 5], 600)], &[], false)));
    assert_eq!(env.ask("smp.example.net", A).rdata(A), vec![vec![1, 1, 1, 1]]);
    assert_eq!(env.ask("dc1.ad.example.org", A).rdata(A), vec![vec![10, 77, 0, 5]]);
    assert_eq!(env.ask("www.example.com", A).rdata(A), vec![vec![10, 0, 0, 9]]);
}

#[test]
fn allow_only_is_ignored_for_an_unfiltered_session_and_when_the_key_is_not_there() {
    let mut config = allow_only(&["school.example.org"]);
    config.unfiltered = true;
    let env = Env::with(Fake::serving([1, 1, 1, 1]), Fake::dead(), Fake::dead(), config, no_public());
    assert_eq!(env.ask("anything.example.net", A).rdata(A), vec![vec![1, 1, 1, 1]]);
    let mut config = base_config();
    config.allow_only = config::AllowOnly::FailClosed("x".into());
    config.unfiltered = true;
    let env = Env::with(Fake::serving([1, 1, 1, 1]), Fake::dead(), Fake::dead(), config, no_public());
    assert_eq!(env.ask("anything.example.net", A).rdata(A), vec![vec![1, 1, 1, 1]]);
    // no key: the resolver is what it always was
    let env = Env::new(Fake::serving([1, 1, 1, 1]), Fake::dead(), Fake::dead());
    assert_eq!(env.ask("anything.example.net", A).rdata(A), vec![vec![1, 1, 1, 1]]);
}

#[test]
fn the_dns_capability_reports_allow_only() {
    use crate::core::capability::Capability;
    let rig = Rig::new();
    assert_eq!(rig.dns.features(), &["dns_allow_only"]);
}

fn browser_lists(rig: &Rig) -> Vec<Vec<(String, bool)>> {
    rig.fake
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::BrowserBlocklist(list) => Some(list.into_iter().map(|b| (b.host, b.allow)).collect()),
            _ => None,
        })
        .collect()
}

#[test]
fn allow_only_hands_the_browsers_block_all_plus_the_names_and_takes_them_back_when_it_ends() {
    let mut rig = Rig::new();
    let mut s = section(rig.port, "fail_open");
    s["browser_blocklist"] = json!(["friv.com"]);
    s["allow_only"] = json!({"names": ["school.example.org", "example.com"]});
    rig.dns.apply_config(Some(&s));
    rig.wait_state(State::Active);
    eventually("the list is handed over", Duration::from_secs(5), || (browser_lists(&rig).len() == 1).then_some(()));
    let pair = |h: &str, a: bool| (h.to_string(), a);
    assert_eq!(browser_lists(&rig)[0], vec![pair("*", false), pair("friv.com", false), pair("school.example.org", true), pair("example.com", true)]);
    // the mode ends: the same call that carries the school's list drops the rest
    s.as_object_mut().unwrap().remove("allow_only");
    rig.dns.apply_config(Some(&s));
    eventually("the list without allow-only", Duration::from_secs(5), || (browser_lists(&rig).len() == 2).then_some(()));
    assert_eq!(browser_lists(&rig)[1], vec![pair("friv.com", false)]);
    s["allow_only"] = json!({"names": ["example.com"]});
    rig.dns.apply_config(Some(&s));
    eventually("allow-only again", Duration::from_secs(5), || (browser_lists(&rig).len() == 3).then_some(()));
    // stopping takes everything away
    rig.dns.stop();
    assert!(browser_lists(&rig).last().unwrap().is_empty());
}
