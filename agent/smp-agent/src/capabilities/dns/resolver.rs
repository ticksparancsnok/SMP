// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The resolver itself: a query in, an answer out. No sockets here (server.rs has those)
//! and no clock or network of its own (both injected), so all of it is unit-testable.
//!
//! One query, in this order:
//!  1. Not answerable here: a class other than IN, zone transfers (REFUSED); names under
//!     `.invalid` (NXDOMAIN, at once: also what the start-up self-test asks).
//!  2. A **rule zone** (`rules` in the config: "names under ad.example.org go to these
//!     servers"; the longest matching zone, label by label): asked of the rule's servers
//!     one after the other (3 s each), cached without a TTL floor, never failure-cached;
//!     when none answers, SERVFAIL at once (and a server that failed is skipped for 2 s,
//!     so a name in the zone fails fast while the tunnel to the domain controller is down).
//!  3. The **block list** (`browser_blocklist` in the config: the school's blocked names plus the
//!     extras of this PC's building/room/device): a name on it is answered here, on every
//!     route, as the sinkhole answers a blocked name (A = `block_ip`, AAAA = ::1, HTTPS/SVCB
//!     empty; made 0.0.0.0 / :: away from the LAN, like `rewrite_blocked` does), never asked
//!     of a route and never cached. Other query types go on to the routes as before. Same
//!     matching as the browsers: "example.com" = the name and its subdomains, ".example.com"
//!     that name only. The list is empty when the server sends none (old server, a teacher's
//!     unfiltered session): then nothing happens here. (The resolver is rebuilt, with an empty
//!     cache, whenever the config changes, `lists_version` included.)
//!     An alias of a blocked name is blocked too: an answer from a route whose CNAME or DNAME
//!     record leads to a name on `place_blocklist` (the extras of this PC's building, room or
//!     device, which the sinkhole doesn't know) gets the same answer as a blocked name, of
//!     whatever query type, and is not cached. For the school's own list the sinkhole does
//!     this itself (sparing a name the school's allowlist covers); a place's extras block a
//!     name whatever the allowlist says, so their aliases do too.
//!     **Allow only** (`allow_only` in the config, config.rs): the same answer for every name that
//!     is not in the allowed set (a listed name or one of its parents; SMP's own name and the rule
//!     zones are exempt), for the same query types, and a name that is both allowed and on the
//!     block list stays blocked. An unusable `allow_only` is an empty set (fail closed).
//!  4. The **cache** (cache.rs), TTLs counted down.
//!  5. The **routes**, in the order LAN, tunnel, DNS over HTTPS (those the config has):
//!     * sticky: the route that last answered goes first; if it fails (timeout, error, a
//!       broken answer) the others are tried at once, in their order. An answer of SERVFAIL
//!       or REFUSED is not an answer: the next route is asked, and if none does better that
//!       answer is what the client gets. A route that failed is skipped for 5 s; with every
//!       route skipped the query fails at once.
//!     * a timeout is about one name first: some names' own servers never answer, and the
//!       sinkhole then gives up on them itself. A route that timed out is skipped only when it
//!       hasn't replied to anything in the last 5 s and doesn't reply to the probe query
//!       (below) at once either; otherwise only that name fails (SERVFAIL, kept 5 s), and the
//!       route stays in use for every other name.
//!     * re-probing (`probe`, run from the control thread): when the sticky route is not the
//!       best one, every 5 minutes (30 s after a switch caused by a failure) and when the
//!       network changed, the better routes are tried with a probe query (a name under
//!       `.test`: NOERROR or NXDOMAIN means the route works); the first that answers
//!       becomes sticky. When the route in use failed and no route replied since, every
//!       route is probed (at once, then every 30 s); while none replies, not even with
//!       SERVFAIL, `unreachable_for` says for how long (the control thread's `fail_open`
//!       fallback, worker.rs).
//!     * timeouts: 3 s per LAN/tunnel route (longer than the sinkhole's own 2 s per upstream
//!       server, so a name whose servers don't answer gets the sinkhole's SERVFAIL rather than
//!       a timeout), 4 s for DoH (its first connection includes a TLS handshake through the
//!       frp relay): at most 10 s for a name no route answers.
//!  6. All routes failed: SERVFAIL, kept 5 s (so a dead network costs one wait per name
//!     per 5 s). The name of the SMP server itself is the exception: DoH is not asked for
//!     it (it would need that very name), and when no route answers it is answered from the
//!     addresses the agent last connected to (TTL 60, not cached; `PublicHost`).
//!
//! Answers from the tunnel or DoH route have the sinkhole's blocked answers made
//! unusable (packet::rewrite_blocked: A = block_ip becomes 0.0.0.0, the authoritative
//! AAAA ::1 becomes ::), because the block page isn't reachable away from the school and
//! 0.0.0.0 fails at once. On the LAN route they are left alone (the block page is
//! there). The cache keeps the *rewritten* form together with the kind of route it came
//! over (LAN / not) and serves an entry only while the route in use is of the same kind;
//! the whole cache is also cleared when the sticky route changes kind and when the
//! network changes.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};

use super::cache::{self, Cache, Clock, Key};
use super::config::{AllowOnly, DnsConfig};
use super::packet::{
    self, Name, Query, QueryError, CLASS_IN, FLAG_RA, FLAG_RD, RCODE_FORMERR, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED,
    RCODE_SERVFAIL, TYPE_A, TYPE_AAAA, TYPE_AXFR, TYPE_IXFR,
};
use super::upstream::{Connector, Route, Upstream, UpstreamError};

/// All the waiting times, so that tests needn't wait for minutes.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    pub route_timeout: Duration,
    pub doh_timeout: Duration,
    /// A route that failed is not asked again for this long.
    pub route_down: Duration,
    /// Same for a rule zone's server.
    pub rule_down: Duration,
    pub reprobe_every: Duration,
    /// After the sticky route changed because of a failure.
    pub failover_reprobe: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            route_timeout: Duration::from_secs(3),
            doh_timeout: Duration::from_secs(4),
            route_down: Duration::from_secs(5),
            rule_down: Duration::from_secs(2),
            reprobe_every: Duration::from_secs(300),
            failover_reprobe: Duration::from_secs(30),
        }
    }
}

/// The SMP server's own name, for the bootstrap case (see the module comment).
pub trait PublicHost: Send + Sync {
    fn name(&self) -> Option<Name>;
    /// The addresses it had when the agent last connected to it.
    fn addrs(&self) -> Vec<IpAddr>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

const TYPE_CNAME: u16 = 5;
const TYPE_DNAME: u16 = 39;
const TYPE_SVCB: u16 = 64;
const TYPE_HTTPS: u16 = 65;
/// TTL of the synthesized answers for the SMP server's name.
const PUBLIC_HOST_TTL: u32 = 60;
/// A name nobody can resolve (`.test` is reserved): what the probe asks.
const PROBE_NAME: &str = "probe.smp-agent.test";

struct RuleEntry {
    zone: Name,
    servers: Vec<(SocketAddr, Arc<dyn Upstream>)>,
}

struct State {
    sticky: Option<Route>,
    next_probe: Instant,
    down: HashMap<Route, Instant>,
    rule_down: HashMap<SocketAddr, Instant>,
    /// When each route last replied (with anything, SERVFAIL too: the route is there).
    replied: HashMap<Route, Instant>,
    /// The route in use failed and no route has replied since: the probe looks at all of them.
    suspect: bool,
    /// Since when no route has replied, not even to a probe of all of them (None: one did).
    unreachable_since: Option<Instant>,
}

pub struct Resolver {
    routes: Vec<(Route, Arc<dyn Upstream>)>,
    rules: Vec<RuleEntry>,
    block_ip: Option<std::net::Ipv4Addr>,
    block_ttl: u32,
    /// The wire form of each blocked host -> true when only that exact name is blocked.
    blocked: HashMap<Vec<u8>, bool>,
    /// The wire form of each allowed name; None: the allow-only mode is off.
    allowed: Option<HashSet<Vec<u8>>>,
    /// The same for the place's own blocked names, whose aliases are blocked here too.
    alias_blocked: HashMap<Vec<u8>, bool>,
    public: Arc<dyn PublicHost>,
    clock: Clock,
    timing: Timing,
    state: Mutex<State>,
    cache: Mutex<Cache>,
}

enum Forwarded {
    Answer(Vec<u8>, Route),
    /// Only SERVFAIL/REFUSED answers came back: the first of them.
    Soft(Vec<u8>),
    Dead,
}

impl Resolver {
    pub fn new(config: &DnsConfig, connector: &Connector, public: Arc<dyn PublicHost>, clock: Clock, timing: Timing) -> Self {
        let mut routes: Vec<(Route, Arc<dyn Upstream>)> = Vec::new();
        if let Some(lan) = config.lan {
            routes.push((Route::Lan, (connector.dns)(lan)));
        }
        if let Some(tunnel) = config.tunnel {
            routes.push((Route::Tunnel, (connector.dns)(tunnel)));
        }
        if let Some(path) = &config.doh_path {
            routes.push((Route::Doh, (connector.doh)(path)));
        }
        let rules = config
            .rules
            .iter()
            .map(|rule| RuleEntry { zone: rule.zone.clone(), servers: rule.servers.iter().map(|s| (*s, (connector.dns)(*s))).collect() })
            .collect();
        // a teacher's unfiltered session gets no list from the server; this makes sure of it
        let by_wire = |list: &[super::config::BrowserBlock]| -> HashMap<Vec<u8>, bool> {
            if config.unfiltered {
                return HashMap::new();
            }
            // blocked names only: not allow-only's block-all entry, its exceptions or the bookmarks
            list.iter().filter(|b| b.is_school_block()).filter_map(|b| Some((Name::from_text(&b.host)?.wire().to_vec(), b.exact))).collect()
        };
        let allowed = match &config.allow_only {
            AllowOnly::Names(names) if !config.unfiltered => Some(names.iter().filter_map(|n| Some(Name::from_text(n)?.wire().to_vec())).collect()),
            AllowOnly::FailClosed(why) if !config.unfiltered => {
                log::warn!("dns: the allow-only list can't be used ({why}); only the SMP server and the rule zones resolve");
                Some(HashSet::new())
            }
            _ => None,
        };
        let blocked = by_wire(&config.browser_blocklist);
        let alias_blocked = by_wire(&config.place_blocklist);
        let now = clock();
        Self {
            routes,
            rules,
            block_ip: config.block_ip,
            block_ttl: config.block_ttl,
            blocked,
            allowed,
            alias_blocked,
            public,
            clock,
            timing,
            state: Mutex::new(State {
                sticky: None, next_probe: now, down: HashMap::new(), rule_down: HashMap::new(), replied: HashMap::new(), suspect: false,
                unreachable_since: None,
            }),
            cache: Mutex::new(Cache::new(cache::MAX_ENTRIES)),
        }
    }

    fn now(&self) -> Instant {
        (self.clock)()
    }

    /// The route that answered last (None: none yet, or the network changed since).
    pub fn current_route(&self) -> Option<Route> {
        self.state.lock().unwrap().sticky
    }

    fn serving_lan(&self) -> bool {
        self.current_route() == Some(Route::Lan)
    }

    /// One query from a client (`msg` as received) -> the answer to send back; None when
    /// it isn't worth an answer (not a query).
    pub fn handle(&self, msg: &[u8], transport: Transport, abort: &AtomicBool) -> Option<Vec<u8>> {
        let q = match packet::parse_query(msg) {
            Ok(q) => q,
            Err(QueryError::Drop) => return None,
            Err(QueryError::Reply { id, flags, rcode }) => return Some(packet::error_reply(id, flags, rcode)),
        };
        let reply = self.resolve(&q, transport, abort);
        Some(finish(reply, &q, transport))
    }

    fn resolve(&self, q: &Query, transport: Transport, abort: &AtomicBool) -> Vec<u8> {
        let name = &q.question.name;
        if q.question.qclass != CLASS_IN || matches!(q.question.qtype, TYPE_AXFR | TYPE_IXFR) {
            return packet::reply_for(q, RCODE_REFUSED, &[]);
        }
        if name.labels().last().is_some_and(|tld| tld.eq_ignore_ascii_case(b"invalid")) {
            return packet::reply_for(q, RCODE_NXDOMAIN, &[]);
        }
        let key = Key::of(q);
        if let Some(rule) = self.rule_for(name) {
            return self.resolve_rule(rule, q, &key, transport, abort);
        }
        if let Some(answer) = self.block_answer(q) {
            return answer;
        }
        if let Some(hit) = self.cached(&key) {
            return hit;
        }
        let is_public_host = self.public.name().is_some_and(|public| public == *name);
        match self.forward(q, transport, abort, is_public_host) {
            Forwarded::Answer(bytes, _) if !is_public_host && self.alias_of_blocked(&bytes) => {
                log::debug!("dns: {} is an alias of a blocked name", name.to_text());
                self.blocked_reply(q)
            }
            Forwarded::Answer(bytes, route) => self.accept(key, bytes, route, q),
            Forwarded::Soft(bytes) => {
                self.store(key, &bytes, false, None);
                bytes
            }
            Forwarded::Dead => {
                if is_public_host {
                    if let Some(answer) = self.synthesize_public_host(q) {
                        return answer;
                    }
                }
                let failure = packet::reply_for(q, RCODE_SERVFAIL, &[]);
                if !abort.load(std::sync::atomic::Ordering::Relaxed) {
                    self.store(key, &failure, false, None);
                }
                failure
            }
        }
    }

    // ---- the block list -------------------------------------------------------------------

    /// Allow-only mode on and `name` outside the allowed set: itself or a parent must be in it.
    fn is_not_allowed(&self, name: &Name) -> bool {
        let Some(allowed) = &self.allowed else { return false };
        let wire = name.wire();
        let mut pos = 0;
        while let Some(&len) = wire.get(pos).filter(|len| **len != 0) {
            if allowed.contains(&wire[pos..]) {
                return false;
            }
            pos += 1 + len as usize;
        }
        true
    }

    /// The sinkhole's answer for a blocked name, or one outside the allow-only set (None: neither,
    /// or a query type the sinkhole forwards: then the routes are asked as for any name).
    fn block_answer(&self, q: &Query) -> Option<Vec<u8>> {
        let name = &q.question.name;
        let denied = (!self.blocked.is_empty() && listed(&self.blocked, name)) || self.is_not_allowed(name);
        if !matches!(q.question.qtype, TYPE_A | TYPE_AAAA | TYPE_HTTPS | TYPE_SVCB) || !denied {
            return None;
        }
        // the SMP server's own name is never blocked here: the agent itself needs it
        if self.public.name().is_some_and(|public| public == q.question.name) {
            return None;
        }
        Some(self.blocked_reply(q))
    }

    /// Does a CNAME or DNAME record of this answer lead to a name on the place's own list?
    fn alias_of_blocked(&self, reply: &[u8]) -> bool {
        if self.alias_blocked.is_empty() {
            return false;
        }
        let Ok(parsed) = packet::parse_message(reply) else { return false };
        parsed.rrs.iter().filter(|rr| rr.section == packet::Section::Answer && matches!(rr.rtype, TYPE_CNAME | TYPE_DNAME)).any(|rr| {
            packet::read_name(reply, rr.rd_off).is_ok_and(|(target, _)| listed(&self.alias_blocked, &target))
        })
    }

    /// What a blocked name gets: A = the block page (0.0.0.0 away from the LAN), AAAA = ::1
    /// (:: away from the LAN), any other type an empty NOERROR.
    fn blocked_reply(&self, q: &Query) -> Vec<u8> {
        // the block page only on the LAN; elsewhere it isn't reachable and 0.0.0.0 fails at once
        let lan = self.serving_lan();
        let answers = match q.question.qtype {
            TYPE_A => vec![(TYPE_A, self.block_ttl, self.block_ip.filter(|_| lan).unwrap_or(std::net::Ipv4Addr::UNSPECIFIED).octets().to_vec())],
            TYPE_AAAA => vec![(TYPE_AAAA, self.block_ttl, if lan { std::net::Ipv6Addr::LOCALHOST } else { std::net::Ipv6Addr::UNSPECIFIED }.octets().to_vec())],
            _ => Vec::new(),
        };
        packet::reply_for(q, RCODE_NOERROR, &answers)
    }

    // ---- the cache ------------------------------------------------------------------------

    fn cached(&self, key: &Key) -> Option<Vec<u8>> {
        let hit = self.cache.lock().unwrap().get(key, self.now(), self.serving_lan())?;
        let mut bytes = hit.bytes;
        let parsed = packet::parse_message(&bytes).ok()?;
        let remaining = hit.remaining;
        packet::rewrite_ttls(&mut bytes, &parsed, |ttl| ttl.min(remaining));
        Some(bytes)
    }

    fn store(&self, key: Key, bytes: &[u8], rule: bool, lan: Option<bool>) {
        let Ok(parsed) = packet::parse_message(bytes) else { return };
        let life = cache::lifetime(&parsed, bytes, rule);
        self.cache.lock().unwrap().put(key, bytes.to_vec(), life, self.now(), lan);
    }

    /// An answer that came over `route`: the blocked addresses are made unusable unless
    /// that was the LAN, and it is cached in that form.
    fn accept(&self, key: Key, mut bytes: Vec<u8>, route: Route, q: &Query) -> Vec<u8> {
        if route != Route::Lan {
            if let (Some(block_ip), Ok(parsed)) = (self.block_ip, packet::parse_message(&bytes)) {
                packet::rewrite_blocked(&mut bytes, &parsed, block_ip, q.question.qtype, self.block_ttl);
            }
        }
        self.store(key, &bytes, false, Some(route == Route::Lan));
        bytes
    }

    // ---- rule zones -----------------------------------------------------------------------

    fn rule_for(&self, name: &Name) -> Option<&RuleEntry> {
        self.rules.iter().filter(|r| name.is_subdomain_of(&r.zone)).max_by_key(|r| r.zone.labels().len())
    }

    fn resolve_rule(&self, rule: &RuleEntry, q: &Query, key: &Key, transport: Transport, abort: &AtomicBool) -> Vec<u8> {
        if let Some(hit) = self.cached(key) {
            return hit;
        }
        let mut soft = None;
        for (addr, upstream) in &rule.servers {
            let now = self.now();
            if self.state.lock().unwrap().rule_down.get(addr).is_some_and(|until| *until > now) {
                continue;
            }
            match self.try_route(upstream.as_ref(), q, transport, self.timing.route_timeout, abort) {
                Ok(reply) if is_soft_failure(&reply) => {
                    soft.get_or_insert(reply);
                }
                Ok(reply) => {
                    self.state.lock().unwrap().rule_down.remove(addr);
                    self.store(key.clone(), &reply, true, None);
                    return reply;
                }
                Err(UpstreamError::Aborted) => break,
                Err(e) => {
                    log::debug!("dns: rule server {addr} for {}: {e}", q.question.name.to_text());
                    self.state.lock().unwrap().rule_down.insert(*addr, now + self.timing.rule_down);
                }
            }
        }
        // not cached: the zone's server may be reachable a moment from now (the tunnel comes up)
        soft.unwrap_or_else(|| packet::reply_for(q, RCODE_SERVFAIL, &[]))
    }

    // ---- the routes -----------------------------------------------------------------------

    fn timeout_for(&self, route: Route) -> Duration {
        if route == Route::Doh {
            self.timing.doh_timeout
        } else {
            self.timing.route_timeout
        }
    }

    /// The routes to try now: the sticky one first, then the rest in order; those that
    /// failed lately left out.
    fn plan(&self, now: Instant, skip_doh: bool) -> Vec<(Route, Arc<dyn Upstream>)> {
        let state = self.state.lock().unwrap();
        let usable = |route: Route| !(skip_doh && route == Route::Doh) && state.down.get(&route).is_none_or(|until| *until <= now);
        let mut plan: Vec<(Route, Arc<dyn Upstream>)> = Vec::new();
        if let Some(sticky) = state.sticky {
            plan.extend(self.routes.iter().filter(|(r, _)| *r == sticky && usable(*r)).cloned());
        }
        plan.extend(self.routes.iter().filter(|(r, _)| Some(*r) != state.sticky && usable(*r)).cloned());
        plan
    }

    fn forward(&self, q: &Query, transport: Transport, abort: &AtomicBool, skip_doh: bool) -> Forwarded {
        let now = self.now();
        let mut soft = None;
        for (route, upstream) in self.plan(now, skip_doh) {
            match self.try_route(upstream.as_ref(), q, transport, self.timeout_for(route), abort) {
                Ok(reply) if is_soft_failure(&reply) => {
                    self.replied(route);
                    soft.get_or_insert(reply);
                }
                Ok(reply) => {
                    self.replied(route);
                    self.succeeded(route, now);
                    return Forwarded::Answer(reply, route);
                }
                Err(UpstreamError::Aborted) => return Forwarded::Dead,
                Err(UpstreamError::Timeout) if self.still_there(route, upstream.as_ref(), now, abort) => {
                    // only this name: its own servers are slow; the route stays in use for the others
                    log::debug!("dns: no answer for {} over the {} route in time", q.question.name.to_text(), route.label());
                }
                Err(e) => {
                    log::debug!("dns: {} route failed for {}: {e}", route.label(), q.question.name.to_text());
                    self.failed(route, now);
                }
            }
        }
        soft.map_or(Forwarded::Dead, Forwarded::Soft)
    }

    /// One try on one upstream: a fresh random ID, EDNS on (and off again for a server
    /// that answers FORMERR), and the answer checked against the question.
    fn try_route(&self, upstream: &dyn Upstream, q: &Query, transport: Transport, timeout: Duration, abort: &AtomicBool) -> Result<Vec<u8>, UpstreamError> {
        let id = (OsRng.next_u32() & 0xFFFF) as u16;
        let mut with_opt = true;
        loop {
            let wire = packet::upstream_query(q, id, with_opt);
            let reply = upstream.query(&wire, transport == Transport::Tcp, timeout, abort)?;
            let parsed = check_answer(&reply, id, q).map_err(|why| UpstreamError::Failed(why.into()))?;
            if parsed.header.rcode() == RCODE_FORMERR && with_opt {
                with_opt = false;
                continue;
            }
            return Ok(reply);
        }
    }

    /// `route` timed out for one name (asked at `asked`): does it still answer others? It
    /// does when it replied to anything in the `route_down` before that or since, or when it
    /// replies to the probe query now. (One name whose servers never answer must not take the
    /// route away from every other name.)
    fn still_there(&self, route: Route, upstream: &dyn Upstream, asked: Instant, abort: &AtomicBool) -> bool {
        let recent = self.state.lock().unwrap().replied.get(&route).is_some_and(|at| *at + self.timing.route_down >= asked);
        if recent {
            return true;
        }
        let Some(query) = probe_query() else { return false };
        match self.try_route(upstream, &query, Transport::Udp, self.timeout_for(route), abort) {
            Ok(_) => {
                self.replied(route);
                true
            }
            Err(_) => false,
        }
    }

    /// `route` replied (an answer, SERVFAIL or REFUSED: it is there).
    fn replied(&self, route: Route) {
        let now = self.now();
        let mut state = self.state.lock().unwrap();
        state.replied.insert(route, now);
        state.suspect = false;
        state.unreachable_since = None;
    }

    fn failed(&self, route: Route, now: Instant) {
        let mut state = self.state.lock().unwrap();
        state.down.insert(route, now + self.timing.route_down);
        // the route in use (or, before there is one, any): have every route probed at once
        if state.sticky.is_none_or(|sticky| sticky == route) && !state.suspect {
            state.suspect = true;
            state.next_probe = state.next_probe.min(now);
        }
    }

    /// How long no route has replied to anything, not even to a probe of every route (None:
    /// one replied since, or that wasn't tried yet). The control thread's `fail_open` fallback.
    pub fn unreachable_for(&self) -> Option<Duration> {
        let since = self.state.lock().unwrap().unreachable_since?;
        Some(self.now().saturating_duration_since(since))
    }

    /// `route` answered: it is the sticky one now. (A change of kind, LAN or not, empties
    /// the cache; a route that isn't the best one is looked at again soon.)
    fn succeeded(&self, route: Route, now: Instant) {
        let (old, kind_changed) = {
            let mut state = self.state.lock().unwrap();
            state.down.remove(&route);
            let old = state.sticky;
            if old == Some(route) {
                return;
            }
            state.sticky = Some(route);
            let best = self.routes.first().map(|(r, _)| *r);
            let wait = if best == Some(route) { self.timing.reprobe_every } else { self.timing.failover_reprobe };
            state.next_probe = now + wait;
            (old, old.is_some() && (old == Some(Route::Lan)) != (route == Route::Lan))
        };
        if kind_changed {
            self.cache.lock().unwrap().clear();
        }
        match old {
            Some(old) => log::info!("dns: route {} -> {}", old.label(), route.label()),
            None => log::info!("dns: using the {} route", route.label()),
        }
    }

    /// The network changed (a new address, another route to the server): what was learned
    /// about the routes and the answers cached over them may not hold any more.
    pub fn network_changed(&self) {
        self.cache.lock().unwrap().clear();
        let now = self.now();
        let mut state = self.state.lock().unwrap();
        state.sticky = None;
        state.down.clear();
        state.rule_down.clear();
        state.suspect = false;
        state.unreachable_since = None;
        state.next_probe = now;
    }

    /// Is it time to look at the routes? When the sticky route is not the best one, and when
    /// the route in use failed and nothing replied since. (Not while the best one works.)
    pub fn probe_due(&self) -> bool {
        let state = self.state.lock().unwrap();
        let best = self.routes.first().map(|(r, _)| *r);
        best.is_some() && (state.sticky != best || state.suspect) && self.now() >= state.next_probe
    }

    /// Try the routes better than the sticky one (all of them when there is none yet, or when
    /// the route in use failed and nothing replied since); the first that answers becomes
    /// sticky. When every route was tried and none replied at all, they count as unreachable
    /// (`unreachable_for`). Blocks for up to the routes' timeouts: run it on a thread of its own.
    pub fn probe(&self, abort: &AtomicBool) {
        let now = self.now();
        let (sticky, suspect) = {
            let state = self.state.lock().unwrap();
            (state.sticky, state.suspect)
        };
        let candidates: Vec<(Route, Arc<dyn Upstream>)> = if suspect {
            self.routes.clone()
        } else {
            self.routes.iter().take_while(|(r, _)| Some(*r) != sticky).cloned().collect()
        };
        let every_route = candidates.len() == self.routes.len();
        let mut found = false;
        let mut any_reply = false;
        if let Some(query) = probe_query() {
            for (route, upstream) in candidates {
                match self.try_route(upstream.as_ref(), &query, Transport::Udp, self.timeout_for(route), abort) {
                    Ok(reply) => {
                        any_reply = true;
                        self.replied(route);
                        if !is_soft_failure(&reply) {
                            self.succeeded(route, now);
                            found = true;
                            break;
                        }
                    }
                    Err(UpstreamError::Aborted) => return,
                    Err(e) => {
                        log::debug!("dns: probe of the {} route: {e}", route.label());
                        self.failed(route, now);
                    }
                }
            }
        }
        if !found {
            let mut state = self.state.lock().unwrap();
            if every_route && !any_reply {
                state.unreachable_since.get_or_insert(now);
            }
            let wait = if state.suspect { self.timing.failover_reprobe } else { self.timing.reprobe_every };
            state.next_probe = now + wait;
        }
    }

    // ---- the SMP server's own name ----------------------------------------------------------

    fn synthesize_public_host(&self, q: &Query) -> Option<Vec<u8>> {
        let addrs = self.public.addrs();
        if addrs.is_empty() {
            return None;
        }
        let answers: Vec<(u16, u32, Vec<u8>)> = addrs
            .iter()
            .filter_map(|ip| match (ip, q.question.qtype) {
                (IpAddr::V4(v4), TYPE_A) => Some((TYPE_A, PUBLIC_HOST_TTL, v4.octets().to_vec())),
                (IpAddr::V6(v6), TYPE_AAAA) => Some((TYPE_AAAA, PUBLIC_HOST_TTL, v6.octets().to_vec())),
                _ => None,
            })
            .collect();
        // other types (and a family it has no address of): an empty answer, not a failure
        Some(packet::reply_for(q, RCODE_NOERROR, &answers))
    }
}

/// Is `name` on `list` (wire form -> exact): an entry equal to it, or (not an `exact` one) to a parent.
fn listed(list: &HashMap<Vec<u8>, bool>, name: &Name) -> bool {
    let wire = name.wire();
    let mut pos = 0;
    while let Some(&len) = wire.get(pos).filter(|len| **len != 0) {
        if list.get(&wire[pos..]).is_some_and(|exact| !exact || pos == 0) {
            return true;
        }
        pos += 1 + len as usize;
    }
    false
}

/// The probe query: a name nobody can resolve, so any route that works answers it at once.
fn probe_query() -> Option<Query> {
    packet::simple_query(0, PROBE_NAME, TYPE_A).and_then(|wire| packet::parse_query(&wire).ok())
}

/// SERVFAIL and REFUSED: the server is there but won't answer this; another route may.
fn is_soft_failure(reply: &[u8]) -> bool {
    packet::parse_header(reply).is_ok_and(|h| matches!(h.rcode(), RCODE_SERVFAIL | RCODE_REFUSED))
}

/// Is `reply` the answer to our query (`id`, question `q`)?
fn check_answer(reply: &[u8], id: u16, q: &Query) -> Result<packet::Parsed, &'static str> {
    let parsed = packet::parse_message(reply).map_err(|e| e.0)?;
    if parsed.header.id != id || parsed.header.flags & packet::FLAG_QR == 0 {
        return Err("an answer to another question (ID)");
    }
    match parsed.questions.as_slice() {
        [question] if *question == q.question => Ok(parsed),
        // a server that doesn't understand us may leave the question out
        [] if parsed.header.rcode() == RCODE_FORMERR => Ok(parsed),
        _ => Err("an answer to another question (name)"),
    }
}

/// The answer as the client gets it: its ID, RD as it asked, RA set; every TTL at most
/// `cache::MAX_TTL_S` (the first answer too, or Windows' own cache would keep it longer than
/// ours); no OPT record unless it sent one; and for UDP no more than the client's buffer holds (else: truncated, so
/// it asks again over TCP).
fn finish(mut reply: Vec<u8>, q: &Query, transport: Transport) -> Vec<u8> {
    let Ok(parsed) = packet::parse_message(&reply) else { return packet::reply_for(q, RCODE_SERVFAIL, &[]) };
    packet::rewrite_ttls(&mut reply, &parsed, |ttl| ttl.min(cache::MAX_TTL_S));
    packet::set_id(&mut reply, q.id);
    packet::set_flags(&mut reply, (parsed.header.flags & !FLAG_RD) | (q.flags & FLAG_RD) | FLAG_RA);
    if q.edns.is_none() {
        packet::strip_trailing_opt(&mut reply, &parsed);
    }
    if transport == Transport::Udp {
        let limit = q.edns.map_or(512, |e| usize::from(e.udp_size).clamp(512, 4096));
        if reply.len() > limit {
            return packet::truncated_reply(q);
        }
    }
    reply
}
