// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The "agentdns" section of the server's config, parsed strictly (anything doubtful
//! leaves the resolver off: it sits in front of every lookup of the PC, so it must never
//! half-work), and dns.json, the copy of the last good section the agent starts from at
//! boot, before its first heartbeat.
//!
//! ```json
//! {"enabled": true, "failure_mode": "fail_open",
//!  "lan":    {"host": "192.168.1.10", "port": 53},      optional
//!  "tunnel": {"host": "10.77.0.1",    "port": 53},      optional: only when the tunnel is on
//!  "doh":    {"path": "/api/v1/agentdns/agent/query"},  optional
//!  "block_ip": "192.168.1.10", "block_ttl": 10,         block_ip may be "" (none)
//!  "listen": {"port": 53},                              optional (tests use another port)
//!  "rules": [{"zone": "ad.example.org", "servers": ["10.77.0.2"]}],  optional
//!  "browser_blocklist": ["friv.com", ".exact.example.org"],            optional
//!  "browser_blocklist_truncated": false,                              optional
//!  "lists_version": "a1b2c3",                                         optional: changes on every list edit
//!  "allow_only": {"names": ["example.com", "school.example.org"],     optional: the "allow only" mode
//!                 "bookmarks": ["example.com"]},                      optional: sites for the bookmarks bar
//!  "unfiltered": true, "session_user": "anna"}                        optional: a teacher's config
//! ```
//!
//! `unfiltered` and `session_user` come with a logged-on teacher's section (routes: `doh`
//! only, the server's proxy lets staff through): `unfiltered` is only reported back to the
//! server, `session_user` is the session guard's (worker.rs) to hold the section back while
//! somebody else is logged in.
//!
//! `browser_blocklist` is the school's blocked domains for the browsers' own policies
//! (policies.rs): "example.com" blocks the domain and its subdomains, ".example.com" that exact
//! name only (Chrome's own notation). It is checked as a whole: one doubtful entry (not a domain
//! name, a duplicate, more than `MAX_BROWSER_ENTRIES`) rejects the list, never half of it, and
//! the browsers then get none. The rest of the section still works: the resolver in front of every
//! lookup must not go down because of a list for a convenience page.
//!
//! `allow_only` (the agent reports the feature `dns_allow_only`): while the key is there, only the
//! listed domains (each with its subdomains) and SMP's own name and the rule zones resolve, and the
//! browsers get a block-everything policy plus the same names as exceptions (policies.rs). Unlike
//! every list above it **fails closed**: a value that isn't `{"names": [<domain>, ...]}`, a doubtful
//! name or more than `MAX_ALLOW_ENTRIES` names doesn't make the section invalid (the resolver stays
//! up) but leaves nothing but SMP's name and the rule zones resolvable. An unfiltered (teacher)
//! section ignores it.
//!
//! `allow_only.bookmarks` are the sites the students can't search for: while the mode has names, they go on the
//! browsers' bookmarks bar (policies.rs). A doubtful entry (not a domain name, a duplicate) is dropped, not the
//! mode; more than `MAX_BOOKMARKS` are cut. No key, `Off` and `FailClosed` mean no bookmarks.
//!
//! Unknown keys are ignored (the server may add fields). `failure_mode` is required, and
//! at least one of `lan`, `tunnel`, `doh` must be there, otherwise the resolver would
//! have nobody to ask: invalid, so it stays off rather than answer SERVFAIL to everything.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::packet::Name;
use crate::core::identity::hex;
use crate::core::session_guard;

pub const DEFAULT_PORT: u16 = 53;
// Short on purpose: an unblocked site must be reachable again within seconds (see cache::MAX_TTL_S).
pub const DEFAULT_BLOCK_TTL: u32 = 10;
const MAX_RULES: usize = 32;
const MAX_RULE_SERVERS: usize = 4;
const MAX_PATH_LEN: usize = 200;
/// What Chrome, Edge and Firefox take per policy ("limited to 1000 entries").
pub const MAX_BROWSER_ENTRIES: usize = 1000;
/// The most names `allow_only` may carry (the browsers take only `MAX_BROWSER_ENTRIES` of them).
pub const MAX_ALLOW_ENTRIES: usize = 5000;
/// The most bookmarks `allow_only` may carry (the server sends at most as many).
pub const MAX_BOOKMARKS: usize = 100;
/// The browsers' "everything": the host of the block-all entry.
pub const ALL_URLS: &str = "*";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureMode {
    /// Windows keeps the PC's previous DNS servers as a fallback.
    FailOpen,
    /// No fallback: a dead resolver means no name resolution (exams).
    FailClosed,
}

impl FailureMode {
    pub fn label(self) -> &'static str {
        match self {
            FailureMode::FailOpen => "fail_open",
            FailureMode::FailClosed => "fail_closed",
        }
    }
}

/// Names under `zone` go to `servers` (port 53) instead of the sinkhole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub zone: Name,
    pub servers: Vec<SocketAddr>,
}

/// One entry of the browsers' lists: a domain to block (itself and its subdomains, or `exact`
/// that name only) or, with `allow`, an exception to the block-all entry (host `ALL_URLS`), or,
/// with `bookmark`, a site for the bookmarks bar (in no block or allow list).
/// `host` is lower-case ASCII (punycode for international names).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserBlock {
    pub host: String,
    pub exact: bool,
    pub allow: bool,
    pub bookmark: bool,
}

impl BrowserBlock {
    /// A domain of the school's block list (what the resolver blocks), not an allow-only entry.
    pub fn is_school_block(&self) -> bool {
        !self.allow && !self.bookmark && self.host != ALL_URLS
    }
}

/// The "allow only" mode of the section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowOnly {
    /// No key (or an unfiltered session): the mode is off.
    Off,
    /// The domains that resolve (lower-case, no duplicates).
    Names(Vec<String>),
    /// The key is there but unusable (why): only SMP's name and the rule zones resolve.
    FailClosed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    pub failure_mode: FailureMode,
    pub lan: Option<SocketAddr>,
    pub tunnel: Option<SocketAddr>,
    pub doh_path: Option<String>,
    /// The block page's address: what the LAN sinkhole answers for a blocked A name.
    pub block_ip: Option<Ipv4Addr>,
    pub block_ttl: u32,
    pub listen_port: u16,
    pub rules: Vec<Rule>,
    /// For the browsers' policies, in the server's order. Empty: none (or `browser_list_problem`).
    /// In allow-only mode the block-all entry comes first and the allowed names last (`allow`).
    pub browser_blocklist: Vec<BrowserBlock>,
    /// The server says the list is shorter than the school's block list (it didn't fit).
    pub browser_blocklist_truncated: bool,
    /// Why the server's list was rejected (and so is empty).
    pub browser_list_problem: Option<String>,
    /// The server lets this PC's lookups through unfiltered (a teacher is logged on).
    pub unfiltered: bool,
    /// Only the listed names resolve (never for an unfiltered session).
    pub allow_only: AllowOnly,
    /// Stop a signed-in user's program that holds the resolver's port (else it is only reported).
    pub stop_port_holders: bool,
    /// Changes whenever the school's block/allow lists are edited ("" = the server doesn't
    /// send it). It only has to make the config differ, so the resolver is rebuilt and the
    /// Windows DNS cache flushed.
    pub lists_version: String,
    /// The user the section was made for (the session guard).
    pub session_user: Option<String>,
    /// A fingerprint of the section, reported to the server as `config_version` (the
    /// capability isn't told the heartbeat's version).
    pub version: String,
}

// one value of this type lives at a time (the worker's desired config): boxing `On` would only add `*`s
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// No section, or not enabled: stop everything and stay idle.
    Off,
    /// A section we can't use (why): treated as off, and logged.
    Invalid(String),
    On(DnsConfig),
}

impl Parsed {
    /// The user the section was made for, when it names one.
    pub fn session_user(&self) -> Option<&str> {
        match self {
            Parsed::On(cfg) => cfg.session_user.as_deref(),
            _ => None,
        }
    }
}

pub fn parse(section: Option<&Value>) -> Parsed {
    let Some(section) = section.filter(|s| !s.is_null()) else { return Parsed::Off };
    if section.get("enabled").and_then(Value::as_bool) != Some(true) {
        return Parsed::Off;
    }
    match parse_enabled(section) {
        Ok(config) => Parsed::On(config),
        Err(why) => Parsed::Invalid(why),
    }
}

fn parse_enabled(section: &Value) -> Result<DnsConfig, String> {
    let failure_mode = match section.get("failure_mode").and_then(Value::as_str) {
        Some("fail_open") => FailureMode::FailOpen,
        Some("fail_closed") => FailureMode::FailClosed,
        other => return Err(format!("failure_mode must be fail_open or fail_closed, not {other:?}")),
    };
    let lan = optional(section, "lan").map(|v| server_addr(v, "lan")).transpose()?;
    let tunnel = optional(section, "tunnel").map(|v| server_addr(v, "tunnel")).transpose()?;
    let doh_path = optional(section, "doh").map(doh_path).transpose()?;
    if lan.is_none() && tunnel.is_none() && doh_path.is_none() {
        return Err("none of lan, tunnel and doh is given: nowhere to forward to".into());
    }

    let block_ip = match section.get("block_ip") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => {
            let ip: Ipv4Addr = s.trim().parse().map_err(|_| format!("block_ip {s:?} is not an IPv4 address"))?;
            if ip.is_unspecified() {
                return Err("block_ip is 0.0.0.0".into());
            }
            Some(ip)
        }
        Some(other) => return Err(format!("block_ip must be text, not {other}")),
    };
    let block_ttl = match section.get("block_ttl") {
        None | Some(Value::Null) => DEFAULT_BLOCK_TTL,
        Some(v) => v.as_u64().filter(|t| *t <= 86_400).ok_or_else(|| format!("block_ttl {v} is not a number of seconds"))? as u32,
    };
    let listen_port = match optional(section, "listen") {
        None => DEFAULT_PORT,
        Some(listen) => match listen.get("port") {
            None | Some(Value::Null) => DEFAULT_PORT,
            Some(p) => p.as_u64().filter(|p| (1..=65535).contains(p)).ok_or_else(|| format!("listen.port {p} is not a port"))? as u16,
        },
    };
    let rules = match section.get("rules") {
        None | Some(Value::Null) => Vec::new(),
        Some(list) => parse_rules(list)?,
    };
    let (mut browser_blocklist, browser_list_problem) = match section.get("browser_blocklist") {
        None | Some(Value::Null) => (Vec::new(), None),
        Some(list) => match parse_browser_list(list) {
            Ok(list) => (list, None),
            Err(why) => (Vec::new(), Some(why)),
        },
    };
    let browser_blocklist_truncated = section.get("browser_blocklist_truncated").and_then(Value::as_bool) == Some(true);
    let unfiltered = section.get("unfiltered").and_then(Value::as_bool) == Some(true);
    let allow_only = if unfiltered { AllowOnly::Off } else { parse_allow_only(section.get("allow_only")) };
    add_allow_only_entries(&mut browser_blocklist, &allow_only);
    if matches!(allow_only, AllowOnly::Names(_)) {
        browser_blocklist.extend(parse_bookmarks(section.get("allow_only")));
    }
    let stop_port_holders = section.get("stop_port_holders").and_then(Value::as_bool) == Some(true);
    // anything but text counts as "not sent": a new key must never make the section invalid
    let lists_version = section.get("lists_version").and_then(Value::as_str).unwrap_or("").to_string();
    let session_user = session_guard::session_user_of(Some(section));
    let mut config = DnsConfig {
        failure_mode, lan, tunnel, doh_path, block_ip, block_ttl, listen_port, rules,
        browser_blocklist, browser_blocklist_truncated, browser_list_problem,
        unfiltered, allow_only, stop_port_holders, lists_version, session_user, version: String::new(),
    };
    // of what was understood, so that keys we ignore don't make a new version
    config.version = hex(&Sha256::digest(format!("{config:?}").as_bytes())[..8]);
    Ok(config)
}

fn parse_browser_list(list: &Value) -> Result<Vec<BrowserBlock>, String> {
    let list = list.as_array().ok_or("browser_blocklist is not a list")?;
    if list.len() > MAX_BROWSER_ENTRIES {
        return Err(format!("browser_blocklist has more than {MAX_BROWSER_ENTRIES} entries"));
    }
    let mut seen = std::collections::HashSet::new();
    let mut blocks = Vec::with_capacity(list.len());
    for entry in list {
        let text = entry.as_str().ok_or_else(|| format!("browser_blocklist: {entry} is not text"))?;
        let block = browser_block(text).ok_or_else(|| format!("browser_blocklist: {text:?} is not a domain name"))?;
        if !seen.insert(block.host.clone()) {
            return Err(format!("browser_blocklist: {text:?} is there twice"));
        }
        blocks.push(block);
    }
    Ok(blocks)
}

/// `{"names": [...]}`; absent or null is `Off`, anything doubtful `FailClosed`.
fn parse_allow_only(value: Option<&Value>) -> AllowOnly {
    let Some(value) = value.filter(|v| !v.is_null()) else { return AllowOnly::Off };
    let names = match value.get("names").and_then(Value::as_array) {
        Some(names) if names.len() <= MAX_ALLOW_ENTRIES => names,
        Some(_) => return AllowOnly::FailClosed(format!("allow_only has more than {MAX_ALLOW_ENTRIES} names")),
        None => return AllowOnly::FailClosed("allow_only is not {\"names\": [..]}".into()),
    };
    let mut seen = std::collections::HashSet::new();
    let mut hosts = Vec::with_capacity(names.len());
    for entry in names {
        // a name is a suffix (itself and its subdomains): the ".exact" form has no meaning here
        let host = entry.as_str().and_then(browser_block).filter(|b| !b.exact).map(|b| b.host);
        match host {
            Some(host) if seen.insert(host.clone()) => hosts.push(host),
            Some(_) => {} // twice: harmless
            None => return AllowOnly::FailClosed(format!("allow_only: {entry} is not a domain name")),
        }
    }
    AllowOnly::Names(hosts)
}

/// `allow_only.bookmarks` as entries for the browsers' policies (they travel with the lists, so a change
/// reaches the backend like one of them): valid domains, no duplicates, the first `MAX_BOOKMARKS`.
fn parse_bookmarks(allow_only: Option<&Value>) -> Vec<BrowserBlock> {
    let Some(list) = allow_only.and_then(|v| v.get("bookmarks")).and_then(Value::as_array) else { return Vec::new() };
    let mut seen = std::collections::HashSet::new();
    list.iter()
        .filter_map(|entry| entry.as_str().and_then(browser_block).filter(|b| !b.exact)) // a suffix: ".exact" has no meaning here
        .filter(|b| seen.insert(b.host.clone()))
        .take(MAX_BOOKMARKS)
        .map(|b| BrowserBlock { bookmark: true, ..b })
        .collect()
}

/// The browsers' side of allow-only: block everything, allow the names. More names than the
/// browsers' lists take get no policy (a cut list would block sites the DNS lets through): the DNS
/// alone enforces then.
fn add_allow_only_entries(list: &mut Vec<BrowserBlock>, allow_only: &AllowOnly) {
    let names = match allow_only {
        AllowOnly::Off => return,
        AllowOnly::FailClosed(_) => &[][..],
        AllowOnly::Names(names) if names.len() <= MAX_BROWSER_ENTRIES => names,
        AllowOnly::Names(_) => return,
    };
    list.insert(0, BrowserBlock { host: ALL_URLS.into(), exact: false, allow: false, bookmark: false });
    list.extend(names.iter().map(|host| BrowserBlock { host: host.clone(), exact: false, allow: true, bookmark: false }));
}

/// "example.com" or ".example.com": a name of at least two labels (a single label such as
/// "com" or "localhost" would block a whole top-level domain), lower-case letters, digits,
/// hyphens (not at either end of a label) and underscores, labels of 1-63 characters, the
/// whole name at most 253, and a last label that isn't all digits (so no IP addresses).
/// Nothing that means something in a policy pattern (`*`, `/`, `:`, `?`, spaces...) gets in.
fn browser_block(text: &str) -> Option<BrowserBlock> {
    let (host, exact) = match text.strip_prefix('.') {
        Some(rest) => (rest, true),
        None => (text, false),
    };
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    };
    if labels.len() < 2 || !labels.iter().all(label_ok) || labels[labels.len() - 1].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(BrowserBlock { host: host.to_string(), exact, allow: false, bookmark: false })
}

/// A subsection that may be missing (or null); anything else is the caller's to check.
fn optional<'a>(section: &'a Value, key: &str) -> Option<&'a Value> {
    section.get(key).filter(|v| !v.is_null())
}

/// {"host": "<IPv4>", "port": 53}: an address of the school's sinkhole. Never this PC
/// itself (loopback: it would ask itself) and never an address that can't be a server.
fn server_addr(value: &Value, what: &str) -> Result<SocketAddr, String> {
    let host = value.get("host").and_then(Value::as_str).ok_or_else(|| format!("{what}: no host"))?;
    let ip: Ipv4Addr = host.trim().parse().map_err(|_| format!("{what}: {host:?} is not an IPv4 address"))?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
        return Err(format!("{what}: {ip} can't be a DNS server"));
    }
    let port = match value.get("port") {
        None | Some(Value::Null) => DEFAULT_PORT,
        Some(p) => p.as_u64().filter(|p| (1..=65535).contains(p)).ok_or_else(|| format!("{what}: port {p} is not a port"))? as u16,
    };
    Ok(SocketAddr::new(IpAddr::V4(ip), port))
}

fn doh_path(value: &Value) -> Result<String, String> {
    let path = value.get("path").and_then(Value::as_str).ok_or("doh: no path")?;
    let ok = path.starts_with('/')
        && path.len() <= MAX_PATH_LEN
        && path.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '?' | '#' | '\\'));
    if !ok {
        return Err(format!("doh: {path:?} is not a usable path"));
    }
    Ok(path.to_string())
}

fn parse_rules(list: &Value) -> Result<Vec<Rule>, String> {
    let list = list.as_array().ok_or("rules is not a list")?;
    if list.len() > MAX_RULES {
        return Err(format!("more than {MAX_RULES} rules"));
    }
    let mut rules = Vec::new();
    for entry in list {
        let zone_text = entry.get("zone").and_then(Value::as_str).ok_or("a rule without a zone")?;
        let zone = Name::from_text(zone_text.trim()).filter(|z| !z.is_root()).ok_or_else(|| format!("rule zone {zone_text:?} is not a domain name"))?;
        let servers = entry.get("servers").and_then(Value::as_array).ok_or_else(|| format!("rule {zone_text}: no servers"))?;
        if servers.is_empty() || servers.len() > MAX_RULE_SERVERS {
            return Err(format!("rule {zone_text}: between 1 and {MAX_RULE_SERVERS} servers"));
        }
        let mut addrs = Vec::new();
        for server in servers {
            let text = server.as_str().ok_or_else(|| format!("rule {zone_text}: a server that isn't text"))?;
            let ip: IpAddr = text.trim().parse().map_err(|_| format!("rule {zone_text}: {text:?} is not an IP address"))?;
            if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
                return Err(format!("rule {zone_text}: {ip} can't be a DNS server"));
            }
            addrs.push(SocketAddr::new(ip, DEFAULT_PORT));
        }
        rules.push(Rule { zone, servers: addrs });
    }
    Ok(rules)
}

// ---- dns.json: the last good section, for the next boot ----------------------------------

pub const STORE_FILE: &str = "dns.json";

/// The saved section parsed again (Off when there is none or it can't be read: nothing
/// to start from).
pub fn load_saved(state_dir: &Path) -> (Option<Value>, Parsed) {
    let Ok(bytes) = std::fs::read(state_dir.join(STORE_FILE)) else { return (None, Parsed::Off) };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(section) => {
            let parsed = parse(Some(&section));
            (Some(section), parsed)
        }
        Err(e) => {
            log::warn!("dns: {STORE_FILE} is unreadable ({e}); ignoring it");
            (None, Parsed::Off)
        }
    }
}

/// Write atomically (a temp file renamed over it), readable by SYSTEM/administrators only.
pub fn save(state_dir: &Path, section: &Value) -> anyhow::Result<()> {
    use anyhow::Context;
    std::fs::create_dir_all(state_dir).with_context(|| format!("creating {}", state_dir.display()))?;
    let path = state_dir.join(STORE_FILE);
    let tmp = state_dir.join("dns.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(section)?)?;
    crate::platform::restrict_file(&tmp)?;
    std::fs::rename(&tmp, &path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

pub fn remove_saved(state_dir: &Path) {
    match std::fs::remove_file(state_dir.join(STORE_FILE)) {
        Ok(()) => log::info!("dns: removed {STORE_FILE} (the server's config has no resolver)"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => log::warn!("dns: can't remove {STORE_FILE}: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn full() -> Value {
        json!({
            "enabled": true,
            "failure_mode": "fail_open",
            "lan": {"host": "192.168.1.10", "port": 5353},
            "tunnel": {"host": "10.77.0.1", "port": 53},
            "doh": {"path": "/api/v1/agentdns/agent/query"},
            "block_ip": "192.168.1.10",
            "block_ttl": 30,
            "listen": {"port": 5300},
            "rules": [{"zone": "AD.example.org.", "servers": ["10.77.0.2", "10.77.0.3"]}],
        })
    }

    fn on(section: &Value) -> DnsConfig {
        match parse(Some(section)) {
            Parsed::On(c) => c,
            other => panic!("expected a usable config, got {other:?}"),
        }
    }

    fn invalid(mutate: &dyn Fn(&mut Value)) -> bool {
        let mut s = full();
        mutate(&mut s);
        matches!(parse(Some(&s)), Parsed::Invalid(_))
    }

    #[test]
    fn a_complete_section_is_parsed() {
        let c = on(&full());
        assert_eq!(c.failure_mode, FailureMode::FailOpen);
        assert_eq!(c.lan, Some("192.168.1.10:5353".parse().unwrap()));
        assert_eq!(c.tunnel, Some("10.77.0.1:53".parse().unwrap()));
        assert_eq!(c.doh_path.as_deref(), Some("/api/v1/agentdns/agent/query"));
        assert_eq!((c.block_ip, c.block_ttl, c.listen_port), (Some("192.168.1.10".parse().unwrap()), 30, 5300));
        assert_eq!(c.rules.len(), 1);
        assert_eq!(c.rules[0].zone, Name::from_text("ad.example.org").unwrap());
        assert_eq!(c.rules[0].servers, vec!["10.77.0.2:53".parse().unwrap(), "10.77.0.3:53".parse().unwrap()]);
    }

    #[test]
    fn optional_parts_may_be_missing() {
        let c = on(&json!({"enabled": true, "failure_mode": "fail_closed", "doh": {"path": "/q"}, "block_ip": ""}));
        assert_eq!(c.failure_mode, FailureMode::FailClosed);
        assert_eq!((c.lan, c.tunnel, c.block_ip), (None, None, None));
        assert_eq!((c.block_ttl, c.listen_port, c.rules.len()), (DEFAULT_BLOCK_TTL, 53, 0));
        assert_eq!(DEFAULT_BLOCK_TTL, 10);
        assert_eq!(c.lists_version, "", "not sent: empty");
        // only a LAN or only a tunnel is enough; the port defaults to 53; null counts as absent
        let c = on(&json!({"enabled": true, "failure_mode": "fail_open", "lan": {"host": "10.0.0.2"}, "tunnel": null, "doh": null, "rules": null, "listen": null}));
        assert_eq!(c.lan, Some("10.0.0.2:53".parse().unwrap()));
        let c = on(&json!({"enabled": true, "failure_mode": "fail_open", "tunnel": {"host": "10.77.0.1"}}));
        assert_eq!(c.tunnel, Some("10.77.0.1:53".parse().unwrap()));
        // no block_ip at all: none
        assert_eq!(on(&json!({"enabled": true, "failure_mode": "fail_open", "doh": {"path": "/q"}})).block_ip, None);
    }

    #[test]
    fn lists_version_is_optional_text_and_a_change_makes_a_new_config() {
        let mut s = full();
        let before = on(&s);
        assert_eq!(before.lists_version, "");
        s["lists_version"] = json!("abc");
        let after = on(&s);
        assert_eq!(after.lists_version, "abc");
        assert_ne!(before, after);
        assert_ne!(before.version, after.version, "the reported config version moves too");
        s["lists_version"] = json!("abd");
        assert_ne!(after, on(&s));
        // a value that isn't text is treated as not sent, never as an error
        for odd in [json!(7), json!(null), json!({"x": 1})] {
            s["lists_version"] = odd;
            assert_eq!(on(&s), before);
        }
    }

    #[test]
    fn unknown_keys_are_tolerated() {
        let mut s = full();
        s["future"] = json!({"x": 1});
        s["lan"]["extra"] = json!(true);
        s["rules"][0]["note"] = json!("x");
        assert_eq!(on(&s), on(&full()));
    }

    #[test]
    fn no_section_or_not_enabled_means_off() {
        assert_eq!(parse(None), Parsed::Off);
        assert_eq!(parse(Some(&Value::Null)), Parsed::Off);
        assert_eq!(parse(Some(&json!({}))), Parsed::Off);
        let mut s = full();
        s["enabled"] = json!(false);
        assert_eq!(parse(Some(&s)), Parsed::Off);
        s["enabled"] = json!("yes");
        assert_eq!(parse(Some(&s)), Parsed::Off, "only a real true enables it");
    }

    #[test]
    fn anything_doubtful_is_invalid() {
        assert!(invalid(&|s| {
            s.as_object_mut().unwrap().remove("failure_mode");
        }));
        assert!(invalid(&|s| s["failure_mode"] = json!("fail_maybe")));
        assert!(invalid(&|s| s["failure_mode"] = json!(1)));
        assert!(invalid(&|s| {
            for k in ["lan", "tunnel", "doh"] {
                s.as_object_mut().unwrap().remove(k);
            }
        }), "nothing to forward to");
        for bad in ["dns.example", "::1", "127.0.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", ""] {
            assert!(invalid(&|s| s["lan"]["host"] = json!(bad)), "lan host {bad:?}");
            assert!(invalid(&|s| s["tunnel"]["host"] = json!(bad)), "tunnel host {bad:?}");
        }
        assert!(invalid(&|s| s["lan"] = json!({"port": 53})), "no host");
        assert!(invalid(&|s| s["lan"]["port"] = json!(0)));
        assert!(invalid(&|s| s["lan"]["port"] = json!(70000)));
        assert!(invalid(&|s| s["lan"]["port"] = json!("53")));
        assert!(invalid(&|s| s["listen"]["port"] = json!(0)));
        assert!(invalid(&|s| s["listen"]["port"] = json!(65536)));
        for bad in ["relative", "/a?b=1", "/a#x", "/a b", "", "/a\\b", &format!("/{}", "x".repeat(300))] {
            assert!(invalid(&|s| s["doh"]["path"] = json!(bad)), "doh path {bad:?}");
        }
        assert!(invalid(&|s| s["doh"] = json!({})));
        assert!(invalid(&|s| s["block_ip"] = json!("not an ip")));
        assert!(invalid(&|s| s["block_ip"] = json!("::1")));
        assert!(invalid(&|s| s["block_ip"] = json!("0.0.0.0")));
        assert!(invalid(&|s| s["block_ip"] = json!(5)));
        assert!(invalid(&|s| s["block_ttl"] = json!(-1)));
        assert!(invalid(&|s| s["block_ttl"] = json!("60")));
        assert!(invalid(&|s| s["block_ttl"] = json!(100_000)));
    }

    #[test]
    fn rules_are_strict() {
        assert!(invalid(&|s| s["rules"] = json!("ad.example.org")));
        assert!(invalid(&|s| s["rules"] = json!([{"servers": ["10.0.0.1"]}])), "no zone");
        assert!(invalid(&|s| s["rules"] = json!([{"zone": "ad.example.org"}])), "no servers");
        assert!(invalid(&|s| s["rules"] = json!([{"zone": "ad.example.org", "servers": []}])));
        assert!(invalid(&|s| s["rules"] = json!([{"zone": ".", "servers": ["10.0.0.1"]}])), "the root would catch everything");
        assert!(invalid(&|s| s["rules"] = json!([{"zone": "a..b", "servers": ["10.0.0.1"]}])));
        assert!(invalid(&|s| s["rules"] = json!([{"zone": "x.org", "servers": ["dc.example"]}])), "a name, not an address");
        assert!(invalid(&|s| s["rules"] = json!([{"zone": "x.org", "servers": ["127.0.0.1"]}])));
        assert!(invalid(&|s| s["rules"] = json!([{"zone": "x.org", "servers": [5]}])));
        assert!(invalid(&|s| s["rules"] = json!([{"zone": "x.org", "servers": ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"]}])));
        let many: Vec<Value> = (0..33).map(|i| json!({"zone": format!("z{i}.org"), "servers": ["10.0.0.1"]})).collect();
        assert!(invalid(&|s| s["rules"] = json!(many)));
        // IPv6 servers are fine
        let ok = on(&{
            let mut s = full();
            s["rules"] = json!([{"zone": "x.org", "servers": ["fd00::2"]}]);
            s
        });
        assert_eq!(ok.rules[0].servers, vec!["[fd00::2]:53".parse().unwrap()]);
    }

    fn listed(list: Value) -> DnsConfig {
        let mut s = full();
        s["browser_blocklist"] = list;
        on(&s)
    }

    #[test]
    fn the_browser_block_list_is_parsed() {
        let mut s = full();
        s["browser_blocklist"] = json!(["friv.com", ".exact.example.org", "sub.domain-x.co.uk", "xn--nnep-1sa.hu", "a_b.example.com", "1.example.com"]);
        s["browser_blocklist_truncated"] = json!(true);
        let c = on(&s);
        assert_eq!(c.browser_list_problem, None);
        assert!(c.browser_blocklist_truncated);
        let got: Vec<(&str, bool)> = c.browser_blocklist.iter().map(|b| (b.host.as_str(), b.exact)).collect();
        assert_eq!(got, vec![
            ("friv.com", false), ("exact.example.org", true), ("sub.domain-x.co.uk", false),
            ("xn--nnep-1sa.hu", false), ("a_b.example.com", false), ("1.example.com", false),
        ]);
        // absent, null or empty: none, and nothing wrong
        for list in [json!(null), json!([])] {
            let c = listed(list);
            assert_eq!((c.browser_blocklist.len(), c.browser_list_problem, c.browser_blocklist_truncated), (0, None, false));
        }
        assert!(on(&full()).browser_blocklist.is_empty());
    }

    #[test]
    fn one_bad_entry_rejects_the_whole_list_but_not_the_resolver() {
        let bad: Vec<Value> = vec![
            json!("com"), json!("localhost"), json!("."), json!(".com"), json!(""), json!("a..b.com"),
            json!("-a.com"), json!("a-.com"), json!("a b.com"), json!("*.evil.com"), json!("evil.com/path"),
            json!("evil.com:8080"), json!("https://evil.com"), json!("evil.com."), json!("Evil.com"),
            json!("1.2.3.4"), json!("example.123"), json!("ünnep.hu"), json!("a.com\n"), json!("a.com\0"),
            json!(5), json!(null), json!({"host": "a.com"}), json!(format!("{}.com", "a".repeat(64))),
            json!(format!("{}.com", vec!["a".repeat(60); 5].join("."))),
        ];
        for entry in bad {
            let c = listed(json!(["friv.com", entry.clone(), "poki.com"]));
            assert!(c.browser_blocklist.is_empty(), "{entry}: the good ones aren't used either");
            assert!(c.browser_list_problem.is_some(), "{entry}");
            assert_eq!(c.lan, Some("192.168.1.10:5353".parse().unwrap()), "the rest of the section is intact");
        }
        assert!(listed(json!("friv.com")).browser_list_problem.is_some(), "not a list");
        assert!(listed(json!(["a.com", "a.com"])).browser_list_problem.is_some(), "twice");
        assert!(listed(json!(["a.com", ".a.com"])).browser_list_problem.is_some(), "the same name, twice");
    }

    #[test]
    fn the_browser_block_list_has_a_size_limit() {
        let many = |n: usize| json!((0..n).map(|i| format!("site{i}.example.com")).collect::<Vec<_>>());
        let ok = listed(many(MAX_BROWSER_ENTRIES));
        assert_eq!((ok.browser_blocklist.len(), ok.browser_list_problem), (MAX_BROWSER_ENTRIES, None));
        let too_many = listed(many(MAX_BROWSER_ENTRIES + 1));
        assert!(too_many.browser_blocklist.is_empty() && too_many.browser_list_problem.is_some());
        // the longest name there is
        let longest = format!("{}.{}.{}.{}.com", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(57));
        assert_eq!(longest.len(), 253);
        assert!(listed(json!([longest])).browser_list_problem.is_none());
    }

    #[test]
    fn dns_json_round_trips_and_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_saved(dir.path()), (None, Parsed::Off));
        let section = full();
        save(dir.path(), &section).unwrap();
        let (raw, parsed) = load_saved(dir.path());
        assert_eq!(raw, Some(section.clone()));
        assert_eq!(parsed, Parsed::On(on(&section)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(STORE_FILE)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "private to the owner");
        }
        assert!(!dir.path().join("dns.json.tmp").exists());
        remove_saved(dir.path());
        assert_eq!(load_saved(dir.path()), (None, Parsed::Off));
        remove_saved(dir.path()); // nothing there: fine
        // a damaged file is ignored
        std::fs::write(dir.path().join(STORE_FILE), b"{not json").unwrap();
        assert_eq!(load_saved(dir.path()), (None, Parsed::Off));
    }

    // ---- allow only ---------------------------------------------------------------------

    fn with_allow(allow: Value) -> Value {
        let mut s = full();
        s["allow_only"] = allow;
        s
    }

    #[test]
    fn allow_only_names_are_parsed_and_the_browsers_get_block_all_plus_the_names() {
        assert_eq!(on(&full()).allow_only, AllowOnly::Off, "no key: off");
        assert_eq!(on(&with_allow(Value::Null)).allow_only, AllowOnly::Off);
        let mut s = with_allow(json!({"names": ["example.com", "school.example.org", "example.com"]}));
        s["browser_blocklist"] = json!(["friv.com"]);
        let c = on(&s);
        assert_eq!(c.allow_only, AllowOnly::Names(vec!["example.com".into(), "school.example.org".into()]));
        let got: Vec<(&str, bool)> = c.browser_blocklist.iter().map(|b| (b.host.as_str(), b.allow)).collect();
        assert_eq!(got, vec![("*", false), ("friv.com", false), ("example.com", true), ("school.example.org", true)]);
        assert!(!c.browser_blocklist[0].is_school_block() && !c.browser_blocklist[2].is_school_block() && c.browser_blocklist[1].is_school_block());
        // an empty set is a valid one (nothing but SMP's name and the zones)
        assert_eq!(on(&with_allow(json!({"names": []}))).allow_only, AllowOnly::Names(vec![]));
        // the names are part of the version: a change makes the worker rebuild the resolver (empty cache)
        assert_ne!(on(&s).version, on(&with_allow(json!({"names": ["example.com"]}))).version);
        assert_ne!(on(&full()).version, on(&with_allow(json!({"names": []}))).version);
    }

    #[test]
    fn allow_only_bookmarks_are_validated_deduplicated_and_capped() {
        let books = |c: &DnsConfig| -> Vec<String> { c.browser_blocklist.iter().filter(|b| b.bookmark).map(|b| b.host.clone()).collect() };
        // no key: none; and the entries are in no list
        let c = on(&with_allow(json!({"names": ["example.com"]})));
        assert!(books(&c).is_empty());
        // doubtful entries and duplicates are dropped, the mode and the other entries stay
        let c = on(&with_allow(json!({"names": ["example.com"], "bookmarks": ["wikipedia.org", 5, "not a domain", "Wiki.ORG", ".exact.org", "*.x.org", "wikipedia.org", "khanacademy.org"]})));
        assert_eq!(books(&c), vec!["wikipedia.org", "khanacademy.org"]);
        assert_eq!(c.allow_only, AllowOnly::Names(vec!["example.com".into()]));
        assert!(c.browser_blocklist.iter().filter(|b| b.bookmark).all(|b| !b.is_school_block() && !b.allow));
        for bad in [json!("x.org"), json!({"a": 1}), Value::Null] {
            assert!(books(&on(&with_allow(json!({"names": ["example.com"], "bookmarks": bad})))).is_empty());
        }
        // the cap: the first MAX_BOOKMARKS valid ones
        let many: Vec<String> = (0..MAX_BOOKMARKS + 30).map(|i| format!("s{i}.example.com")).collect();
        let c = on(&with_allow(json!({"names": ["example.com"], "bookmarks": many})));
        assert_eq!(books(&c), many[..MAX_BOOKMARKS]);
        // part of the version
        assert_ne!(c.version, on(&with_allow(json!({"names": ["example.com"]}))).version);
    }

    #[test]
    fn no_bookmarks_in_fail_closed_unfiltered_or_off() {
        let any = |c: &DnsConfig| c.browser_blocklist.iter().any(|b| b.bookmark);
        let c = on(&with_allow(json!({"names": ["not a domain"], "bookmarks": ["wikipedia.org"]})));
        assert!(matches!(c.allow_only, AllowOnly::FailClosed(_)) && !any(&c));
        let c = on(&with_allow(json!({"bookmarks": ["wikipedia.org"]})));
        assert!(matches!(c.allow_only, AllowOnly::FailClosed(_)) && !any(&c));
        let mut s = with_allow(json!({"names": ["example.com"], "bookmarks": ["wikipedia.org"]}));
        s["unfiltered"] = json!(true);
        assert!(!any(&on(&s)));
        assert!(!any(&on(&full())));
    }

    #[test]
    fn an_unusable_allow_only_fails_closed_and_never_invalidates_the_section() {
        let too_many: Vec<String> = (0..=MAX_ALLOW_ENTRIES).map(|i| format!("d{i}.example.com")).collect();
        for bad in [
            json!("example.com"),
            json!(["example.com"]),
            json!({}),
            json!({"names": "example.com"}),
            json!({"names": ["example.com", 5]}),
            json!({"names": ["example.com", "not a domain"]}),
            json!({"names": ["Example.com"]}),
            json!({"names": ["*.example.com"]}),
            json!({"names": ["com"]}),
            json!({"names": [".example.com"]}),
            json!({"names": too_many}),
        ] {
            let c = on(&with_allow(bad.clone()));
            assert!(matches!(c.allow_only, AllowOnly::FailClosed(_)), "{bad}");
            // the browsers: block everything, allow nothing
            assert_eq!(c.browser_blocklist.len(), 1, "{bad}");
            assert_eq!((c.browser_blocklist[0].host.as_str(), c.browser_blocklist[0].allow), ("*", false));
        }
        let ok: Vec<String> = (0..MAX_ALLOW_ENTRIES).map(|i| format!("d{i}.example.com")).collect();
        let c = on(&with_allow(json!({"names": ok})));
        assert!(matches!(&c.allow_only, AllowOnly::Names(n) if n.len() == MAX_ALLOW_ENTRIES));
        // more than the browsers' lists take: the DNS alone enforces, no half list for the browsers
        assert!(c.browser_blocklist.is_empty());
    }

    #[test]
    fn an_unfiltered_session_ignores_allow_only() {
        let mut s = with_allow(json!({"names": ["example.com"]}));
        s["unfiltered"] = json!(true);
        let c = on(&s);
        assert_eq!(c.allow_only, AllowOnly::Off);
        assert!(c.browser_blocklist.is_empty());
        let mut s = with_allow(json!("garbage"));
        s["unfiltered"] = json!(true);
        assert_eq!(on(&s).allow_only, AllowOnly::Off);
    }
}
