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
//!  "block_ip": "192.168.1.10", "block_ttl": 60,         block_ip may be "" (none)
//!  "listen": {"port": 53},                              optional (tests use another port)
//!  "rules": [{"zone": "ad.example.org", "servers": ["10.77.0.2"]}]}   optional
//! ```
//!
//! Unknown keys are ignored (the server may add fields). `failure_mode` is required, and
//! at least one of `lan`, `tunnel`, `doh` must be there, otherwise the resolver would
//! have nobody to ask: invalid, so it stays off rather than answer SERVFAIL to everything.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

use serde_json::Value;

use super::packet::Name;

pub const DEFAULT_PORT: u16 = 53;
pub const DEFAULT_BLOCK_TTL: u32 = 60;
const MAX_RULES: usize = 32;
const MAX_RULE_SERVERS: usize = 4;
const MAX_PATH_LEN: usize = 200;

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// No section, or not enabled: stop everything and stay idle.
    Off,
    /// A section we can't use (why): treated as off, and logged.
    Invalid(String),
    On(DnsConfig),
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
    Ok(DnsConfig { failure_mode, lan, tunnel, doh_path, block_ip, block_ttl, listen_port, rules })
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
        assert_eq!((c.block_ttl, c.listen_port, c.rules.len()), (60, 53, 0));
        // only a LAN or only a tunnel is enough; the port defaults to 53; null counts as absent
        let c = on(&json!({"enabled": true, "failure_mode": "fail_open", "lan": {"host": "10.0.0.2"}, "tunnel": null, "doh": null, "rules": null, "listen": null}));
        assert_eq!(c.lan, Some("10.0.0.2:53".parse().unwrap()));
        let c = on(&json!({"enabled": true, "failure_mode": "fail_open", "tunnel": {"host": "10.77.0.1"}}));
        assert_eq!(c.tunnel, Some("10.77.0.1:53".parse().unwrap()));
        // no block_ip at all: none
        assert_eq!(on(&json!({"enabled": true, "failure_mode": "fail_open", "doh": {"path": "/q"}})).block_ip, None);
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
}
