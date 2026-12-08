// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The "tunnel" section of the server's config, parsed strictly: anything we can't be
//! sure about leaves the tunnel off (it must never half-work on a school PC).
//!
//! ```json
//! {"enabled": true, "gateway_public_key": "<base64, 32 bytes>",
//!  "endpoints": [{"kind": "lan", "host": "192.168.1.10", "port": 51820},
//!                {"kind": "public", "host": "smp.example.org", "port": 51820}],
//!  "address": "10.77.0.20",            <- absent until this PC registered its key
//!  "peer_public_key": "<base64>",      <- the key the server holds for this PC (with "address"); absent from older servers
//!  "allowed_ips": ["10.77.0.1/32", "172.31.255.10/32"], "keepalive": 25}
//! ```
//!
//! Unknown keys are ignored (the server may add fields), and so are endpoints of an
//! unknown `kind` and IPv6 `allowed_ips` entries (this agent routes IPv4 only).

use std::net::{IpAddr, Ipv4Addr};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use serde_json::Value;

/// Seconds between keep-alive packets when the server names none.
const DEFAULT_KEEPALIVE: u16 = 25;

/// An IPv4 network: `net` has its host bits cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr4 {
    pub net: Ipv4Addr,
    pub prefix: u8,
}

impl Cidr4 {
    /// "10.77.0.1/32", or a bare address (a /32).
    pub fn parse(text: &str) -> Option<Self> {
        let (addr, prefix) = match text.trim().split_once('/') {
            Some((addr, prefix)) => (addr, prefix.parse::<u8>().ok()?),
            None => (text.trim(), 32),
        };
        if prefix > 32 {
            return None;
        }
        let addr: Ipv4Addr = addr.parse().ok()?;
        Some(Self { net: Ipv4Addr::from(u32::from(addr) & Self::mask(prefix)), prefix })
    }

    fn mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(prefix))
        }
    }

    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        u32::from(addr) & Self::mask(self.prefix) == u32::from(self.net)
    }
}

/// Does any of `nets` contain `addr`? (IPv6 never: the tunnel carries IPv4 only.)
pub fn allowed(nets: &[Cidr4], addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => nets.iter().any(|n| n.contains(v4)),
        IpAddr::V6(_) => false,
    }
}

/// Which of the gateway's addresses an endpoint is (the choice is core/route.rs'
/// route: LAN first on the school network, the public one elsewhere).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Lan,
    Public,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Lan => "lan",
            Kind::Public => "public",
        }
    }

    pub fn other(self) -> Kind {
        match self {
            Kind::Lan => Kind::Public,
            Kind::Public => Kind::Lan,
        }
    }

    /// From the heartbeat's route label (`Client::route_label`).
    pub fn from_route_label(label: Option<&str>) -> Option<Kind> {
        match label? {
            "lan" => Some(Kind::Lan),
            "public" => Some(Kind::Public),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// A host name or an IP address (resolved with the system's resolver when used).
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfig {
    pub gateway_public_key: [u8; 32],
    pub lan: Option<Endpoint>,
    pub public: Option<Endpoint>,
    /// This PC's tunnel address: None until it registered its key (and the next config
    /// version carries it).
    pub address: Option<Ipv4Addr>,
    /// The public key the server holds for this PC (None: an older server, or none registered).
    /// A different one from ours means the server lost our registration: register again.
    pub peer_public_key: Option<[u8; 32]>,
    pub allowed_ips: Vec<Cidr4>,
    pub keepalive: u16,
}

impl TunnelConfig {
    /// Can `self` (a new config) replace `other` (the one running) without a restart? Same
    /// settings, and the address may only be added or repeated: one that is gone means the
    /// server dropped this PC's peer (a new subnet, say), which needs a new registration. The
    /// peer key: the running config holds this PC's own key (worker.rs), so a different one in the
    /// new config means the server lost our registration (a restored backup) and needs the same;
    /// no key on either side (an older server) says nothing.
    pub fn compatible_with(&self, other: &TunnelConfig) -> bool {
        let same_address = other.address.is_none() || self.address == other.address;
        let same_peer = self.peer_public_key.is_none() || other.peer_public_key.is_none() || self.peer_public_key == other.peer_public_key;
        let plain = |c: &Self| Self { address: None, peer_public_key: None, ..c.clone() };
        same_address && same_peer && plain(self) == plain(other)
    }

    pub fn endpoint(&self, kind: Kind) -> Option<&Endpoint> {
        match kind {
            Kind::Lan => self.lan.as_ref(),
            Kind::Public => self.public.as_ref(),
        }
    }
}

/// What the section says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// No section, or not enabled: stop, remove the adapter, stay idle.
    Off,
    /// A section we can't use (why): treated as off, and logged.
    Invalid(String),
    On(TunnelConfig),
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

fn parse_enabled(section: &Value) -> Result<TunnelConfig, String> {
    let key_text = section.get("gateway_public_key").and_then(Value::as_str).ok_or("no gateway_public_key")?;
    let gateway_public_key = decode_key(key_text).ok_or("gateway_public_key is not base64 of 32 bytes")?;

    let mut lan = None;
    let mut public = None;
    for entry in section.get("endpoints").and_then(Value::as_array).ok_or("no endpoints")? {
        let kind = match entry.get("kind").and_then(Value::as_str) {
            Some("lan") => Kind::Lan,
            Some("public") => Kind::Public,
            _ => continue, // a kind this agent doesn't know: not for it
        };
        let host = entry.get("host").and_then(Value::as_str).map(str::trim).unwrap_or("");
        let port = entry.get("port").and_then(Value::as_u64).filter(|p| (1..=65535).contains(p));
        let (true, Some(port)) = (valid_host(host), port) else {
            return Err(format!("malformed {} endpoint: {entry}", kind.label()));
        };
        let slot = if kind == Kind::Lan { &mut lan } else { &mut public };
        slot.get_or_insert(Endpoint { host: host.to_string(), port: port as u16 });
    }
    if lan.is_none() && public.is_none() {
        return Err("no usable endpoint".into());
    }

    // A malformed address counts as "not given": registering again fixes it.
    let address = section.get("address").and_then(Value::as_str).and_then(|a| a.trim().parse::<Ipv4Addr>().ok());

    // Same for the peer key: malformed or absent counts as "not given" (today's behaviour).
    let peer_public_key = section.get("peer_public_key").and_then(Value::as_str).and_then(decode_key);

    let mut allowed_ips: Vec<Cidr4> = Vec::new();
    for item in section.get("allowed_ips").and_then(Value::as_array).ok_or("no allowed_ips")? {
        let text = item.as_str().ok_or("allowed_ips: not a text")?;
        if text.contains(':') {
            continue; // IPv6: not routed by this agent
        }
        let cidr = Cidr4::parse(text).ok_or_else(|| format!("allowed_ips: {text:?} is not an IPv4 network"))?;
        if cidr.prefix == 0 {
            return Err("allowed_ips: a default route (/0) is never accepted".into());
        }
        if !allowed_ips.contains(&cidr) {
            allowed_ips.push(cidr);
        }
    }
    if allowed_ips.is_empty() {
        return Err("allowed_ips has no IPv4 network".into());
    }

    let keepalive = section
        .get("keepalive")
        .and_then(Value::as_u64)
        .map_or(DEFAULT_KEEPALIVE, |k| k.clamp(5, 600) as u16);

    Ok(TunnelConfig { gateway_public_key, lan, public, address, peer_public_key, allowed_ips, keepalive })
}

/// A host name or an IP address: no scheme, port, path or spaces.
fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

/// Standard base64 (padded; unpadded is tolerated) of exactly 32 bytes.
pub fn decode_key(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    let bytes = STANDARD.decode(text).or_else(|_| STANDARD_NO_PAD.decode(text)).ok()?;
    bytes.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn key() -> String {
        STANDARD.encode([7u8; 32])
    }

    fn full() -> Value {
        json!({
            "enabled": true,
            "gateway_public_key": key(),
            "endpoints": [
                {"kind": "lan", "host": "192.168.1.10", "port": 51820},
                {"kind": "public", "host": "smp.example.org", "port": 51821},
            ],
            "address": "10.77.0.20",
            "allowed_ips": ["10.77.0.1/32", "172.31.255.0/24"],
            "keepalive": 25,
        })
    }

    fn on(section: &Value) -> TunnelConfig {
        match parse(Some(section)) {
            Parsed::On(c) => c,
            other => panic!("expected a usable config, got {other:?}"),
        }
    }

    #[test]
    fn a_complete_section_is_parsed() {
        let c = on(&full());
        assert_eq!(c.gateway_public_key, [7u8; 32]);
        assert_eq!(c.lan, Some(Endpoint { host: "192.168.1.10".into(), port: 51820 }));
        assert_eq!(c.public, Some(Endpoint { host: "smp.example.org".into(), port: 51821 }));
        assert_eq!(c.address, Some("10.77.0.20".parse().unwrap()));
        assert_eq!(c.allowed_ips, vec![Cidr4::parse("10.77.0.1/32").unwrap(), Cidr4::parse("172.31.255.0/24").unwrap()]);
        assert_eq!(c.keepalive, 25);
    }

    #[test]
    fn optional_parts_may_be_missing() {
        let mut s = full();
        s.as_object_mut().unwrap().remove("address");
        s.as_object_mut().unwrap().remove("keepalive");
        s["endpoints"] = json!([{"kind": "public", "host": "smp.example.org", "port": 51820}]);
        let c = on(&s);
        assert_eq!((c.address, c.lan.is_none(), c.public.is_some(), c.keepalive), (None, true, true, 25));
        s["endpoints"] = json!([{"kind": "lan", "host": "10.0.0.5", "port": 51820}]);
        let c = on(&s);
        assert!(c.lan.is_some() && c.public.is_none());
    }

    #[test]
    fn unknown_keys_kinds_and_ipv6_are_tolerated() {
        let mut s = full();
        s["future_field"] = json!({"x": 1});
        s["endpoints"].as_array_mut().unwrap().push(json!({"kind": "satellite", "host": "x", "port": 1, "extra": true}));
        s["allowed_ips"].as_array_mut().unwrap().push(json!("fd00::/64"));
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
    fn anything_doubtful_is_invalid_not_half_used() {
        let bad = |mutate: &dyn Fn(&mut Value)| {
            let mut s = full();
            mutate(&mut s);
            matches!(parse(Some(&s)), Parsed::Invalid(_))
        };
        assert!(bad(&|s| s["gateway_public_key"] = json!(STANDARD.encode([1u8; 31]))), "31 bytes");
        assert!(bad(&|s| s["gateway_public_key"] = json!(STANDARD.encode([1u8; 33]))), "33 bytes");
        assert!(bad(&|s| s["gateway_public_key"] = json!("not base64 !!")));
        assert!(bad(&|s| {
            s.as_object_mut().unwrap().remove("gateway_public_key");
        }));
        assert!(bad(&|s| s["endpoints"] = json!([])), "no endpoint");
        assert!(bad(&|s| s["endpoints"] = json!([{"kind": "lan", "host": "10.0.0.5"}])), "no port");
        assert!(bad(&|s| s["endpoints"] = json!([{"kind": "lan", "host": "10.0.0.5", "port": 0}])), "port 0");
        assert!(bad(&|s| s["endpoints"] = json!([{"kind": "lan", "host": "10.0.0.5", "port": 70000}])), "port too big");
        assert!(bad(&|s| s["endpoints"] = json!([{"kind": "lan", "host": "https://x/y", "port": 1}])), "a URL as host");
        assert!(bad(&|s| s["endpoints"] = json!([{"kind": "public", "host": "", "port": 1}])), "empty host");
        assert!(bad(&|s| s["endpoints"] = json!("lan")), "not a list");
        assert!(bad(&|s| s["allowed_ips"] = json!([])), "nothing to route");
        assert!(bad(&|s| s["allowed_ips"] = json!(["fd00::/64"])), "only IPv6");
        assert!(bad(&|s| s["allowed_ips"] = json!(["10.0.0.0/33"])));
        assert!(bad(&|s| s["allowed_ips"] = json!(["banana"])));
        assert!(bad(&|s| s["allowed_ips"] = json!(["0.0.0.0/0"])), "never a default route");
    }

    #[test]
    fn a_bad_address_counts_as_not_given_and_keepalive_is_clamped() {
        let mut s = full();
        s["address"] = json!("not an address");
        assert_eq!(on(&s).address, None);
        s["keepalive"] = json!(1);
        assert_eq!(on(&s).keepalive, 5);
        s["keepalive"] = json!(100_000);
        assert_eq!(on(&s).keepalive, 600);
    }

    #[test]
    fn a_dropped_or_changed_address_is_news_but_an_added_one_is_not() {
        let with = on(&full());
        let mut without = with.clone();
        without.address = None;
        let mut other = with.clone();
        other.address = Some("10.88.0.16".parse().unwrap());
        assert!(with.compatible_with(&with) && with.compatible_with(&without), "repeated, or added to a PC that had none");
        assert!(!without.compatible_with(&with), "the server forgot this PC");
        assert!(!other.compatible_with(&with), "readdressed");
        assert!(without.compatible_with(&without));
    }

    #[test]
    fn the_peer_key_is_optional_and_only_a_different_one_is_news() {
        let mut s = full();
        assert_eq!(on(&s).peer_public_key, None, "an older server sends none");
        s["peer_public_key"] = json!(STANDARD.encode([5u8; 32]));
        let ours = on(&s);
        assert_eq!(ours.peer_public_key, Some([5u8; 32]));
        s["peer_public_key"] = json!("not a key");
        assert_eq!(on(&s).peer_public_key, None, "malformed counts as not given");
        let mut stale = ours.clone();
        stale.peer_public_key = Some([6u8; 32]);
        let mut none = ours.clone();
        none.peer_public_key = None;
        assert!(ours.compatible_with(&ours) && none.compatible_with(&ours) && ours.compatible_with(&none), "same, or no key on one side");
        assert!(!stale.compatible_with(&ours), "the server holds another key than the running (our) one: register again");
    }

    #[test]
    fn cidr_matching() {
        let c = Cidr4::parse("172.31.255.77/24").unwrap();
        assert_eq!(c.net, "172.31.255.0".parse::<Ipv4Addr>().unwrap(), "host bits are cleared");
        assert!(c.contains("172.31.255.1".parse().unwrap()));
        assert!(!c.contains("172.31.254.1".parse().unwrap()));
        let host = Cidr4::parse("10.77.0.1").unwrap();
        assert_eq!(host.prefix, 32);
        assert!(host.contains("10.77.0.1".parse().unwrap()) && !host.contains("10.77.0.2".parse().unwrap()));
        let nets = [c, host];
        assert!(allowed(&nets, "10.77.0.1".parse().unwrap()));
        assert!(!allowed(&nets, "8.8.8.8".parse().unwrap()));
        assert!(!allowed(&nets, "::1".parse().unwrap()));
    }
}
