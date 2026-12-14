// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The "domainjoin" section of the server's config, parsed strictly: anything we can't
//! be sure about leaves the feature off (a PC must never half-join a domain).
//!
//! ```json
//! {"enabled": true, "domain": "ad.example.org", "netbios": "EXAMPLE",
//!  "state": "blob_ready", "blob": true, "leave": false, "reboot": {"nightly": "02:00"}}
//! ```
//!
//! `state` is the server's view of this PC (mostly informational); `blob` says the server has
//! the join data ready to be fetched; `reboot.nightly` is the local time of the nightly
//! restart window (default 02:00); `leave: true` tells the PC to leave the domain instead of
//! joining it (default false; old servers never send it); `retry` counts an admin's "retry leaving"
//! presses (default 0; absent from servers that don't know it). Unknown fields are ignored.

use serde_json::Value;

/// The nightly restart time when the server names none: minutes after local midnight.
pub const DEFAULT_NIGHTLY: u16 = 2 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainConfig {
    /// The domain's DNS name ("ad.example.org").
    pub domain: String,
    /// Its NetBIOS name ("EXAMPLE"); when the server sends none, the first label of `domain`.
    pub netbios: Option<String>,
    /// The server has the join data ready for this PC.
    pub blob: bool,
    /// The server wants this PC out of the domain (retire, or the Domain module switched off).
    pub leave: bool,
    /// How many times an admin pressed "retry leaving": a change cuts the back-off short.
    pub retry: u64,
    /// Minutes after local midnight.
    pub nightly: u16,
    /// What the server thinks the state is: logged, and a PC the server has as joined while
    /// it is in a workgroup reports that (engine.rs, join_step).
    pub server_state: Option<String>,
}

impl DomainConfig {
    /// Is `name` (what Windows says this PC is a member of: normally the NetBIOS name,
    /// possibly the DNS name) our domain? Case-insensitive.
    pub fn is_ours(&self, name: &str) -> bool {
        let name = name.trim();
        if name.is_empty() {
            return false;
        }
        let first_label = self.domain.split('.').next().unwrap_or("");
        match &self.netbios {
            Some(netbios) => name.eq_ignore_ascii_case(&self.domain) || name.eq_ignore_ascii_case(netbios),
            None => name.eq_ignore_ascii_case(&self.domain) || name.eq_ignore_ascii_case(first_label),
        }
    }

    /// Same settings, ignoring the server's own view of the state (that changes after
    /// every report of ours and is no news to this PC).
    pub fn same_settings(&self, other: &DomainConfig) -> bool {
        Self { server_state: None, ..self.clone() } == Self { server_state: None, ..other.clone() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// No section, or not enabled: do nothing.
    Off,
    /// A section we can't use (why): treated as off, and logged.
    Invalid(String),
    On(DomainConfig),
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

fn parse_enabled(section: &Value) -> Result<DomainConfig, String> {
    let domain = section.get("domain").and_then(Value::as_str).map(str::trim).ok_or("no domain")?;
    if !valid_dns_name(domain) {
        return Err(format!("domain {domain:?} is not a DNS name"));
    }
    let netbios = match section.get("netbios") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if valid_netbios(s.trim()) => Some(s.trim().to_string()),
        Some(other) => return Err(format!("netbios {other} is not a NetBIOS name")),
    };
    let blob = match section.get("blob") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(other) => return Err(format!("blob {other} is not true or false")),
    };
    let leave = match section.get("leave") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(other) => return Err(format!("leave {other} is not true or false")),
    };
    let retry = match section.get("retry") {
        None | Some(Value::Null) => 0,
        Some(other) => other.as_u64().ok_or_else(|| format!("retry {other} is not a count"))?,
    };
    let nightly = match section.get("reboot").and_then(|r| r.get("nightly")) {
        None | Some(Value::Null) => DEFAULT_NIGHTLY,
        Some(Value::String(s)) => parse_time(s).ok_or_else(|| format!("reboot.nightly {s:?} is not HH:MM"))?,
        Some(other) => return Err(format!("reboot.nightly {other} is not HH:MM")),
    };
    let server_state = section.get("state").and_then(Value::as_str).map(str::to_string);
    Ok(DomainConfig { domain: domain.to_string(), netbios, blob, leave, retry, nightly, server_state })
}

/// "02:00" or "2:05" -> minutes after midnight.
pub fn parse_time(text: &str) -> Option<u16> {
    let (h, m) = text.trim().split_once(':')?;
    let (h, m): (u16, u16) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

fn valid_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty() && label.len() <= 63 && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

fn valid_netbios(name: &str) -> bool {
    !name.is_empty() && name.len() <= 15 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn full() -> Value {
        json!({"enabled": true, "domain": "ad.example.org", "netbios": "EXAMPLE", "state": "blob_ready",
               "blob": true, "leave": false, "reboot": {"nightly": "03:30"}})
    }

    fn on(section: &Value) -> DomainConfig {
        match parse(Some(section)) {
            Parsed::On(c) => c,
            other => panic!("expected a usable config, got {other:?}"),
        }
    }

    #[test]
    fn a_complete_section_is_parsed() {
        let c = on(&full());
        assert_eq!(c.domain, "ad.example.org");
        assert_eq!(c.netbios.as_deref(), Some("EXAMPLE"));
        assert!(c.blob && !c.leave);
        assert_eq!(c.nightly, 3 * 60 + 30);
        assert_eq!(c.server_state.as_deref(), Some("blob_ready"));
    }

    #[test]
    fn defaults_and_unknown_fields() {
        let c = on(&json!({"enabled": true, "domain": "ad.example.org", "future": {"x": 1}}));
        assert_eq!((c.netbios, c.blob, c.leave, c.nightly), (None, false, false, DEFAULT_NIGHTLY));
    }

    #[test]
    fn leave_is_parsed_and_defaults_to_false() {
        let mut section = full();
        section["leave"] = json!(true);
        assert!(on(&section).leave);
        section["leave"] = Value::Null;
        assert!(!on(&section).leave);
        section.as_object_mut().unwrap().remove("leave");
        assert!(!on(&section).leave, "an old server sends no leave key");
    }

    #[test]
    fn retry_is_a_count_that_defaults_to_zero() {
        let mut section = full();
        assert_eq!(on(&section).retry, 0, "an old server sends no retry key");
        section["retry"] = Value::Null;
        assert_eq!(on(&section).retry, 0);
        section["retry"] = json!(3);
        assert_eq!(on(&section).retry, 3);
        section["retry"] = json!("3");
        assert!(matches!(parse(Some(&section)), Parsed::Invalid(_)));
    }

    #[test]
    fn missing_or_disabled_is_off() {
        assert_eq!(parse(None), Parsed::Off);
        assert_eq!(parse(Some(&Value::Null)), Parsed::Off);
        assert_eq!(parse(Some(&json!({"enabled": false, "domain": "ad.example.org"}))), Parsed::Off);
        assert_eq!(parse(Some(&json!({"domain": "ad.example.org"}))), Parsed::Off);
        assert_eq!(parse(Some(&json!({"enabled": "yes", "domain": "ad.example.org"}))), Parsed::Off);
    }

    #[test]
    fn doubtful_sections_are_invalid_not_half_used() {
        for bad in [
            json!({"enabled": true}),
            json!({"enabled": true, "domain": ""}),
            json!({"enabled": true, "domain": "ad example.org"}),
            json!({"enabled": true, "domain": "ad.example.org", "netbios": "WAY-TOO-LONG-NETBIOS"}),
            json!({"enabled": true, "domain": "ad.example.org", "blob": "yes"}),
            json!({"enabled": true, "domain": "ad.example.org", "leave": "yes"}),
            json!({"enabled": true, "domain": "ad.example.org", "leave": 1}),
            json!({"enabled": true, "domain": "ad.example.org", "reboot": {"nightly": "25:00"}}),
            json!({"enabled": true, "domain": "ad.example.org", "reboot": {"nightly": 2}}),
        ] {
            assert!(matches!(parse(Some(&bad)), Parsed::Invalid(_)), "{bad}");
        }
    }

    #[test]
    fn our_domain_is_recognised_by_either_name() {
        let c = on(&full());
        assert!(c.is_ours("example") && c.is_ours("EXAMPLE") && c.is_ours("AD.Example.ORG"));
        assert!(!c.is_ours("OTHER") && !c.is_ours("") && !c.is_ours("ad"));
        let no_netbios = on(&json!({"enabled": true, "domain": "ad.example.org"}));
        assert!(no_netbios.is_ours("AD") && no_netbios.is_ours("ad.example.org") && !no_netbios.is_ours("EXAMPLE"));
    }

    #[test]
    fn the_servers_own_state_is_no_change_of_settings() {
        let a = on(&full());
        let mut b = a.clone();
        b.server_state = Some("failed".into());
        assert!(a.same_settings(&b));
        b.blob = false;
        assert!(!a.same_settings(&b));
    }

    #[test]
    fn times_parse() {
        assert_eq!(parse_time("02:00"), Some(120));
        assert_eq!(parse_time("2:05"), Some(125));
        assert_eq!(parse_time("23:59"), Some(1439));
        assert_eq!(parse_time("24:00"), None);
        assert_eq!(parse_time("noon"), None);
    }
}
