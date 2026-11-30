// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Pointing the PC's network adapters at the resolver and putting them back: the DECISIONS,
//! as plain functions over plain data, so that they are tested on Linux. The Win32 calls
//! (platform/win/dns.rs) sit behind `AdapterOps` and are as thin as can be.
//!
//! * Which adapters count (`is_physical`): up, Ethernet (6) or Wi-Fi (71), a hardware
//!   interface, and not our own tunnel adapter. Virtual adapters (Hyper-V, WSL, VPNs) and
//!   the tunnel are left alone.
//! * What is written (`plan`): IPv4 servers `127.0.0.1` and, for `fail_open` only, the
//!   servers the adapter had (static, else the DHCP ones); IPv6 `::1` (+ the old ones for
//!   `fail_open`) when the resolver listens on `::1`, else IPv6 is left as it is.
//! * The snapshot (`dns-restore.json` in the state folder, written BEFORE anything is
//!   changed, atomically, readable by SYSTEM/administrators only): per adapter GUID the
//!   static IPv4 and IPv6 name servers as they were in the registry (an empty string =
//!   DHCP), and the servers that were in effect (for the `fail_open` fallback). An entry for
//!   an adapter we already changed is never overwritten, so applying again after a crash
//!   keeps the original values.
//! * Restoring (`restore`) needs only that file: each adapter that still exists gets its
//!   static strings back (empty = DHCP again); entries that failed stay in the file for the
//!   next attempt, and it is deleted when nothing is left.
//! * `is_ok`: every physical adapter's first IPv4 DNS server is 127.0.0.1.
//!
//! What it doesn't do: follow DHCP changes while the resolver is the adapter's server (the
//! `fail_open` fallback is what the adapter had when it was first pointed at us), or touch
//! IPv6 when the resolver has no `::1` listener.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::backend::AdapterReport;
use super::config::FailureMode;

pub const SNAPSHOT_FILE: &str = "dns-restore.json";

pub const IF_TYPE_ETHERNET: u32 = 6;
pub const IF_TYPE_WIFI: u32 = 71;

/// What the Win32 layer found out about one adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterInfo {
    /// "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}": also the registry key's name.
    pub guid: String,
    pub name: String,
    pub oper_up: bool,
    pub if_type: u32,
    /// MIB_IF_ROW2.InterfaceAndOperStatusFlags.HardwareInterface
    pub hardware: bool,
    /// Our own tunnel adapter ("SMP").
    pub ours: bool,
    /// The DNS servers in effect now, in order (static or from DHCP), both families.
    pub dns: Vec<IpAddr>,
}

pub fn is_physical(a: &AdapterInfo) -> bool {
    a.oper_up && matches!(a.if_type, IF_TYPE_ETHERNET | IF_TYPE_WIFI) && a.hardware && !a.ours
}

/// The Win32 side.
pub trait AdapterOps {
    /// Every adapter, up or not.
    fn adapters(&self) -> Result<Vec<AdapterInfo>, String>;
    /// The static IPv4 and IPv6 name servers of an adapter as in the registry ("" = DHCP).
    fn static_servers(&self, guid: &str) -> (String, String);
    /// Set the name servers (comma separated; "" = back to DHCP). `None`: leave that family.
    fn set_servers(&self, guid: &str, v4: Option<&str>, v6: Option<&str>) -> Result<(), String>;
    fn flush_dns_cache(&self);
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterSnapshot {
    pub name: String,
    /// Static IPv4 name servers before us ("" = DHCP).
    pub static_v4: String,
    pub static_v6: String,
    /// The servers in effect before us (the `fail_open` fallback).
    pub prev_v4: Vec<String>,
    pub prev_v6: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub version: u32,
    pub adapters: BTreeMap<String, AdapterSnapshot>,
}

impl Snapshot {
    pub fn load(state_dir: &Path) -> Option<Snapshot> {
        let bytes = std::fs::read(state_dir.join(SNAPSHOT_FILE)).ok()?;
        match serde_json::from_slice(&bytes) {
            Ok(s) => Some(s),
            Err(e) => {
                log::warn!("dns: {SNAPSHOT_FILE} is unreadable ({e}); ignoring it");
                None
            }
        }
    }

    /// Atomically (temp file + rename), readable by SYSTEM/administrators only.
    pub fn save(&self, state_dir: &Path) -> Result<(), String> {
        let err = |what: &str, e: &dyn std::fmt::Display| format!("{what} {SNAPSHOT_FILE}: {e}");
        std::fs::create_dir_all(state_dir).map_err(|e| err("creating the folder of", &e))?;
        let tmp = state_dir.join("dns-restore.json.tmp");
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| err("writing", &e))?;
        std::fs::write(&tmp, bytes).map_err(|e| err("writing", &e))?;
        crate::platform::restrict_file(&tmp).map_err(|e| err("protecting", &e))?;
        std::fs::rename(&tmp, state_dir.join(SNAPSHOT_FILE)).map_err(|e| err("writing", &e))
    }

    pub fn exists(state_dir: &Path) -> bool {
        state_dir.join(SNAPSHOT_FILE).exists()
    }
}

/// "8.8.8.8, 1.1.1.1;9.9.9.9" -> "8.8.8.8,1.1.1.1,9.9.9.9" (the registry has commas or spaces).
pub fn normalize_servers(text: &str) -> String {
    text.split([',', ';', ' ', '\t', '\0']).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(",")
}

/// Servers worth keeping as a fallback: not ourselves, not "nothing", not the deprecated
/// site-local defaults Windows lists for adapters without IPv6 DNS (fec0:0:0:ffff::1).
fn usable_fallback(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified(),
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && (v6.segments()[0] & 0xFFC0) != 0xFEC0,
    }
}

fn in_effect(a: &AdapterInfo) -> (Vec<String>, Vec<String>) {
    let v4 = a.dns.iter().filter(|ip| ip.is_ipv4() && usable_fallback(ip)).map(IpAddr::to_string).collect();
    let v6 = a.dns.iter().filter(|ip| ip.is_ipv6() && usable_fallback(ip)).map(IpAddr::to_string).collect();
    (v4, v6)
}

/// The snapshot entry for an adapter found as it is now.
pub fn snapshot_entry(a: &AdapterInfo, static_v4: &str, static_v6: &str) -> AdapterSnapshot {
    let (prev_v4, prev_v6) = in_effect(a);
    AdapterSnapshot { name: a.name.clone(), static_v4: normalize_servers(static_v4), static_v6: normalize_servers(static_v6), prev_v4, prev_v6 }
}

/// What to set on one adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub v4: String,
    pub v6: Option<String>,
}

pub fn plan(entry: &AdapterSnapshot, mode: FailureMode, listen: &[IpAddr]) -> Plan {
    let ours = |want_v6: bool| -> Vec<String> { listen.iter().filter(|ip| ip.is_ipv6() == want_v6 && ip.is_loopback()).map(IpAddr::to_string).collect() };
    let join = |mut servers: Vec<String>, previous: &[String]| {
        if mode == FailureMode::FailOpen {
            servers.extend(previous.iter().cloned());
        }
        servers.join(",")
    };
    let v6_ours = ours(true);
    Plan { v4: join(ours(false), &entry.prev_v4), v6: (!v6_ours.is_empty()).then(|| join(v6_ours, &entry.prev_v6)) }
}

fn already_set(a: &AdapterInfo, p: &Plan) -> bool {
    let list = |text: &str| -> Vec<IpAddr> { text.split(',').filter_map(|s| s.parse().ok()).collect() };
    let current = |v6: bool| -> Vec<IpAddr> { a.dns.iter().filter(|ip| ip.is_ipv6() == v6).copied().collect() };
    current(false) == list(&p.v4) && p.v6.as_deref().is_none_or(|v6| current(true) == list(v6))
}

fn is_ours_first(a: &AdapterInfo) -> bool {
    a.dns.iter().find(|ip| ip.is_ipv4()) == Some(&IpAddr::V4(Ipv4Addr::LOCALHOST))
}

/// Are the settings still ours? Every physical adapter's first IPv4 DNS server is 127.0.0.1.
pub fn is_ok(ops: &dyn AdapterOps) -> bool {
    match ops.adapters() {
        Ok(all) => all.iter().filter(|a| is_physical(a)).all(is_ours_first),
        Err(_) => false,
    }
}

/// Point the physical adapters at the resolver. The snapshot is written before the first
/// change; nothing is changed if it can't be.
pub fn point(ops: &dyn AdapterOps, state_dir: &Path, listen: &[IpAddr], mode: FailureMode) -> Result<AdapterReport, String> {
    let all = ops.adapters()?;
    let physical: Vec<&AdapterInfo> = all.iter().filter(|a| is_physical(a)).collect();
    if physical.is_empty() {
        return Err("no physical network adapter is up".into());
    }
    let mut snapshot = Snapshot::load(state_dir).unwrap_or(Snapshot { version: 1, adapters: BTreeMap::new() });
    snapshot.version = 1;
    let before = snapshot.clone();
    for a in &physical {
        if !snapshot.adapters.contains_key(&a.guid) {
            // an entry already there is from before our first change: never overwritten
            let (v4, v6) = ops.static_servers(&a.guid);
            snapshot.adapters.insert(a.guid.clone(), snapshot_entry(a, &v4, &v6));
        }
    }
    if snapshot != before || !Snapshot::exists(state_dir) {
        snapshot.save(state_dir)?;
    }
    let mut set = Vec::new();
    let mut changed = false;
    let mut first_error = None;
    for a in &physical {
        let Some(entry) = snapshot.adapters.get(&a.guid) else { continue };
        let p = plan(entry, mode, listen);
        if already_set(a, &p) {
            set.push(a.name.clone());
            continue;
        }
        match ops.set_servers(&a.guid, Some(&p.v4), p.v6.as_deref()) {
            Ok(()) => {
                changed = true;
                set.push(a.name.clone());
            }
            Err(e) => {
                log::warn!("dns: can't set the DNS servers of {}: {e}", a.name);
                first_error.get_or_insert(format!("{}: {e}", a.name));
            }
        }
    }
    if set.is_empty() {
        return Err(first_error.unwrap_or_else(|| "no adapter could be set".into()));
    }
    if changed {
        ops.flush_dns_cache();
    }
    Ok(AdapterReport { adapters: set })
}

/// Put the snapshot's settings back (from the file alone) and delete it. Returns how many
/// adapters were restored.
pub fn restore(ops: &dyn AdapterOps, state_dir: &Path) -> Result<usize, String> {
    let Some(mut snapshot) = Snapshot::load(state_dir) else {
        // nothing readable: an unreadable file would only be rewritten again and again
        let _ = std::fs::remove_file(state_dir.join(SNAPSHOT_FILE));
        return Ok(0);
    };
    let existing: Vec<String> = ops.adapters()?.into_iter().map(|a| a.guid).collect();
    let mut restored = 0;
    let mut first_error = None;
    let guids: Vec<String> = snapshot.adapters.keys().cloned().collect();
    for guid in guids {
        let Some(entry) = snapshot.adapters.get(&guid) else { continue };
        if !existing.iter().any(|g| g.eq_ignore_ascii_case(&guid)) {
            snapshot.adapters.remove(&guid); // the adapter is gone: nothing to put back
            continue;
        }
        match ops.set_servers(&guid, Some(&entry.static_v4), Some(&entry.static_v6)) {
            Ok(()) => {
                restored += 1;
                snapshot.adapters.remove(&guid);
            }
            Err(e) => {
                log::warn!("dns: can't restore the DNS servers of {}: {e}", entry.name);
                first_error.get_or_insert(format!("{}: {e}", entry.name));
            }
        }
    }
    if restored > 0 {
        ops.flush_dns_cache();
    }
    if snapshot.adapters.is_empty() {
        let _ = std::fs::remove_file(state_dir.join(SNAPSHOT_FILE));
    } else {
        snapshot.save(state_dir)?; // what failed stays for the next attempt
    }
    match first_error {
        Some(e) => Err(e),
        None => Ok(restored),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn adapter(guid: &str, name: &str, dns: &[&str]) -> AdapterInfo {
        AdapterInfo {
            guid: guid.into(),
            name: name.into(),
            oper_up: true,
            if_type: IF_TYPE_ETHERNET,
            hardware: true,
            ours: false,
            dns: dns.iter().map(|s| ip(s)).collect(),
        }
    }

    /// An operating system in memory: adapters with static settings (registry) and the
    /// servers in effect (static, else a DHCP list).
    type Entry = (AdapterInfo, String, String, Vec<IpAddr>); // info, static v4, static v6, dhcp servers
    type SetCall = (String, Option<String>, Option<String>);

    struct FakeOs {
        adapters: RefCell<Vec<Entry>>,
        sets: RefCell<Vec<SetCall>>,
        flushes: RefCell<usize>,
        fail_set_for: RefCell<Option<String>>,
        list_fails: RefCell<bool>,
    }

    impl FakeOs {
        fn new(list: Vec<(AdapterInfo, &str, &str)>) -> Self {
            let adapters: Vec<_> = list
                .into_iter()
                .map(|(a, v4, v6)| {
                    let dhcp = a.dns.clone();
                    (a, v4.to_string(), v6.to_string(), dhcp)
                })
                .collect();
            Self { adapters: adapters.into(), sets: RefCell::default(), flushes: RefCell::new(0), fail_set_for: RefCell::default(), list_fails: RefCell::new(false) }
        }

        fn effective(&self, guid: &str) -> Vec<IpAddr> {
            let list = self.adapters.borrow();
            let (info, ..) = list.iter().find(|(a, ..)| a.guid == guid).unwrap();
            info.dns.clone()
        }

        fn static_of(&self, guid: &str) -> (String, String) {
            let list = self.adapters.borrow();
            let (_, v4, v6, _) = list.iter().find(|(a, ..)| a.guid == guid).unwrap();
            (v4.clone(), v6.clone())
        }
    }

    impl AdapterOps for FakeOs {
        fn adapters(&self) -> Result<Vec<AdapterInfo>, String> {
            if *self.list_fails.borrow() {
                return Err("GetAdaptersAddresses failed".into());
            }
            Ok(self.adapters.borrow().iter().map(|(a, ..)| a.clone()).collect())
        }

        fn static_servers(&self, guid: &str) -> (String, String) {
            self.static_of(guid)
        }

        fn set_servers(&self, guid: &str, v4: Option<&str>, v6: Option<&str>) -> Result<(), String> {
            if self.fail_set_for.borrow().as_deref() == Some(guid) {
                return Err("access denied".into());
            }
            self.sets.borrow_mut().push((guid.into(), v4.map(Into::into), v6.map(Into::into)));
            let mut list = self.adapters.borrow_mut();
            let (info, s4, s6, dhcp) = list.iter_mut().find(|(a, ..)| a.guid == guid).unwrap();
            let parse = |t: &str| -> Vec<IpAddr> { t.split(',').filter_map(|s| s.parse().ok()).collect() };
            if let Some(v4) = v4 {
                *s4 = v4.to_string();
            }
            if let Some(v6) = v6 {
                *s6 = v6.to_string();
            }
            // in effect: static if set, else DHCP's (per family)
            let mut effective = Vec::new();
            effective.extend(if s4.is_empty() { dhcp.iter().filter(|i| i.is_ipv4()).copied().collect() } else { parse(s4) });
            effective.extend(if s6.is_empty() { dhcp.iter().filter(|i| i.is_ipv6()).copied().collect() } else { parse(s6) });
            info.dns = effective;
            Ok(())
        }

        fn flush_dns_cache(&self) {
            *self.flushes.borrow_mut() += 1;
        }
    }

    const ETH: &str = "{AAAAAAAA-0000-0000-0000-000000000001}";
    const WIFI: &str = "{AAAAAAAA-0000-0000-0000-000000000002}";
    const LISTEN: [&str; 2] = ["127.0.0.1", "::1"];

    fn listen() -> Vec<IpAddr> {
        LISTEN.iter().map(|s| ip(s)).collect()
    }

    fn three_adapters() -> FakeOs {
        let mut wsl = adapter("{AAAAAAAA-0000-0000-0000-000000000003}", "vEthernet (WSL)", &["172.20.0.1"]);
        wsl.hardware = false; // virtual
        let mut tunnel = adapter("{5D3C9B12-7E4A-4F1B-9C60-3A8E2F71D5B4}", "SMP", &["10.77.0.1"]);
        tunnel.ours = true;
        tunnel.hardware = false;
        let mut down = adapter("{AAAAAAAA-0000-0000-0000-000000000004}", "Ethernet 2", &[]);
        down.oper_up = false;
        let mut loopback = adapter("{AAAAAAAA-0000-0000-0000-000000000005}", "Loopback", &[]);
        loopback.if_type = 24;
        FakeOs::new(vec![
            (adapter(ETH, "Ethernet", &["192.168.1.1", "fec0:0:0:ffff::1"]), "", ""),         // DHCP
            (adapter(WIFI, "Wi-Fi", &["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888"]), "8.8.8.8, 8.8.4.4", "2001:4860:4860::8888"), // static
            (wsl, "", ""),
            (tunnel, "", ""),
            (down, "", ""),
            (loopback, "", ""),
        ])
    }

    #[test]
    fn only_up_hardware_ethernet_and_wifi_adapters_count() {
        let os = three_adapters();
        let names: Vec<String> = os.adapters().unwrap().iter().filter(|a| is_physical(a)).map(|a| a.name.clone()).collect();
        assert_eq!(names, ["Ethernet", "Wi-Fi"], "not the virtual one, our tunnel, the one that is down, or the loopback");
        let mut a = adapter("{X}", "x", &[]);
        a.if_type = 71;
        assert!(is_physical(&a));
        a.if_type = 131; // a tunnel type
        assert!(!is_physical(&a));
    }

    #[test]
    fn servers_are_normalized() {
        assert_eq!(normalize_servers("8.8.8.8, 1.1.1.1;9.9.9.9 "), "8.8.8.8,1.1.1.1,9.9.9.9");
        assert_eq!(normalize_servers(""), "");
        assert_eq!(normalize_servers("  "), "");
    }

    #[test]
    fn the_plan_for_each_mode() {
        let entry = snapshot_entry(&adapter("{X}", "x", &["192.168.1.1", "fec0:0:0:ffff::1", "127.0.0.1", "2001:db8::53"]), "", "");
        assert_eq!(entry.prev_v4, ["192.168.1.1"], "ourselves and the site-local default are no fallback");
        assert_eq!(entry.prev_v6, ["2001:db8::53"]);
        assert_eq!(plan(&entry, FailureMode::FailOpen, &listen()), Plan { v4: "127.0.0.1,192.168.1.1".into(), v6: Some("::1,2001:db8::53".into()) });
        assert_eq!(plan(&entry, FailureMode::FailClosed, &listen()), Plan { v4: "127.0.0.1".into(), v6: Some("::1".into()) });
        // no ::1 listener: IPv6 is left alone
        assert_eq!(plan(&entry, FailureMode::FailOpen, &[ip("127.0.0.1")]).v6, None);
        // nothing to fall back to
        let empty = snapshot_entry(&adapter("{X}", "x", &[]), "", "");
        assert_eq!(plan(&empty, FailureMode::FailOpen, &listen()).v4, "127.0.0.1");
    }

    #[test]
    fn pointing_writes_the_snapshot_first_then_sets_each_physical_adapter() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        let report = point(&os, dir.path(), &listen(), FailureMode::FailOpen).unwrap();
        assert_eq!(report.adapters, ["Ethernet", "Wi-Fi"]);
        // only those two were touched, IPv4 and IPv6 each
        let sets = os.sets.borrow();
        assert_eq!(sets.iter().map(|s| s.0.as_str()).collect::<Vec<_>>(), [ETH, WIFI]);
        assert_eq!(sets[0].1.as_deref(), Some("127.0.0.1,192.168.1.1"), "the DHCP servers are the fallback");
        assert_eq!(sets[1].1.as_deref(), Some("127.0.0.1,8.8.8.8,8.8.4.4"), "the static ones too");
        assert_eq!(sets[1].2.as_deref(), Some("::1,2001:4860:4860::8888"));
        assert_eq!(*os.flushes.borrow(), 1, "the resolver cache is flushed once");
        // the snapshot has the ORIGINAL static strings (empty = DHCP)
        let snap = Snapshot::load(dir.path()).unwrap();
        assert_eq!(snap.adapters.len(), 2);
        assert_eq!(snap.adapters[ETH].static_v4, "");
        assert_eq!(snap.adapters[WIFI].static_v4, "8.8.8.8,8.8.4.4");
        assert_eq!(snap.adapters[WIFI].static_v6, "2001:4860:4860::8888");
        assert_eq!(snap.adapters[ETH].prev_v4, ["192.168.1.1"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.path().join(SNAPSHOT_FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(is_ok(&os));
    }

    #[test]
    fn pointing_again_changes_nothing_and_never_overwrites_the_original_snapshot() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        point(&os, dir.path(), &listen(), FailureMode::FailOpen).unwrap();
        let first = Snapshot::load(dir.path()).unwrap();
        let sets = os.sets.borrow().len();
        let flushes = *os.flushes.borrow();
        point(&os, dir.path(), &listen(), FailureMode::FailOpen).unwrap();
        assert_eq!(os.sets.borrow().len(), sets, "already right: no change");
        assert_eq!(*os.flushes.borrow(), flushes);
        assert_eq!(Snapshot::load(dir.path()).unwrap(), first);
        // someone resets one adapter (a DHCP renewal): it is set again, from the ORIGINAL snapshot
        {
            let mut list = os.adapters.borrow_mut();
            list[0].1 = String::new();
            list[0].0.dns = vec![ip("10.9.9.9")]; // a new DHCP server this time
        }
        assert!(!is_ok(&os));
        point(&os, dir.path(), &listen(), FailureMode::FailOpen).unwrap();
        assert!(is_ok(&os));
        assert_eq!(Snapshot::load(dir.path()).unwrap(), first, "the entry we already had is not rewritten with the new DHCP value");
        // switching to fail_closed: loopback only
        point(&os, dir.path(), &listen(), FailureMode::FailClosed).unwrap();
        assert_eq!(os.effective(ETH), [ip("127.0.0.1"), ip("::1")]);
    }

    #[test]
    fn a_crash_leaves_a_snapshot_that_is_not_replaced_by_our_own_settings() {
        // run 1 points the adapters and "crashes"; run 2 starts with the snapshot file and the changed adapters
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        point(&os, dir.path(), &listen(), FailureMode::FailClosed).unwrap();
        // (the static string of the adapter is now ours, yet the snapshot keeps the DHCP original)
        assert_eq!(os.static_of(ETH).0, "127.0.0.1");
        point(&os, dir.path(), &listen(), FailureMode::FailClosed).unwrap();
        assert_eq!(restore(&os, dir.path()).unwrap(), 2);
        assert_eq!(os.static_of(ETH), (String::new(), String::new()), "back to DHCP");
        assert_eq!(os.static_of(WIFI), ("8.8.8.8,8.8.4.4".to_string(), "2001:4860:4860::8888".to_string()));
    }

    #[test]
    fn a_new_adapter_gets_its_own_entry_later() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        point(&os, dir.path(), &listen(), FailureMode::FailOpen).unwrap();
        // the Wi-Fi was off; it comes up
        let mut dock = adapter("{AAAAAAAA-0000-0000-0000-000000000009}", "Ethernet 3", &["10.1.1.1"]);
        dock.hardware = true;
        os.adapters.borrow_mut().push((dock, String::new(), String::new(), vec![ip("10.1.1.1")]));
        assert!(!is_ok(&os), "the new adapter isn't ours yet");
        point(&os, dir.path(), &listen(), FailureMode::FailOpen).unwrap();
        assert!(is_ok(&os));
        let snap = Snapshot::load(dir.path()).unwrap();
        assert_eq!(snap.adapters.len(), 3);
        assert_eq!(snap.adapters["{AAAAAAAA-0000-0000-0000-000000000009}"].prev_v4, ["10.1.1.1"]);
    }

    #[test]
    fn nothing_is_changed_when_the_snapshot_cannot_be_written_or_no_adapter_is_up() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        // the "folder" is a file: the snapshot can't be written
        let blocked = dir.path().join("file");
        std::fs::write(&blocked, b"x").unwrap();
        assert!(point(&os, &blocked, &listen(), FailureMode::FailOpen).is_err());
        assert!(os.sets.borrow().is_empty(), "no change without a snapshot");

        let none = FakeOs::new(vec![(adapter("{X}", "Ethernet", &[]), "", "")]);
        none.adapters.borrow_mut()[0].0.oper_up = false;
        let e = point(&none, dir.path(), &listen(), FailureMode::FailOpen).unwrap_err();
        assert!(e.contains("no physical"), "{e}");
        assert!(!Snapshot::exists(dir.path()));
        *os.list_fails.borrow_mut() = true;
        assert!(point(&os, dir.path(), &listen(), FailureMode::FailOpen).is_err());
        assert!(!is_ok(&os));
    }

    #[test]
    fn one_adapter_failing_does_not_stop_the_others_and_all_failing_is_an_error() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        *os.fail_set_for.borrow_mut() = Some(ETH.into());
        let report = point(&os, dir.path(), &listen(), FailureMode::FailOpen).unwrap();
        assert_eq!(report.adapters, ["Wi-Fi"]);
        assert!(!is_ok(&os), "Ethernet is still not ours: tried again next time");
        // restoring: the Ethernet was never changed, its entry is still restored harmlessly
        *os.fail_set_for.borrow_mut() = None;
        assert_eq!(restore(&os, dir.path()).unwrap(), 2);

        // the only adapter failing: an error
        let dir = tempfile::tempdir().unwrap();
        let single = FakeOs::new(vec![(adapter(ETH, "Ethernet", &["192.168.1.1"]), "", "")]);
        *single.fail_set_for.borrow_mut() = Some(ETH.into());
        let e = point(&single, dir.path(), &listen(), FailureMode::FailOpen).unwrap_err();
        assert!(e.contains("access denied"), "{e}");
    }

    #[test]
    fn restoring_puts_back_the_static_strings_and_deletes_the_file() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        point(&os, dir.path(), &listen(), FailureMode::FailOpen).unwrap();
        let flushes = *os.flushes.borrow();
        // another process (the CLI) restores using only the file
        assert_eq!(restore(&os, dir.path()).unwrap(), 2);
        assert!(!Snapshot::exists(dir.path()));
        let sets = os.sets.borrow();
        let last_two = &sets[sets.len() - 2..];
        assert_eq!(last_two[0], (ETH.to_string(), Some(String::new()), Some(String::new())), "empty = DHCP again");
        assert_eq!(last_two[1], (WIFI.to_string(), Some("8.8.8.8,8.8.4.4".into()), Some("2001:4860:4860::8888".into())));
        assert_eq!(*os.flushes.borrow(), flushes + 1);
        assert_eq!(os.effective(ETH), [ip("192.168.1.1"), ip("fec0:0:0:ffff::1")], "DHCP's servers again");
        // nothing left to do: fine, and fast
        assert_eq!(restore(&os, dir.path()).unwrap(), 0);
    }

    #[test]
    fn restoring_skips_adapters_that_are_gone_and_keeps_failures_for_later() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        point(&os, dir.path(), &listen(), FailureMode::FailOpen).unwrap();
        // the Wi-Fi card is removed; the Ethernet can't be set right now
        os.adapters.borrow_mut().retain(|(a, ..)| a.guid != WIFI);
        *os.fail_set_for.borrow_mut() = Some(ETH.into());
        assert!(restore(&os, dir.path()).is_err());
        let snap = Snapshot::load(dir.path()).unwrap();
        assert_eq!(snap.adapters.keys().collect::<Vec<_>>(), [ETH], "only the failed one stays");
        *os.fail_set_for.borrow_mut() = None;
        assert_eq!(restore(&os, dir.path()).unwrap(), 1);
        assert!(!Snapshot::exists(dir.path()));
        // an unreadable file is dropped instead of blocking everything forever
        std::fs::write(dir.path().join(SNAPSHOT_FILE), b"{broken").unwrap();
        assert_eq!(restore(&os, dir.path()).unwrap(), 0);
        assert!(!Snapshot::exists(dir.path()));
    }

    #[test]
    fn is_ok_looks_at_the_first_ipv4_server_of_every_physical_adapter() {
        let os = three_adapters();
        assert!(!is_ok(&os));
        let dir = tempfile::tempdir().unwrap();
        point(&os, dir.path(), &listen(), FailureMode::FailClosed).unwrap();
        assert!(is_ok(&os), "virtual adapters and our tunnel don't matter");
        os.adapters.borrow_mut()[0].0.dns = vec![ip("192.168.1.1"), ip("127.0.0.1")];
        assert!(!is_ok(&os), "ours must be first");
        // no physical adapter at all: nothing to be wrong
        let none = FakeOs::new(vec![]);
        assert!(is_ok(&none));
    }
}
