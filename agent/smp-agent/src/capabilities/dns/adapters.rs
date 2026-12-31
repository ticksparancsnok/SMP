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
//! * What is written (`plan`): IPv4 `127.0.0.1` and IPv6 `::1` (when the resolver listens on
//!   `::1`), nothing else, in both failure modes. The servers the adapter had are never left
//!   behind ours as a second server: Windows moves to the next server whenever the first one
//!   is slow, and tends to stay there for minutes, so one slow name would be enough to go
//!   around the filter. `fail_open` puts them back only while the resolver can't work (its
//!   listener died, or no route to the sinkhole replies: worker.rs), and points the adapters at
//!   the resolver again afterwards. When the resolver doesn't listen on `::1` (the PC has no
//!   IPv6 loopback, so nobody can listen there), an adapter that has IPv6 DNS servers gets
//!   `::1` alone: nothing answers there, and Windows asks the IPv4 one (the resolver). Its old
//!   IPv6 servers would otherwise be asked as well, around the resolver.
//! * The snapshot (`dns-restore.json` in the state folder, written BEFORE anything is
//!   changed, like every state file of the agent: flushed to the disk before it replaces the
//!   old one, with a `.bak` copy a damaged file is replaced by, readable by
//!   SYSTEM/administrators only): per adapter GUID the static IPv4 and IPv6 name servers as
//!   they were in the registry (an empty string = DHCP), and the servers that were in effect
//!   (for the log; earlier agents used them as `fail_open`'s second server). Loopback addresses (127.0.0.0/8, ::1) are never recorded
//!   or put back: they can only be the resolver itself. An entry for an adapter we already
//!   changed is never overwritten, so applying again after a crash keeps the original values.
//! * Restoring (`restore`) needs only that file: each adapter that exists gets its static
//!   strings back (empty = DHCP again). One that isn't there now (a USB or dock adapter that
//!   is unplugged) but whose TCP/IP settings are still in the registry gets them written there
//!   directly, so it has its own DNS again when it is plugged in; an entry is dropped only when
//!   those settings are gone (the adapter was removed). Entries that failed stay in the file
//!   for the next attempt, and it is deleted when nothing is left. A file that can't be read
//!   at all (nor its backup) is moved aside as `dns-restore.json.damaged`.
//! * `is_ok`: every physical adapter's IPv4 DNS servers are 127.0.0.1 only, and its IPv6 ones
//!   (if it has any) ::1 only: a server added behind ours (by an earlier agent's `fail_open`,
//!   say) is taken away again.
//!
//! What it doesn't do: follow DHCP changes while the resolver is the adapter's server (what is
//! put back is what the adapter had when it was first pointed at us).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::backend::AdapterReport;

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
    /// The adapter's TCP/IP settings are in the registry, whether it is there now or not.
    fn known(&self, guid: &str) -> bool;
    /// Write the static name servers of an adapter that isn't there now straight into its
    /// registry settings (as `static_servers` reads them): Windows uses them when it is back.
    fn store_servers(&self, guid: &str, v4: &str, v6: &str) -> Result<(), String>;
    fn flush_dns_cache(&self);
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterSnapshot {
    pub name: String,
    /// Static IPv4 name servers before us ("" = DHCP).
    pub static_v4: String,
    pub static_v6: String,
    /// The servers in effect before us (for the log: no longer put behind ours).
    pub prev_v4: Vec<String>,
    pub prev_v6: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub version: u32,
    pub adapters: BTreeMap<String, AdapterSnapshot>,
}

impl Snapshot {
    /// None: there is no snapshot. A damaged file is replaced by its backup
    /// (core/state.rs, read_file). One that can't be used at all (nor its backup) is moved
    /// aside as `dns-restore.json.damaged`, kept for a person to look at, and counts as none;
    /// an error only when it can't even be moved (then nothing may overwrite it).
    pub fn load(state_dir: &Path) -> Result<Option<Snapshot>, String> {
        let path = state_dir.join(SNAPSHOT_FILE);
        match crate::core::state::read_file(&path, |bytes| Ok(serde_json::from_slice(bytes)?)) {
            Ok(snapshot) => Ok(snapshot),
            Err(e) => match crate::core::state::set_aside(&path) {
                Ok(aside) => {
                    log::warn!("dns: {e:#}; it is kept as {}, the original DNS settings in it are not used", aside.display());
                    Ok(None)
                }
                Err(e2) => Err(format!("{e:#} (and it can't be moved aside: {e2})")),
            },
        }
    }

    /// Flushed to the disk before it replaces the old file, with a backup, readable by
    /// SYSTEM/administrators only (core/state.rs, write_file).
    pub fn save(&self, state_dir: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| format!("writing {SNAPSHOT_FILE}: {e}"))?;
        crate::core::state::write_file(&state_dir.join(SNAPSHOT_FILE), &bytes).map_err(|e| format!("{e:#}"))
    }

    pub fn exists(state_dir: &Path) -> bool {
        state_dir.join(SNAPSHOT_FILE).exists()
    }

    /// Done with: the file and its backup are deleted.
    fn remove(state_dir: &Path) {
        if let Err(e) = crate::core::state::remove_file(&state_dir.join(SNAPSHOT_FILE)) {
            if e.kind() != std::io::ErrorKind::NotFound {
                log::warn!("dns: can't delete {SNAPSHOT_FILE}: {e}");
            }
        }
    }
}

/// "8.8.8.8, 1.1.1.1;9.9.9.9" -> "8.8.8.8,1.1.1.1,9.9.9.9" (the registry has commas or spaces).
pub fn normalize_servers(text: &str) -> String {
    text.split([',', ';', ' ', '\t', '\0']).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(",")
}

/// 127.0.0.0/8, ::1 (also written as ::ffff:127.x.y.z): where the resolver listens.
fn is_loopback(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
    }
}

/// A static name server string without loopback addresses. Such an address is the resolver
/// itself (left in the registry by a run that crashed after losing its snapshot, say), never
/// a server to go back to: restoring it would leave the PC asking a listener that is gone.
/// What remains, if anything, is kept ("" = DHCP).
fn without_loopback(text: &str) -> String {
    let servers = normalize_servers(text);
    servers.split(',').filter(|s| !s.is_empty() && !s.parse::<IpAddr>().is_ok_and(|ip| is_loopback(&ip))).collect::<Vec<_>>().join(",")
}

/// Servers worth keeping as a fallback: not ourselves, not "nothing", not the deprecated
/// site-local defaults Windows lists for adapters without IPv6 DNS (fec0:0:0:ffff::1).
fn usable_fallback(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !is_loopback(ip) && !v4.is_unspecified(),
        IpAddr::V6(v6) => !is_loopback(ip) && !v6.is_unspecified() && (v6.segments()[0] & 0xFFC0) != 0xFEC0,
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
    AdapterSnapshot { name: a.name.clone(), static_v4: without_loopback(static_v4), static_v6: without_loopback(static_v6), prev_v4, prev_v6 }
}

/// What to set on one adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub v4: String,
    pub v6: Option<String>,
}

/// Our loopback addresses only (see the top of this file: never a second server behind them).
pub fn plan(listen: &[IpAddr]) -> Plan {
    let ours = |want_v6: bool| -> String {
        listen.iter().filter(|ip| ip.is_ipv6() == want_v6 && ip.is_loopback()).map(IpAddr::to_string).collect::<Vec<_>>().join(",")
    };
    let v6 = ours(true);
    Plan { v4: ours(false), v6: (!v6.is_empty()).then_some(v6) }
}

fn already_set(a: &AdapterInfo, p: &Plan) -> bool {
    let list = |text: &str| -> Vec<IpAddr> { text.split(',').filter_map(|s| s.parse().ok()).collect() };
    let current = |v6: bool| -> Vec<IpAddr> { a.dns.iter().filter(|ip| ip.is_ipv6() == v6).copied().collect() };
    current(false) == list(&p.v4) && p.v6.as_deref().is_none_or(|v6| current(true) == list(v6))
}

/// An IPv6 DNS server that can answer: not the deprecated site-local defaults Windows lists
/// for adapters without IPv6 DNS (fec0:0:0:ffff::1-3), which nothing answers on.
fn real_v6(ip: &&IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xFFC0) != 0xFEC0)
}

/// The adapter has IPv6 DNS servers other than ours.
fn foreign_v6(a: &AdapterInfo) -> bool {
    a.dns.iter().filter(real_v6).any(|ip| *ip != IpAddr::V6(Ipv6Addr::LOCALHOST))
}

/// The adapter asks the resolver and nobody else: 127.0.0.1 is its first IPv4 server, with no
/// other behind it, and its IPv6 servers, if it has any, are ::1 alone.
fn is_ours_only(a: &AdapterInfo) -> bool {
    a.dns.iter().find(|ip| ip.is_ipv4()) == Some(&IpAddr::V4(Ipv4Addr::LOCALHOST))
        && a.dns.iter().filter(|ip| ip.is_ipv4()).all(is_loopback)
        && a.dns.iter().filter(real_v6).all(|ip| *ip == IpAddr::V6(Ipv6Addr::LOCALHOST))
}

/// Are the settings still ours? Every physical adapter asks the resolver alone (127.0.0.1, and
/// ::1 if it has IPv6 servers).
pub fn is_ok(ops: &dyn AdapterOps) -> bool {
    match ops.adapters() {
        Ok(all) => all.iter().filter(|a| is_physical(a)).all(is_ours_only),
        Err(_) => false,
    }
}

/// Point the physical adapters at the resolver. The snapshot is written before the first
/// change; nothing is changed if it can't be.
pub fn point(ops: &dyn AdapterOps, state_dir: &Path, listen: &[IpAddr]) -> Result<AdapterReport, String> {
    let all = ops.adapters()?;
    let physical: Vec<&AdapterInfo> = all.iter().filter(|a| is_physical(a)).collect();
    if physical.is_empty() {
        return Err("no physical network adapter is up".into());
    }
    let mut snapshot = Snapshot::load(state_dir)?.unwrap_or(Snapshot { version: 1, adapters: BTreeMap::new() });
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
        if !snapshot.adapters.contains_key(&a.guid) {
            continue;
        }
        let mut p = plan(listen);
        if p.v6.is_none() && foreign_v6(a) {
            // no ::1 listener: the adapter's IPv6 servers would be asked around the resolver
            p.v6 = Some(Ipv6Addr::LOCALHOST.to_string());
        }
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
    // (a file that can't be read at all is moved aside: it would only be tried again and again)
    let Some(mut snapshot) = Snapshot::load(state_dir)? else { return Ok(0) };
    let existing: Vec<String> = ops.adapters()?.into_iter().map(|a| a.guid).collect();
    let mut restored = 0;
    let mut first_error = None;
    let guids: Vec<String> = snapshot.adapters.keys().cloned().collect();
    for guid in guids {
        let Some(entry) = snapshot.adapters.get(&guid) else { continue };
        // (an older agent may have recorded the resolver itself: never put back)
        let (v4, v6) = (without_loopback(&entry.static_v4), without_loopback(&entry.static_v6));
        let result = if existing.iter().any(|g| g.eq_ignore_ascii_case(&guid)) {
            ops.set_servers(&guid, Some(&v4), Some(&v6))
        } else if ops.known(&guid) {
            // not plugged in now: into its registry settings, for when it is
            ops.store_servers(&guid, &v4, &v6)
        } else {
            snapshot.adapters.remove(&guid); // the adapter is gone for good: nothing to put back
            continue;
        };
        match result {
            Ok(()) => {
                restored += 1;
                snapshot.adapters.remove(&guid);
            }
            Err(e) => {
                log::warn!("dns: can't restore the DNS servers of {}: {e}", entry.name);
                // At least for after the next restart of Windows: an uninstall deletes this record in a moment.
                if let Err(e) = ops.store_servers(&guid, &v4, &v6) {
                    log::warn!("dns: ... nor write them into its settings: {e}");
                }
                first_error.get_or_insert(format!("{}: {e}", entry.name));
            }
        }
    }
    if restored > 0 {
        ops.flush_dns_cache();
    }
    if snapshot.adapters.is_empty() {
        Snapshot::remove(state_dir);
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
        /// Adapters whose registry settings are gone too (removed, not just unplugged).
        removed: RefCell<Vec<String>>,
        /// What `store_servers` wrote, per adapter.
        stored: RefCell<Vec<SetCall>>,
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
            Self {
                adapters: adapters.into(), sets: RefCell::default(), flushes: RefCell::new(0), fail_set_for: RefCell::default(),
                list_fails: RefCell::new(false), removed: RefCell::default(), stored: RefCell::default(),
            }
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

        fn known(&self, guid: &str) -> bool {
            !self.removed.borrow().iter().any(|g| g == guid)
        }

        fn store_servers(&self, guid: &str, v4: &str, v6: &str) -> Result<(), String> {
            if self.fail_set_for.borrow().as_deref() == Some(guid) {
                return Err("access denied".into());
            }
            self.stored.borrow_mut().push((guid.into(), Some(v4.into()), Some(v6.into())));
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
    fn the_plan_is_the_resolver_alone_never_a_second_server() {
        let entry = snapshot_entry(&adapter("{X}", "x", &["192.168.1.1", "fec0:0:0:ffff::1", "127.0.0.1", "2001:db8::53"]), "", "");
        assert_eq!(entry.prev_v4, ["192.168.1.1"], "ourselves and the site-local default aren't recorded");
        assert_eq!(entry.prev_v6, ["2001:db8::53"]);
        // a second server behind ours is where Windows goes when one name is slow: none, ever
        assert_eq!(plan(&listen()), Plan { v4: "127.0.0.1".into(), v6: Some("::1".into()) });
        // no ::1 listener: IPv6 is left to `point`
        assert_eq!(plan(&[ip("127.0.0.1")]).v6, None);
    }

    #[test]
    fn pointing_writes_the_snapshot_first_then_sets_each_physical_adapter() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        let report = point(&os, dir.path(), &listen()).unwrap();
        assert_eq!(report.adapters, ["Ethernet", "Wi-Fi"]);
        // only those two were touched, IPv4 and IPv6 each
        let sets = os.sets.borrow();
        assert_eq!(sets.iter().map(|s| s.0.as_str()).collect::<Vec<_>>(), [ETH, WIFI]);
        assert_eq!(sets[0].1.as_deref(), Some("127.0.0.1"), "the DHCP servers aren't kept behind ours");
        assert_eq!(sets[1].1.as_deref(), Some("127.0.0.1"), "nor the static ones");
        assert_eq!(sets[1].2.as_deref(), Some("::1"));
        assert_eq!(*os.flushes.borrow(), 1, "the resolver cache is flushed once");
        // the snapshot has the ORIGINAL static strings (empty = DHCP)
        let snap = Snapshot::load(dir.path()).unwrap().unwrap();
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
        point(&os, dir.path(), &listen()).unwrap();
        let first = Snapshot::load(dir.path()).unwrap().unwrap();
        let sets = os.sets.borrow().len();
        let flushes = *os.flushes.borrow();
        point(&os, dir.path(), &listen()).unwrap();
        assert_eq!(os.sets.borrow().len(), sets, "already right: no change");
        assert_eq!(*os.flushes.borrow(), flushes);
        assert_eq!(Snapshot::load(dir.path()).unwrap().unwrap(), first);
        // someone resets one adapter (a DHCP renewal): it is set again, from the ORIGINAL snapshot
        {
            let mut list = os.adapters.borrow_mut();
            list[0].1 = String::new();
            list[0].0.dns = vec![ip("10.9.9.9")]; // a new DHCP server this time
        }
        assert!(!is_ok(&os));
        point(&os, dir.path(), &listen()).unwrap();
        assert!(is_ok(&os));
        assert_eq!(Snapshot::load(dir.path()).unwrap().unwrap(), first, "the entry we already had is not rewritten with the new DHCP value");
        assert_eq!(os.effective(ETH), [ip("127.0.0.1"), ip("::1")]);
    }

    #[test]
    fn a_fallback_server_an_earlier_agent_left_behind_ours_is_taken_away() {
        // an earlier agent's fail_open kept the old servers behind ours
        let os = FakeOs::new(vec![(adapter(ETH, "Ethernet", &["127.0.0.1", "192.168.1.1", "::1", "2001:db8::53"]), "127.0.0.1,192.168.1.1", "::1,2001:db8::53")]);
        let dir = tempfile::tempdir().unwrap();
        let old = format!(
            r#"{{"version": 1, "adapters": {{"{ETH}": {{"name": "Ethernet", "static_v4": "", "static_v6": "",
                "prev_v4": ["192.168.1.1"], "prev_v6": ["2001:db8::53"]}}}}}}"#
        );
        std::fs::write(dir.path().join(SNAPSHOT_FILE), old).unwrap();
        assert!(!is_ok(&os), "a second server is not ours");
        point(&os, dir.path(), &listen()).unwrap();
        assert_eq!(os.effective(ETH), [ip("127.0.0.1"), ip("::1")]);
        assert!(is_ok(&os));
        // the original settings are still what is put back
        assert_eq!(restore(&os, dir.path()).unwrap(), 1);
        assert_eq!(os.static_of(ETH), (String::new(), String::new()));
    }

    #[test]
    fn a_crash_leaves_a_snapshot_that_is_not_replaced_by_our_own_settings() {
        // run 1 points the adapters and "crashes"; run 2 starts with the snapshot file and the changed adapters
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        point(&os, dir.path(), &listen()).unwrap();
        // (the static string of the adapter is now ours, yet the snapshot keeps the DHCP original)
        assert_eq!(os.static_of(ETH).0, "127.0.0.1");
        point(&os, dir.path(), &listen()).unwrap();
        assert_eq!(restore(&os, dir.path()).unwrap(), 2);
        assert_eq!(os.static_of(ETH), (String::new(), String::new()), "back to DHCP");
        assert_eq!(os.static_of(WIFI), ("8.8.8.8,8.8.4.4".to_string(), "2001:4860:4860::8888".to_string()));
    }

    #[test]
    fn a_new_adapter_gets_its_own_entry_later() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        point(&os, dir.path(), &listen()).unwrap();
        // the Wi-Fi was off; it comes up
        let mut dock = adapter("{AAAAAAAA-0000-0000-0000-000000000009}", "Ethernet 3", &["10.1.1.1"]);
        dock.hardware = true;
        os.adapters.borrow_mut().push((dock, String::new(), String::new(), vec![ip("10.1.1.1")]));
        assert!(!is_ok(&os), "the new adapter isn't ours yet");
        point(&os, dir.path(), &listen()).unwrap();
        assert!(is_ok(&os));
        let snap = Snapshot::load(dir.path()).unwrap().unwrap();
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
        assert!(point(&os, &blocked, &listen()).is_err());
        assert!(os.sets.borrow().is_empty(), "no change without a snapshot");

        let none = FakeOs::new(vec![(adapter("{X}", "Ethernet", &[]), "", "")]);
        none.adapters.borrow_mut()[0].0.oper_up = false;
        let e = point(&none, dir.path(), &listen()).unwrap_err();
        assert!(e.contains("no physical"), "{e}");
        assert!(!Snapshot::exists(dir.path()));
        *os.list_fails.borrow_mut() = true;
        assert!(point(&os, dir.path(), &listen()).is_err());
        assert!(!is_ok(&os));
    }

    #[test]
    fn one_adapter_failing_does_not_stop_the_others_and_all_failing_is_an_error() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        *os.fail_set_for.borrow_mut() = Some(ETH.into());
        let report = point(&os, dir.path(), &listen()).unwrap();
        assert_eq!(report.adapters, ["Wi-Fi"]);
        assert!(!is_ok(&os), "Ethernet is still not ours: tried again next time");
        // restoring: the Ethernet was never changed, its entry is still restored harmlessly
        *os.fail_set_for.borrow_mut() = None;
        assert_eq!(restore(&os, dir.path()).unwrap(), 2);

        // the only adapter failing: an error
        let dir = tempfile::tempdir().unwrap();
        let single = FakeOs::new(vec![(adapter(ETH, "Ethernet", &["192.168.1.1"]), "", "")]);
        *single.fail_set_for.borrow_mut() = Some(ETH.into());
        let e = point(&single, dir.path(), &listen()).unwrap_err();
        assert!(e.contains("access denied"), "{e}");
    }

    #[test]
    fn restoring_puts_back_the_static_strings_and_deletes_the_file() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        point(&os, dir.path(), &listen()).unwrap();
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
        point(&os, dir.path(), &listen()).unwrap();
        // the Wi-Fi card is removed (its settings with it); the Ethernet can't be set right now
        os.adapters.borrow_mut().retain(|(a, ..)| a.guid != WIFI);
        os.removed.borrow_mut().push(WIFI.into());
        *os.fail_set_for.borrow_mut() = Some(ETH.into());
        assert!(restore(&os, dir.path()).is_err());
        let snap = Snapshot::load(dir.path()).unwrap().unwrap();
        assert_eq!(snap.adapters.keys().collect::<Vec<_>>(), [ETH], "only the failed one stays");
        *os.fail_set_for.borrow_mut() = None;
        assert_eq!(restore(&os, dir.path()).unwrap(), 1);
        assert!(!Snapshot::exists(dir.path()));
        assert!(os.stored.borrow().is_empty(), "nothing written for an adapter that is gone");
        assert!(!dir.path().join("dns-restore.json.bak").exists(), "the backup goes with it");
        // a file that can't be read at all (nor its backup) is moved aside instead of blocking
        // everything forever, and kept
        std::fs::write(dir.path().join(SNAPSHOT_FILE), b"{broken").unwrap();
        assert_eq!(restore(&os, dir.path()).unwrap(), 0);
        assert!(!Snapshot::exists(dir.path()));
        assert_eq!(std::fs::read(dir.path().join("dns-restore.json.damaged")).unwrap(), b"{broken");
    }

    #[test]
    fn a_damaged_snapshot_is_replaced_by_its_backup() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        point(&os, dir.path(), &listen()).unwrap();
        let path = dir.path().join(SNAPSHOT_FILE);
        assert!(dir.path().join("dns-restore.json.bak").exists());
        std::fs::write(&path, vec![0u8; 200]).unwrap(); // what a power cut can leave
        // pointing again keeps the originals (from the backup), not what the adapters have now
        point(&os, dir.path(), &listen()).unwrap();
        assert_eq!(std::fs::read(dir.path().join("dns-restore.json.damaged")).unwrap(), vec![0u8; 200], "kept aside");
        assert_eq!(Snapshot::load(dir.path()).unwrap().unwrap().adapters[WIFI].static_v4, "8.8.8.8,8.8.4.4");
        // and restoring from a damaged file uses the backup too
        std::fs::write(&path, b"{\"version\": 1, \"adap").unwrap();
        assert_eq!(restore(&os, dir.path()).unwrap(), 2);
        assert_eq!(os.static_of(ETH), (String::new(), String::new()), "back to DHCP");
        assert_eq!(os.static_of(WIFI), ("8.8.8.8,8.8.4.4".to_string(), "2001:4860:4860::8888".to_string()));
        assert!(!Snapshot::exists(dir.path()));
        // no temporary files are left behind
        let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".tmp")).collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn a_snapshot_file_of_an_earlier_agent_is_read_as_it_is() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        // as an earlier agent wrote it: no backup next to it
        let old = format!(
            r#"{{"version": 1, "adapters": {{"{WIFI}": {{"name": "Wi-Fi", "static_v4": "8.8.8.8,8.8.4.4",
                "static_v6": "2001:4860:4860::8888", "prev_v4": ["8.8.8.8", "8.8.4.4"], "prev_v6": ["2001:4860:4860::8888"]}}}}}}"#
        );
        std::fs::write(dir.path().join(SNAPSHOT_FILE), &old).unwrap();
        let snap = Snapshot::load(dir.path()).unwrap().unwrap();
        assert_eq!(snap.adapters[WIFI].prev_v4, ["8.8.8.8", "8.8.4.4"]);
        assert_eq!(std::fs::read_to_string(dir.path().join("dns-restore.json.bak")).unwrap(), old, "a backup from now on");
        point(&os, dir.path(), &listen()).unwrap();
        assert_eq!(Snapshot::load(dir.path()).unwrap().unwrap().adapters[WIFI], snap.adapters[WIFI], "the entry it had is kept");
    }

    #[test]
    fn the_resolver_itself_is_never_recorded_or_restored_as_an_original_server() {
        // a run that lost its snapshot (or an older agent) left our loopback servers in the registry
        let os = FakeOs::new(vec![
            (adapter(ETH, "Ethernet", &["127.0.0.1", "192.168.1.1", "::1"]), "127.0.0.1,192.168.1.1", "::1"),
            (adapter(WIFI, "Wi-Fi", &["127.0.0.1", "::1"]), "127.0.0.1", "::1"),
        ]);
        let dir = tempfile::tempdir().unwrap();
        point(&os, dir.path(), &listen()).unwrap();
        let snap = Snapshot::load(dir.path()).unwrap().unwrap();
        assert_eq!((snap.adapters[ETH].static_v4.as_str(), snap.adapters[ETH].static_v6.as_str()), ("192.168.1.1", ""));
        assert_eq!((snap.adapters[WIFI].static_v4.as_str(), snap.adapters[WIFI].static_v6.as_str()), ("", ""), "DHCP rather than ourselves");
        assert_eq!(snap.adapters[ETH].prev_v4, ["192.168.1.1"]);
        assert!(snap.adapters[WIFI].prev_v4.is_empty() && snap.adapters[WIFI].prev_v6.is_empty());
        restore(&os, dir.path()).unwrap();
        assert_eq!(os.static_of(ETH), ("192.168.1.1".to_string(), String::new()));
        assert_eq!(os.static_of(WIFI), (String::new(), String::new()));

        // a snapshot that has them anyway (written by an earlier agent): they aren't put back
        let old = format!(
            r#"{{"version": 1, "adapters": {{"{ETH}": {{"name": "Ethernet", "static_v4": "127.0.0.1, 127.0.0.53,10.0.0.1",
                "static_v6": "::1 ::ffff:127.0.0.1", "prev_v4": [], "prev_v6": []}}}}}}"#
        );
        std::fs::write(dir.path().join(SNAPSHOT_FILE), old).unwrap();
        assert_eq!(restore(&os, dir.path()).unwrap(), 1);
        assert_eq!(os.static_of(ETH), ("10.0.0.1".to_string(), String::new()));
        // anything else is kept as it was written
        assert_eq!(without_loopback("8.8.8.8; 2001:db8::53 128.0.0.1"), "8.8.8.8,2001:db8::53,128.0.0.1");
        assert_eq!(without_loopback(""), "");
    }

    #[test]
    fn an_adapter_that_is_unplugged_gets_its_settings_back_in_the_registry() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        point(&os, dir.path(), &listen()).unwrap();
        // the Wi-Fi (a USB adapter, say) is unplugged: not listed, but its settings are still there
        os.adapters.borrow_mut().retain(|(a, ..)| a.guid != WIFI);
        *os.fail_set_for.borrow_mut() = Some(WIFI.into());
        assert!(restore(&os, dir.path()).is_err(), "writing them failed: tried again later");
        assert_eq!(Snapshot::load(dir.path()).unwrap().unwrap().adapters.keys().collect::<Vec<_>>(), [WIFI], "its original is kept");
        *os.fail_set_for.borrow_mut() = None;
        assert_eq!(restore(&os, dir.path()).unwrap(), 1);
        assert_eq!(
            *os.stored.borrow(),
            [(WIFI.to_string(), Some("8.8.8.8,8.8.4.4".to_string()), Some("2001:4860:4860::8888".to_string()))],
            "its original static servers, straight into the registry"
        );
        assert!(!Snapshot::exists(dir.path()));
    }

    #[test]
    fn without_a_listener_on_ipv6_the_adapters_ipv6_servers_are_taken_away() {
        let os = three_adapters();
        let dir = tempfile::tempdir().unwrap();
        let v4_only = [ip("127.0.0.1")];
        point(&os, dir.path(), &v4_only).unwrap();
        // the Wi-Fi had a real IPv6 server: replaced by ::1, where nothing answers
        assert_eq!(os.static_of(WIFI).1, "::1");
        assert!(!os.effective(WIFI).contains(&ip("2001:4860:4860::8888")));
        // the Ethernet had only Windows' site-local defaults: IPv6 left alone
        assert_eq!(os.static_of(ETH).1, "");
        assert!(is_ok(&os));
        // an adapter that gets an IPv6 server later (a router advertisement) is no longer ours
        os.adapters.borrow_mut()[0].0.dns.push(ip("2001:db8::53"));
        assert!(!is_ok(&os));
        point(&os, dir.path(), &v4_only).unwrap();
        assert!(is_ok(&os));
        // and restoring puts the original IPv6 settings back
        restore(&os, dir.path()).unwrap();
        assert_eq!(os.static_of(WIFI).1, "2001:4860:4860::8888");
    }

    #[test]
    fn is_ok_wants_the_resolver_alone_on_every_physical_adapter() {
        let os = three_adapters();
        assert!(!is_ok(&os));
        let dir = tempfile::tempdir().unwrap();
        point(&os, dir.path(), &listen()).unwrap();
        assert!(is_ok(&os), "virtual adapters and our tunnel don't matter");
        os.adapters.borrow_mut()[0].0.dns = vec![ip("192.168.1.1"), ip("127.0.0.1")];
        assert!(!is_ok(&os), "ours must be first");
        // IPv6 too: the router's IPv6 server in front of ::1 goes around the resolver
        os.adapters.borrow_mut()[0].0.dns = vec![ip("127.0.0.1"), ip("2001:db8::53"), ip("::1")];
        assert!(!is_ok(&os), "::1 must be the first IPv6 server");
        os.adapters.borrow_mut()[0].0.dns = vec![ip("127.0.0.1"), ip("fec0:0:0:ffff::1")];
        assert!(is_ok(&os), "Windows' site-local defaults answer nothing");
        os.adapters.borrow_mut()[0].0.dns = vec![ip("127.0.0.1"), ip("::1"), ip("2001:db8::53")];
        assert!(!is_ok(&os), "a server behind ::1 is asked around the resolver");
        os.adapters.borrow_mut()[0].0.dns = vec![ip("127.0.0.1"), ip("192.168.1.1"), ip("::1")];
        assert!(!is_ok(&os), "so is one behind 127.0.0.1");
        // no physical adapter at all: nothing to be wrong
        let none = FakeOs::new(vec![]);
        assert!(is_ok(&none));
    }
}
