// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The browsers' own secure DNS (DNS over HTTPS) bypasses the PC's DNS settings, so the
//! resolver switches it off by machine policy (HKLM, the places the browsers read their
//! enterprise policies from):
//!
//! | browser | key | value | data |
//! |---|---|---|---|
//! | Chrome  | `SOFTWARE\Policies\Google\Chrome` | `DnsOverHttpsMode` | REG_SZ `off` |
//! | Edge    | `SOFTWARE\Policies\Microsoft\Edge` | `DnsOverHttpsMode` | REG_SZ `off` |
//! | Firefox | `SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS` | `Enabled` | REG_DWORD 0 |
//! | Firefox | the same | `Locked` | REG_DWORD 1 |
//!
//! Rules (`apply`, plain functions over `PolicyOps`, tested on Linux):
//!   * on: a value is written only when it does not exist. An existing value belongs to
//!     the school's group policy (or the user's): it is left alone and reported.
//!   * what we wrote is recorded in `HKLM\SOFTWARE\SMP\AgentDnsPolicies` (one value per
//!     policy value, holding the data we wrote);
//!   * off: a value we recorded is deleted only when it still holds exactly what we wrote
//!     (someone changed it since: it isn't ours any more); the record goes either way.

use std::borrow::Cow;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    Str(Cow<'static, str>),
    Dword(u32),
}

impl Data {
    /// A string value (const: the table below).
    pub const fn s(text: &'static str) -> Data {
        Data::Str(Cow::Borrowed(text))
    }

    /// The text recorded in the marker key.
    pub fn marker(&self) -> String {
        match self {
            Data::Str(s) => s.to_string(),
            Data::Dword(d) => d.to_string(),
        }
    }
}

pub struct Policy {
    /// The name of the value in the marker key.
    pub mark: &'static str,
    pub key: &'static str,
    pub name: &'static str,
    pub data: Data,
}

#[cfg_attr(not(windows), allow(dead_code))] // the registry key of the Windows backend
pub const MARKER_KEY: &str = r"SOFTWARE\SMP\AgentDnsPolicies";

pub const POLICIES: [Policy; 4] = [
    Policy { mark: "chrome_doh_mode", key: r"SOFTWARE\Policies\Google\Chrome", name: "DnsOverHttpsMode", data: Data::s("off") },
    Policy { mark: "edge_doh_mode", key: r"SOFTWARE\Policies\Microsoft\Edge", name: "DnsOverHttpsMode", data: Data::s("off") },
    Policy { mark: "firefox_doh_enabled", key: r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", name: "Enabled", data: Data::Dword(0) },
    Policy { mark: "firefox_doh_locked", key: r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", name: "Locked", data: Data::Dword(1) },
];

/// The registry (HKLM), as thin as it can be.
pub trait PolicyOps {
    /// The value's data, if it exists (a string or a DWORD).
    fn get(&self, key: &str, name: &str) -> Option<Data>;
    fn set(&self, key: &str, name: &str, data: &Data) -> Result<(), String>;
    fn delete(&self, key: &str, name: &str);
    fn get_mark(&self, mark: &str) -> Option<String>;
    fn set_mark(&self, mark: &str, text: &str) -> Result<(), String>;
    fn delete_mark(&self, mark: &str);
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Values we wrote (or had written before and still hold).
    pub ours: Vec<String>,
    /// Values that already exist and were left alone.
    pub left_alone: Vec<String>,
}

fn label(p: &Policy) -> String {
    format!(r"HKLM\{}\{}", p.key, p.name)
}

/// Same data? (a string value read back from the registry may differ in case only)
fn same(a: &Data, b: &Data) -> bool {
    match (a, b) {
        (Data::Str(x), Data::Str(y)) => x.eq_ignore_ascii_case(y),
        _ => a == b,
    }
}

/// Write the values that don't exist yet.
pub fn on(ops: &dyn PolicyOps) -> Result<Report, String> {
    let mut report = Report::default();
    for p in &POLICIES {
        match ops.get(p.key, p.name) {
            None => {
                // marker first: a crash between the two leaves a marker for a value that
                // doesn't exist (harmless), never a value of ours that nothing records
                ops.set_mark(p.mark, &p.data.marker())?;
                if let Err(e) = ops.set(p.key, p.name, &p.data) {
                    ops.delete_mark(p.mark);
                    return Err(format!("writing {}: {e}", label(p)));
                }
                report.ours.push(label(p));
            }
            Some(existing) if ops.get_mark(p.mark).is_some() && same(&existing, &p.data) => report.ours.push(label(p)),
            Some(_) => report.left_alone.push(label(p)),
        }
    }
    Ok(report)
}

/// Take back what we wrote and that still holds what we wrote.
pub fn off(ops: &dyn PolicyOps) -> Report {
    let mut report = Report::default();
    for p in &POLICIES {
        if ops.get_mark(p.mark).is_none() {
            continue;
        }
        if ops.get(p.key, p.name).is_some_and(|now| same(&now, &p.data)) {
            ops.delete(p.key, p.name);
            report.ours.push(label(p));
        } else {
            report.left_alone.push(label(p)); // changed (or gone) since: not ours any more
        }
        ops.delete_mark(p.mark);
    }
    report
}

pub fn apply(ops: &dyn PolicyOps, turn_on: bool) -> Result<Report, String> {
    if turn_on {
        on(ops)
    } else {
        Ok(off(ops))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeRegistry {
        values: RefCell<HashMap<(String, String), Data>>,
        marks: RefCell<HashMap<String, String>>,
        fail_set: RefCell<bool>,
    }

    impl PolicyOps for FakeRegistry {
        fn get(&self, key: &str, name: &str) -> Option<Data> {
            self.values.borrow().get(&(key.into(), name.into())).cloned()
        }

        fn set(&self, key: &str, name: &str, data: &Data) -> Result<(), String> {
            if *self.fail_set.borrow() {
                return Err("access denied".into());
            }
            self.values.borrow_mut().insert((key.into(), name.into()), data.clone());
            Ok(())
        }

        fn delete(&self, key: &str, name: &str) {
            self.values.borrow_mut().remove(&(key.into(), name.into()));
        }

        fn get_mark(&self, mark: &str) -> Option<String> {
            self.marks.borrow().get(mark).cloned()
        }

        fn set_mark(&self, mark: &str, text: &str) -> Result<(), String> {
            self.marks.borrow_mut().insert(mark.into(), text.into());
            Ok(())
        }

        fn delete_mark(&self, mark: &str) {
            self.marks.borrow_mut().remove(mark);
        }
    }

    fn put(reg: &FakeRegistry, p: &Policy, data: Data) {
        reg.values.borrow_mut().insert((p.key.into(), p.name.into()), data);
    }

    #[test]
    fn nothing_there_all_four_values_are_written_and_recorded() {
        let reg = FakeRegistry::default();
        let report = on(&reg).unwrap();
        assert_eq!(report.ours.len(), 4);
        assert!(report.left_alone.is_empty());
        assert_eq!(reg.get(r"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode"), Some(Data::s("off")));
        assert_eq!(reg.get(r"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode"), Some(Data::s("off")));
        assert_eq!(reg.get(r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Enabled"), Some(Data::Dword(0)));
        assert_eq!(reg.get(r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Locked"), Some(Data::Dword(1)));
        assert_eq!(reg.marks.borrow().len(), 4);
        assert_eq!(reg.get_mark("firefox_doh_locked").as_deref(), Some("1"));
        // again: the same, nothing new
        let again = on(&reg).unwrap();
        assert_eq!((again.ours.len(), again.left_alone.len()), (4, 0));
    }

    #[test]
    fn a_value_that_exists_is_the_schools_and_is_never_touched() {
        let reg = FakeRegistry::default();
        put(&reg, &POLICIES[0], Data::s("secure")); // the school's GPO wants secure DNS for Chrome
        put(&reg, &POLICIES[2], Data::Dword(0)); // and Firefox's Enabled is already 0 (not by us)
        let report = on(&reg).unwrap();
        assert_eq!(report.left_alone.len(), 2, "{report:?}");
        assert_eq!(reg.get(POLICIES[0].key, POLICIES[0].name), Some(Data::s("secure")), "not overwritten");
        assert_eq!(reg.get_mark("chrome_doh_mode"), None, "and not recorded as ours");
        assert_eq!(reg.get_mark("firefox_doh_enabled"), None);
        assert_eq!(reg.marks.borrow().len(), 2);
        // off: only what we wrote goes
        let report = off(&reg);
        assert_eq!(report.ours.len(), 2);
        assert_eq!(reg.get(POLICIES[0].key, POLICIES[0].name), Some(Data::s("secure")));
        assert_eq!(reg.get(POLICIES[2].key, POLICIES[2].name), Some(Data::Dword(0)), "still the school's");
        assert_eq!(reg.get(POLICIES[1].key, POLICIES[1].name), None, "Edge's was ours: gone");
        assert_eq!(reg.get(POLICIES[3].key, POLICIES[3].name), None);
        assert!(reg.marks.borrow().is_empty());
    }

    #[test]
    fn off_deletes_only_values_that_still_hold_what_we_wrote() {
        let reg = FakeRegistry::default();
        on(&reg).unwrap();
        // the school's GPO later changes Edge's value (it now owns it)
        put(&reg, &POLICIES[1], Data::s("automatic"));
        // and Chrome's value is gone already
        reg.delete(POLICIES[0].key, POLICIES[0].name);
        let report = off(&reg);
        assert_eq!(reg.get(POLICIES[1].key, POLICIES[1].name), Some(Data::s("automatic")), "left alone");
        assert_eq!(report.left_alone.len(), 2);
        assert_eq!(report.ours.len(), 2);
        assert!(reg.marks.borrow().is_empty(), "the records go either way");
        // off again: nothing recorded, nothing touched
        assert_eq!(off(&reg), Report::default());
        assert_eq!(reg.get(POLICIES[1].key, POLICIES[1].name), Some(Data::s("automatic")));
    }

    #[test]
    fn a_failed_write_leaves_no_record_behind() {
        let reg = FakeRegistry::default();
        *reg.fail_set.borrow_mut() = true;
        assert!(on(&reg).is_err());
        assert!(reg.marks.borrow().is_empty());
        assert!(reg.values.borrow().is_empty());
        assert!(apply(&reg, false).is_ok());
    }

    #[test]
    fn string_data_is_compared_ignoring_case() {
        let reg = FakeRegistry::default();
        on(&reg).unwrap();
        put(&reg, &POLICIES[0], Data::s("OFF"));
        assert_eq!(off(&reg).ours.len(), 4);
    }
}
