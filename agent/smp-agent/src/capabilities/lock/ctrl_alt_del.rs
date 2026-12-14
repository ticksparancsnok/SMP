// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The decisions behind "Ctrl+Alt+Del while locked" (the Windows side is platform/win/cad_lock.rs;
//! this file is plain Rust so Linux tests cover it).
//!
//! A (Windows Keyboard Filter, Education / Enterprise / IoT Enterprise): the predefined keys in
//! `KEYS` are blocked while locked. B (every edition): the Ctrl+Alt+Del screen is trimmed with
//! the policy values in `ITEMS`, only while locked. A value that already exists is the school's
//! own policy: we neither set nor remove it. What we set is remembered as a mark per value and
//! owner (the user's SID, or "HKLM"), so it comes back out even if the user logged off while
//! locked (their hive is cleaned when it is loaded again).

/// Keyboard Filter's predefined keys (WEKF_PredefinedKey.Id) blocked while locked.
pub const KEYS: [&str; 2] = ["Ctrl+Alt+Del", "Win+L"];

/// The optional feature that holds Keyboard Filter.
pub const FEATURE: &str = "Client-KeyboardFilter";

/// One policy value (always a DWORD 1 while locked).
pub struct Item {
    /// In the user's hive (HKEY_USERS\<SID>), else under HKEY_LOCAL_MACHINE.
    pub user: bool,
    pub path: &'static str,
    pub name: &'static str,
}

const SYSTEM: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\System";
const EXPLORER: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
const HKLM_SYSTEM: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

/// Value names are unique across the table, so a mark needs only owner and name.
pub const ITEMS: [Item; 5] = [
    Item { user: true, path: SYSTEM, name: "DisableTaskMgr" },
    Item { user: true, path: SYSTEM, name: "DisableLockWorkstation" },
    Item { user: true, path: SYSTEM, name: "DisableChangePassword" },
    Item { user: true, path: EXPLORER, name: "NoLogoff" },
    Item { user: false, path: HKLM_SYSTEM, name: "HideFastUserSwitching" },
];

pub const HKLM_OWNER: &str = "HKLM";

/// The values that belong to this owner ("HKLM" or a user's SID).
pub fn items_of(owner: &str) -> impl Iterator<Item = &'static Item> + '_ {
    ITEMS.iter().filter(move |i| i.user == (owner != HKLM_OWNER))
}

pub fn mark_name(owner: &str, item: &Item) -> String {
    format!("{owner}|{}", item.name)
}

/// What to take back: the marked values whose owner's registry is available now
/// (`loaded`). Marks of a user who isn't logged on stay until their hive is back.
pub fn to_remove(marks: &[String], loaded: impl Fn(&str) -> bool) -> Vec<(&str, &'static Item)> {
    marks
        .iter()
        .filter_map(|mark| {
            let (owner, name) = mark.split_once('|')?;
            let item = items_of(owner).find(|i| i.name == name)?;
            (owner == HKLM_OWNER || loaded(owner)).then_some((owner, item))
        })
        .collect()
}

/// What Windows says about Client-KeyboardFilter (Win32_OptionalFeature.InstallState).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feature {
    Enabled,
    Disabled,
    /// Not in this Windows (Pro, Home).
    Unavailable,
}

impl Feature {
    pub fn from_install_state(state: Option<u32>) -> Self {
        match state {
            Some(1) => Self::Enabled,
            Some(2) => Self::Disabled,
            _ => Self::Unavailable,
        }
    }
}

/// Enable the feature only when it exists and is off, and once per agent version
/// (`tried` is the version that tried last): a DISM that keeps failing must not run at every start.
pub fn should_enable_feature(state: Feature, tried: Option<&str>, version: &str) -> bool {
    state == Feature::Disabled && tried != Some(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_owners_split() {
        let mut names: Vec<_> = ITEMS.iter().map(|i| i.name).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), ITEMS.len());
        assert_eq!(items_of(HKLM_OWNER).count(), 1);
        assert_eq!(items_of("S-1-5-21-1").count(), 4);
    }

    #[test]
    fn removes_only_marked_values_of_loaded_owners() {
        let marks = vec![
            "HKLM|HideFastUserSwitching".to_string(),
            "S-1-5-21-1|NoLogoff".to_string(),
            "S-1-5-21-2|DisableTaskMgr".to_string(),
            "S-1-5-21-1|HideFastUserSwitching".to_string(), // wrong owner for that value
            "garbage".to_string(),
        ];
        let out = to_remove(&marks, |sid| sid == "S-1-5-21-1");
        let got: Vec<_> = out.iter().map(|(o, i)| (*o, i.name)).collect();
        assert_eq!(got, [("HKLM", "HideFastUserSwitching"), ("S-1-5-21-1", "NoLogoff")]);
    }

    #[test]
    fn mark_names_round_trip() {
        let marks: Vec<_> = items_of("S-1-5-21-9").map(|i| mark_name("S-1-5-21-9", i)).collect();
        assert_eq!(to_remove(&marks, |_| true).len(), 4);
    }

    #[test]
    fn feature_is_tried_once_per_version_and_only_when_off() {
        assert_eq!(Feature::from_install_state(Some(1)), Feature::Enabled);
        assert_eq!(Feature::from_install_state(Some(2)), Feature::Disabled);
        assert_eq!(Feature::from_install_state(None), Feature::Unavailable);
        assert!(should_enable_feature(Feature::Disabled, None, "1.1.2"));
        assert!(should_enable_feature(Feature::Disabled, Some("1.1.1"), "1.1.2"));
        assert!(!should_enable_feature(Feature::Disabled, Some("1.1.2"), "1.1.2"));
        assert!(!should_enable_feature(Feature::Enabled, None, "1.1.2"));
        assert!(!should_enable_feature(Feature::Unavailable, None, "1.1.2"));
    }
}
