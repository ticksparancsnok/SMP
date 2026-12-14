// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! What the guest capability remembers (guest-profiles.json, next to agent.json), and the rule for what
//! to wipe. Plain Rust: the Windows calls are passed in, so this is tested on Linux.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::session_guard::{guest_group_sid_of, is_domain_sid};

/// The most `guest_sids` taken from the server's list; the rest is ignored (bounds memory and the file).
/// shortcut: a school with more guest users than this isn't covered fully, raise it then.
const MAX_GUEST_SIDS: usize = 10_000;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Guests {
    /// The guest group's SID as the server last said it, kept so that a guest who logs on while the server
    /// can't be reached (the domain controller is on the LAN, the internet may not be) is still recorded.
    /// Cleared when the server answers without one.
    pub group_sid: Option<String>,
    /// The SIDs of all guest users of the school as the server last said them (`guest_sids`): a profile of
    /// one of them found on the PC is wiped even if the agent never saw the session. Kept like `group_sid`;
    /// cleared when the server answers without it. A SID that leaves the list (the guest was deleted) goes
    /// to `pending` first, so its profile is still wiped once.
    pub guest_sids: Vec<String>,
    /// Users whose logon token held the guest group, or who left `guest_sids`, and whose profile is not
    /// wiped yet. Only `record` and `set_config` add to it.
    pub pending: Vec<String>,
}

pub fn path_in(state_dir: &Path) -> PathBuf {
    state_dir.join("guest-profiles.json")
}

impl Guests {
    /// A missing or unreadable file is "nothing recorded". SIDs that aren't domain SIDs are dropped: the
    /// file is ours, but what ends up in DeleteProfileW is checked anyway.
    pub fn load(path: &Path) -> Self {
        let Ok(bytes) = std::fs::read(path) else { return Self::default() };
        let mut guests: Self = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            log::warn!("{} is unreadable ({e}); starting without it", path.display());
            Self::default()
        });
        guests.group_sid.take_if(|s| !is_domain_sid(s));
        guests.guest_sids.retain(|s| is_domain_sid(s));
        guests.guest_sids.truncate(MAX_GUEST_SIDS);
        guests.pending.retain(|s| is_domain_sid(s));
        guests
    }

    /// Atomically (temp file + rename), readable by SYSTEM/administrators only.
    pub fn save(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?).context("writing guest-profiles.json")?;
        crate::platform::restrict_file(&tmp).context("protecting guest-profiles.json")?;
        std::fs::rename(&tmp, path).context("writing guest-profiles.json")
    }

    /// Remember the group and the guest SIDs the server named. A SID the list had and doesn't have any
    /// more (the guest was deleted, or the server sent no list) is kept as pending until its profile is
    /// wiped: the server forgets a deleted guest at once, the PC may still have the profile. True:
    /// something changed (save).
    pub fn set_config(&mut self, group_sid: Option<String>, guest_sids: Vec<String>) -> bool {
        let mut changed = self.group_sid != group_sid || self.guest_sids != guest_sids;
        let dropped: Vec<String> = self.guest_sids.iter().filter(|sid| !guest_sids.contains(sid)).cloned().collect();
        for sid in dropped {
            changed |= self.record(&sid);
        }
        self.group_sid = group_sid;
        self.guest_sids = guest_sids;
        changed
    }

    /// A user whose token held the guest group is logged on: wipe their profile after they leave.
    /// True: newly recorded (save).
    pub fn record(&mut self, sid: &str) -> bool {
        if !is_domain_sid(sid) || self.pending.iter().any(|p| p == sid) {
            return false;
        }
        self.pending.push(sid.to_string());
        true
    }
}

/// The group and the `guest_sids` of a "classroom" section. Entries that aren't domain SIDs are skipped,
/// duplicates dropped, and only the first `MAX_GUEST_SIDS` entries are looked at; a missing or malformed
/// field is "none" (an older server).
pub fn config_of(section: Option<&Value>) -> (Option<String>, Vec<String>) {
    let mut sids: Vec<String> = section
        .and_then(|s| s.get("guest_sids"))
        .and_then(Value::as_array)
        .map(|list| list.iter().take(MAX_GUEST_SIDS).filter_map(Value::as_str).filter(|s| is_domain_sid(s)).map(String::from).collect())
        .unwrap_or_default();
    let mut seen = HashSet::new();
    sids.retain(|s| seen.insert(s.clone()));
    (guest_group_sid_of(section), sids)
}

/// One wiping pass: for every pending user who is not logged on, `delete` the profile (Ok: gone or never
/// there). Wiped users leave the list; a failure keeps the user for the next pass and is logged once per
/// user per run (`reported`). A user logged on now is never touched. True: the list changed (save).
pub fn wipe_pass(
    guests: &mut Guests,
    logged_on: &[String],
    mut delete: impl FnMut(&str) -> Result<(), String>,
    reported: &mut HashSet<String>,
) -> bool {
    let before = guests.pending.len();
    guests.pending.retain(|sid| {
        if logged_on.contains(sid) {
            return true;
        }
        match delete(sid) {
            Ok(()) => {
                log::info!("guest profile {sid} wiped");
                false
            }
            Err(e) => {
                if reported.insert(sid.clone()) {
                    log::warn!("couldn't wipe the guest profile {sid}: {e}; trying again every minute");
                }
                true
            }
        }
    });
    guests.pending.len() != before
}

/// The second part of a pass: `delete` every profile on the PC (`installed`: the SIDs in the profile list)
/// whose user is a guest of the school (`guests.guest_sids`) and is not logged on. Users still pending are
/// left to `wipe_pass`. Every attempt that fails is logged once per user per run (`reported`).
pub fn wipe_known_guests(
    guests: &Guests,
    installed: &[String],
    logged_on: &[String],
    mut delete: impl FnMut(&str) -> Result<(), String>,
    reported: &mut HashSet<String>,
) {
    let known: HashSet<&String> = guests.guest_sids.iter().collect();
    for sid in installed {
        if !known.contains(sid) || !is_domain_sid(sid) || logged_on.contains(sid) || guests.pending.contains(sid) {
            continue;
        }
        match delete(sid) {
            Ok(()) => log::info!("guest profile {sid} wiped (a guest of the school, never seen logged on)"),
            Err(e) => {
                if reported.insert(sid.clone()) {
                    log::warn!("couldn't wipe the guest profile {sid}: {e}; trying again every minute");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "S-1-5-21-1-2-3-1001";
    const B: &str = "S-1-5-21-1-2-3-1002";

    fn guests(pending: &[&str]) -> Guests {
        Guests { group_sid: None, guest_sids: vec![], pending: pending.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn only_domain_sids_are_recorded_once() {
        let mut g = Guests::default();
        assert!(g.record(A));
        assert!(!g.record(A), "already there");
        for bad in ["", "S-1-5-18", "S-1-5-21-1-2-3", "S-1-5-21-1-2-3-4 x", "..\\Users"] {
            assert!(!g.record(bad), "{bad}");
        }
        assert_eq!(g.pending, [A]);
    }

    #[test]
    fn saved_and_loaded_again_with_bad_entries_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        assert_eq!(Guests::load(&path), Guests::default(), "no file");
        let mut g = guests(&[A]);
        g.group_sid = Some(B.into());
        g.save(&path).unwrap();
        assert!(!dir.path().join("guest-profiles.json.tmp").exists());
        assert_eq!(Guests::load(&path), g);

        std::fs::write(&path, r#"{"group_sid": "S-1-5-32-544", "pending": ["S-1-5-18", "S-1-5-21-1-2-3-1001"]}"#).unwrap();
        assert_eq!(Guests::load(&path), guests(&[A]));
        std::fs::write(&path, "{ not json").unwrap();
        assert_eq!(Guests::load(&path), Guests::default());
    }

    #[test]
    fn the_group_and_guest_sids_are_replaced_and_cleared() {
        let mut g = Guests::default();
        assert!(!g.set_config(None, vec![]));
        assert!(g.set_config(Some(A.into()), vec![]));
        assert!(!g.set_config(Some(A.into()), vec![]));
        assert!(g.set_config(Some(A.into()), vec![B.into()]));
        assert!(!g.set_config(Some(A.into()), vec![B.into()]));
        assert!(g.set_config(None, vec![]), "an answer without them clears them");
        assert_eq!(g, guests(&[B]), "B left the list: pending until its profile is wiped");
    }

    #[test]
    fn a_guest_who_leaves_the_list_is_still_wiped_once() {
        const C: &str = "S-1-5-21-1-2-3-1003";
        let mut g = Guests::default();
        g.set_config(Some(A.into()), s(&[B, C]));
        // the guest C is deleted on the server: the list no longer has them
        assert!(g.set_config(Some(A.into()), s(&[B])));
        assert_eq!((g.guest_sids.clone(), g.pending.clone()), (s(&[B]), s(&[C])));
        // the next pass wipes C's profile, and then C is forgotten
        let mut asked = vec![];
        assert!(wipe_pass(&mut g, &[], |sid| { asked.push(sid.to_string()); Ok(()) }, &mut HashSet::new()));
        assert_eq!(asked, [C]);
        assert!(g.pending.is_empty());
        // the same list again: nothing new
        assert!(!g.set_config(Some(A.into()), s(&[B])));
    }

    #[test]
    fn config_is_read_from_the_section_and_bad_entries_are_ignored() {
        use serde_json::json;
        assert_eq!(config_of(None), (None, vec![]));
        assert_eq!(config_of(Some(&json!({"guest_group_sid": A}))), (Some(A.into()), vec![]), "an older server");
        let section = json!({"guest_group_sid": A, "guest_sids": [B, 5, null, "S-1-5-18", "x", B, A, {"a": 1}]});
        assert_eq!(config_of(Some(&section)), (Some(A.into()), vec![B.into(), A.into()]));
        for bad in [json!({"guest_sids": "S-1-5-21-1-2-3-1001"}), json!({"guest_sids": {"a": B}}), json!({"guest_sids": null})] {
            assert_eq!(config_of(Some(&bad)).1, Vec::<String>::new(), "{bad}");
        }
    }

    #[test]
    fn the_guest_sids_list_is_capped() {
        use serde_json::json;
        let list: Vec<String> = (0..MAX_GUEST_SIDS + 5).map(|i| format!("S-1-5-21-1-2-3-{i}")).collect();
        let sids = config_of(Some(&json!({"guest_sids": list}))).1;
        assert_eq!(sids.len(), MAX_GUEST_SIDS);
        assert_eq!(sids.last().unwrap(), &format!("S-1-5-21-1-2-3-{}", MAX_GUEST_SIDS - 1));
    }

    #[test]
    fn guest_sids_survive_a_reload_and_bad_ones_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        std::fs::write(&path, r#"{"guest_sids": ["S-1-5-21-1-2-3-1001", "S-1-5-18", "..\\x"]}"#).unwrap();
        assert_eq!(Guests::load(&path).guest_sids, [A]);
        std::fs::write(&path, r#"{"pending": ["S-1-5-21-1-2-3-1001"]}"#).unwrap();
        assert!(Guests::load(&path).guest_sids.is_empty(), "a file from before this field");
        let mut g = guests(&[]);
        g.guest_sids = vec![B.into()];
        g.save(&path).unwrap();
        assert_eq!(Guests::load(&path), g);
    }

    fn s(list: &[&str]) -> Vec<String> {
        list.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn known_guests_found_on_the_pc_are_wiped_unless_logged_on_or_unknown() {
        const C: &str = "S-1-5-21-1-2-3-1003";
        let mut g = guests(&[]);
        g.guest_sids = s(&[A, B, C]);
        let mut asked = vec![];
        // A: guest, on the PC, gone -> wiped. B: logged on -> never. C: a guest but no profile here -> not asked.
        // "S-1-5-21-9-9-9-9": on the PC but not a known guest -> not asked. "S-1-5-18": not a domain SID.
        let installed = s(&[A, B, "S-1-5-21-9-9-9-9", "S-1-5-18"]);
        wipe_known_guests(&g, &installed, &s(&[B]), |sid| { asked.push(sid.to_string()); Ok(()) }, &mut HashSet::new());
        assert_eq!(asked, [A]);
    }

    #[test]
    fn known_guests_pending_are_left_to_the_pending_pass_and_failures_reported_once() {
        let mut g = guests(&[A]);
        g.guest_sids = s(&[A, B]);
        let mut reported = HashSet::new();
        let mut asked = vec![];
        for _ in 0..2 {
            wipe_known_guests(&g, &s(&[A, B]), &[], |sid| { asked.push(sid.to_string()); Err("in use".into()) }, &mut reported);
        }
        assert_eq!(asked, [B, B], "A is pending: wipe_pass's job; B is tried every pass");
        assert_eq!(reported.len(), 1, "once per user");
    }

    #[test]
    fn no_guest_sids_nothing_asked() {
        wipe_known_guests(&guests(&[A]), &s(&[A, B]), &[], |_| panic!("asked"), &mut HashSet::new());
    }

    #[test]
    fn a_pass_wipes_only_pending_users_who_are_gone() {
        let mut g = guests(&[A, B]);
        let mut asked = vec![];
        let changed = wipe_pass(&mut g, &[A.to_string()], |sid| { asked.push(sid.to_string()); Ok(()) }, &mut HashSet::new());
        assert!(changed);
        assert_eq!(asked, [B], "A is logged on: never touched");
        assert_eq!(g.pending, [A]);
    }

    #[test]
    fn a_failure_is_kept_and_reported_once() {
        let mut g = guests(&[A]);
        let mut reported = HashSet::new();
        assert!(!wipe_pass(&mut g, &[], |_| Err("in use".into()), &mut reported));
        assert_eq!(g.pending, [A]);
        assert_eq!(reported.len(), 1);
        assert!(!wipe_pass(&mut g, &[], |_| Err("in use".into()), &mut reported));
        assert_eq!(reported.len(), 1, "once per user");
        assert!(wipe_pass(&mut g, &[], |_| Ok(()), &mut reported), "the next pass works");
        assert!(g.pending.is_empty());
    }

    #[test]
    fn nothing_pending_nothing_asked() {
        let mut g = Guests::default();
        assert!(!wipe_pass(&mut g, &[], |_| panic!("asked"), &mut HashSet::new()));
    }
}
