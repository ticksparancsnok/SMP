// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The registry policy's decisions against a fake registry.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::json;

use super::*;

/// A registry in memory; clones share it, so a test keeps a handle after giving one to the capability.
#[derive(Clone, Default)]
struct FakeRegistry {
    values: Arc<Mutex<HashMap<(String, String), Found>>>,
    fail_writes: Arc<Mutex<bool>>,
}

fn id(key: &str, name: &str) -> (String, String) {
    (key.to_ascii_lowercase(), name.to_ascii_lowercase())
}

impl FakeRegistry {
    fn put(&self, key: &str, name: &str, found: Found) {
        self.values.lock().unwrap().insert(id(key, name), found);
    }
}

impl RegOps for FakeRegistry {
    fn get(&self, key: &str, name: &str) -> Option<Found> {
        self.values.lock().unwrap().get(&id(key, name)).cloned()
    }
    fn set(&self, key: &str, name: &str, data: &Data) -> Result<(), String> {
        if *self.fail_writes.lock().unwrap() {
            return Err("access denied".into());
        }
        let found = match data {
            Data::String(s) => Found::Str(s.clone()),
            Data::Dword(d) => Found::Dword(*d),
        };
        self.put(key, name, found);
        Ok(())
    }
    fn delete(&self, key: &str, name: &str) -> Result<(), String> {
        if *self.fail_writes.lock().unwrap() {
            return Err("access denied".into());
        }
        self.values.lock().unwrap().remove(&id(key, name));
        Ok(())
    }
}

const KEY: &str = r"SOFTWARE\Test\Policy";

fn text(key: &str, name: &str, data: &str) -> Item {
    Item { key: key.into(), name: name.into(), data: Data::String(data.into()) }
}

fn number(key: &str, name: &str, data: u32) -> Item {
    Item { key: key.into(), name: name.into(), data: Data::Dword(data) }
}

fn record_of(dir: &Path) -> Vec<Entry> {
    load(dir).unwrap()
}

#[test]
fn writes_a_missing_value_and_deletes_it_when_dropped() {
    let (reg, dir) = (FakeRegistry::default(), tempfile::tempdir().unwrap());
    apply(&reg, dir.path(), &[text(KEY, "A", "x"), number(KEY, "B", 7)]);
    assert_eq!(reg.get(KEY, "A"), Some(Found::Str("x".into())));
    assert_eq!(reg.get(KEY, "B"), Some(Found::Dword(7)));
    assert_eq!(record_of(dir.path()).len(), 2);
    apply(&reg, dir.path(), &[]);
    assert_eq!(reg.get(KEY, "A"), None);
    assert_eq!(reg.get(KEY, "B"), None);
    assert!(!dir.path().join(RECORD_FILE).exists());
}

#[test]
fn overwrites_and_restores_the_previous_value() {
    let (reg, dir) = (FakeRegistry::default(), tempfile::tempdir().unwrap());
    reg.put(KEY, "A", Found::Str("old".into()));
    reg.put(KEY, "", Found::Dword(3));
    apply(&reg, dir.path(), &[text(KEY, "A", "new"), number(KEY, "", 9)]);
    assert_eq!(reg.get(KEY, "A"), Some(Found::Str("new".into())));
    assert_eq!(reg.get(KEY, ""), Some(Found::Dword(9)));
    apply(&reg, dir.path(), &[]);
    assert_eq!(reg.get(KEY, "A"), Some(Found::Str("old".into())));
    assert_eq!(reg.get(KEY, ""), Some(Found::Dword(3)));
}

#[test]
fn a_value_changed_since_is_left_alone() {
    let (reg, dir) = (FakeRegistry::default(), tempfile::tempdir().unwrap());
    reg.put(KEY, "A", Found::Str("old".into()));
    apply(&reg, dir.path(), &[text(KEY, "A", "new")]);
    reg.put(KEY, "A", Found::Str("by hand".into()));
    apply(&reg, dir.path(), &[]);
    assert_eq!(reg.get(KEY, "A"), Some(Found::Str("by hand".into())));
    assert!(record_of(dir.path()).is_empty());
}

#[test]
fn protected_values_are_skipped() {
    let (reg, dir) = (FakeRegistry::default(), tempfile::tempdir().unwrap());
    let ctrl = items_of(HKLM_OWNER).next().unwrap();
    apply(&reg, dir.path(), &[
        number(r"software\smp\Agent", "X", 1),
        number(r"SOFTWARE\WOW6432Node\SMP", "X", 1),
        number(r"SYSTEM\ControlSet001\Services\SMPAgent\Parameters", "X", 1),
        number(POLICIES[0].key, POLICIES[0].name, 1),
        number(&format!(r"{}\5", LISTS[0].key), "1", 1),
        number(ctrl.path, ctrl.name, 1),
        number(KEY, "Fine", 1),
    ]);
    assert_eq!(reg.values.lock().unwrap().len(), 1);
    assert_eq!(reg.get(KEY, "Fine"), Some(Found::Dword(1)));
    assert!(!protected(KEY, "Fine") && !protected(r"SOFTWARE\SMPother", "X"));
}

#[test]
fn a_value_of_an_unreadable_type_is_never_touched() {
    let (reg, dir) = (FakeRegistry::default(), tempfile::tempdir().unwrap());
    reg.put(KEY, "A", Found::Other);
    apply(&reg, dir.path(), &[text(KEY, "A", "new")]);
    assert_eq!(reg.get(KEY, "A"), Some(Found::Other));
    assert!(record_of(dir.path()).is_empty());
}

#[test]
fn editing_the_list_restores_what_left_and_keeps_the_rest() {
    let (reg, dir) = (FakeRegistry::default(), tempfile::tempdir().unwrap());
    reg.put(KEY, "A", Found::Str("old A".into()));
    reg.put(KEY, "B", Found::Str("old B".into()));
    apply(&reg, dir.path(), &[text(KEY, "A", "1"), text(KEY, "B", "2")]);
    apply(&reg, dir.path(), &[text(KEY, "B", "3")]);
    assert_eq!(reg.get(KEY, "A"), Some(Found::Str("old A".into())));
    assert_eq!(reg.get(KEY, "B"), Some(Found::Str("3".into())));
    // the original of B survives the edit
    apply(&reg, dir.path(), &[]);
    assert_eq!(reg.get(KEY, "B"), Some(Found::Str("old B".into())));
}

#[test]
fn a_crash_between_the_record_and_the_write_is_finished_next_time() {
    let (reg, dir) = (FakeRegistry::default(), tempfile::tempdir().unwrap());
    reg.put(KEY, "A", Found::Str("old".into()));
    // the record was saved, the write never happened
    save(dir.path(), &[Entry { key: KEY.into(), name: "A".into(), wrote: Data::String("new".into()), previous: Some(Data::String("old".into())), pending: None }]).unwrap();
    apply(&reg, dir.path(), &[text(KEY, "A", "new")]);
    assert_eq!(reg.get(KEY, "A"), Some(Found::Str("new".into())));
    apply(&reg, dir.path(), &[]);
    assert_eq!(reg.get(KEY, "A"), Some(Found::Str("old".into())));
    // and a crash with nothing there before
    save(dir.path(), &[Entry { key: KEY.into(), name: "B".into(), wrote: Data::Dword(1), previous: None, pending: None }]).unwrap();
    apply(&reg, dir.path(), &[number(KEY, "B", 1)]);
    assert_eq!(reg.get(KEY, "B"), Some(Found::Dword(1)));
}

#[test]
fn a_failed_delete_is_tried_again() {
    let (reg, dir) = (FakeRegistry::default(), tempfile::tempdir().unwrap());
    apply(&reg, dir.path(), &[number(KEY, "A", 1)]);
    *reg.fail_writes.lock().unwrap() = true;
    apply(&reg, dir.path(), &[]);
    assert_eq!(record_of(dir.path()).len(), 1, "still remembered");
    *reg.fail_writes.lock().unwrap() = false;
    apply(&reg, dir.path(), &[]);
    assert_eq!(reg.get(KEY, "A"), None);
    assert!(record_of(dir.path()).is_empty());
}

#[test]
fn a_failed_write_leaves_no_record() {
    let (reg, dir) = (FakeRegistry::default(), tempfile::tempdir().unwrap());
    *reg.fail_writes.lock().unwrap() = true;
    apply(&reg, dir.path(), &[text(KEY, "A", "x")]);
    assert!(record_of(dir.path()).is_empty());
}

#[test]
fn the_section_takes_values_and_none_takes_them_back() {
    let (reg, dir) = (FakeRegistry::default(), tempfile::tempdir().unwrap());
    reg.put(KEY, "A", Found::Dword(1));
    let mut cap = RegistryValues::new(dir.path().to_path_buf(), Box::new(reg.clone()));
    assert_eq!(cap.name(), "registry");
    cap.apply_config(Some(&json!({"items": [
        {"key": KEY, "name": "A", "type": "dword", "data": 5},
        {"key": format!(r"\{KEY}\"), "name": "B", "type": "string", "data": "x"},
        {"key": KEY, "name": "C", "type": "dword", "data": -1},
        {"key": KEY, "name": "D", "type": "qword", "data": 1},
        {"key": "", "name": "E", "type": "dword", "data": 1},
    ]})));
    assert_eq!(reg.get(KEY, "A"), Some(Found::Dword(5)));
    assert_eq!(reg.get(KEY, "B"), Some(Found::Str("x".into())));
    assert_eq!(reg.values.lock().unwrap().len(), 2); // the bad items were skipped
    cap.suspend();
    assert_eq!(reg.get(KEY, "A"), Some(Found::Dword(5)));
    cap.apply_config(Some(&json!({"nonsense": 1})));
    assert_eq!(reg.get(KEY, "A"), Some(Found::Dword(5)));
    cap.apply_config(None);
    assert_eq!(reg.get(KEY, "A"), Some(Found::Dword(1)));
    assert_eq!(reg.get(KEY, "B"), None);
}

#[test]
fn what_failed_is_tried_again_later_without_a_new_config() {
    let (reg, dir) = (FakeRegistry::default(), tempfile::tempdir().unwrap());
    let mut cap = RegistryValues::new(dir.path().to_path_buf(), Box::new(reg.clone()));
    let on = json!({"items": [{"key": KEY, "name": "A", "type": "dword", "data": 5}]});
    let due = |cap: &mut RegistryValues| cap.retry.as_mut().unwrap().1 = Instant::now();
    *reg.fail_writes.lock().unwrap() = true;
    cap.apply_config(Some(&on));
    *reg.fail_writes.lock().unwrap() = false;
    cap.tick();
    assert_eq!(reg.get(KEY, "A"), None, "not before its time");
    due(&mut cap);
    cap.tick();
    assert_eq!(reg.get(KEY, "A"), Some(Found::Dword(5)));
    assert!(cap.retry.is_none());

    *reg.fail_writes.lock().unwrap() = true;
    cap.apply_config(None);
    *reg.fail_writes.lock().unwrap() = false;
    due(&mut cap);
    cap.tick();
    assert_eq!(reg.get(KEY, "A"), None);
    assert!(cap.retry.is_none());
}

#[test]
fn restore_all_puts_everything_back() {
    let (reg, dir) = (FakeRegistry::default(), tempfile::tempdir().unwrap());
    reg.put(KEY, "A", Found::Str("old".into()));
    apply(&reg, dir.path(), &[text(KEY, "A", "new"), number(KEY, "B", 2)]);
    restore_all(&reg, dir.path());
    assert_eq!(reg.get(KEY, "A"), Some(Found::Str("old".into())));
    assert_eq!(reg.get(KEY, "B"), None);
    assert!(!dir.path().join(RECORD_FILE).exists());
}

#[test]
fn a_crash_while_changing_a_value_still_puts_the_original_back() {
    let (reg, dir) = (FakeRegistry::default(), tempfile::tempdir().unwrap());
    reg.put(KEY, "A", Found::Str("old".into()));
    apply(&reg, dir.path(), &[text(KEY, "A", "x")]);
    // the change to "y" was recorded and written, but the record wasn't saved again after it
    let mut record = record_of(dir.path());
    record[0].pending = Some(Data::String("y".into()));
    save(dir.path(), &record).unwrap();
    reg.put(KEY, "A", Found::Str("y".into()));
    let text_of = |n: &str| reg.get(KEY, n);

    // the policy goes back to "x": written again
    apply(&reg, dir.path(), &[text(KEY, "A", "x")]);
    assert_eq!(text_of("A"), Some(Found::Str("x".into())));
    assert_eq!(record_of(dir.path())[0].pending, None);

    // or it ends: the original comes back
    save(dir.path(), &record).unwrap();
    reg.put(KEY, "A", Found::Str("y".into()));
    apply(&reg, dir.path(), &[]);
    assert_eq!(text_of("A"), Some(Found::Str("old".into())));

    // or it changes again, that write fails, and then it ends: the original comes back all the same
    save(dir.path(), &record).unwrap();
    reg.put(KEY, "A", Found::Str("y".into()));
    *reg.fail_writes.lock().unwrap() = true;
    assert!(!apply(&reg, dir.path(), &[text(KEY, "A", "z")]));
    *reg.fail_writes.lock().unwrap() = false;
    apply(&reg, dir.path(), &[]);
    assert_eq!(text_of("A"), Some(Found::Str("old".into())));
}

#[test]
fn a_name_is_measured_like_windows_does() {
    let item = |name: String| json!({"items": [{"key": KEY, "name": name, "type": "dword", "data": 1}]});
    assert_eq!(parse(&item("é".repeat(255))).unwrap().len(), 1);
    assert!(parse(&item("é".repeat(256))).unwrap().is_empty());
}
