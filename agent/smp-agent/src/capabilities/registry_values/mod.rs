// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Registry policies: the "registry" section is a list of HKLM values (text or number) the
//! server wants on this PC. They are written, and what was there before is put back when the
//! policy stops applying (a different policy, no policy, or the uninstall).
//!
//! Safety: the old value is saved in `registry_values.json` BEFORE a value is written, and is
//! put back only if the value still holds what we wrote (someone changed it since: left alone).
//! Values of a type we can't read back (binary, expandable...) and values SMP manages itself
//! are never touched. Keys are never deleted (an empty key may stay).
//!
//! The decisions are plain Rust over `RegOps`; platform/win/registry_values.rs is the registry.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::capabilities::dns::policies::{BOOKMARKS, LISTS, POLICIES};
use crate::capabilities::lock::ctrl_alt_del::{items_of, HKLM_OWNER};
use crate::core::capability::Capability;
use crate::core::state;

const RECORD_FILE: &str = "registry_values.json";
/// Longest string we can read back (platform/win/registry.rs reads 2048 UTF-16 units, one for the end).
const MAX_STRING: usize = 2047;
const MAX_NAME: usize = 255; // UTF-16 units, like the server

/// The data of a value we write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "lowercase")]
pub enum Data {
    String(String),
    Dword(u32),
}

/// What is in the registry now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    Str(String),
    Dword(u32),
    /// Another type (binary, REG_EXPAND_SZ...), or a string too long to read back.
    Other,
}

impl Found {
    fn is(&self, data: &Data) -> bool {
        match (self, data) {
            (Found::Str(a), Data::String(b)) => a == b,
            (Found::Dword(a), Data::Dword(b)) => a == b,
            _ => false,
        }
    }

    fn to_data(&self) -> Option<Data> {
        match self {
            Found::Str(s) => Some(Data::String(s.clone())),
            Found::Dword(d) => Some(Data::Dword(*d)),
            Found::Other => None,
        }
    }
}

/// HKLM, as thin as it can be. Key paths are relative to HKLM; name "" is the (Default) value.
pub trait RegOps: Send {
    fn get(&self, key: &str, name: &str) -> Option<Found>;
    fn set(&self, key: &str, name: &str, data: &Data) -> Result<(), String>;
    /// A value that isn't there counts as deleted.
    fn delete(&self, key: &str, name: &str) -> Result<(), String>;
}

/// One value the server wants.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Item {
    key: String,
    name: String,
    #[serde(flatten)]
    data: Data,
}

/// One value we wrote: `previous` is what was there before (None: nothing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Entry {
    key: String,
    name: String,
    wrote: Data,
    previous: Option<Data>,
    /// A change of `wrote` on its way: saved before the write, so a crash in between still leaves the value known as ours.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<Data>,
}

fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn label(key: &str, name: &str) -> String {
    format!(r"HKLM\{key}\{}", if name.is_empty() { "(Default)" } else { name })
}

/// A value SMP itself relies on: its own keys, and what the DNS resolver and the lock screen manage.
fn protected(key: &str, name: &str) -> bool {
    let parts: Vec<String> = key.split('\\').map(str::to_ascii_lowercase).collect();
    let at = |i: usize| parts.get(i).map(String::as_str).unwrap_or("");
    let smp_key = at(0) == "software" && (at(1) == "smp" || (at(1) == "wow6432node" && at(2) == "smp"));
    let smp_service = at(0) == "system" && (at(1) == "currentcontrolset" || at(1).starts_with("controlset")) && at(2) == "services" && at(3) == "smpagent";
    let lower = key.to_ascii_lowercase();
    let under = |dir: &str| same(key, dir) || lower.starts_with(&format!("{}\\", dir.to_ascii_lowercase()));
    smp_key
        || smp_service
        || POLICIES.iter().any(|p| same(key, p.key) && same(name, p.name))
        || BOOKMARKS.iter().any(|b| same(key, b.bar.key) && (same(name, b.name) || same(name, b.bar.name)))
        || LISTS.iter().any(|l| under(l.key))
        || items_of(HKLM_OWNER).any(|i| same(key, i.path) && same(name, i.name))
}

/// The items of the server's section; a bad one is skipped and logged. None: not a section.
fn parse(section: &Value) -> Option<Vec<Item>> {
    let items = section.get("items")?.as_array()?;
    let mut parsed: Vec<Item> = Vec::new();
    for raw in items {
        let item = match serde_json::from_value::<Item>(raw.clone()) {
            Ok(mut i) => {
                i.key = i.key.trim_matches('\\').to_string();
                i
            }
            Err(e) => {
                log::warn!("registry: skipping an item the agent can't read ({e})");
                continue;
            }
        };
        let bad = if item.key.is_empty() {
            Some("no key")
        } else if item.name.encode_utf16().count() > MAX_NAME || item.name.contains('\0') {
            Some("a bad name")
        } else if matches!(&item.data, Data::String(s) if s.encode_utf16().count() > MAX_STRING || s.contains('\0')) {
            Some("a bad text")
        } else if parsed.iter().any(|p| same(&p.key, &item.key) && same(&p.name, &item.name)) {
            Some("a repeated value")
        } else {
            None
        };
        match bad {
            Some(why) => log::warn!("registry: skipping {} ({why})", label(&item.key, &item.name)),
            None => parsed.push(item),
        }
    }
    Some(parsed)
}

fn load(state_dir: &Path) -> anyhow::Result<Vec<Entry>> {
    Ok(state::read_file(&state_dir.join(RECORD_FILE), |b| Ok(serde_json::from_slice(b)?))?.unwrap_or_default())
}

fn save(state_dir: &Path, record: &[Entry]) -> anyhow::Result<()> {
    let path = state_dir.join(RECORD_FILE);
    if record.is_empty() {
        let _ = state::remove_file(&path);
        return Ok(());
    }
    state::write_file(&path, &serde_json::to_vec_pretty(record)?)
}

/// Make the registry match `desired`: write what is new or changed, put back what is no longer wanted.
/// False: something failed and is worth another try.
fn apply(ops: &dyn RegOps, state_dir: &Path, desired: &[Item]) -> bool {
    let mut done = true;
    let mut record = match load(state_dir) {
        Ok(r) => r,
        Err(e) => {
            // can't tell what was there before: change nothing
            log::warn!("registry: can't read {RECORD_FILE} ({e:#}); leaving the registry alone");
            return false;
        }
    };
    let mut saved = record.clone();
    let desired: Vec<&Item> = desired
        .iter()
        .filter(|i| {
            let p = protected(&i.key, &i.name);
            if p {
                log::warn!("registry: {} is managed by SMP; skipping it", label(&i.key, &i.name));
            }
            !p
        })
        .collect();
    let wanted = |e: &Entry| desired.iter().any(|i| same(&i.key, &e.key) && same(&i.name, &e.name));

    // 1. Put back what we wrote and is no longer wanted (only if it still holds what we wrote).
    record.retain(|e| {
        if wanted(e) {
            return true;
        }
        if !ops.get(&e.key, &e.name).is_some_and(|f| f.is(&e.wrote) || e.pending.as_ref().is_some_and(|p| f.is(p))) {
            log::info!("registry: {} was changed since; leaving it", label(&e.key, &e.name));
            return false;
        }
        match &e.previous {
            Some(old) => match ops.set(&e.key, &e.name, old) {
                Ok(()) => log::info!("registry: put the old value back at {}", label(&e.key, &e.name)),
                Err(err) => {
                    log::warn!("registry: can't put {} back ({err}); will try again", label(&e.key, &e.name));
                    done = false;
                    return true;
                }
            },
            None => match ops.delete(&e.key, &e.name) {
                Ok(()) => log::info!("registry: removed {}", label(&e.key, &e.name)),
                Err(err) => {
                    log::warn!("registry: can't remove {} ({err}); will try again", label(&e.key, &e.name));
                    done = false;
                    return true;
                }
            },
        }
        false
    });

    // 2. Record the old value of every new item (saved before any write), then write.
    let mut todo: Vec<(&Item, bool)> = Vec::new(); // (item, new)
    for item in &desired {
        let now = ops.get(&item.key, &item.name);
        if now == Some(Found::Other) {
            log::warn!("registry: {} holds a type SMP can't restore; skipping it", label(&item.key, &item.name));
            continue;
        }
        match record.iter_mut().find(|e| same(&e.key, &item.key) && same(&e.name, &item.name)) {
            None => {
                record.push(Entry { key: item.key.clone(), name: item.name.clone(), wrote: item.data.clone(), previous: now.and_then(|f| f.to_data()), pending: None });
                todo.push((item, true));
            }
            Some(e) => {
                // changed, or recorded but never written (a crash in between: it still holds the old value)
                let unwritten = now.as_ref().and_then(Found::to_data) == e.previous && !now.as_ref().is_some_and(|f| f.is(&item.data));
                if e.wrote != item.data || e.pending.is_some() || unwritten {
                    // an earlier change that got as far as the registry (its record didn't): that is what we wrote last
                    if let Some(p) = e.pending.take_if(|p| now.as_ref().is_some_and(|f| f.is(p))) {
                        e.wrote = p;
                    }
                    e.pending = (e.wrote != item.data).then(|| item.data.clone());
                    todo.push((item, false));
                }
            }
        }
    }
    if record != saved {
        if let Err(e) = save(state_dir, &record) {
            log::warn!("registry: can't save {RECORD_FILE} ({e:#}); writing nothing");
            return false;
        }
        saved = record.clone();
    }
    for (item, new) in todo {
        match ops.set(&item.key, &item.name, &item.data) {
            Ok(()) => {
                log::info!("registry: set {}", label(&item.key, &item.name));
                if let Some(e) = record.iter_mut().find(|e| same(&e.key, &item.key) && same(&e.name, &item.name)) {
                    e.wrote = item.data.clone();
                    e.pending = None;
                }
            }
            Err(err) => {
                log::warn!("registry: can't write {} ({err}); will try again", label(&item.key, &item.name));
                done = false;
                if new {
                    record.retain(|e| !(same(&e.key, &item.key) && same(&e.name, &item.name)));
                }
            }
        }
    }
    if record != saved {
        if let Err(e) = save(state_dir, &record) {
            log::warn!("registry: can't save {RECORD_FILE} ({e:#})");
            done = false;
        }
    }
    done
}

/// Put everything back and forget it (the uninstall).
pub fn restore_all(ops: &dyn RegOps, state_dir: &Path) {
    apply(ops, state_dir, &[]);
}

/// How long to wait before trying again what failed.
const RETRY: Duration = Duration::from_secs(600);

pub struct RegistryValues {
    ops: Box<dyn RegOps>,
    state_dir: PathBuf,
    /// The wanted items, when something failed with them, and when to try again.
    retry: Option<(Vec<Item>, Instant)>,
}

impl RegistryValues {
    pub fn new(state_dir: PathBuf, ops: Box<dyn RegOps>) -> Self {
        Self { ops, state_dir, retry: None }
    }

    fn make(&mut self, items: Vec<Item>) {
        let done = apply(self.ops.as_ref(), &self.state_dir, &items);
        self.retry = (!done).then(|| (items, Instant::now() + RETRY));
    }
}

impl Capability for RegistryValues {
    /// Also the marker: the server sends the section only to agents that report it.
    fn name(&self) -> &'static str {
        "registry"
    }

    fn apply_config(&mut self, section: Option<&Value>) {
        match section {
            None => self.make(vec![]),
            Some(s) => match parse(s) {
                Some(items) => self.make(items),
                None => {
                    log::warn!("registry: the section has no list of items; ignoring it");
                    self.retry = None; // the policy changed: the old one is not written any more
                }
            },
        }
    }

    fn tick(&mut self) {
        if let Some((items, _)) = self.retry.take_if(|(_, at)| Instant::now() >= *at) {
            self.make(items);
        }
    }

    /// The server didn't say the policy is off: the values stay.
    fn suspend(&mut self) {}
}

#[cfg(test)]
mod tests;
