// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! What this computer remembers about its software (software.json, next to agent.json).
//! It survives restarts, so that:
//!   - an upgrade is recognised: the file we installed differs from the offered one,
//!   - a failing installer isn't retried every half hour (and doesn't re-download),
//!   - .msi product codes read from a file are known later (to detect and remove),
//!   - "restart pending" is known until the computer actually restarted, and an
//!     installation the detection rule couldn't find yet (it asked for a restart) isn't
//!     repeated before that restart, and counts as a failure if the rule still can't
//!     find it after it,
//!   - a restart a package needs is asked for even when the round it installed in was cut
//!     short (a new list, the agent stopping): a later round of the same boot asks for it.
//!
//! Losing the file costs little: installed programs are found by their detection
//! rules and taken over again.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Local {
    /// package id -> what we installed
    pub installed: BTreeMap<String, Installed>,
    /// SHA-256 of an .msi file -> its product code (read once from the file)
    pub product_codes: BTreeMap<String, String>,
    /// package id -> the last failure, until the package works or changes
    pub failures: BTreeMap<String, Failure>,
    /// Boot time (unix seconds) when we last asked Windows to restart: once per boot.
    pub restart_requested_boot: Option<u64>,
    /// A restart packages need that Windows hasn't been asked for yet.
    pub restart_owed: Option<RestartOwed>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RestartOwed {
    /// The boot it is owed in: after a restart it is paid.
    pub boot: u64,
    /// The programs it is for (shown to whoever is logged on).
    pub programs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Installed {
    pub sha256: String,
    /// .msi: its product code, so it can be found and removed later
    pub product_code: Option<String>,
    /// Set when the installation needs a restart: the boot time it happened in. A
    /// different boot time later means the computer has restarted since.
    pub restart_pending_boot: Option<u64>,
    /// The installer asked for a restart and the detection rule didn't find the program
    /// yet (some only show after the restart). Cleared once the rule finds it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unconfirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Failure {
    /// Fingerprint of the package as it failed (file + arguments + rules): an admin
    /// who changes the package gets a new try at once.
    pub recipe: String,
    pub state: String,
    pub exit_code: Option<i64>,
    pub message: String,
    pub attempts: u32,
    /// unix seconds
    pub retry_at: u64,
}

pub fn path_in(state_dir: &Path) -> PathBuf {
    state_dir.join("software.json")
}

/// Boot times are approximate (now minus uptime): within this, it's the same boot.
const SAME_BOOT_S: u64 = 120;

pub fn same_boot(a: u64, b: u64) -> bool {
    a.abs_diff(b) <= SAME_BOOT_S
}

impl Local {
    /// A missing file is an empty one; a damaged one is its backup, or empty without one
    /// (see the top of this file).
    pub fn load(path: &Path) -> Self {
        crate::core::state::read_file(path, |b| Ok(serde_json::from_slice(b)?)).ok().flatten().unwrap_or_default()
    }

    /// Like agent.json (core/state.rs, write_file): readable by SYSTEM/administrators only.
    pub fn save(&self, path: &Path) -> Result<()> {
        crate::core::state::write_file(path, &serde_json::to_vec_pretty(self)?)
    }

    /// Is a restart still owed for this package (it needed one, and the computer
    /// hasn't restarted since)?
    pub fn restart_pending(&self, package_id: &str, boot: Option<u64>) -> bool {
        let pending = self.installed.get(package_id).and_then(|i| i.restart_pending_boot);
        matches!((pending, boot), (Some(p), Some(now)) if same_boot(p, now))
    }

    /// Remember that `program` needs a restart in this boot (unknown boot: nothing to keep it by).
    pub fn owe_restart(&mut self, program: String, boot: Option<u64>) {
        let Some(boot) = boot else { return };
        let owed = self.restart_owed.get_or_insert_with(|| RestartOwed { boot, programs: Vec::new() });
        if !same_boot(owed.boot, boot) {
            *owed = RestartOwed { boot, programs: Vec::new() };
        }
        if !owed.programs.contains(&program) {
            owed.programs.push(program);
        }
    }

    /// The programs a restart is still owed for in this boot (one owed in an earlier boot is
    /// forgotten: the computer has restarted since).
    pub fn restart_owed(&mut self, boot: Option<u64>) -> Vec<String> {
        match (&self.restart_owed, boot) {
            (Some(owed), Some(now)) if same_boot(owed.boot, now) => owed.programs.clone(),
            _ => {
                self.restart_owed = None;
                Vec::new()
            }
        }
    }

    /// The product code of the .msi file `sha256`, from what we know: read from that file
    /// before, or recorded when we installed that same file. (The record of an older file
    /// has the older version's code: an upgrade usually comes with a new one.)
    pub fn known_product_code(&self, package_id: &str, sha256: &str) -> Option<String> {
        self.product_codes.get(sha256).cloned().or_else(|| {
            self.installed.get(package_id).filter(|i| i.sha256 == sha256).and_then(|i| i.product_code.clone())
        })
    }

    /// The product code recorded when an older file of the package was installed (None: none
    /// recorded, or it was this same file). That version may still be what's on the computer.
    pub fn older_product_code(&self, package_id: &str, sha256: &str) -> Option<String> {
        self.installed.get(package_id).filter(|i| i.sha256 != sha256).and_then(|i| i.product_code.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_load_and_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        assert_eq!(Local::load(&path), Local::default());
        let mut local = Local::default();
        local.installed.insert("p".into(), Installed {
            sha256: "a".repeat(64), product_code: Some("{X}".into()), restart_pending_boot: Some(1000), unconfirmed: false,
        });
        local.product_codes.insert("b".repeat(64), "{Y}".into());
        local.save(&path).unwrap();
        let loaded = Local::load(&path);
        assert_eq!(loaded, local);
        assert!(loaded.restart_pending("p", Some(1050)), "same boot (boot times are approximate)");
        assert!(!loaded.restart_pending("p", Some(5000)), "restarted since");
        assert!(!loaded.restart_pending("p", None));
        assert!(!loaded.restart_pending("other", Some(1000)));
        assert_eq!(loaded.known_product_code("p", &"b".repeat(64)).as_deref(), Some("{Y}"));
        assert_eq!(loaded.known_product_code("p", &"a".repeat(64)).as_deref(), Some("{X}"), "the file we installed");
        assert_eq!(loaded.known_product_code("p", &"c".repeat(64)), None, "a new file: not the old version's code");
        assert_eq!(loaded.older_product_code("p", &"c".repeat(64)).as_deref(), Some("{X}"));
        assert_eq!(loaded.older_product_code("p", &"a".repeat(64)), None);
        let mut local = loaded;
        local.owe_restart("A 1.0".into(), Some(1000));
        local.owe_restart("B 2.0".into(), Some(1010));
        local.owe_restart("A 1.0".into(), None); // boot unknown: not kept
        local.save(&path).unwrap();
        let mut loaded = Local::load(&path);
        assert_eq!(loaded.restart_owed(Some(1050)), ["A 1.0", "B 2.0"], "kept across agent restarts");
        assert!(loaded.restart_owed(Some(5000)).is_empty(), "restarted since: nothing owed");
        assert_eq!(loaded.restart_owed, None);
        std::fs::write(&path, b"garbage").unwrap();
        assert_eq!(Local::load(&path), local, "damaged: its backup");
        std::fs::write(&path, b"garbage").unwrap();
        std::fs::remove_file(dir.path().join("software.json.bak")).unwrap();
        assert_eq!(Local::load(&path), Local::default());
    }
}
