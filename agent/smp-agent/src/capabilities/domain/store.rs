// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! domainjoin.json in the state folder: what survives an agent restart. Only the join's
//! bookkeeping (when, which boot), never the join data.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::rules::Pending;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    /// A join that waits for its restart.
    #[serde(default)]
    pub pending: Option<Pending>,
    /// When the last join was applied (unix seconds): another join isn't tried for a
    /// while after it, so a server that keeps offering join data can't make a restart loop.
    #[serde(default)]
    pub last_join_unix: Option<u64>,
    /// A leave that waits for its restart. Kept apart from `pending` on purpose: a finished
    /// `pending` with the PC still in a workgroup means "the join didn't take" (failed),
    /// which would be wrong for a leave. (Same shape: the restart detection is shared.)
    #[serde(default)]
    pub leave_pending: Option<Pending>,
}

pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn new(state_dir: &Path) -> Self {
        Self { path: state_dir.join("domainjoin.json") }
    }

    /// A missing file is an empty one; a damaged one is its backup (core/state.rs, read_file),
    /// or empty without a usable one.
    pub fn load(&self) -> Saved {
        match crate::core::state::read_file(&self.path, |bytes| Ok(serde_json::from_slice(bytes)?)) {
            Ok(saved) => saved.unwrap_or_default(),
            Err(e) => {
                log::warn!("domain: {e:#}; starting without it");
                Saved::default()
            }
        }
    }

    /// Flushed to the disk before it replaces the old file, with a backup (core/state.rs,
    /// write_file), so a crash or a power cut never leaves half a file.
    pub fn save(&self, saved: &Saved) -> anyhow::Result<()> {
        crate::core::state::write_file(&self.path, &serde_json::to_vec_pretty(saved)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_damage() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        assert_eq!(store.load(), Saved::default());
        let saved = Saved {
            pending: Some(Pending { domain: "d".into(), uptime_s: 5, boot_unix: 6, joined_unix: 7, restart_requested: true }),
            last_join_unix: Some(7),
            leave_pending: Some(Pending { domain: "d".into(), uptime_s: 8, boot_unix: 9, joined_unix: 10, restart_requested: false }),
        };
        store.save(&saved).unwrap();
        assert_eq!(store.load(), saved);
        std::fs::write(dir.path().join("domainjoin.json"), b"{ not json").unwrap();
        assert_eq!(store.load(), saved, "damaged: its backup");
        std::fs::write(dir.path().join("domainjoin.json"), b"{ not json").unwrap();
        std::fs::remove_file(dir.path().join("domainjoin.json.bak")).unwrap();
        assert_eq!(store.load(), Saved::default());
    }

    #[test]
    fn a_file_from_before_leaving_existed_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("domainjoin.json"), br#"{"last_join_unix": 7}"#).unwrap();
        let saved = Store::new(dir.path()).load();
        assert_eq!((saved.last_join_unix, saved.leave_pending), (Some(7), None));
    }
}
