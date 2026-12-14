// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! What an agent update is up to, between the processes involved (update.json, next to
//! agent.json). The steps are in capabilities/update.rs; the gist:
//!
//!   1. the running agent downloads and checks the new version, then records `pending`
//!      (from -> to) and hands over to the platform (Windows: a watcher process
//!      restarts the service with the new exe; elsewhere: the process replaces itself)
//!   2. the new version, once it has reached the server, sets `pending.confirmed`
//!   3. without that within a few minutes the watcher puts the old exe back and records
//!      `failed`: that version isn't tried again for 6 hours, then 12, 24, at most 48 hours
//!      between tries (each costs a few minutes without the agent); after the 5th failure
//!      in a row (FAILED_GIVE_UP_AFTER) not at all. Only that build of it: the server
//!      offering another build of the same version (another SHA-256, e.g. a fixed one
//!      published again) or another version has it tried at once, and so does the server
//!      withdrawing the offer and making it again (the admin's rollout change: `retry`). A restart of the computer
//!      during those minutes ends the watcher: the new version, started by the next boot,
//!      sees its update still unconfirmed from an earlier boot and starts a new watcher
//!      (`unwatched`), so a version that can't reach the server is still undone
//!   4. leftovers (the old exe) are removed once confirmed, then `pending` is cleared
//!
//! Each heartbeat reports `failed` (`failure_report`), so the Devices page can show a PC that
//! stopped trying the offered build.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::core::api::AGENT_VERSION;

/// How long a version that failed to come up isn't tried again: after its first failure;
/// each further failure of the same version doubles it, up to FAILED_RETRY_MAX_S.
#[cfg_attr(not(windows), allow(dead_code))] // only the Windows watcher can undo an update
pub const FAILED_RETRY_AFTER_S: u64 = 6 * 3600;
pub const FAILED_RETRY_MAX_S: u64 = 48 * 3600;
/// After this many failures of the same build in a row it isn't tried again, until the
/// server offers another build (or withdraws the offer first: `retry`).
pub const FAILED_GIVE_UP_AFTER: u32 = 5;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UpdateState {
    pub pending: Option<Pending>,
    pub failed: Option<Failed>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pending {
    pub from: String,
    pub to: String,
    /// unix seconds
    pub since: u64,
    /// The new version reached the server.
    pub confirmed: bool,
    /// The boot it was recorded in (platform boot_time, which a clock correction doesn't
    /// move). None: recorded by an older agent; `since` tells then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<u64>,
    /// The SHA-256 of the build installed (None: recorded by an older agent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Failed {
    pub version: String,
    /// unix seconds; tried again after this
    pub until: u64,
    pub reason: String,
    /// How often this version failed in a row (0: recorded by an older agent, i.e. once).
    #[serde(default)]
    pub attempts: u32,
    /// The build that failed (None: unknown, recorded by an older agent: every build of
    /// `version` waits).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl Failed {
    /// This build isn't tried again. Only with the build known (a record of an older agent
    /// never ends the tries).
    pub fn gave_up(&self) -> bool {
        self.attempts >= FAILED_GIVE_UP_AFTER && self.sha256.is_some()
    }
}

/// What the heartbeat tells SMP about the last update that didn't come up
/// (HeartbeatIn::update_failed), so the Devices page can say that this PC stopped trying
/// instead of showing it as about to update forever.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UpdateFailedReport {
    pub version: String,
    /// The build that failed; the server compares it with the one it offers (a report about
    /// a build no longer offered is stale). Left out when unknown (an older agent's record).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// How often it failed in a row (at least 1).
    pub attempts: u32,
    /// This build isn't tried again (`Failed::gave_up`).
    pub gave_up: bool,
    pub reason: String,
}

/// The server's limits for the report's texts (server/smp/modules/agent/api.py,
/// UpdateFailedIn): kept to here, so a long reason can't cost the whole heartbeat.
const REPORT_VERSION_MAX: usize = 32;
const REPORT_SHA256_MAX: usize = 128;
const REPORT_REASON_MAX: usize = 500;

fn truncated(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Boot times can be estimated twice in one boot (two processes at once): within this, it's the same boot.
const SAME_BOOT_S: u64 = 120;

pub fn path_in(state_dir: &Path) -> PathBuf {
    state_dir.join("update.json")
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl UpdateState {
    /// A missing file is an empty state; a damaged one is its backup, or empty without one
    /// (it's only bookkeeping).
    pub fn load(path: &Path) -> Self {
        crate::core::state::read_file(path, |b| Ok(serde_json::from_slice(b)?)).ok().flatten().unwrap_or_default()
    }

    /// Like agent.json (core/state.rs, write_file).
    pub fn save(&self, path: &Path) -> Result<()> {
        crate::core::state::write_file(path, &serde_json::to_vec_pretty(self)?)
    }

    /// Should `offered` be installed now? Not if it's what runs, while an update is in
    /// flight, while it's in its retry pause after failing to come up, or once that build
    /// failed too often (`Failed::gave_up`).
    pub fn wants(&self, offered: &str, sha256: &str, now: u64) -> bool {
        if offered == AGENT_VERSION {
            return false;
        }
        if self.pending.as_ref().is_some_and(|p| !p.confirmed && p.from == AGENT_VERSION && p.to == offered) {
            return false; // already on its way (the watcher restarts us)
        }
        // A pause longer than the longest there is was recorded while the PC's clock was ahead
        // (now corrected): it's over.
        let same_build = |f: &Failed| f.version == offered && f.sha256.as_deref().is_none_or(|s| s.eq_ignore_ascii_case(sha256));
        !self.failed.as_ref().is_some_and(|f| same_build(f) && (f.gave_up() || (now < f.until && f.until <= now + FAILED_RETRY_MAX_S)))
    }

    /// The server withdrew its offer (the admin changed the rollout: automatic updates off,
    /// the PC no longer a pilot, ...): a build given up on may be tried again once it's
    /// offered again. True if that changed anything (then the state wants saving).
    pub fn retry(&mut self) -> bool {
        if self.failed.as_ref().is_some_and(Failed::gave_up) {
            self.failed = None;
            return true;
        }
        false
    }

    /// The failure to report with the heartbeat, if any. Not one of the version that runs:
    /// the record outlives a later update to it, which evidently worked.
    pub fn failure_report(&self) -> Option<UpdateFailedReport> {
        let f = self.failed.as_ref().filter(|f| f.version != AGENT_VERSION)?;
        Some(UpdateFailedReport {
            version: truncated(&f.version, REPORT_VERSION_MAX),
            sha256: f.sha256.as_deref().map(|s| truncated(s, REPORT_SHA256_MAX)),
            attempts: f.attempts.max(1),
            gave_up: f.gave_up(),
            reason: truncated(&f.reason, REPORT_REASON_MAX),
        })
    }

    /// Called by the running version once it reached the server. True if this run is
    /// the new version of an update (it confirms it).
    pub fn confirm_running(&mut self) -> bool {
        match &mut self.pending {
            Some(p) if p.to == AGENT_VERSION && !p.confirmed => {
                p.confirmed = true;
                true
            }
            _ => false,
        }
    }

    /// This run is the new version of an update that hasn't reached the server yet, and no
    /// watcher can be waiting for it: the update was recorded in an earlier boot (the
    /// restart ended the watcher). `boot`: when this boot began, unix seconds (platform
    /// boot_time).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn unwatched(&self, boot: u64) -> bool {
        self.pending.as_ref().is_some_and(|p| {
            let earlier_boot = match p.boot {
                Some(recorded) => recorded.abs_diff(boot) > SAME_BOOT_S,
                None => p.since < boot,
            };
            p.to == AGENT_VERSION && !p.confirmed && earlier_boot
        })
    }

    /// The update didn't come up: back to `from`, don't try `to` again for a while (longer
    /// each time it fails again; never again after FAILED_GIVE_UP_AFTER failures of the
    /// build, see `Failed::gave_up`). Returns that pause, in seconds.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn record_failure(&mut self, to: &str, reason: &str, now: u64) -> u64 {
        let sha256 = self.pending.take().filter(|p| p.to == to).and_then(|p| p.sha256);
        let attempts = match &self.failed {
            Some(f) if f.version == to && f.sha256 == sha256 => f.attempts.max(1) + 1,
            _ => 1,
        };
        let pause = (FAILED_RETRY_AFTER_S << (attempts - 1).min(8)).min(FAILED_RETRY_MAX_S);
        self.failed = Some(Failed { version: to.to_string(), until: now + pause, reason: reason.to_string(), attempts, sha256 });
        pause
    }
}

/// For each heartbeat: the failed update to report (update.json is small; a missing or
/// damaged one reports nothing).
pub fn failure_report(state_dir: &Path) -> Option<UpdateFailedReport> {
    UpdateState::load(&path_in(state_dir)).failure_report()
}

/// After a successful heartbeat: confirm a pending update to this version.
pub fn confirm(state_dir: &Path) {
    let path = path_in(state_dir);
    let mut state = UpdateState::load(&path);
    if state.confirm_running() {
        let from = state.pending.as_ref().map(|p| p.from.clone()).unwrap_or_default();
        match state.save(&path) {
            Ok(()) => log::info!("update {from} -> {AGENT_VERSION} done: this version reached the server"),
            Err(e) => log::warn!("couldn't record the finished update: {e:#}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(from: &str, to: &str, confirmed: bool) -> Option<Pending> {
        Some(Pending { from: from.into(), to: to.into(), since: 0, confirmed, boot: None, sha256: None })
    }

    #[test]
    fn which_offers_are_installed() {
        let now = 1_000_000;
        let empty = UpdateState::default();
        assert!(!empty.wants(AGENT_VERSION, SHA, now), "the running version");
        assert!(empty.wants("99.0.0", SHA, now), "newer");
        assert!(empty.wants("0.0.1", SHA, now), "older too: the server is the source of truth");

        let in_flight = UpdateState { pending: pending(AGENT_VERSION, "99.0.0", false), failed: None };
        assert!(!in_flight.wants("99.0.0", SHA, now));
        assert!(in_flight.wants("99.0.1", SHA, now), "another version than the one in flight");

        let mut failed = UpdateState::default();
        failed.record_failure("99.0.0", "didn't connect", now);
        assert!(!failed.wants("99.0.0", SHA, now + 60));
        assert!(failed.wants("99.0.0", SHA, now + FAILED_RETRY_AFTER_S + 1), "tried again later");
        assert!(failed.wants("99.0.1", SHA, now), "a different version is tried at once");
    }

    const SHA: &str = "aa";

    #[test]
    fn another_build_of_a_failed_version_is_tried_at_once() {
        let now = 1_000_000;
        let mut state = UpdateState { pending: Some(Pending { sha256: Some("AA".into()), ..pending("0.0.1", "99.0.0", false).unwrap() }), failed: None };
        state.record_failure("99.0.0", "x", now);
        assert!(!state.wants("99.0.0", "aa", now + 60), "the same build waits");
        assert!(state.wants("99.0.0", "bb", now + 60), "a fixed build of the same version doesn't");
        // its failure counts from one again
        state.pending = Some(Pending { sha256: Some("bb".into()), ..pending("0.0.1", "99.0.0", false).unwrap() });
        assert_eq!(state.record_failure("99.0.0", "x", now), FAILED_RETRY_AFTER_S);
        // a record of an older agent doesn't know the build: every build of the version waits
        state.failed.as_mut().unwrap().sha256 = None;
        assert!(!state.wants("99.0.0", "cc", now + 60));
    }

    #[test]
    fn a_version_that_keeps_failing_waits_longer_each_time() {
        let mut state = UpdateState::default();
        let hours: Vec<u64> = (0..6).map(|_| state.record_failure("99.0.0", "x", 0) / 3600).collect();
        assert_eq!(hours, [6, 12, 24, 48, 48, 48]);
        assert_eq!(state.failed.as_ref().unwrap().attempts, 6);
        assert_eq!(state.record_failure("99.0.1", "x", 0), FAILED_RETRY_AFTER_S, "another version starts over");
        // a record of an older agent (no count) counts as one failure
        let old: Failed = serde_json::from_str(r#"{"version": "99.0.1", "until": 5, "reason": "x"}"#).unwrap();
        state.failed = Some(old);
        assert_eq!(state.record_failure("99.0.1", "x", 0) / 3600, 12);
    }

    #[test]
    fn a_build_that_keeps_failing_is_given_up() {
        let now = 1_000_000;
        let fail = |state: &mut UpdateState, sha: &str| {
            state.pending = Some(Pending { sha256: Some(sha.into()), ..pending("0.0.1", "99.0.0", false).unwrap() });
            state.record_failure("99.0.0", "x", now)
        };
        let mut state = UpdateState::default();
        for n in 1..FAILED_GIVE_UP_AFTER {
            fail(&mut state, "aa");
            assert!(!state.failed.as_ref().unwrap().gave_up(), "failure {n}");
            assert!(state.wants("99.0.0", "aa", now + FAILED_RETRY_MAX_S + 1), "failure {n}: tried again after the pause");
        }
        fail(&mut state, "aa");
        assert!(state.failed.as_ref().unwrap().gave_up());
        assert!(!state.wants("99.0.0", "aa", now + 365 * 24 * 3600), "the same build: never again");
        assert!(!state.wants("99.0.0", "AA", now + 365 * 24 * 3600));
        assert!(state.wants("99.0.0", "bb", now), "another build of it: at once");
        assert!(state.wants("99.0.1", "aa", now), "another version: at once");
        // it survives a restart of the agent
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        state.save(&path).unwrap();
        assert!(!UpdateState::load(&path).wants("99.0.0", "aa", now + 365 * 24 * 3600));
        // another build that fails starts counting from one
        assert_eq!(fail(&mut state, "bb"), FAILED_RETRY_AFTER_S);
        assert!(!state.failed.as_ref().unwrap().gave_up());

        // the server withdrawing the offer (a rollout change) lets the given-up build be tried again
        let mut gave_up = UpdateState::default();
        for _ in 0..FAILED_GIVE_UP_AFTER {
            fail(&mut gave_up, "aa");
        }
        assert!(gave_up.retry() && gave_up.failed.is_none());
        assert!(gave_up.wants("99.0.0", "aa", now));
        assert!(!gave_up.retry(), "nothing to do");
        let mut pausing = UpdateState::default();
        fail(&mut pausing, "aa");
        assert!(!pausing.retry() && pausing.failed.is_some(), "an ordinary pause is kept");

        // a record of an older agent (build unknown) never ends the tries
        let old: Failed = serde_json::from_str(r#"{"version": "99.0.0", "until": 5, "reason": "x", "attempts": 9}"#).unwrap();
        assert!(!old.gave_up());
        assert!(UpdateState { pending: None, failed: Some(old) }.wants("99.0.0", "aa", now));
    }

    #[test]
    fn a_failure_is_reported_with_the_heartbeat() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(failure_report(dir.path()), None, "no update.json: nothing");
        std::fs::write(path_in(dir.path()), b"not json").unwrap();
        assert_eq!(failure_report(dir.path()), None, "a damaged one without a backup: nothing");

        let mut state = UpdateState::default();
        assert_eq!(state.failure_report(), None);
        state.pending = Some(Pending { sha256: Some("aa".into()), ..pending(AGENT_VERSION, "99.0.0", false).unwrap() });
        state.record_failure("99.0.0", "didn't reach the server", 0);
        state.save(&path_in(dir.path())).unwrap();
        let report = failure_report(dir.path()).unwrap();
        assert_eq!(
            report,
            UpdateFailedReport { version: "99.0.0".into(), sha256: Some("aa".into()), attempts: 1, gave_up: false, reason: "didn't reach the server".into() }
        );

        for _ in 1..FAILED_GIVE_UP_AFTER {
            state.pending = Some(Pending { sha256: Some("aa".into()), ..pending(AGENT_VERSION, "99.0.0", false).unwrap() });
            state.record_failure("99.0.0", "x", 0);
        }
        let report = state.failure_report().unwrap();
        assert!(report.gave_up && report.attempts == FAILED_GIVE_UP_AFTER);

        // an older agent's record: counted as once, build unknown (left out of the JSON)
        let old: Failed = serde_json::from_str(r#"{"version": "99.0.0", "until": 5, "reason": "x"}"#).unwrap();
        let report = UpdateState { pending: None, failed: Some(old) }.failure_report().unwrap();
        assert!(report.attempts == 1 && !report.gave_up);
        assert!(serde_json::to_value(&report).unwrap().get("sha256").is_none());

        // a failure of the version that runs now is old news: a later update to it worked
        state.failed.as_mut().unwrap().version = AGENT_VERSION.into();
        assert_eq!(state.failure_report(), None);

        // texts are cut to the server's limits (by characters, not bytes)
        let long = UpdateState {
            pending: None,
            failed: Some(Failed { version: "9".repeat(40), until: 0, reason: "é".repeat(600), attempts: 2, sha256: Some("a".repeat(200)) }),
        };
        let report = long.failure_report().unwrap();
        assert_eq!(report.version.chars().count(), REPORT_VERSION_MAX);
        assert_eq!(report.reason.chars().count(), REPORT_REASON_MAX);
        assert_eq!(report.sha256.unwrap().len(), REPORT_SHA256_MAX);
    }

    #[test]
    fn a_pause_recorded_with_the_clock_far_ahead_doesnt_last() {
        let now = 1_000_000_000;
        let mut state = UpdateState::default();
        state.record_failure("99.0.0", "x", now + 30 * 24 * 3600); // the clock was a month ahead
        assert!(state.wants("99.0.0", SHA, now), "corrected since: tried again");
        state.record_failure("99.0.0", "x", now);
        assert!(!state.wants("99.0.0", SHA, now + 3600), "a real pause still counts");
    }

    #[test]
    fn the_new_version_confirms_only_its_own_update() {
        let mut mine = UpdateState { pending: pending("0.0.1", AGENT_VERSION, false), failed: None };
        assert!(mine.confirm_running());
        assert!(mine.pending.as_ref().unwrap().confirmed);
        assert!(!mine.confirm_running(), "only once");

        let mut theirs = UpdateState { pending: pending(AGENT_VERSION, "99.0.0", false), failed: None };
        assert!(!theirs.confirm_running(), "the old version running again must not confirm");
    }

    #[test]
    fn an_update_interrupted_by_a_restart_is_watched_again() {
        let boot = 1_000_000;
        let mine = |since, confirmed| UpdateState { pending: Some(Pending { since, ..pending("0.0.1", AGENT_VERSION, confirmed).unwrap() }), failed: None };
        assert!(mine(boot - 60, false).unwatched(boot), "recorded before this boot: its watcher is gone");
        assert!(!mine(boot + 5, false).unwatched(boot), "recorded in this boot: the watcher is running");
        assert!(!mine(boot - 60, true).unwatched(boot), "it reached the server");
        let theirs = UpdateState { pending: Some(Pending { since: boot - 60, ..pending(AGENT_VERSION, "99.0.0", false).unwrap() }), failed: None };
        assert!(!theirs.unwatched(boot), "the old version runs: nothing to watch");
        assert!(!UpdateState::default().unwatched(boot));

        // with the boot recorded, the PC's clock doesn't matter
        let in_boot = |recorded, since| UpdateState {
            pending: Some(Pending { since, boot: Some(recorded), ..pending("0.0.1", AGENT_VERSION, false).unwrap() }),
            failed: None,
        };
        assert!(!in_boot(boot, boot - 3600).unwatched(boot), "recorded in this boot, with the clock an hour behind");
        assert!(!in_boot(boot + 30, boot - 3600).unwatched(boot), "(boot times of two processes differ a little)");
        assert!(in_boot(boot - 86_400, boot + 3600).unwatched(boot), "an earlier boot, with the clock ahead then");
    }

    #[test]
    fn save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        assert_eq!(UpdateState::load(&path), UpdateState::default());
        let mut state = UpdateState { pending: pending("a", "b", false), failed: None };
        state.save(&path).unwrap();
        assert_eq!(UpdateState::load(&path), state);
        std::fs::write(&path, b"not json").unwrap();
        assert_eq!(UpdateState::load(&path), state, "garbage: the backup");
        std::fs::write(&path, b"not json").unwrap();
        std::fs::write(dir.path().join("update.json.bak"), b"").unwrap();
        assert_eq!(UpdateState::load(&path), UpdateState::default(), "no usable backup either: empty");
        state.record_failure("b", "x", 5);
        assert!(state.pending.is_none() && state.failed.as_ref().unwrap().until == 5 + FAILED_RETRY_AFTER_S);
        state.save(&path).unwrap();
        assert_eq!(UpdateState::load(&path), state);
    }
}
