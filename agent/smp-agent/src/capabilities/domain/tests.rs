// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The engine and the capability against fake PCs and a fake server: no Windows, no network.

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::json;

use super::api::ApiFailure;
use super::backend::{trust_from_verify, Membership, Trust};
use super::config::{self, Parsed};
use super::engine::{Engine, FAIL_MIN, JOIN_GUARD};
use super::fake::{FakeApi, FakeOs};
use super::rules::UserSession;
use super::store::Store;
use super::{Capability, Domain};

const NAME: &str = "LAB-PC-01";

fn blob() -> Vec<u8> {
    (0..=199u8).map(|b| b.wrapping_mul(7)).collect()
}

/// The wire format: base64 of a UTF-16LE savefile with a BOM, holding base64 of the blob.
fn wire(blob: &[u8]) -> String {
    let mut file = vec![0xFF, 0xFE];
    for unit in STANDARD.encode(blob).encode_utf16().chain([0]) {
        file.extend_from_slice(&unit.to_le_bytes());
    }
    STANDARD.encode(file)
}

fn section(blob_ready: bool) -> serde_json::Value {
    json!({"enabled": true, "domain": "example.test", "netbios": "EXAMPLE", "state": "x", "blob": blob_ready,
           "reboot": {"nightly": "02:00"}})
}

/// The same, as the server sends it for a PC that must leave (blob still true: a leave
/// must never join, whatever the section says).
fn leave_section(blob_ready: bool) -> serde_json::Value {
    let mut s = section(blob_ready);
    s["leave"] = json!(true);
    s
}

struct Rig {
    os: FakeOs,
    api: FakeApi,
    dir: tempfile::TempDir,
    engine: Engine,
    t0: Instant,
    elapsed: u64,
    /// The server asks the PC to leave (kept across restart_agent).
    leaving: bool,
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (os, api) = (FakeOs::new(), FakeApi::new());
        let engine = Engine::new(Arc::new(api.clone()), os.backend(), Store::new(dir.path()));
        let mut rig = Self { os, api, dir, engine, t0: Instant::now(), elapsed: 0, leaving: false };
        rig.configure(true);
        rig.api.with(|a| a.blobs = vec![Ok((NAME.into(), wire(&blob())))]);
        rig
    }

    fn configure(&mut self, blob_ready: bool) {
        let section = if self.leaving { leave_section(blob_ready) } else { section(blob_ready) };
        self.engine.apply(config::parse(Some(&section)));
    }

    /// A PC that is a member of our domain, now told to leave it.
    fn joined_and_told_to_leave() -> Self {
        let mut rig = Self::new();
        rig.os.with(|o| o.membership = Membership::Domain("EXAMPLE".into()));
        rig.leaving = true;
        rig.configure(true);
        rig
    }

    /// Time passes, then the engine looks at the PC once.
    fn step(&mut self, secs: u64) -> Duration {
        self.elapsed += secs;
        self.os.pass(secs);
        self.engine.tick(self.t0 + Duration::from_secs(self.elapsed))
    }

    fn locked(minutes_quiet: u64) -> UserSession {
        UserSession { id: 2, disconnected: false, locked: true, quiet_for: Some(Duration::from_secs(minutes_quiet * 60)) }
    }

    fn working() -> UserSession {
        UserSession { id: 1, disconnected: false, locked: false, quiet_for: Some(Duration::ZERO) }
    }

    fn restarts(&self) -> usize {
        self.os.with(|o| o.restarts.len())
    }

    /// A fresh engine on the same disk and PC: the agent restarted.
    fn restart_agent(&mut self) {
        self.engine = Engine::new(Arc::new(self.api.clone()), self.os.backend(), Store::new(self.dir.path()));
        self.configure(true);
    }
}

#[test]
fn nothing_happens_without_join_data() {
    let mut rig = Rig::new();
    rig.configure(false);
    rig.step(1);
    assert_eq!(rig.api.with(|a| a.fetches), 0);
    assert!(rig.api.with(|a| a.reports.is_empty()), "waiting is not reported");
    assert_eq!(rig.restarts(), 0);
}

#[test]
fn a_pc_the_server_has_as_joined_but_in_a_workgroup_says_so_and_joins_again_with_new_data() {
    // reinstalled from an image and approved as the same device: the server still has it joined
    let mut rig = Rig::new();
    for server_state in ["joined", "joined_pending_reboot", "trust_broken"] {
        let mut s = section(false);
        s["state"] = json!(server_state);
        rig.engine.apply(config::parse(Some(&s)));
        rig.step(1);
    }
    assert_eq!(rig.api.states(), ["failed"], "reported once (the message is the same)");
    let error = rig.api.with(|a| a.reports[0].error.clone()).unwrap();
    assert!(error.contains("not in the domain"), "{error}");
    assert_eq!((rig.api.with(|a| a.fetches), rig.restarts()), (0, 0), "no join without join data");
    // the server makes new join data: the PC joins
    rig.configure(true);
    rig.step(1);
    assert_eq!(rig.api.with(|a| a.fetches), 1);
    assert_eq!(rig.api.states(), ["failed", "joined_pending_reboot"]);
}

#[test]
fn off_and_unusable_sections_do_nothing_at_all() {
    let mut rig = Rig::new();
    rig.engine.apply(Parsed::Off);
    rig.step(1);
    rig.engine.apply(config::parse(Some(&json!({"enabled": true, "domain": "bad domain"}))));
    rig.step(1);
    assert_eq!(rig.api.with(|a| (a.fetches, a.reports.len())), (0, 0));
    assert!(rig.os.with(|o| o.joined_with.is_empty()));
}

#[test]
fn the_whole_story_join_wait_restart_joined() {
    let mut rig = Rig::new();
    // someone is working at 14:00: the join is applied, the restart waits
    rig.os.with(|o| o.sessions = Ok(vec![Rig::working()]));
    rig.step(1);
    assert_eq!(rig.api.with(|a| a.fetches), 1);
    assert_eq!(rig.os.with(|o| o.joined_with.clone()), vec![blob()], "the decoded blob went to Windows");
    assert!(rig.os.with(|o| o.wait_for_network_set), "SyncForegroundPolicy");
    assert_eq!(rig.api.states(), ["joined_pending_reboot"]);
    let saved = Store::new(rig.dir.path()).load();
    assert_eq!((saved.joined_domain.as_deref(), saved.joined_netbios.as_deref()), (Some("example.test"), Some("EXAMPLE")));
    for _ in 0..5 {
        rig.step(30);
    }
    assert_eq!(rig.restarts(), 0, "never while someone works");
    assert_eq!(rig.api.with(|a| a.fetches), 1, "the data is fetched once");

    // the user logs off: restart at once, with a planned-shutdown grace and a message
    rig.os.with(|o| o.sessions = Ok(vec![]));
    rig.step(30);
    assert_eq!(rig.restarts(), 1);
    let (grace, message) = rig.os.with(|o| o.restarts[0].clone());
    assert!(grace <= Duration::from_secs(60) && message.contains("restarts"));
    rig.step(60);
    assert_eq!(rig.restarts(), 1, "asked for once");

    // Windows restarts: joined, and nothing more is done
    rig.os.reboot();
    rig.step(60);
    assert_eq!(rig.api.states(), ["joined_pending_reboot", "joined"]);
    assert_eq!(rig.api.with(|a| a.reports[1].domain.clone()), Some("example.test".into()));
    assert_eq!(rig.api.with(|a| a.reports[1].edition.clone()), Some("Professional".into()));
    for _ in 0..10 {
        rig.step(600);
    }
    assert_eq!((rig.restarts(), rig.api.with(|a| a.fetches), rig.api.with(|a| a.reports.len())), (1, 1, 2));
}

#[test]
fn the_join_data_never_reaches_the_disk_or_the_log_state() {
    let mut rig = Rig::new();
    rig.step(1);
    let mut seen = 0;
    for entry in std::fs::read_dir(rig.dir.path()).unwrap() {
        let entry = entry.unwrap();
        seen += 1;
        let text = String::from_utf8_lossy(&std::fs::read(entry.path()).unwrap()).to_string();
        assert!(!text.contains(&wire(&blob())[..40]) && !text.contains(&STANDARD.encode(blob())[..40]));
    }
    assert_eq!(seen, 2, "only domainjoin.json and its backup");
}

#[test]
fn nightly_restart_with_a_locked_session_only() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.sessions = Ok(vec![Rig::locked(120)]));
    rig.step(1);
    rig.step(30);
    assert_eq!(rig.restarts(), 0, "locked, but it's afternoon");
    rig.os.with(|o| o.local_minute = 2 * 60 + 10);
    rig.os.with(|o| o.sessions = Ok(vec![Rig::working()]));
    rig.step(30);
    assert_eq!(rig.restarts(), 0, "in the window, but someone is working");
    rig.os.with(|o| o.sessions = Ok(vec![Rig::locked(2)]));
    rig.step(30);
    assert_eq!(rig.restarts(), 0, "locked a minute ago: someone is still there");
    rig.os.with(|o| o.sessions = Ok(vec![Rig::locked(120), UserSession { id: 5, disconnected: true, locked: false, quiet_for: Some(Duration::from_secs(3600)) }]));
    rig.step(30);
    assert_eq!(rig.restarts(), 1, "every session locked or abandoned, in the window");
}

#[test]
fn unreadable_sessions_never_restart() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.sessions = Err("wts failed".into()));
    rig.step(1);
    for _ in 0..4 {
        rig.step(30);
    }
    assert_eq!(rig.restarts(), 0);
}

#[test]
fn a_failed_restart_call_is_retried_later_and_only_asked_once_when_it_works() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.restart_fails = true);
    rig.step(1);
    rig.step(30);
    assert_eq!(rig.restarts(), 0);
    rig.os.with(|o| o.restart_fails = false);
    rig.step(30);
    assert_eq!(rig.restarts(), 0, "not before the pause is over");
    rig.step(300);
    assert_eq!(rig.restarts(), 1);
    // the restart never happened (aborted): it is not asked for again
    for _ in 0..5 {
        rig.step(900);
    }
    assert_eq!(rig.restarts(), 1);
    assert_eq!(rig.api.states(), ["joined_pending_reboot"]);
}

#[test]
fn an_agent_restart_while_waiting_remembers_the_pending_join() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.sessions = Ok(vec![Rig::working()]));
    rig.step(1);
    rig.restart_agent();
    rig.step(30);
    assert_eq!(rig.api.with(|a| a.fetches), 1, "no second fetch: Windows still says workgroup but the join is pending");
    assert_eq!(rig.api.states(), ["joined_pending_reboot", "joined_pending_reboot"], "reported again after the start");
    // the user leaves: it restarts
    rig.os.with(|o| o.sessions = Ok(vec![]));
    rig.step(30);
    assert_eq!(rig.restarts(), 1);
}

#[test]
fn windows_reporting_the_domain_before_the_restart_is_still_pending() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.sessions = Ok(vec![Rig::working()]));
    rig.step(1);
    rig.os.with(|o| o.membership = Membership::Domain("EXAMPLE".into()));
    rig.step(30);
    assert_eq!(rig.api.states(), ["joined_pending_reboot"]);
    rig.os.with(|o| o.sessions = Ok(vec![]));
    rig.step(30);
    assert_eq!(rig.restarts(), 1);
    rig.os.reboot();
    rig.step(30);
    assert_eq!(rig.api.states(), ["joined_pending_reboot", "joined"]);
}

#[test]
fn windows_home_is_reported_and_left_alone() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.edition = Some("Core".into()));
    rig.step(1);
    assert_eq!(rig.api.states(), ["unsupported_edition"]);
    assert_eq!(rig.api.with(|a| a.fetches), 0);
}

#[test]
fn a_bad_computer_name_is_reported_and_never_changed() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.name = "VERY-LONG-COMPUTER-NAME".into());
    rig.step(1);
    assert_eq!(rig.api.states(), ["invalid_name"]);
    assert!(rig.api.with(|a| a.reports[0].error.clone().unwrap().contains("rename")));
    assert_eq!(rig.api.with(|a| a.fetches), 0);
    // the user renames the PC: it goes on
    rig.os.with(|o| o.name = NAME.into());
    rig.step(1);
    assert_eq!(rig.api.states(), ["invalid_name", "joined_pending_reboot"]);
}

#[test]
fn another_domain_is_left_alone() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.membership = Membership::Domain("SCHOOL".into()));
    rig.step(1);
    assert_eq!(rig.api.states(), ["joined_other_domain"]);
    assert_eq!(rig.api.with(|a| a.reports[0].domain.clone()), Some("SCHOOL".into()));
    assert_eq!((rig.api.with(|a| a.fetches), rig.restarts()), (0, 0));
}

#[test]
fn already_joined_is_joined_and_a_broken_trust_is_shown_then_recovers() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.membership = Membership::Domain("example.test".into()));
    rig.step(1);
    assert_eq!(rig.api.states(), ["joined"]);
    rig.os.with(|o| o.trust = Trust::Broken);
    rig.step(60);
    assert_eq!(rig.api.states(), ["joined"], "the secure channel is looked at every 30 minutes, not every tick");
    rig.step(30 * 60);
    assert_eq!(rig.api.states(), ["joined", "trust_broken"]);
    rig.step(60);
    assert_eq!(rig.api.states(), ["joined", "trust_broken"], "stays shown between checks");
    rig.os.with(|o| o.trust = Trust::Unknown);
    rig.step(30 * 60);
    assert_eq!(rig.api.states(), ["joined", "trust_broken"], "no DC answered (off-site): the last real answer stays");
    rig.os.with(|o| o.trust = Trust::Ok);
    rig.step(30 * 60);
    assert_eq!(rig.api.states(), ["joined", "trust_broken", "joined"], "a good verification clears it");
    assert_eq!((rig.api.with(|a| a.fetches), rig.restarts()), (0, 0), "repair is for later");
}

#[test]
fn failures_are_reported_in_english_and_retried_with_backoff_never_restarting() {
    let mut rig = Rig::new();
    rig.api.with(|a| a.blobs = vec![Err(ApiFailure::Other("can't reach the server: down".into()))]);
    rig.step(1);
    assert_eq!(rig.api.states(), ["failed"]);
    assert!(rig.api.with(|a| a.reports[0].error.clone().unwrap().contains("down")));
    rig.step(10);
    assert_eq!(rig.api.with(|a| a.fetches), 1, "waits");
    rig.step(FAIL_MIN.as_secs());
    assert_eq!(rig.api.with(|a| a.fetches), 2);
    rig.step(100);
    assert_eq!(rig.api.with(|a| a.fetches), 2, "the pause doubled");
    rig.step(40);
    assert_eq!(rig.api.with(|a| a.fetches), 3);
    // the server recovers
    rig.api.with(|a| a.blobs = vec![Ok((NAME.into(), wire(&blob())))]);
    rig.step(30 * 60);
    assert_eq!(rig.api.states(), ["failed", "joined_pending_reboot"]);
    rig.step(30);
    assert_eq!((rig.restarts(), rig.os.with(|o| o.joined_with.len())), (1, 1));
}

#[test]
fn no_join_data_a_wrong_name_garbage_and_a_refusing_windows_are_failures_without_restart() {
    for case in 0..4 {
        let mut rig = Rig::new();
        match case {
            0 => rig.api.with(|a| a.blobs = vec![Err(ApiFailure::NotFound)]),
            1 => rig.api.with(|a| a.blobs = vec![Ok(("OTHER-PC".into(), wire(&blob())))]),
            2 => rig.api.with(|a| a.blobs = vec![Ok((NAME.into(), STANDARD.encode("SECRETSECRETSECRET not a savefile!")))]),
            _ => rig.os.with(|o| o.join_result = Err("error 87: a parameter is incorrect".into())),
        }
        rig.step(1);
        assert_eq!(rig.api.states(), ["failed"], "case {case}");
        let error = rig.api.with(|a| a.reports[0].error.clone().unwrap());
        assert!(!error.contains("SECRET"), "{error}");
        for _ in 0..3 {
            rig.step(30);
        }
        assert_eq!(rig.restarts(), 0, "case {case}");
        assert!(!rig.dir.path().join("domainjoin.json").exists(), "case {case}: nothing pending");
        assert!(!rig.os.with(|o| o.wait_for_network_set));
    }
}

#[test]
fn a_join_that_did_not_take_is_failed_and_not_repeated_in_a_loop() {
    let mut rig = Rig::new();
    rig.step(1);
    rig.step(30); // restart asked
    assert_eq!(rig.restarts(), 1);
    // Windows restarts but the join is gone (membership stays workgroup)
    rig.os.with(|o| o.join_applied_for = None);
    rig.os.reboot();
    rig.step(60);
    assert_eq!(rig.api.states(), ["joined_pending_reboot", "failed"]);
    // the server keeps offering data: no new join within the guard time
    let fetches = rig.api.with(|a| a.fetches);
    for _ in 0..5 {
        rig.step(60);
    }
    assert_eq!(rig.api.with(|a| a.fetches), fetches);
    rig.step(JOIN_GUARD.as_secs());
    assert_eq!(rig.api.with(|a| a.fetches), fetches + 1, "later it may try again");
}

#[test]
fn reports_are_sent_on_change_and_retried_when_the_server_is_away() {
    let mut rig = Rig::new();
    rig.api.with(|a| a.report_fails = true);
    rig.os.with(|o| o.sessions = Ok(vec![Rig::working()]));
    let wait = rig.step(1);
    assert!(wait <= Duration::from_secs(30), "comes back to report soon, not in 10 minutes: {wait:?}");
    assert!(rig.api.with(|a| a.reports.is_empty()));
    rig.api.with(|a| a.report_fails = false);
    rig.step(40);
    assert_eq!(rig.api.states(), ["joined_pending_reboot"]);
    for _ in 0..5 {
        rig.step(30);
    }
    assert_eq!(rig.api.states().len(), 1, "no repeat of an unchanged state");
}

#[test]
fn the_servers_own_state_changing_does_not_cut_the_backoff_short() {
    let mut rig = Rig::new();
    rig.api.with(|a| a.blobs = vec![Err(ApiFailure::Other("boom".into()))]);
    rig.step(1);
    let mut changed = section(true);
    changed["state"] = json!("failed");
    rig.engine.apply(config::parse(Some(&changed)));
    rig.step(1);
    assert_eq!(rig.api.with(|a| a.fetches), 1);
    // a real change (the data is ready again after an admin reset) retries at once
    let mut again = section(true);
    again["reboot"]["nightly"] = json!("03:00");
    rig.engine.apply(config::parse(Some(&again)));
    rig.step(1);
    assert_eq!(rig.api.with(|a| a.fetches), 2);
}

#[test]
fn the_capability_runs_the_engine_on_its_own_thread() {
    let dir = tempfile::tempdir().unwrap();
    let (os, api) = (FakeOs::new(), FakeApi::new());
    api.with(|a| a.blobs = vec![Ok((NAME.into(), wire(&blob())))]);
    let mut domain = Domain::with_parts(Arc::new(api.clone()), os.backend(), dir.path());
    assert_eq!((domain.name(), domain.section()), ("domain", "domainjoin"));
    domain.apply_config(Some(&section(true)));
    let end = Instant::now() + Duration::from_secs(10);
    while os.with(|o| o.restarts.is_empty()) {
        assert!(Instant::now() < end, "no restart within 10 s");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(api.states(), ["joined_pending_reboot"]);
    domain.apply_config(None);
    domain.stop();
}

#[test]
fn without_domain_support_nothing_runs() {
    let dir = tempfile::tempdir().unwrap();
    let mut domain = Domain::with_parts(Arc::new(FakeApi::new()), Box::new(super::backend::Unsupported), dir.path());
    domain.apply_config(Some(&section(true)));
    domain.stop();
    assert!(domain.worker.is_none());
}

#[test]
fn the_whole_leave_story_unjoin_wait_restart_left() {
    let mut rig = Rig::joined_and_told_to_leave();
    rig.os.with(|o| o.sessions = Ok(vec![Rig::working()]));
    rig.step(1);
    assert_eq!(rig.os.with(|o| o.leaves), 1);
    assert_eq!(rig.api.states(), ["left_pending_reboot"]);
    assert_eq!(rig.api.with(|a| a.reports[0].domain.clone()), Some("example.test".into()));
    rig.step(30);
    assert_eq!(rig.restarts(), 0, "never while someone works (afternoon)");

    // the nightly window, everybody locked: restarts, saying it is about leaving
    rig.os.with(|o| {
        o.local_minute = 2 * 60 + 10;
        o.sessions = Ok(vec![Rig::locked(120)]);
    });
    rig.step(30);
    assert_eq!(rig.restarts(), 1);
    assert!(rig.os.with(|o| o.restarts[0].1.contains("leaving")));
    rig.step(60);
    assert_eq!(rig.restarts(), 1, "asked for once");
    assert_eq!(rig.api.states(), ["left_pending_reboot"], "still in the domain until the restart");

    rig.os.reboot();
    rig.step(60);
    assert_eq!(rig.api.states(), ["left_pending_reboot", "left"]);
    for _ in 0..10 {
        rig.step(600);
    }
    // nothing more: no second unjoin, no join, no restart, no new report
    assert_eq!((rig.os.with(|o| o.leaves), rig.api.with(|a| a.fetches), rig.restarts(), rig.api.states().len()), (1, 0, 1, 2));
    assert!(rig.os.with(|o| o.joined_with.is_empty() && !o.wait_for_network_set));
    assert_eq!(super::store::Store::new(rig.dir.path()).load().leave_pending, None);
}

#[test]
fn reporting_left_forgets_the_domain_this_agent_joined() {
    let mut rig = Rig::joined_and_told_to_leave();
    let mut saved = Store::new(rig.dir.path()).load();
    saved.joined_domain = Some("example.test".into());
    Store::new(rig.dir.path()).save(&saved).unwrap();
    rig.step(1);
    assert_eq!(Store::new(rig.dir.path()).load().joined_domain.as_deref(), Some("example.test"), "kept until the restart");
    rig.os.reboot();
    rig.step(60);
    assert_eq!(rig.api.states().last().map(String::as_str), Some("left"));
    let saved = Store::new(rig.dir.path()).load();
    assert_eq!((saved.joined_domain, saved.joined_netbios), (None, None));
}

#[test]
fn a_member_of_our_domain_is_remembered_as_joined_by_smp_whoever_joined_it() {
    for leaving in [false, true] {
        let mut rig = Rig::new();
        rig.leaving = leaving;
        rig.os.with(|o| o.membership = Membership::Domain("EXAMPLE".into()));
        rig.configure(true);
        rig.step(1);
        let saved = Store::new(rig.dir.path()).load();
        assert_eq!((saved.joined_domain.as_deref(), saved.joined_netbios.as_deref()), (Some("example.test"), Some("EXAMPLE")));
    }
}

#[test]
fn nothing_is_remembered_for_another_domain_or_without_a_domain_config() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.membership = Membership::Domain("SCHOOL".into()));
    rig.step(1);
    assert_eq!(Store::new(rig.dir.path()).load().joined_domain, None);
    rig.os.with(|o| o.membership = Membership::Domain("EXAMPLE".into()));
    rig.engine.apply(Parsed::Off);
    rig.step(1);
    assert_eq!(Store::new(rig.dir.path()).load().joined_domain, None);
}

#[test]
fn a_join_waiting_for_its_restart_is_not_unjoined_by_a_manual_uninstall() {
    use super::{leave_on_uninstall, UninstallLeave};
    let (os, api, dir) = uninstall_rig("EXAMPLE", Some(("example.test", "EXAMPLE")));
    os.with(|o| o.membership = Membership::NotJoined);
    let mut saved = Store::new(dir.path()).load();
    saved.pending = Some(super::engine::pending_now(os.backend().as_ref(), "example.test"));
    Store::new(dir.path()).save(&saved).unwrap();
    assert_eq!(leave_on_uninstall(os.backend().as_ref(), Some(&api), dir.path()), UninstallLeave::JoinWaiting("example.test".into()));
    assert_eq!((os.with(|o| o.leaves), api.with(|a| a.reports.len())), (0, 0));
    os.reboot(); // the restart happened and the join didn't take
    assert_eq!(leave_on_uninstall(os.backend().as_ref(), Some(&api), dir.path()), UninstallLeave::NotInDomain);
}

/// A PC in `member_of`, joined by an agent that noted `joined` (domain, netbios), for the manual uninstall.
fn uninstall_rig(member_of: &str, joined: Option<(&str, &str)>) -> (FakeOs, FakeApi, tempfile::TempDir) {
    let (os, api, dir) = (FakeOs::new(), FakeApi::new(), tempfile::tempdir().unwrap());
    os.with(|o| o.membership = Membership::Domain(member_of.into()));
    let saved = super::store::Saved {
        joined_domain: joined.map(|j| j.0.into()),
        joined_netbios: joined.map(|j| j.1.into()),
        ..Default::default()
    };
    Store::new(dir.path()).save(&saved).unwrap();
    (os, api, dir)
}

#[test]
fn a_manual_uninstall_leaves_the_domain_this_agent_joined() {
    use super::{leave_on_uninstall, UninstallLeave};
    let (os, api, dir) = uninstall_rig("EXAMPLE", Some(("example.test", "EXAMPLE")));
    let outcome = leave_on_uninstall(os.backend().as_ref(), Some(&api), dir.path());
    assert_eq!(outcome, UninstallLeave::Left { domain: "example.test".into(), report: Ok(()) });
    assert_eq!((os.with(|o| o.leaves), os.with(|o| o.restarts.len())), (1, 0), "no restart from the CLI");
    assert_eq!(api.states(), ["left_pending_reboot"]);
    assert_eq!(api.with(|a| a.reports[0].domain.clone()), Some("example.test".into()));
    let saved = Store::new(dir.path()).load();
    assert!(saved.leave_pending.is_some(), "the engine finishes the report after the restart");
    // a second run (the remote uninstall after the service left) doesn't unjoin again
    let again = leave_on_uninstall(os.backend().as_ref(), Some(&api), dir.path());
    assert_eq!(again, UninstallLeave::AlreadyLeaving("EXAMPLE".into()));
    assert_eq!(os.with(|o| o.leaves), 1);
}

#[test]
fn a_manual_uninstall_leaves_alone_what_this_agent_did_not_join() {
    use super::{leave_on_uninstall, UninstallLeave};
    for (member_of, joined, older) in [
        ("SCHOOL", Some(("example.test", "EXAMPLE")), false), // another (external) domain
        ("EXAMPLE", None, true),                              // joined by hand or by an older agent
    ] {
        let (os, api, dir) = uninstall_rig(member_of, joined);
        let outcome = leave_on_uninstall(os.backend().as_ref(), Some(&api), dir.path());
        assert_eq!(outcome, UninstallLeave::Stays { domain: member_of.into(), by_older_agent: older });
        assert_eq!((os.with(|o| o.leaves), api.with(|a| a.reports.len())), (0, 0));
    }
    let (os, api, dir) = uninstall_rig("EXAMPLE", Some(("example.test", "EXAMPLE")));
    os.with(|o| o.membership = Membership::NotJoined);
    assert_eq!(leave_on_uninstall(os.backend().as_ref(), Some(&api), dir.path()), UninstallLeave::NotInDomain);
}

#[test]
fn a_failed_leave_or_report_never_stops_the_uninstall() {
    use super::{leave_on_uninstall, UninstallLeave};
    let (os, api, dir) = uninstall_rig("EXAMPLE", Some(("example.test", "EXAMPLE")));
    os.with(|o| o.leave_result = Err("error 5: access denied".into()));
    assert!(matches!(leave_on_uninstall(os.backend().as_ref(), Some(&api), dir.path()), UninstallLeave::Failed(e) if e.contains("access denied")));
    assert_eq!(Store::new(dir.path()).load().leave_pending, None, "nothing was left, so no note");
    os.with(|o| o.leave_result = Ok(()));
    api.with(|a| a.report_fails = true);
    let outcome = leave_on_uninstall(os.backend().as_ref(), Some(&api), dir.path());
    assert!(matches!(outcome, UninstallLeave::Left { report: Err(_), .. }));
    assert!(Store::new(dir.path()).load().leave_pending.is_some());
}

#[test]
fn an_agent_restart_mid_leave_resumes_without_a_second_unjoin() {
    let mut rig = Rig::joined_and_told_to_leave();
    rig.os.with(|o| o.sessions = Ok(vec![Rig::working()]));
    rig.step(1);
    rig.restart_agent();
    rig.step(30);
    assert_eq!(rig.os.with(|o| o.leaves), 1, "Windows still says domain, but the leave is pending");
    assert_eq!(rig.api.states(), ["left_pending_reboot", "left_pending_reboot"], "reported again after the start");
    rig.os.with(|o| o.sessions = Ok(vec![]));
    rig.step(30);
    assert_eq!(rig.restarts(), 1);
    // the agent restarts again after the PC restarted
    rig.os.reboot();
    rig.restart_agent();
    rig.step(30);
    assert_eq!(rig.api.states().last().map(String::as_str), Some("left"));
    assert_eq!(rig.os.with(|o| o.leaves), 1);
}

#[test]
fn leaving_while_already_in_a_workgroup_is_left_at_once() {
    let mut rig = Rig::new();
    rig.leaving = true;
    rig.configure(true);
    rig.step(1);
    assert_eq!(rig.api.states(), ["left"]);
    assert_eq!((rig.os.with(|o| o.leaves), rig.restarts(), rig.api.with(|a| a.fetches)), (0, 0, 0));
    assert!(rig.os.with(|o| o.joined_with.is_empty()), "blob is true, but a leave never joins");
    assert!(!rig.dir.path().join("domainjoin.json").exists(), "nothing to remember");
}

#[test]
fn leaving_clears_the_note_of_a_join_that_never_finished() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.sessions = Ok(vec![Rig::working()]));
    rig.step(1); // joined, waiting for the restart
    rig.os.with(|o| o.join_applied_for = None); // ... the join is gone again
    rig.os.reboot();
    rig.leaving = true;
    rig.configure(true);
    rig.step(30);
    assert_eq!(rig.api.states(), ["joined_pending_reboot", "left"], "not 'failed': a leave has no join to wait for");
    let saved = super::store::Store::new(rig.dir.path()).load();
    assert_eq!((saved.pending, saved.leave_pending), (None, None));
}

#[test]
fn windows_home_has_nothing_to_leave() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.edition = Some("Core".into()));
    rig.leaving = true;
    rig.configure(true);
    rig.step(1);
    assert_eq!(rig.api.states(), ["left"], "not unsupported_edition: the retire can complete");
}

#[test]
fn a_failing_unjoin_is_reported_and_retried_with_backoff_never_restarting() {
    let mut rig = Rig::joined_and_told_to_leave();
    rig.os.with(|o| o.leave_result = Err("error 5: access denied".into()));
    rig.step(1);
    assert_eq!(rig.api.states(), ["leave_failed"]);
    assert!(rig.api.with(|a| a.reports[0].error.clone().unwrap().contains("access denied")));
    rig.step(10);
    assert_eq!(rig.os.with(|o| o.leaves), 1, "waits");
    rig.step(FAIL_MIN.as_secs());
    assert_eq!(rig.os.with(|o| o.leaves), 2);
    rig.step(100);
    assert_eq!(rig.os.with(|o| o.leaves), 2, "the pause doubled");
    rig.step(40);
    assert_eq!(rig.os.with(|o| o.leaves), 3);
    assert_eq!(rig.restarts(), 0);
    let saved = Store::new(rig.dir.path()).load();
    assert_eq!((saved.pending, saved.leave_pending), (None, None), "nothing pending");
    // it works at last
    rig.os.with(|o| o.leave_result = Ok(()));
    rig.step(30 * 60);
    assert_eq!(rig.api.states(), ["leave_failed", "left_pending_reboot"]);
    rig.step(30);
    assert_eq!(rig.restarts(), 1);
}

#[test]
fn an_unjoin_that_did_not_stick_is_failed_and_tried_again_later() {
    let mut rig = Rig::joined_and_told_to_leave();
    rig.step(1);
    rig.step(30); // restart asked
    assert_eq!(rig.restarts(), 1);
    // Windows restarts but is still a domain member
    rig.os.with(|o| o.leave_applied = false);
    rig.os.reboot();
    rig.step(60);
    assert_eq!(rig.api.states(), ["left_pending_reboot", "leave_failed"]);
    assert!(rig.api.with(|a| a.reports[1].error.clone().unwrap().contains("still in the domain")));
    rig.step(10);
    assert_eq!(rig.os.with(|o| o.leaves), 1, "not at once");
    rig.step(FAIL_MIN.as_secs());
    assert_eq!(rig.os.with(|o| o.leaves), 2, "after the pause");
    assert_eq!(rig.api.states().last().map(String::as_str), Some("left_pending_reboot"));
}

#[test]
fn an_admins_retry_of_a_failed_leave_cuts_the_backoff_short() {
    let mut rig = Rig::joined_and_told_to_leave();
    rig.os.with(|o| o.leave_result = Err("error 5: access denied".into()));
    rig.step(1);
    rig.step(FAIL_MIN.as_secs());
    assert_eq!(rig.os.with(|o| o.leaves), 2);
    let state = |s: &str| {
        let mut section = leave_section(true);
        section["state"] = json!(s);
        config::parse(Some(&section))
    };
    // the server's own view following our report is no news ...
    rig.engine.apply(state("leave_failed"));
    rig.step(1);
    assert_eq!(rig.os.with(|o| o.leaves), 2);
    // ... a move back to "leaving" is the admin's retry: now, not after the pause
    rig.engine.apply(state("leaving"));
    rig.step(1);
    assert_eq!(rig.os.with(|o| o.leaves), 3);
}

#[test]
fn an_admins_retry_counter_acts_at_once_even_if_leave_failed_was_never_seen() {
    let mut rig = Rig::joined_and_told_to_leave();
    rig.os.with(|o| o.leave_result = Err("error 5: access denied".into()));
    rig.step(1);
    rig.step(FAIL_MIN.as_secs());
    assert_eq!(rig.os.with(|o| o.leaves), 2);
    let with_retry = |n: u64| {
        let mut section = leave_section(true);
        section["state"] = json!("leaving"); // never "leave_failed": the PC did not fetch in between
        section["retry"] = json!(n);
        config::parse(Some(&section))
    };
    rig.engine.apply(with_retry(0));
    rig.step(1);
    assert_eq!(rig.os.with(|o| o.leaves), 2, "same counter: still waiting");
    rig.engine.apply(with_retry(1));
    rig.step(1);
    assert_eq!(rig.os.with(|o| o.leaves), 3, "the counter moved: now, not after the pause");
    // and the pause starts over from the minimum, not from where it had grown to
    rig.step(FAIL_MIN.as_secs() - 2);
    assert_eq!(rig.os.with(|o| o.leaves), 3);
    rig.step(2);
    assert_eq!(rig.os.with(|o| o.leaves), 4);
}

#[test]
fn a_cancelled_leave_does_not_join_before_the_pending_unjoin_restart() {
    let mut rig = Rig::joined_and_told_to_leave();
    rig.os.with(|o| o.sessions = Ok(vec![Rig::working()]));
    rig.step(1);
    assert_eq!(rig.os.with(|o| o.leaves), 1);
    // the server cancelled the leave before it heard of it: a join section with join data arrives
    rig.leaving = false;
    rig.configure(true);
    rig.step(30);
    assert!(rig.os.with(|o| o.joined_with.is_empty()), "no join over an unjoin that waits for its restart");
    assert_eq!((rig.api.with(|a| a.fetches), rig.restarts()), (0, 0));
    assert_eq!(rig.api.states(), ["left_pending_reboot"]);
    // the restart goes ahead when it may (nobody working), saying it is about leaving
    rig.os.with(|o| o.sessions = Ok(vec![]));
    rig.step(30);
    assert_eq!(rig.restarts(), 1);
    assert!(rig.os.with(|o| o.restarts[0].1.contains("leaving")));
    // afterwards the join goes through
    rig.os.reboot();
    rig.step(60);
    assert!(!rig.os.with(|o| o.joined_with.is_empty()));
}

#[test]
fn a_pc_in_another_domain_is_left_alone_when_told_to_leave() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.membership = Membership::Domain("SCHOOL".into()));
    rig.leaving = true;
    rig.configure(true);
    rig.step(1);
    assert_eq!(rig.api.states(), ["joined_other_domain"]);
    assert_eq!(rig.api.with(|a| a.reports[0].domain.clone()), Some("SCHOOL".into()));
    assert_eq!((rig.os.with(|o| o.leaves), rig.restarts(), rig.api.with(|a| a.fetches)), (0, 0, 0));
}

#[test]
fn the_capability_tells_the_server_it_can_leave() {
    let dir = tempfile::tempdir().unwrap();
    let domain = Domain::with_parts(Arc::new(FakeApi::new()), FakeOs::new().backend(), dir.path());
    assert_eq!(domain.features(), ["domain_leave"]);
}

#[test]
fn a_join_waiting_for_its_restart_finishes_before_the_leave() {
    let mut rig = Rig::new();
    rig.os.with(|o| o.sessions = Ok(vec![Rig::working()]));
    rig.step(1); // joined offline; Windows still says workgroup until the restart
    rig.leaving = true;
    rig.configure(true);
    rig.step(30);
    assert_eq!(rig.api.states(), ["joined_pending_reboot"], "not 'left': the restart would make it a member");
    assert_eq!(rig.os.with(|o| o.leaves), 0);
    rig.os.with(|o| o.sessions = Ok(vec![]));
    rig.step(30);
    assert_eq!(rig.restarts(), 1, "the join's restart");
    rig.os.reboot(); // now a member: the leave can start
    rig.step(30);
    assert_eq!(rig.os.with(|o| o.leaves), 1);
    rig.step(30);
    assert_eq!(rig.restarts(), 2, "the leave's restart");
    rig.os.reboot();
    rig.step(30);
    assert_eq!(rig.api.states().last().map(String::as_str), Some("left"));
}

#[test]
fn trust_from_verify_classifies_conservatively() {
    const VERIFIED: u32 = 0x80;
    let (ok, denied, no_dc) = (0, 5, 1311);
    // flag set: the verification decides; the channel status counts only when it is fine
    assert_eq!(trust_from_verify(VERIFIED, ok, ok), Trust::Ok);
    assert_eq!(trust_from_verify(VERIFIED, denied, ok), Trust::Broken);
    assert_eq!(trust_from_verify(VERIFIED, 0xC000_018B, ok), Trust::Broken);
    assert_eq!(trust_from_verify(VERIFIED, no_dc, denied), Trust::Unknown, "off-site is never broken");
    assert_eq!(trust_from_verify(VERIFIED, ok, denied), Trust::Broken);
    assert_eq!(trust_from_verify(VERIFIED, ok, no_dc), Trust::Unknown);
    // flag missing: the verification did not run, its field is ignored
    assert_eq!(trust_from_verify(0, denied, ok), Trust::Ok);
    assert_eq!(trust_from_verify(0, ok, denied), Trust::Broken);
    assert_eq!(trust_from_verify(0, ok, no_dc), Trust::Unknown);
}
