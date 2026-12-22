// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! One-shot teacher actions on a PC (Monitoring page): shut down, restart, sign the user
//! out, open a link in the signed-in user's browser.
//!
//! They come in the "classroom" config section (the one the lock reads), next to the
//! screen settings:
//!
//!   "classroom": {"actions": [{"id": "<uuid>", "kind": "shutdown" | "reboot" | "logoff" | "open_url" | "wake",
//!                              "url": "https://...", "browser": "default" | "edge" | "chrome" | "firefox",
//!                              "macs": ["aa:bb:cc:dd:ee:ff"]}]}
//!
//! `url` and `browser` belong to "open_url" only; `macs` to "wake" (see wol.rs). No `actions` key: nothing to do, so a server
//! that doesn't know actions (an old one) changes nothing here. Kinds and fields this agent
//! doesn't know are ignored (logged once per id): a newer server may send more.
//!
//! The heartbeat repeats the config, so an action comes again until the server deletes it.
//! That is why the agent acknowledges it first (POST /api/v1/classroom/agent/actions/done,
//! `{"ids": [...]}`, signed like every request) and only runs it when the server took the
//! acknowledgement: a restart must never repeat after the PC comes back. An action whose
//! acknowledgement failed is tried again every few seconds (an unchanged config isn't applied
//! again, so waiting for the next one would lose it), while the config still has it and at most as
//! long as the server keeps it: a PC that slept in between must not restart later. Ids already handled
//! (the last 256) are never run twice in one run, even if the server still sends them.
//!
//! The agent reports "power" (shut down, restart), "logoff", "open_url" and "wol", so the server
//! sends an action only to agents that know it. The work happens on a thread of its own, so
//! a slow server never delays the heartbeat. The Windows side is platform/win/power.rs.

pub mod launch;
pub mod wol;

use std::collections::{HashSet, VecDeque};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::core::api::Client;
use crate::core::capability::Capability;

/// Where the acknowledgements go (the server's classroom module).
const ACK_PATH: &str = "/api/v1/classroom/agent/actions/done";
/// How many handled ids are remembered.
const REMEMBER: usize = 256;
/// How long to wait before acknowledging again what the server didn't take.
const RETRY: Duration = Duration::from_secs(5);
/// How long an action is good for after it arrived (the server's own limit, ACTION_TTL).
const GOOD_FOR: Duration = Duration::from_secs(120);
/// The longest action id accepted (the server's are UUIDs).
const MAX_ID_CHARS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Browser {
    Default,
    Edge,
    Chrome,
    Firefox,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Shutdown,
    Reboot,
    Logoff,
    OpenUrl,
    Wake,
    /// A kind this agent doesn't know (the text is for the log).
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub id: String,
    pub kind: Kind,
    pub url: Option<String>,
    pub browser: Browser,
    /// For "wake": the MACs to send a magic packet for (not checked yet; wol.rs skips bad ones).
    pub macs: Vec<String>,
}

/// What the platform does. Windows: platform/win/power.rs; elsewhere it only logs.
pub trait PowerBackend: Send {
    /// Power off (`restart` false) or restart, closing programs and losing unsaved work.
    fn shutdown(&self, restart: bool) -> Result<()>;
    /// Sign the user at the screen out (nobody signed in: nothing happens).
    fn logoff(&self) -> Result<()>;
    /// Open `url` (already checked by `launch::valid_url`) as the user at the screen.
    fn open_url(&self, url: &str, browser: Browser) -> Result<()>;
}

/// What the server sent, one entry at a time (a broken entry costs only itself).
#[derive(Deserialize)]
struct Raw {
    id: String,
    kind: String,
    url: Option<String>,
    browser: Option<String>,
    macs: Option<Vec<String>>,
}

fn parse_browser(name: Option<&str>) -> Browser {
    match name {
        Some("edge") => Browser::Edge,
        Some("chrome") => Browser::Chrome,
        Some("firefox") => Browser::Firefox,
        _ => Browser::Default, // "default", missing, or a browser a newer server knows
    }
}

/// The actions in the "classroom" section (empty: none, or nothing readable).
pub fn parse(section: Option<&Value>) -> Vec<Action> {
    let Some(list) = section.and_then(|s| s.get("actions")).and_then(Value::as_array) else {
        return vec![];
    };
    list.iter()
        .filter_map(|item| {
            let raw: Raw = serde_json::from_value(item.clone())
                .map_err(|e| log::debug!("power: an action isn't readable, skipped: {e}"))
                .ok()?;
            if raw.id.is_empty() || raw.id.chars().count() > MAX_ID_CHARS {
                log::debug!("power: an action has no usable id, skipped");
                return None;
            }
            let kind = match raw.kind.as_str() {
                "shutdown" => Kind::Shutdown,
                "reboot" => Kind::Reboot,
                "logoff" => Kind::Logoff,
                "open_url" => Kind::OpenUrl,
                "wake" => Kind::Wake,
                other => Kind::Unknown(other.chars().take(32).collect()),
            };
            Some(Action { id: raw.id, kind, url: raw.url, browser: parse_browser(raw.browser.as_deref()), macs: raw.macs.unwrap_or_default() })
        })
        .collect()
}

/// Which actions were handled already (bounded: the oldest id is forgotten first).
#[derive(Default)]
struct Handled {
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl Handled {
    fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    fn add(&mut self, id: &str) {
        if self.set.insert(id.to_string()) {
            self.order.push_back(id.to_string());
            if self.order.len() > REMEMBER {
                if let Some(old) = self.order.pop_front() {
                    self.set.remove(&old);
                }
            }
        }
    }
}

/// Acknowledge, then run. `ack` tells the server the action was taken (Err: it didn't take it).
/// False: not acknowledged, try again.
fn handle(action: &Action, handled: &mut Handled, ack: &dyn Fn(&str) -> Result<(), String>, backend: &dyn PowerBackend) -> bool {
    if handled.contains(&action.id) {
        return true;
    }
    if let Kind::Unknown(kind) = &action.kind {
        log::warn!("power: action {} has a kind this agent doesn't know ({kind}), ignored", action.id);
        handled.add(&action.id); // said once; not acknowledged, so a newer agent can still do it
        return true;
    }
    if let Err(e) = ack(&action.id) {
        log::warn!("power: couldn't acknowledge action {} ({e}): not run now, will try again", action.id);
        return false;
    }
    handled.add(&action.id);
    let result = match &action.kind {
        Kind::Shutdown => backend.shutdown(false),
        Kind::Reboot => backend.shutdown(true),
        Kind::Logoff => backend.logoff(),
        Kind::OpenUrl => match action.url.as_deref().filter(|u| launch::valid_url(u)) {
            Some(url) => backend.open_url(url, action.browser),
            None => {
                log::warn!("power: action {} has no valid http(s) link, skipped", action.id);
                return true;
            }
        },
        Kind::Wake => wol::wake(&action.macs),
        Kind::Unknown(_) => return true,
    };
    match result {
        Ok(()) => log::info!("power: action {} ({:?}) done", action.id, action.kind),
        Err(e) => log::warn!("power: action {} ({:?}) failed: {e:#}", action.id, action.kind),
    }
    true
}

/// One round of the worker: `news` (a new config's actions) replaces what was waiting, then everything
/// still good is handled; what the server didn't take stays in `waiting`, with the time it arrived.
fn round(
    waiting: &mut Vec<(Action, Instant)>,
    news: Option<Vec<Action>>,
    now: &dyn Fn() -> Instant,
    handled: &mut Handled,
    ack: &dyn Fn(&str) -> Result<(), String>,
    backend: &dyn PowerBackend,
) {
    if let Some(actions) = news {
        let before = std::mem::take(waiting);
        let arrived = |a: &Action| before.iter().find(|(b, _)| b.id == a.id).map_or_else(now, |(_, at)| *at);
        *waiting = actions.into_iter().map(|a| { let at = arrived(&a); (a, at) }).collect();
    }
    waiting.retain(|(action, at)| {
        if now().duration_since(*at) >= GOOD_FOR {
            log::warn!("power: action {} is too old, not run", action.id);
            return false;
        }
        !handle(action, handled, ack, backend)
    });
}

pub struct Power {
    to_worker: Option<Sender<Vec<Action>>>,
    worker: Option<JoinHandle<()>>,
}

impl Power {
    pub fn new(client: Arc<Client>, backend: Box<dyn PowerBackend>) -> Self {
        let (to_worker, inbox) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("power".into())
            .spawn(move || run(&client, backend.as_ref(), &inbox))
            .map_err(|e| log::error!("power: can't start its thread: {e}"))
            .ok();
        Self { to_worker: Some(to_worker), worker }
    }
}

fn run(client: &Client, backend: &dyn PowerBackend, inbox: &Receiver<Vec<Action>>) {
    let mut handled = Handled::default();
    let ack = |id: &str| client.post_no_answer(ACK_PATH, &json!({ "ids": [id] })).map_err(|e| e.to_string());
    let mut waiting = Vec::new();
    loop {
        let news = if waiting.is_empty() {
            inbox.recv().map(Some).map_err(|_| RecvTimeoutError::Disconnected)
        } else {
            inbox.recv_timeout(RETRY).map(Some)
        };
        match news {
            Ok(news) => round(&mut waiting, news, &Instant::now, &mut handled, &ack, backend),
            Err(RecvTimeoutError::Timeout) => round(&mut waiting, None, &Instant::now, &mut handled, &ack, backend),
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

impl Capability for Power {
    fn name(&self) -> &'static str {
        "power"
    }

    /// Shares the "classroom" section with the screen and the lock.
    fn section(&self) -> &'static str {
        "classroom"
    }

    /// "power" itself says shut down and restart.
    fn features(&self) -> &'static [&'static str] {
        &["logoff", "open_url", "wol"]
    }

    fn apply_config(&mut self, section: Option<&Value>) {
        let actions = parse(section); // also none: what still waits is no longer wanted
        if let Some(tx) = &self.to_worker {
            let _ = tx.send(actions);
        }
    }

    fn stop(&mut self) {
        self.to_worker = None; // the worker's inbox closes: it ends
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn action(id: &str, kind: Kind, url: Option<&str>) -> Action {
        Action { id: id.into(), kind, url: url.map(String::from), browser: Browser::Default, macs: vec![] }
    }

    #[test]
    fn missing_key_or_section_means_no_actions() {
        assert!(parse(None).is_empty());
        assert!(parse(Some(&json!({"active": false}))).is_empty());
        assert!(parse(Some(&json!({"actions": "nope"}))).is_empty());
    }

    #[test]
    fn parses_every_kind_and_browser() {
        let section = json!({"active": true, "actions": [
            {"id": "a", "kind": "shutdown"},
            {"id": "b", "kind": "reboot"},
            {"id": "c", "kind": "logoff"},
            {"id": "d", "kind": "open_url", "url": "https://x.hu", "browser": "firefox"},
            {"id": "e", "kind": "open_url", "url": "https://x.hu", "browser": "netscape"},
        ]});
        let got = parse(Some(&section));
        let kinds: Vec<_> = got.iter().map(|a| a.kind.clone()).collect();
        assert_eq!(kinds, [Kind::Shutdown, Kind::Reboot, Kind::Logoff, Kind::OpenUrl, Kind::OpenUrl]);
        assert_eq!(got[3].browser, Browser::Firefox);
        assert_eq!(got[3].url.as_deref(), Some("https://x.hu"));
        assert_eq!(got[4].browser, Browser::Default);
    }

    #[test]
    fn unknown_fields_are_ignored_and_unknown_kinds_kept_apart() {
        let section = json!({"actions": [
            {"id": "a", "kind": "lock_all", "extra": 1},
            {"id": "b", "kind": "logoff", "extra": [1, 2]},
            {"kind": "logoff"},
            {"id": "", "kind": "logoff"},
            {"id": 5, "kind": "logoff"},
            "junk",
        ]});
        let got = parse(Some(&section));
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].kind, Kind::Unknown("lock_all".into()));
        assert_eq!(got[1].kind, Kind::Logoff);
    }

    #[derive(Default)]
    struct Fake {
        calls: RefCell<Vec<String>>,
    }
    impl PowerBackend for Fake {
        fn shutdown(&self, restart: bool) -> Result<()> {
            self.calls.borrow_mut().push(if restart { "reboot" } else { "shutdown" }.into());
            Ok(())
        }
        fn logoff(&self) -> Result<()> {
            self.calls.borrow_mut().push("logoff".into());
            Ok(())
        }
        fn open_url(&self, url: &str, _browser: Browser) -> Result<()> {
            self.calls.borrow_mut().push(format!("open {url}"));
            Ok(())
        }
    }

    #[test]
    fn acknowledges_then_runs_and_never_repeats_an_id() {
        let backend = Fake::default();
        let acked = RefCell::new(vec![]);
        let ack = |id: &str| {
            acked.borrow_mut().push(id.to_string());
            Ok(())
        };
        let mut handled = Handled::default();
        let reboot = action("1", Kind::Reboot, None);
        handle(&reboot, &mut handled, &ack, &backend);
        handle(&reboot, &mut handled, &ack, &backend); // the next heartbeat repeats it
        handle(&action("2", Kind::OpenUrl, Some("https://a.hu")), &mut handled, &ack, &backend);
        assert_eq!(*acked.borrow(), ["1", "2"]);
        assert_eq!(*backend.calls.borrow(), ["reboot", "open https://a.hu"]);
    }

    #[test]
    fn a_failed_acknowledgement_runs_nothing_and_is_tried_again() {
        let backend = Fake::default();
        let mut handled = Handled::default();
        let shutdown = action("1", Kind::Shutdown, None);
        handle(&shutdown, &mut handled, &|_| Err("down".into()), &backend);
        assert!(backend.calls.borrow().is_empty());
        handle(&shutdown, &mut handled, &|_| Ok(()), &backend);
        assert_eq!(*backend.calls.borrow(), ["shutdown"]);
    }

    #[test]
    fn what_the_server_did_not_take_waits_until_it_does_is_withdrawn_or_too_old() {
        let backend = Fake::default();
        let mut handled = Handled::default();
        let mut waiting = vec![];
        let start = Instant::now();
        let down = |_: &str| Err("down".to_string());
        let up = |_: &str| Ok(());
        let reboot = || vec![action("1", Kind::Reboot, None)];

        round(&mut waiting, Some(reboot()), &|| start, &mut handled, &down, &backend);
        assert_eq!(waiting.len(), 1);
        round(&mut waiting, None, &|| start + RETRY, &mut handled, &up, &backend); // no new config needed
        assert!(waiting.is_empty());
        assert_eq!(*backend.calls.borrow(), ["reboot"]);

        // withdrawn: the next config doesn't have it
        round(&mut waiting, Some(vec![action("2", Kind::Shutdown, None)]), &|| start, &mut handled, &down, &backend);
        round(&mut waiting, Some(vec![]), &|| start, &mut handled, &up, &backend);
        // too old, also when a later config repeated it (the PC slept)
        round(&mut waiting, Some(vec![action("3", Kind::Shutdown, None)]), &|| start, &mut handled, &down, &backend);
        round(&mut waiting, Some(vec![action("3", Kind::Shutdown, None)]), &|| start + GOOD_FOR, &mut handled, &up, &backend);
        assert!(waiting.is_empty());
        assert_eq!(*backend.calls.borrow(), ["reboot"]);
    }

    #[test]
    fn invalid_links_are_acknowledged_but_not_opened() {
        let backend = Fake::default();
        let acked = RefCell::new(0);
        let ack = |_: &str| {
            *acked.borrow_mut() += 1;
            Ok(())
        };
        let mut handled = Handled::default();
        handle(&action("1", Kind::OpenUrl, Some("file:///c:/x")), &mut handled, &ack, &backend);
        handle(&action("2", Kind::OpenUrl, None), &mut handled, &ack, &backend);
        assert_eq!(*acked.borrow(), 2);
        assert!(backend.calls.borrow().is_empty());
    }

    #[test]
    fn unknown_kinds_are_not_acknowledged_nor_run() {
        let backend = Fake::default();
        let mut handled = Handled::default();
        handle(&action("1", Kind::Unknown("x".into()), None), &mut handled, &|_| panic!("acked"), &backend);
        assert!(backend.calls.borrow().is_empty());
        assert!(handled.contains("1")); // logged once
    }

    #[test]
    fn a_wake_action_carries_its_macs_and_bad_ones_are_skipped() {
        let section = json!({"actions": [
            {"id": "w", "kind": "wake", "macs": ["00:1a:2b:3c:4d:5e", "junk"]},
            {"id": "x", "kind": "wake"},
        ]});
        let got = parse(Some(&section));
        assert_eq!(got[0].kind, Kind::Wake);
        assert_eq!(got[0].macs, ["00:1a:2b:3c:4d:5e", "junk"]);
        assert!(got[1].macs.is_empty());
        // Only unusable MACs: acknowledged, nothing sent, nothing run on the backend.
        let backend = Fake::default();
        let mut handled = Handled::default();
        let acked = RefCell::new(0);
        let ack = |_: &str| {
            *acked.borrow_mut() += 1;
            Ok(())
        };
        handle(&action("y", Kind::Wake, None), &mut handled, &ack, &backend);
        handle(&Action { macs: vec!["junk".into()], ..action("z", Kind::Wake, None) }, &mut handled, &ack, &backend);
        assert_eq!(*acked.borrow(), 2);
        assert!(backend.calls.borrow().is_empty());
    }

    #[test]
    fn only_the_last_256_ids_are_remembered() {
        let mut handled = Handled::default();
        for i in 0..300 {
            handled.add(&i.to_string());
        }
        assert!(!handled.contains("0"));
        assert!(!handled.contains("43"));
        assert!(handled.contains("44"));
        assert!(handled.contains("299"));
        assert_eq!(handled.set.len(), 256);
    }

    #[test]
    fn markers_follow_the_registry_rules() {
        let (tx, _rx) = mpsc::channel();
        let power = Power { to_worker: Some(tx), worker: None };
        assert_eq!(power.name(), "power");
        assert_eq!(power.section(), "classroom");
        assert_eq!(power.features(), ["logoff", "open_url", "wol"]);
    }
}
