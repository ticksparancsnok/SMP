// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Remote uninstall: an admin removed this PC in SMP and asked to uninstall the agent too.
//! The "agent" section of the config (the one that carries "update") then has
//! `"uninstall": true`. The agent starts what `smp-agent uninstall --purge` does by hand,
//! from outside the service (platform/win/service.rs, `start_remote_uninstall`): the service
//! can neither delete its own running exe nor stop itself synchronously. That process also
//! tells the server (POST /api/v1/agent/uninstalled) before it deletes the identity.
//!
//! Started once. If starting fails (e.g. the exe copy is locked by an earlier try) it is
//! tried again every RETRY_AFTER by a thread of its own (the config, and so
//! `apply_config`, may not change for days), until it starts, SMP stops asking, or the
//! agent stops. An older server never sends the flag: nothing happens.
//! The capability's name "uninstall" in the heartbeat's list tells the server this agent
//! understands the flag (an older agent would ignore it and stay installed).

use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use serde_json::Value;

use crate::core::capability::Capability;

const RETRY_AFTER: Duration = Duration::from_secs(10 * 60);

pub struct Uninstall {
    state: Arc<Mutex<State>>,
    retry_after: Duration,
    /// Dropped when the agent stops: the retry thread ends.
    stop_retrying: Option<Sender<()>>,
}

struct State {
    start: Box<dyn FnMut() -> Result<()> + Send>,
    /// SMP's config asks for it (now).
    wanted: bool,
    started: bool,
    /// A retry thread is waiting for its next try.
    retrying: bool,
}

impl State {
    /// Start the uninstall if it's still wanted. True: nothing left to try (it runs, or isn't wanted).
    fn try_start(&mut self, retry_after: Duration) -> bool {
        if self.started || !self.wanted {
            return true;
        }
        match (self.start)() {
            Ok(()) => {
                log::info!("SMP asked to uninstall this agent: the uninstall is running");
                self.started = true;
                true
            }
            Err(e) => {
                log::warn!("couldn't start the uninstall SMP asked for: {e:#}; trying again in {} min", retry_after.as_secs() / 60);
                false
            }
        }
    }
}

impl Uninstall {
    pub fn new(start: impl FnMut() -> Result<()> + Send + 'static) -> Self {
        Self::with_retry_after(start, RETRY_AFTER)
    }

    fn with_retry_after(start: impl FnMut() -> Result<()> + Send + 'static, retry_after: Duration) -> Self {
        let state = State { start: Box::new(start), wanted: false, started: false, retrying: false };
        Self { state: Arc::new(Mutex::new(state)), retry_after, stop_retrying: None }
    }

    /// After a failed start: try again every `retry_after` until there is nothing left to try.
    fn retry_later(&mut self) {
        let (tx, rx) = mpsc::channel::<()>();
        let (state, retry_after) = (self.state.clone(), self.retry_after);
        self.state.lock().unwrap().retrying = true; // before the thread can end
        let spawned = std::thread::Builder::new().name("uninstall".into()).spawn(move || loop {
            let stopping = !matches!(rx.recv_timeout(retry_after), Err(RecvTimeoutError::Timeout));
            let mut state = state.lock().unwrap();
            if stopping || state.try_start(retry_after) {
                state.retrying = false;
                return;
            }
        });
        match spawned {
            Ok(_) => self.stop_retrying = Some(tx),
            Err(_) => self.state.lock().unwrap().retrying = false, // the next config change tries again
        }
    }
}

/// What the real agent does when asked: Windows starts the detached uninstall; elsewhere
/// (development machines) there is no installed service to remove.
pub fn launch() -> Result<()> {
    #[cfg(windows)]
    {
        crate::platform::service::start_remote_uninstall()
    }
    #[cfg(not(windows))]
    {
        anyhow::bail!("uninstalling the agent is only supported on Windows")
    }
}

/// True only for a JSON `true` under "uninstall".
fn wanted(section: Option<&Value>) -> bool {
    section.and_then(|s| s.get("uninstall")).and_then(Value::as_bool) == Some(true)
}

impl Capability for Uninstall {
    fn name(&self) -> &'static str {
        "uninstall"
    }

    fn section(&self) -> &'static str {
        "agent"
    }

    fn apply_config(&mut self, section: Option<&Value>) {
        let retry = {
            let mut state = self.state.lock().unwrap();
            state.wanted = wanted(section);
            // (a retry thread that is waiting picks the new answer up)
            !state.retrying && !state.try_start(self.retry_after)
        };
        if retry {
            self.retry_later();
        }
    }

    fn stop(&mut self) {
        self.stop_retrying = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn counting(fail: bool) -> (Uninstall, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let cap = Uninstall::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
            if fail { anyhow::bail!("no") } else { Ok(()) }
        });
        (cap, calls)
    }

    #[test]
    fn only_a_true_flag_counts() {
        assert!(wanted(Some(&json!({"uninstall": true, "update": {}}))));
        for section in [None, Some(&json!({})), Some(&json!({"uninstall": false})), Some(&json!({"uninstall": "true"})), Some(&json!({"uninstall": 1}))] {
            assert!(!wanted(section), "{section:?}");
        }
    }

    #[test]
    fn it_reads_the_agent_section_and_is_advertised_as_uninstall() {
        let (cap, _) = counting(false);
        assert_eq!((cap.name(), cap.section()), ("uninstall", "agent"));
    }

    #[test]
    fn it_starts_once_however_often_the_config_repeats() {
        let (mut cap, calls) = counting(false);
        cap.apply_config(None);
        cap.apply_config(Some(&json!({"update": {}})));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let on = json!({"uninstall": true});
        cap.apply_config(Some(&on));
        cap.apply_config(Some(&on));
        cap.suspend();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_failed_start_is_tried_again_without_a_new_config() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        // fails twice, then starts
        let mut cap = Uninstall::with_retry_after(move || {
            if c.fetch_add(1, Ordering::SeqCst) < 2 { anyhow::bail!("locked") } else { Ok(()) }
        }, Duration::from_millis(20));
        let on = json!({"uninstall": true});
        cap.apply_config(Some(&on));
        cap.apply_config(Some(&on)); // the same config again: the waiting retry is enough
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !cap.state.lock().unwrap().started && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(cap.state.lock().unwrap().started);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(calls.load(Ordering::SeqCst), 3, "once it runs: not again");
        assert!(!cap.state.lock().unwrap().retrying);
    }

    #[test]
    fn retrying_ends_when_smp_stops_asking_or_the_agent_stops() {
        let (mut cap, calls) = counting(true);
        cap.retry_after = Duration::from_millis(20);
        cap.apply_config(Some(&json!({"uninstall": true})));
        cap.apply_config(Some(&json!({}))); // the admin changed their mind
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(!cap.state.lock().unwrap().retrying);

        let (mut cap, calls) = counting(true);
        cap.retry_after = Duration::from_secs(3600);
        cap.apply_config(Some(&json!({"uninstall": true})));
        cap.stop();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while cap.state.lock().unwrap().retrying && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!cap.state.lock().unwrap().retrying, "the thread ended");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
