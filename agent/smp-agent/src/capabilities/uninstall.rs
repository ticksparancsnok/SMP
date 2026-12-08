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
//! tried again after RETRY_AFTER. An older server never sends the flag: nothing happens.
//! The capability's name "uninstall" in the heartbeat's list tells the server this agent
//! understands the flag (an older agent would ignore it and stay installed).

use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::Value;

use crate::core::capability::Capability;

const RETRY_AFTER: Duration = Duration::from_secs(10 * 60);

pub struct Uninstall {
    start: Box<dyn FnMut() -> Result<()> + Send>,
    started: bool,
    retry_at: Option<Instant>,
}

impl Uninstall {
    pub fn new(start: impl FnMut() -> Result<()> + Send + 'static) -> Self {
        Self { start: Box::new(start), started: false, retry_at: None }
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
        if self.started || !wanted(section) || self.retry_at.is_some_and(|at| Instant::now() < at) {
            return;
        }
        match (self.start)() {
            Ok(()) => {
                log::info!("SMP asked to uninstall this agent: the uninstall is running");
                self.started = true;
            }
            Err(e) => {
                log::warn!("couldn't start the uninstall SMP asked for: {e:#}; trying again in {} min", RETRY_AFTER.as_secs() / 60);
                self.retry_at = Some(Instant::now() + RETRY_AFTER);
            }
        }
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
    fn a_failed_start_waits_before_the_next_try() {
        let (mut cap, calls) = counting(true);
        let on = json!({"uninstall": true});
        cap.apply_config(Some(&on));
        cap.apply_config(Some(&on));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        cap.retry_at = Some(Instant::now());
        cap.apply_config(Some(&on));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
