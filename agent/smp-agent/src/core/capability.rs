// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Capabilities: what the agent can do (monitor the screen, lock it, install
//! software, ...). Each one owns a section of the config the server sends (by
//! default named after it, see `section`), and runs its own worker thread if it needs one.
//!
//! Adding a capability = a new module under src/capabilities/ implementing this
//! trait, plus one line in capabilities::all(). The core never changes for it.

use serde_json::Value;

pub trait Capability: Send {
    /// The capability's name in logs; also the config section it reads, unless
    /// `section` says otherwise.
    fn name(&self) -> &'static str;

    /// The config section this capability reads: the name of the server module that
    /// sends it. One module may drive several capabilities (the server's "classroom"
    /// module sends both screen monitoring and the screen lock), so this can differ
    /// from `name`; by default it's the same.
    fn section(&self) -> &'static str {
        self.name()
    }

    /// Extra markers this capability adds to the heartbeat's `capabilities` list, for
    /// things the server must know this agent can do ("domain_leave"): an agent without
    /// the marker is too old for that request. Each at most 32 characters (server limit).
    fn features(&self) -> &'static [&'static str] {
        &[]
    }

    /// Called whenever the server's config changed; `section` is None when the server
    /// sends nothing for this capability (it should then stop / stay idle).
    fn apply_config(&mut self, section: Option<&Value>);

    /// Called after every heartbeat whose config is the one already applied: the time to try again what
    /// failed. Must be quick when there is nothing to do.
    fn tick(&mut self) {}

    /// The server doesn't accept this device (removed, or its identity was reset), so its
    /// answer says nothing about this capability: stop what depends on the server. By
    /// default the same as "no section"; a capability that keeps a saved copy of its
    /// config (dns) must not treat this as the server withdrawing the feature.
    fn suspend(&mut self) {
        self.apply_config(None);
    }

    /// The agent is shutting down: stop worker threads.
    fn stop(&mut self) {}
}

pub struct Registry {
    capabilities: Vec<Box<dyn Capability>>,
}

impl Registry {
    pub fn new(capabilities: Vec<Box<dyn Capability>>) -> Self {
        Self { capabilities }
    }

    pub fn apply(&mut self, config: &Value) {
        for cap in &mut self.capabilities {
            cap.apply_config(config.get(cap.section()));
        }
    }

    /// The config didn't change: capabilities may retry what failed (see `Capability::tick`).
    pub fn tick(&mut self) {
        for cap in &mut self.capabilities {
            cap.tick();
        }
    }

    /// The server rejected this device: every capability stops (see `Capability::suspend`).
    pub fn suspend(&mut self) {
        for cap in &mut self.capabilities {
            cap.suspend();
        }
    }

    pub fn stop(&mut self) {
        for cap in &mut self.capabilities {
            cap.stop();
        }
    }

    /// What the heartbeat reports (and the start-up log shows): every capability's name,
    /// followed by its feature markers. The server checks the list for the markers.
    pub fn names(&self) -> Vec<&'static str> {
        self.capabilities.iter().flat_map(|c| std::iter::once(c.name()).chain(c.features().iter().copied())).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct Recorder(Arc<Mutex<Vec<Option<Value>>>>);
    impl Capability for Recorder {
        fn name(&self) -> &'static str {
            "screen"
        }
        fn apply_config(&mut self, section: Option<&Value>) {
            self.0.lock().unwrap().push(section.cloned());
        }
    }

    #[test]
    fn each_capability_gets_its_own_section() {
        let seen = Arc::new(Mutex::new(vec![]));
        let mut reg = Registry::new(vec![Box::new(Recorder(seen.clone()))]);
        reg.apply(&serde_json::json!({"agent": {}, "screen": {"interval_s": 5}}));
        reg.apply(&serde_json::json!({"agent": {}}));
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0], Some(serde_json::json!({"interval_s": 5})));
        assert_eq!(seen[1], None);
    }

    /// Named "lock" in logs, reads the "classroom" section (like the real one).
    struct SharedSection(Arc<Mutex<Vec<Option<Value>>>>);
    impl Capability for SharedSection {
        fn name(&self) -> &'static str {
            "lock"
        }
        fn section(&self) -> &'static str {
            "classroom"
        }
        fn apply_config(&mut self, section: Option<&Value>) {
            self.0.lock().unwrap().push(section.cloned());
        }
    }

    #[test]
    fn a_capability_can_read_a_section_with_another_name() {
        let seen = Arc::new(Mutex::new(vec![]));
        let mut reg = Registry::new(vec![Box::new(SharedSection(seen.clone()))]);
        reg.apply(&serde_json::json!({"lock": {"x": 1}, "classroom": {"active": false}}));
        assert_eq!(seen.lock().unwrap()[0], Some(serde_json::json!({"active": false})));
        assert_eq!(reg.names(), ["lock"]);
    }

    struct WithFeatures;
    impl Capability for WithFeatures {
        fn name(&self) -> &'static str {
            "domain"
        }
        fn features(&self) -> &'static [&'static str] {
            &["domain_leave"]
        }
        fn apply_config(&mut self, _section: Option<&Value>) {}
    }

    #[test]
    fn feature_markers_follow_the_name_in_the_reported_list() {
        let reg = Registry::new(vec![Box::new(WithFeatures), Box::new(SharedSection(Arc::default()))]);
        assert_eq!(reg.names(), ["domain", "domain_leave", "lock"]);
        assert!(reg.names().iter().all(|n| n.len() <= 32));
    }
}
