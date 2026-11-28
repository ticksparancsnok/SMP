// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The session guard (shared PCs, see docs/plans/domain-tunnel-roadmap.md, Phase S).
//!
//! When the server decides what a PC does (lock, screen pictures, remote control) it
//! decides for the user who is logged in at that moment, and says so in the
//! "classroom" section: `"session_user": "anna"`. After a logon the agent knows about
//! the new user at once, but the server's new config for them takes a second or two.
//! Meanwhile the old decision must not be applied to the new user: a teacher who logs
//! on to a PC locked for a class would be locked out, or watched.
//!
//! The rule (`applies`): the config's decision is applied unless the config names a
//! `session_user` AND somebody else is logged in. Everything else applies, as before
//! the guard existed: a config without `session_user` (an older server, or the feature
//! off), nobody logged in (the login screen), or the same user (names are compared
//! case-insensitively, like Windows does). So the guard can only ever hold something
//! off, never switch something on; and it fails open, like the lock does.
//!
//! The classroom capabilities (screen, lock, remote) each call it before they act.

use std::time::{Duration, Instant};

use serde_json::Value;

/// The `session_user` of a "classroom" section: the user name the server's decision
/// was made for. None when absent, null, not a string or empty: all "no guard", i.e.
/// the behaviour of an agent without this feature.
pub fn session_user_of(section: Option<&Value>) -> Option<String> {
    section?.get("session_user")?.as_str().filter(|u| !u.is_empty()).map(str::to_string)
}

/// Should a decision the server made for `session_user` be applied while `console_user`
/// is logged in? See the top of this file.
pub fn applies(session_user: Option<&str>, console_user: Option<&str>) -> bool {
    match (session_user, console_user) {
        (Some(wanted), Some(actual)) => wanted.to_lowercase() == actual.to_lowercase(),
        _ => true,
    }
}

/// Who is logged in at the console now.
pub type ConsoleUser = Box<dyn Fn() -> Option<String> + Send>;

/// Asks who is logged in, and applies `applies`. The answer may be reused for `max_age`
/// (a worker that checks several times a second shouldn't query Windows each time).
pub struct SessionGuard {
    console: ConsoleUser,
    max_age: Duration,
    last: Option<(Instant, Option<String>)>,
}

impl SessionGuard {
    pub fn new(console: ConsoleUser, max_age: Duration) -> Self {
        Self { console, max_age, last: None }
    }

    /// The real console user (`platform::console_user`).
    pub fn real(max_age: Duration) -> Self {
        Self::new(Box::new(crate::core::sysinfo::console_user), max_age)
    }

    /// True: the decision made for `session_user` must NOT be applied right now.
    /// Nobody is asked who is logged in when the config names no `session_user`.
    pub fn holds_off(&mut self, session_user: Option<&str>) -> bool {
        if session_user.is_none() {
            return false;
        }
        let fresh = self.last.as_ref().is_some_and(|(at, _)| at.elapsed() < self.max_age);
        if !fresh {
            self.last = Some((Instant::now(), (self.console)()));
        }
        let console = self.last.as_ref().and_then(|(_, user)| user.as_deref());
        !applies(session_user, console)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    #[test]
    fn the_rule() {
        let cases = [
            // (session_user in the config, console user, applies?)
            (None, None, true),
            (None, Some("anna"), true),          // old server / feature off: as before
            (Some("anna"), None, true),          // login screen: as before
            (Some("anna"), Some("anna"), true),  // the user the decision was made for
            (Some("anna"), Some("ANNA"), true),  // Windows names are case-insensitive
            (Some("Kiss Ádám"), Some("kiss ádám"), true),
            (Some("anna"), Some("bela"), false), // somebody else: hold off
            (Some("anna"), Some("anna2"), false),
            (Some("anna"), Some(""), false),     // (the platform never reports "", but still)
        ];
        for (config, console, expected) in cases {
            assert_eq!(applies(config, console), expected, "config {config:?}, console {console:?}");
        }
    }

    #[test]
    fn reading_the_config() {
        let user = |section: Value| session_user_of(Some(&section));
        assert_eq!(session_user_of(None), None);
        assert_eq!(user(json!({"active": true})), None, "an older server sends none");
        assert_eq!(user(json!({"session_user": null})), None);
        assert_eq!(user(json!({"session_user": ""})), None);
        assert_eq!(user(json!({"session_user": 5})), None, "wrong type: no guard");
        assert_eq!(user(json!({"session_user": ["anna"]})), None);
        assert_eq!(user(json!({"session_user": "anna"})), Some("anna".to_string()));
        // only the section's own level counts, not a nested one
        assert_eq!(user(json!({"lock": {"session_user": "anna"}})), None);
    }

    fn fake_console(who: &Arc<Mutex<Option<String>>>) -> ConsoleUser {
        let who = who.clone();
        Box::new(move || who.lock().unwrap().clone())
    }

    #[test]
    fn the_guard_follows_the_console_user() {
        let who = Arc::new(Mutex::new(Some("anna".to_string())));
        let mut guard = SessionGuard::new(fake_console(&who), Duration::ZERO);
        assert!(!guard.holds_off(Some("anna")));
        assert!(!guard.holds_off(None));
        *who.lock().unwrap() = Some("bela".into());
        assert!(guard.holds_off(Some("anna")), "a new user: hold off");
        assert!(!guard.holds_off(None), "no session_user in the config: never");
        *who.lock().unwrap() = None;
        assert!(!guard.holds_off(Some("anna")), "login screen");
        *who.lock().unwrap() = Some("Anna".into());
        assert!(!guard.holds_off(Some("anna")), "the user is back");
    }

    #[test]
    fn the_answer_is_reused_for_max_age() {
        let asked = Arc::new(Mutex::new(0));
        let counter = asked.clone();
        let mut guard = SessionGuard::new(
            Box::new(move || {
                *counter.lock().unwrap() += 1;
                Some("bela".into())
            }),
            Duration::from_secs(60),
        );
        assert!(guard.holds_off(Some("anna")));
        assert!(guard.holds_off(Some("anna")));
        assert_eq!(*asked.lock().unwrap(), 1);
        assert!(!guard.holds_off(None));
        assert_eq!(*asked.lock().unwrap(), 1, "no session_user: nobody is even asked");
    }
}
