// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The session guard (shared PCs, see docs/architecture.md, "Staff detection").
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
//! The offline staff check (staff sessions, step 2): with the staff exemption on, the section also
//! carries `"staff_group_sid"`, the objectSid of the directory's SMP-Staff group. A config
//! with no `session_user` was made while nobody was logged in (the login screen), so when
//! somebody is logged in now it is stale, e.g. the server wasn't reachable at logon. If that
//! user's token holds the staff group (`platform::console_user_in_group`), the decision is
//! held off too, until a config for the user arrives (it then names them, and the server's
//! word counts). A config naming somebody else is held off anyway, staff or not. Like the
//! rest of the guard this can only hold something off.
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

/// The `staff_group_sid` of a "classroom" section, if it is a domain SID (S-1-5-21-a-b-c-rid, digits
/// only): it ends up in a Windows API call, so anything else is "no staff check".
pub fn staff_group_sid_of(section: Option<&Value>) -> Option<String> {
    group_sid_of(section, "staff_group_sid")
}

/// The `guest_group_sid` of a "classroom" section (the SMP-Guests group, capabilities/guest), validated
/// like `staff_group_sid_of`. None: an older server, or no guest accounts: nothing is recorded or wiped.
pub fn guest_group_sid_of(section: Option<&Value>) -> Option<String> {
    group_sid_of(section, "guest_group_sid")
}

fn group_sid_of(section: Option<&Value>, key: &str) -> Option<String> {
    let sid = section?.get(key)?.as_str()?;
    is_domain_sid(sid).then(|| sid.to_string())
}

/// Is this "S-1-5-21-a-b-c-rid" (digits only)? SIDs end up in Windows API calls and in files.
pub fn is_domain_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else { return false };
    let numbers: Vec<&str> = rest.split('-').collect();
    let digits = |n: &&str| (1..=10).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit());
    numbers.len() == 4 && numbers.iter().all(digits)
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

/// Is the console user in the group with this SID (their token, not the server)?
pub type InGroup = Box<dyn Fn(&str) -> bool + Send>;

/// Asks who is logged in, and applies `applies`. The answer may be reused for `max_age`
/// (a worker that checks several times a second shouldn't query Windows each time).
pub struct SessionGuard {
    console: ConsoleUser,
    in_group: InGroup,
    max_age: Duration,
    last: Option<(Instant, Option<String>)>,
}

impl SessionGuard {
    pub fn new(console: ConsoleUser, max_age: Duration) -> Self {
        Self { console, in_group: Box::new(|_| false), max_age, last: None }
    }

    /// The real console user (`platform::console_user`) and their token's groups.
    pub fn real(max_age: Duration) -> Self {
        let mut guard = Self::new(Box::new(crate::core::sysinfo::console_user), max_age);
        guard.in_group = Box::new(crate::platform::console_user_in_group);
        guard
    }

    /// True: the decision made for `session_user` must NOT be applied right now.
    /// Nobody is asked who is logged in when the config names no `session_user`.
    pub fn holds_off(&mut self, session_user: Option<&str>) -> bool {
        self.holds_off_for(session_user, None)
    }

    /// `holds_off`, plus the offline staff check when the section has a `staff_group_sid`
    /// (`staff_group_sid_of`). Nobody is asked anything when neither is in the config.
    pub fn holds_off_for(&mut self, session_user: Option<&str>, staff_group_sid: Option<&str>) -> bool {
        if session_user.is_none() && staff_group_sid.is_none() {
            return false;
        }
        let fresh = self.last.as_ref().is_some_and(|(at, _)| at.elapsed() < self.max_age);
        if !fresh {
            self.last = Some((Instant::now(), (self.console)()));
        }
        let console = self.last.as_ref().and_then(|(_, user)| user.as_deref());
        !applies(session_user, console) || stale_for_staff(session_user, console, staff_group_sid, &self.in_group)
    }
}

/// A config made for nobody (no `session_user`) while somebody is logged in, who is in the staff group.
/// `in_group` asks the token; it is only asked when the first three leave a doubt.
pub fn stale_for_staff(session_user: Option<&str>, console_user: Option<&str>, staff_group_sid: Option<&str>,
                       in_group: impl Fn(&str) -> bool) -> bool {
    session_user.is_none() && console_user.is_some() && staff_group_sid.is_some_and(in_group)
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

    #[test]
    fn the_staff_group_sid_is_validated() {
        let sid = |v: Value| staff_group_sid_of(Some(&json!({"staff_group_sid": v})));
        assert_eq!(sid(json!("S-1-5-21-111-222-333-1105")), Some("S-1-5-21-111-222-333-1105".to_string()));
        for bad in [json!(null), json!(5), json!(""), json!("S-1-5-32-544"), json!("S-1-5-21-1-2-3"),
                    json!("S-1-5-21-1-2-3-4-5"), json!("S-1-5-21-1-2-3-x"), json!("S-1-5-21-1-2-3-12345678901"),
                    json!("S-1-5-21-1-2-3-4 (A;;GA;;;WD)")] {
            assert_eq!(sid(bad.clone()), None, "{bad}");
        }
        assert_eq!(staff_group_sid_of(None), None, "an older server sends none");
    }

    /// A guard whose console user is `console` and whose token is in the staff group or not.
    fn guard_with_token(console: Option<&str>, staff: bool) -> SessionGuard {
        let console = console.map(str::to_string);
        let mut guard = SessionGuard::new(Box::new(move || console.clone()), Duration::ZERO);
        guard.in_group = Box::new(move |_| staff);
        guard
    }

    #[test]
    fn a_staff_token_holds_off_a_stale_config() {
        const SID: Option<&str> = Some("S-1-5-21-1-2-3-1105");
        let cases = [
            // (session_user, console user, staff token?, held?)
            (Some("anna"), Some("anna"), true, false), // made for this user: the server's word, token not asked
            (Some("anna"), Some("bela"), true, true),  // stale (another user) and staff: inactive
            (Some("anna"), Some("bela"), false, true), // stale, not staff: held off as before
            (None, Some("tanar"), true, true),         // made for the login screen, a teacher logged on
            (None, Some("diak"), false, false),        // ... a student: as before
            (None, None, true, false),                 // nobody logged in: as before
        ];
        for (config, console, staff, held) in cases {
            let mut guard = guard_with_token(console, staff);
            assert_eq!(guard.holds_off_for(config, SID), held, "config {config:?}, console {console:?}, staff {staff}");
        }
        // no staff_group_sid in the config (an older server, the exemption off): the token doesn't matter
        assert!(!guard_with_token(Some("tanar"), true).holds_off_for(None, None));
    }
}
