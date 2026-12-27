// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The rules, as plain functions: which PCs can join, when a restart is allowed, whether a
//! restart has happened since the join. No operating system in here, so all of it is tested on Linux.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Windows Home (and its variants: Core, CoreN, CoreSingleLanguage, ...) can't join a
/// domain. `edition_id` is the registry's EditionID ("Professional", "Core", ...).
pub fn is_home_edition(edition_id: &str) -> bool {
    let id = edition_id.trim().to_ascii_lowercase();
    id.starts_with("core") || id.contains("home")
}

/// May this computer name be joined? (A name that doesn't fit is never changed
/// for the user.) The same rule as the server and the DC's provisioning queue: 1 to 15
/// letters, digits and `-`, not only digits, no `-` at either end (`_` is not valid in DNS).
pub fn valid_computer_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !name.chars().all(|c| c.is_ascii_digit())
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// One user session (a logged-on user, at the console or remote; not the login screen,
/// not session 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSession {
    pub id: u32,
    /// Disconnected (e.g. a remote desktop window closed without logging off).
    pub disconnected: bool,
    /// The session is locked (WTSSessionInfoEx SessionFlags = LOCK).
    pub locked: bool,
    /// How long nothing has happened in it: since the last input (connected sessions) or
    /// since it was disconnected. None: Windows didn't say.
    pub quiet_for: Option<Duration>,
}

/// A disconnected session counts as idle after this long.
pub const DISCONNECTED_IDLE: Duration = Duration::from_secs(15 * 60);
/// A locked session counts as idle after this long without input (when Windows says).
pub const LOCKED_IDLE: Duration = Duration::from_secs(10 * 60);
/// The nightly restart is allowed for this long after the configured time.
pub const NIGHT_WINDOW_MINUTES: u16 = 120;

/// Can this session be restarted away without anyone working in it?
pub fn session_is_idle(s: &UserSession) -> bool {
    if s.disconnected {
        return s.quiet_for.is_some_and(|d| d >= DISCONNECTED_IDLE);
    }
    s.locked && s.quiet_for.is_none_or(|d| d >= LOCKED_IDLE)
}

/// Is `local_minute` (minutes after local midnight) within the nightly window that starts at `nightly`?
/// The window may run past midnight.
pub fn in_night_window(local_minute: u16, nightly: u16) -> bool {
    (local_minute % 1440 + 1440 - nightly % 1440) % 1440 < NIGHT_WINDOW_MINUTES
}

/// Restart as soon as nobody is logged on; with someone logged on, only in the
/// nightly window and only if every session is locked or abandoned. Never while someone works.
pub fn may_restart_now(sessions: &[UserSession], local_minute: u16, nightly: u16) -> bool {
    sessions.is_empty() || (in_night_window(local_minute, nightly) && sessions.iter().all(session_is_idle))
}

/// What the agent remembers of a join that still waits for its restart (domainjoin.json
/// in the state folder). It holds nothing secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub domain: String,
    /// Seconds since boot, and the boot's wall-clock time, when the join was applied.
    pub uptime_s: u64,
    pub boot_unix: u64,
    pub joined_unix: u64,
    /// The restart was asked for (at most once per join).
    #[serde(default)]
    pub restart_requested: bool,
    /// `DomainBackend::boot_time` at the join (None: unknown, or written by an older agent).
    #[serde(default)]
    pub boot: Option<u64>,
}

/// Has Windows restarted since `pending` was written?
///
/// Yes when it has been up for less time than it had been at the join (a restart resets
/// the uptime). The boot's wall-clock time catches the case of a restart so soon after
/// the join that the new uptime is already larger, but only once we asked for a restart
/// ourselves (a clock correction must not be taken for one). `boot_time`, which no correction
/// changes, also tells a restart somebody else did that early. Fast Startup (a "shutdown"
/// that hibernates the kernel) keeps the uptime running, so it's correctly *not* a restart.
pub fn restarted_since(pending: &Pending, uptime_now: Duration, unix_now: u64, boot_time: Option<u64>) -> bool {
    let boot_now = unix_now.saturating_sub(uptime_now.as_secs());
    // (a few seconds' tolerance: a boot time that couldn't be stored is worked out anew each time)
    let other_boot = matches!((pending.boot, boot_time), (Some(then), Some(now)) if now.abs_diff(then) > 10);
    uptime_now.as_secs() < pending.uptime_s || other_boot || (pending.restart_requested && boot_now.abs_diff(pending.boot_unix) > 120)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(disconnected: bool, locked: bool, quiet_min: Option<u64>) -> UserSession {
        UserSession { id: 1, disconnected, locked, quiet_for: quiet_min.map(|m| Duration::from_secs(m * 60)) }
    }

    #[test]
    fn home_editions_are_recognised() {
        for home in ["Core", "CoreN", "CoreSingleLanguage", "CoreCountrySpecific", "HomePremium", "core"] {
            assert!(is_home_edition(home), "{home}");
        }
        for fine in ["Professional", "ProfessionalWorkstation", "Education", "Enterprise", "IoTEnterprise", "ServerStandard", ""] {
            assert!(!is_home_edition(fine), "{fine}");
        }
    }

    #[test]
    fn computer_names() {
        for ok in ["PC-01", "LAB2-17", "A", "ABCDEFGHIJKLMNO", "7a"] {
            assert!(valid_computer_name(ok), "{ok}");
        }
        for bad in ["", "ABCDEFGHIJKLMNOP", "1234", "PC 01", "PC.01", "pc*", "pc\\1", "árvíz", "LAB_2", "-PC", "PC-"] {
            assert!(!valid_computer_name(bad), "{bad}");
        }
    }

    #[test]
    fn nobody_logged_on_restarts_at_any_time() {
        assert!(may_restart_now(&[], 14 * 60, 120));
    }

    #[test]
    fn someone_working_never_restarts_even_at_night() {
        let working = s(false, false, Some(0));
        assert!(!may_restart_now(std::slice::from_ref(&working), 130, 120));
        assert!(!may_restart_now(&[working.clone(), s(false, true, Some(60))], 130, 120), "one working session is enough to wait");
        assert!(!may_restart_now(&[working], 14 * 60, 120));
    }

    #[test]
    fn a_locked_or_abandoned_session_waits_for_the_window() {
        let locked = s(false, true, Some(45));
        assert!(!may_restart_now(std::slice::from_ref(&locked), 14 * 60, 120), "outside the window");
        assert!(may_restart_now(std::slice::from_ref(&locked), 2 * 60 + 30, 120), "inside the window");
        assert!(may_restart_now(&[locked, s(true, false, Some(300))], 119 + 120, 120), "the last minute of the window");
        assert!(!may_restart_now(&[s(false, true, Some(45))], 4 * 60, 120), "two hours after the start it is over");
    }

    #[test]
    fn idle_rules() {
        assert!(session_is_idle(&s(false, true, None)), "locked, input time unknown");
        assert!(!session_is_idle(&s(false, true, Some(3))), "just locked: someone is still there");
        assert!(session_is_idle(&s(false, true, Some(10))));
        assert!(!session_is_idle(&s(false, false, Some(600))), "unlocked and connected is never idle");
        assert!(!session_is_idle(&s(true, false, Some(5))), "just disconnected");
        assert!(!session_is_idle(&s(true, false, None)), "disconnected, for how long unknown");
        assert!(session_is_idle(&s(true, false, Some(15))));
        assert!(!session_is_idle(&s(true, true, Some(5))), "locked + disconnected follows the disconnected rule");
    }

    #[test]
    fn the_window_wraps_past_midnight() {
        let nightly = 23 * 60 + 30;
        assert!(in_night_window(23 * 60 + 30, nightly));
        assert!(in_night_window(30, nightly));
        assert!(in_night_window(89, nightly));
        assert!(!in_night_window(90, nightly));
        assert!(!in_night_window(100, nightly));
        assert!(!in_night_window(23 * 60, nightly));
    }

    fn pending(requested: bool) -> Pending {
        Pending { domain: "d".into(), uptime_s: 3600, boot_unix: 1_000_000, joined_unix: 1_003_600, restart_requested: requested, boot: None }
    }

    #[test]
    fn a_restart_is_seen_from_the_uptime_or_the_boot_time() {
        // still the same boot, an hour later
        assert!(!restarted_since(&pending(false), Duration::from_secs(7200), 1_007_200, None));
        assert!(!restarted_since(&pending(true), Duration::from_secs(7200), 1_007_200, None));
        // rebooted: the uptime is smaller than at the join
        assert!(restarted_since(&pending(false), Duration::from_secs(90), 1_010_000, None));
        // joined a minute after boot (uptime 60), restarted, the agent is up again at 80 s
        let early = Pending { uptime_s: 60, boot_unix: 1_000_000, ..pending(true) };
        assert!(restarted_since(&early, Duration::from_secs(80), 1_000_400, None));
        // ... but without our own request a clock jump proves nothing
        let early_unasked = Pending { restart_requested: false, ..early };
        assert!(!restarted_since(&early_unasked, Duration::from_secs(80), 1_000_400, None));
        // ... unless the boot time Windows kept says it is another boot (restarted by the user)
        let known = Pending { boot: Some(1_000_000), ..early_unasked };
        assert!(restarted_since(&known, Duration::from_secs(80), 1_000_400, Some(1_000_320)));
        assert!(!restarted_since(&known, Duration::from_secs(80), 9_000_000, Some(1_000_000)), "only the clock moved");
        // a clock that moved a few seconds is the same boot
        assert!(!restarted_since(&pending(true), Duration::from_secs(7200), 1_007_230, None));
    }
}
