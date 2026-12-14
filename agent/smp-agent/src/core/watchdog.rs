// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The last line of defence against an agent that doesn't reconnect after the server
//! was away, until someone restarts it: if nothing has reached the server for a while,
//! restart the agent process, which is what that someone would do.
//!
//! The main loop already retries every error (runner.rs), and gives up on requests that
//! hang; this catches whatever is left (a stuck thread, a wedged network stack, a state
//! we didn't foresee). It runs on its own thread, so it fires even if the loop itself is
//! stuck. A server that is simply down for hours costs a restart every 15 minutes, a few
//! seconds each.
//!
//! Time is counted on a monotonic clock, and only while the computer is awake: a sleep or
//! hibernation (or a correction of the PC's clock) is no silence of the server. The
//! watchdog notices that it overslept (one of its pauses took far longer than asked) and
//! gives the agent the full time again from the wake-up, as after a start.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

const DEFAULT_LIMIT: Duration = Duration::from_secs(15 * 60);

/// Seconds since this process first asked (monotonic: clock corrections don't move it).
fn monotonic_now() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs()
}

/// When the server last answered (seconds on `monotonic_now`); shared by the loop and the watchdog.
#[derive(Clone)]
pub struct Contact(Arc<AtomicU64>);

impl Default for Contact {
    fn default() -> Self {
        Self::new()
    }
}

impl Contact {
    /// Counting from now (a fresh process gets the full time to connect).
    pub fn new() -> Self {
        Self(Arc::new(AtomicU64::new(monotonic_now())))
    }

    pub fn touch(&self) {
        self.0.store(monotonic_now(), Ordering::Relaxed);
    }

    pub fn seconds_since(&self) -> u64 {
        monotonic_now().saturating_sub(self.0.load(Ordering::Relaxed))
    }
}

/// SMP_AGENT_WATCHDOG_SECONDS overrides the 15 minutes (tests; at least 30 s).
pub fn limit() -> Duration {
    std::env::var("SMP_AGENT_WATCHDOG_SECONDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(|s| Duration::from_secs(s.max(30)))
        .unwrap_or(DEFAULT_LIMIT)
}

/// Watch `contact`; past `limit` without one, restart the process (never returns then).
pub fn start(contact: Contact, limit: Duration) {
    let check_every = (limit / 6).clamp(Duration::from_secs(5), Duration::from_secs(30));
    std::thread::Builder::new()
        .name("watchdog".into())
        .spawn(move || loop {
            let (slept_from, wall_from) = (Instant::now(), SystemTime::now());
            std::thread::sleep(check_every);
            let slept = overslept(check_every, slept_from.elapsed(), wall_from.elapsed().unwrap_or_default());
            if let Some(slept) = slept {
                // Asleep (or the clock was changed): count from the wake-up, as after a start.
                log::info!("the computer was asleep for about {} s (or its clock changed): the server gets the full time again", slept.as_secs());
                contact.touch();
                continue;
            }
            let since = contact.seconds_since();
            if since > limit.as_secs() {
                log::error!("no answer from the server for {since} s; restarting the agent (watchdog)");
                crate::platform::restart_self();
            }
        })
        .expect("starting the watchdog thread");
}

/// A pause of `asked` took `monotonic` on the process's clock (Windows: it may or may not
/// count a sleep) and `wall` on the PC's clock (counts it). Far longer than asked on either:
/// the computer was asleep or the clock jumped (Some: about how long). A busy computer only
/// adds seconds.
fn overslept(asked: Duration, monotonic: Duration, wall: Duration) -> Option<Duration> {
    let slack = asked + Duration::from_secs(60);
    let longest = monotonic.max(wall);
    (longest > slack).then(|| longest - asked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contact_counts_from_the_last_touch() {
        let c = Contact::new();
        assert!(c.seconds_since() <= 1);
        c.0.store(0, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(1100));
        assert!(c.seconds_since() >= 1);
        c.touch();
        assert!(c.seconds_since() <= 1);
    }

    #[test]
    fn a_sleep_or_a_clock_jump_is_not_silence() {
        let asked = Duration::from_secs(30);
        let s = Duration::from_secs;
        assert_eq!(overslept(asked, s(30), s(31)), None, "awake");
        assert_eq!(overslept(asked, s(75), s(75)), None, "a busy computer");
        assert_eq!(overslept(asked, s(30), s(3630)), Some(s(3600)), "asleep for an hour: only the PC's clock counted it");
        assert_eq!(overslept(asked, s(3630), s(3630)), Some(s(3600)), "asleep: both clocks counted it");
        assert_eq!(overslept(asked, s(30), s(0)), None, "the clock went back");
        assert_eq!(overslept(asked, s(30), s(7230)), Some(s(7200)), "the clock jumped ahead");
    }
}
