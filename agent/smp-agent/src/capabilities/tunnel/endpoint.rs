// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Which of the gateway's endpoints (school network or public) the tunnel talks to.
//! A pure state machine: the caller passes the time and what it sees, so the rules are
//! testable without sleeping.
//!
//!   * The start follows the HTTPS route (`Client::route_label`, core/route.rs): on the
//!     LAN route the LAN endpoint is preferred, on the public route the public one;
//!     with no route information (no hybrid) the LAN endpoint first, when there is one.
//!   * When the route changes (to a known one), the preferred endpoint is used at once.
//!   * Without a handshake for `attempt` the other endpoint is tried; after both have
//!     been tried, `attempt` doubles each round (10 s, 20 s, 40 s, 60 s at most), so an
//!     unreachable gateway isn't hammered. A working tunnel stays where it is and the
//!     backoff starts over.

use std::time::{Duration, Instant};

use super::config::Kind;

/// How long an endpoint gets to produce a handshake before the other one is tried.
pub const FIRST_ATTEMPT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub struct Chooser {
    has_lan: bool,
    has_public: bool,
    current: Kind,
    last_route: Option<Kind>,
    /// When the current endpoint was switched to, or since when the tunnel hasn't been up.
    attempt_since: Instant,
    /// How many switches without a working tunnel in between (two make a round).
    failed_switches: u32,
    first_attempt: Duration,
}

/// The endpoint to start with, given the route.
fn preferred(route: Option<Kind>, has_lan: bool, has_public: bool) -> Kind {
    let wanted = route.unwrap_or(Kind::Lan);
    match wanted {
        Kind::Lan if has_lan => Kind::Lan,
        Kind::Public if has_public => Kind::Public,
        _ => wanted.other(),
    }
}

impl Chooser {
    /// At least one of `has_lan`, `has_public` must be true.
    pub fn new(has_lan: bool, has_public: bool, route: Option<Kind>, now: Instant, first_attempt: Duration) -> Self {
        Self {
            first_attempt,
            has_lan,
            has_public,
            current: preferred(route, has_lan, has_public),
            last_route: route,
            attempt_since: now,
            failed_switches: 0,
        }
    }

    pub fn current(&self) -> Kind {
        self.current
    }

    fn both(&self) -> bool {
        self.has_lan && self.has_public
    }

    fn attempt(&self) -> Duration {
        let round = self.failed_switches / 2;
        self.first_attempt.saturating_mul(1 << round.min(3)).min(self.first_attempt.saturating_mul(6))
    }

    /// Called regularly. `connected`: a handshake is recent. Returns the endpoint to
    /// switch to, if it changed.
    pub fn update(&mut self, now: Instant, route: Option<Kind>, connected: bool) -> Option<Kind> {
        if !self.both() {
            return None;
        }
        if route != self.last_route {
            self.last_route = route;
            // (Route information that goes away says nothing about where the gateway is.)
            if route.is_some() {
                let wanted = preferred(route, self.has_lan, self.has_public);
                if wanted != self.current {
                    return Some(self.switch_to(wanted, now, true));
                }
            }
        }
        if connected {
            self.attempt_since = now;
            self.failed_switches = 0;
            return None;
        }
        if now.saturating_duration_since(self.attempt_since) >= self.attempt() {
            self.failed_switches += 1;
            return Some(self.switch_to(self.current.other(), now, false));
        }
        None
    }

    /// The current endpoint can't be used (its name doesn't resolve): the other one now.
    /// None when there is no other.
    pub fn current_unusable(&mut self, now: Instant) -> Option<Kind> {
        if !self.both() {
            return None;
        }
        self.failed_switches += 1;
        Some(self.switch_to(self.current.other(), now, false))
    }

    fn switch_to(&mut self, kind: Kind, now: Instant, fresh: bool) -> Kind {
        self.current = kind;
        self.attempt_since = now;
        if fresh {
            self.failed_switches = 0;
        }
        kind
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: fn(u64) -> Duration = Duration::from_secs;

    #[test]
    fn the_start_follows_the_route() {
        let t = Instant::now();
        assert_eq!(Chooser::new(true, true, Some(Kind::Lan), t, FIRST_ATTEMPT).current(), Kind::Lan);
        assert_eq!(Chooser::new(true, true, Some(Kind::Public), t, FIRST_ATTEMPT).current(), Kind::Public);
        assert_eq!(Chooser::new(true, true, None, t, FIRST_ATTEMPT).current(), Kind::Lan, "no route information: LAN first");
        assert_eq!(Chooser::new(false, true, Some(Kind::Lan), t, FIRST_ATTEMPT).current(), Kind::Public, "no LAN endpoint");
        assert_eq!(Chooser::new(true, false, Some(Kind::Public), t, FIRST_ATTEMPT).current(), Kind::Lan, "no public endpoint");
    }

    #[test]
    fn a_single_endpoint_never_alternates() {
        let t = Instant::now();
        let mut c = Chooser::new(false, true, None, t, FIRST_ATTEMPT);
        assert_eq!(c.update(t + S(500), None, false), None);
        assert_eq!(c.current_unusable(t + S(500)), None);
        assert_eq!(c.current(), Kind::Public);
    }

    #[test]
    fn no_handshake_for_ten_seconds_tries_the_other_endpoint() {
        let t = Instant::now();
        let mut c = Chooser::new(true, true, Some(Kind::Lan), t, FIRST_ATTEMPT);
        assert_eq!(c.update(t + S(9), Some(Kind::Lan), false), None);
        assert_eq!(c.update(t + S(10), Some(Kind::Lan), false), Some(Kind::Public));
        assert_eq!(c.current(), Kind::Public);
        // and the new endpoint gets its own ten seconds
        assert_eq!(c.update(t + S(19), Some(Kind::Lan), false), None);
        assert_eq!(c.update(t + S(20), Some(Kind::Lan), false), Some(Kind::Lan));
    }

    #[test]
    fn alternation_backs_off_round_by_round() {
        let t = Instant::now();
        let mut c = Chooser::new(true, true, None, t, FIRST_ATTEMPT);
        let mut now = t;
        let mut waits = vec![];
        for _ in 0..8 {
            let start = now;
            loop {
                now += S(1);
                if c.update(now, None, false).is_some() {
                    break;
                }
            }
            waits.push((now - start).as_secs());
        }
        assert_eq!(waits, [10, 10, 20, 20, 40, 40, 60, 60], "doubling per round, 60 s at most");
    }

    #[test]
    fn a_working_tunnel_stays_put_and_the_backoff_starts_over() {
        let t = Instant::now();
        let mut c = Chooser::new(true, true, None, t, FIRST_ATTEMPT);
        assert_eq!(c.update(t + S(10), None, false), Some(Kind::Public));
        assert_eq!(c.update(t + S(20), None, false), Some(Kind::Lan));
        assert_eq!(c.update(t + S(25), None, true), None, "connected on the LAN endpoint");
        assert_eq!(c.update(t + S(3000), None, true), None, "and it stays");
        assert_eq!(c.current(), Kind::Lan);
        // later it drops: the usual first attempt again, not a long one
        assert_eq!(c.update(t + S(3005), None, false), None);
        assert_eq!(c.update(t + S(3009), None, false), None, "the attempt began when it was last up (t+3000)");
        assert_eq!(c.update(t + S(3010), None, false), Some(Kind::Public), "the usual first attempt, not a long one");
    }

    #[test]
    fn a_route_change_switches_at_once_and_starts_a_fresh_attempt() {
        let t = Instant::now();
        let mut c = Chooser::new(true, true, Some(Kind::Lan), t, FIRST_ATTEMPT);
        assert_eq!(c.update(t + S(1), Some(Kind::Lan), true), None);
        // the PC left the school network
        assert_eq!(c.update(t + S(5), Some(Kind::Public), true), Some(Kind::Public));
        // already there: a route change that agrees with the current endpoint changes nothing
        assert_eq!(c.update(t + S(6), None, true), None, "route information that goes away changes nothing");
        assert_eq!(c.update(t + S(7), None, true), None);
        // back at school
        assert_eq!(c.update(t + S(8), Some(Kind::Lan), true), Some(Kind::Lan));
    }

    #[test]
    fn an_endpoint_that_cannot_be_used_passes_to_the_other_one() {
        let t = Instant::now();
        let mut c = Chooser::new(true, true, Some(Kind::Lan), t, FIRST_ATTEMPT);
        assert_eq!(c.current_unusable(t + S(1)), Some(Kind::Public));
        assert_eq!(c.current(), Kind::Public);
        assert_eq!(c.current_unusable(t + S(2)), Some(Kind::Lan));
    }
}
