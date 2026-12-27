// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The decisions: what to do about the domain now. `tick` looks at the PC (edition, name,
//! membership, sessions, clock), does at most one step (fetch + join, ask for a restart),
//! reports a changed state, and says when it wants to be called again. It never sleeps and
//! never reads the real clock (`now` is passed in), so tests run it against fakes.
//!
//! Safety rules built in:
//!  * a restart is only ever asked for after a successful join (or unjoin), once per join;
//!  * after a join no other is tried for JOIN_GUARD, so a server that keeps offering data
//!    can't make a join + restart loop;
//!  * failures wait 1 min, 2 min, ... 30 min before the next fetch;
//!  * the PC is never restarted when its sessions can't be read.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::api::{ApiFailure, JoinApi, Report, State};
use super::backend::{DomainBackend, Membership, Trust};
use super::blob::decode_savefile_b64;
use super::config::{DomainConfig, Parsed};
use super::rules::{is_home_edition, may_restart_now, restarted_since, valid_computer_name, Pending};
use super::store::{Saved, Store};

/// How often the sessions are looked at while a restart is waiting for its moment.
pub const TICK: Duration = Duration::from_secs(30);
/// Soon: right after a step whose result should be reported first.
pub const SOON: Duration = Duration::from_secs(5);
/// Nothing to do but notice changes.
pub const SLOW: Duration = Duration::from_secs(10 * 60);
/// No (usable) config: wait for one (a new config wakes the worker at once).
pub const IDLE: Duration = Duration::from_secs(60 * 60);
pub const FAIL_MIN: Duration = Duration::from_secs(60);
pub const FAIL_MAX: Duration = Duration::from_secs(30 * 60);
pub const REPORT_RETRY_MIN: Duration = Duration::from_secs(30);
pub const REPORT_RETRY_MAX: Duration = Duration::from_secs(10 * 60);
/// The secure channel is looked at this often.
pub const TRUST_EVERY: Duration = Duration::from_secs(30 * 60);
/// No new join this soon after a join.
pub const JOIN_GUARD: Duration = Duration::from_secs(30 * 60);
/// A restart that could not even be started is asked for again after this.
pub const RESTART_RETRY: Duration = Duration::from_secs(5 * 60);
/// Warning before the restart for whoever is at the PC.
pub const RESTART_GRACE: Duration = Duration::from_secs(30);
pub const RESTART_MESSAGE: &str = "SMP: this computer restarts now to finish joining the school domain.";
pub const LEAVE_RESTART_MESSAGE: &str = "SMP: this computer restarts now to finish leaving the school domain.";

/// The server's states for a PC in our domain: a PC that is in a workgroup reports itself
/// failed, without them it would wait for join data that never comes.
const SERVER_HAS_IT_JOINED: [&str; 3] = ["joined", "joined_pending_reboot", "trust_broken"];

/// The note of the waiting join, or (`leave`) of the waiting leave.
fn waiting_slot(saved: &mut Saved, leave: bool) -> &mut Option<Pending> {
    if leave {
        &mut saved.leave_pending
    } else {
        &mut saved.pending
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Status {
    state: State,
    domain: Option<String>,
    error: Option<String>,
}

/// An admin's "retry" on a failed leave: the server moves its row from `leave_failed` back to `leaving`. Unlike
/// its other state changes (which follow our own reports) that one is a request, so the back-off is dropped.
/// An older server never sends the transition and nothing changes there.
fn retry_requested(old: &DomainConfig, new: &DomainConfig) -> bool {
    new.leave && old.server_state.as_deref() == Some("leave_failed") && new.server_state.as_deref() == Some("leaving")
}

/// A join or leave that was just applied and waits for its restart.
pub(super) fn pending_now(backend: &dyn DomainBackend, domain: &str) -> Pending {
    let unix = backend.unix_now();
    let uptime = backend.uptime().unwrap_or_default();
    Pending {
        domain: domain.to_string(),
        uptime_s: uptime.as_secs(),
        boot_unix: unix.saturating_sub(uptime.as_secs()),
        joined_unix: unix,
        restart_requested: false,
        boot: backend.boot_time(),
    }
}

pub struct Engine {
    api: Arc<dyn JoinApi>,
    backend: Box<dyn DomainBackend>,
    store: Store,
    config: Option<DomainConfig>,
    edition: Option<String>,
    /// What we are in now; None while we are just waiting for join data (nothing to report).
    status: Option<Status>,
    last_reported: Option<Report>,
    report_retry_at: Option<Instant>,
    report_delay: Duration,
    retry_at: Option<Instant>,
    retry_delay: Duration,
    restart_retry_at: Option<Instant>,
    trust_checked: Option<Instant>,
}

impl Engine {
    pub fn new(api: Arc<dyn JoinApi>, backend: Box<dyn DomainBackend>, store: Store) -> Self {
        Self {
            api,
            backend,
            store,
            config: None,
            edition: None,
            status: None,
            last_reported: None,
            report_retry_at: None,
            report_delay: REPORT_RETRY_MIN,
            retry_at: None,
            retry_delay: FAIL_MIN / 2,
            restart_retry_at: None,
            trust_checked: None,
        }
    }

    /// A new config from the server.
    pub fn apply(&mut self, parsed: Parsed) {
        let new = match parsed {
            Parsed::On(config) => Some(config),
            Parsed::Off => None,
            Parsed::Invalid(why) => {
                log::warn!("domain: the server's domainjoin section can't be used ({why}); doing nothing");
                None
            }
        };
        // The server's own view of the state changes after every report of ours and is
        // no reason to try a failed join again at once.
        let news = match (&self.config, &new) {
            (Some(old), Some(new)) => !old.same_settings(new) || retry_requested(old, new),
            (None, Some(_)) => true,
            _ => false,
        };
        if news {
            self.retry_at = None;
        }
        // An admin's retry press starts the back-off over: the next failure waits the minimum again.
        if self.config.as_ref().zip(new.as_ref()).is_some_and(|(old, new)| old.retry != new.retry) {
            self.retry_delay = FAIL_MIN / 2;
        }
        self.config = new;
    }

    pub fn tick(&mut self, now: Instant) -> Duration {
        let Some(config) = self.config.clone() else { return IDLE };
        let mut wait = self.evaluate(&config, now);
        self.flush_report(now);
        if self.status_report().is_some_and(|r| Some(&r) != self.last_reported.as_ref()) {
            if let Some(at) = self.report_retry_at {
                wait = wait.min(at.saturating_duration_since(now));
            }
        }
        wait
    }

    fn evaluate(&mut self, config: &DomainConfig, now: Instant) -> Duration {
        self.edition = self.backend.edition();
        if config.leave {
            // Before the Home check and the name check: neither matters for leaving, and a
            // Home PC (never in a domain) should simply answer "left".
            return self.leave_evaluate(config, now);
        }
        if self.edition.as_deref().is_some_and(is_home_edition) {
            self.set(State::UnsupportedEdition, None, Some("Windows Home can't join a domain".into()));
            return SLOW;
        }
        let name = match self.backend.computer_name() {
            Ok(name) => name,
            Err(e) => {
                log::warn!("domain: can't read this computer's name: {e:#}");
                return FAIL_MIN;
            }
        };
        let membership = match self.backend.membership() {
            Ok(m) => m,
            Err(e) => {
                log::warn!("domain: can't read the domain membership: {e:#}");
                return FAIL_MIN;
            }
        };
        let mut saved = self.store.load();
        self.remember_ours(config, &membership, &mut saved);
        // A leave that was cancelled after the PC unjoined: the unjoin only takes effect at the restart, and a join
        // applied before it would be lost to it. Restart first; the server asks for the join once we report `left`.
        if let Some(p) = saved.leave_pending.clone().filter(|p| !self.restarted(p)) {
            self.set(State::LeftPendingReboot, Some(p.domain), None);
            return self.restart_step(now, saved, true);
        }
        let had_pending = saved.pending.is_some();
        let waiting = saved.pending.clone().filter(|p| !self.restarted(p));
        match membership {
            Membership::Domain(joined) if config.is_ours(&joined) => match waiting {
                Some(_) => {
                    self.set(State::JoinedPendingReboot, Some(config.domain.clone()), None);
                    self.restart_step(now, saved, false)
                }
                None => {
                    if had_pending {
                        self.finish_pending(saved);
                    }
                    self.joined_step(config, &joined, now)
                }
            },
            Membership::Domain(other) => {
                self.set(State::JoinedOtherDomain, Some(other), None);
                SLOW
            }
            Membership::NotJoined => match (waiting, had_pending) {
                (Some(p), _) => {
                    self.set(State::JoinedPendingReboot, Some(p.domain.clone()), None);
                    self.restart_step(now, saved, false)
                }
                (None, true) => {
                    // The join didn't take: this agent is not what joined the PC.
                    self.finish_pending(Saved { joined_domain: None, joined_netbios: None, ..saved });
                    self.set(
                        State::Failed,
                        None,
                        Some("the computer is still not in the domain after the restart".into()),
                    );
                    SLOW
                }
                (None, false) => self.join_step(config, &name, &saved, now),
            },
        }
    }

    fn restarted(&self, pending: &Pending) -> bool {
        self.backend.uptime().is_some_and(|up| restarted_since(pending, up, self.backend.unix_now(), self.backend.boot_time()))
    }

    /// The restart happened: forget the waiting join (the join time stays, for the guard).
    fn finish_pending(&mut self, mut saved: Saved) {
        saved.pending = None;
        if let Err(e) = self.store.save(&saved) {
            log::warn!("domain: can't update domainjoin.json: {e:#}");
        }
    }

    /// `joined`: the name Windows gives the domain (for the secure channel check); reports
    /// always carry the configured DNS name, so they don't change with Windows' spelling.
    fn joined_step(&mut self, config: &DomainConfig, joined: &str, now: Instant) -> Duration {
        let domain = config.domain.as_str();
        let due = self.trust_checked.is_none_or(|t| now.saturating_duration_since(t) >= TRUST_EVERY);
        let was_broken = self.status.as_ref().is_some_and(|s| s.state == State::TrustBroken);
        let broken = if due {
            self.trust_checked = Some(now);
            match self.backend.trust(joined) {
                Trust::Broken => true,
                Trust::Ok => false,
                Trust::Unknown => was_broken, // no DC reachable (off-site): keep what the last real answer said
            }
        } else {
            was_broken
        };
        if broken {
            self.set(
                State::TrustBroken,
                Some(domain.to_string()),
                Some("Windows says the computer's account in the domain is no longer trusted".into()),
            );
        } else {
            self.set(State::Joined, Some(domain.to_string()), None);
        }
        SLOW
    }

    fn join_step(&mut self, config: &DomainConfig, name: &str, saved: &Saved, now: Instant) -> Duration {
        if !valid_computer_name(name) {
            self.set(
                State::InvalidName,
                None,
                Some(format!("the computer name {name:?} can't be used in a domain (1 to 15 letters, digits, - or _): rename the PC")),
            );
            return SLOW;
        }
        if !config.blob {
            if config.server_state.as_deref().is_some_and(|s| SERVER_HAS_IT_JOINED.contains(&s)) {
                // Not in the domain, but the server has it there (the PC was reinstalled from an
                // image and approved as the same device, or someone took it out by hand): say so.
                // The server then makes new join data for it, with its account.
                self.set(State::Failed, None, Some(
                    "this computer is not in the domain, although SMP has it there (reinstalled, or taken out of the domain by hand?)".into()));
                return SLOW;
            }
            if self.status.as_ref().is_none_or(|s| s.state != State::Failed) {
                self.status = None; // waiting for the server; nothing to report
            }
            return SLOW;
        }
        if let Some(at) = self.retry_at.filter(|&at| now < at) {
            return at - now;
        }
        if let Some(last) = saved.last_join_unix {
            let age = self.backend.unix_now().saturating_sub(last);
            if age < JOIN_GUARD.as_secs() {
                return Duration::from_secs(JOIN_GUARD.as_secs() - age);
            }
        }
        self.attempt_join(config, name, now)
    }

    fn attempt_join(&mut self, config: &DomainConfig, name: &str, now: Instant) -> Duration {
        log::info!("domain: asking the server for this computer's join data");
        let fetched = match self.api.fetch_blob() {
            Ok(f) => f,
            Err(ApiFailure::NotFound) => {
                return self.fail(now, "the server has no join data for this computer".into());
            }
            Err(e) => return self.fail(now, format!("fetching the join data failed: {e}")),
        };
        if !fetched.machine_name.eq_ignore_ascii_case(name) {
            let why = format!("the join data is for {:?}, this computer is {name:?} (never renamed)", fetched.machine_name);
            return self.fail(now, why);
        }
        let blob = match decode_savefile_b64(fetched.savefile_b64.as_slice()) {
            Ok(blob) => blob,
            Err(why) => return self.fail(now, format!("the join data can't be used: {why}")),
        };
        drop(fetched);
        let joined = self.backend.join_offline(&blob);
        drop(blob);
        if let Err(e) = joined {
            return self.fail(now, format!("joining the domain failed: {e:#}"));
        }
        log::info!("domain: joined {} (offline join applied); the computer needs a restart", config.domain);
        let unix = self.backend.unix_now();
        let pending = pending_now(self.backend.as_ref(), &config.domain);
        // A new join ends any leave that was waiting: its note must not outlive it.
        let saved = Saved {
            pending: Some(pending),
            last_join_unix: Some(unix),
            leave_pending: None,
            joined_domain: Some(config.domain.clone()),
            joined_netbios: config.netbios.clone(),
        };
        if let Err(e) = self.store.save(&saved) {
            // Without the note an agent restart before the PC restarts would not know it
            // still has to restart; Windows' own state (NetGetJoinInformation) mostly shows it.
            log::warn!("domain: can't write domainjoin.json: {e:#}");
        }
        if let Err(e) = self.backend.wait_for_network_at_logon() {
            log::warn!("domain: can't set 'always wait for the network at logon': {e:#}");
        }
        self.retry_at = None;
        self.retry_delay = FAIL_MIN / 2;
        self.set(State::JoinedPendingReboot, Some(config.domain.clone()), None);
        SOON
    }

    /// The server wants this PC out of the domain. Runs instead of all join logic, so a
    /// PC that is leaving never fetches join data, whatever `blob` says.
    fn leave_evaluate(&mut self, config: &DomainConfig, now: Instant) -> Duration {
        let membership = match self.backend.membership() {
            Ok(m) => m,
            Err(e) => {
                log::warn!("domain: can't read the domain membership: {e:#}");
                return FAIL_MIN;
            }
        };
        let mut saved = self.store.load();
        self.remember_ours(config, &membership, &mut saved);
        let waiting = saved.leave_pending.clone().filter(|p| !self.restarted(p));
        let ours = match &membership {
            Membership::Domain(joined) if !config.is_ours(joined) => {
                // Not ours to leave: hands off, exactly like a join.
                self.set(State::JoinedOtherDomain, Some(joined.clone()), None);
                return SLOW;
            }
            Membership::Domain(_) => true,
            Membership::NotJoined => false,
        };
        // An offline join waiting for its restart becomes real at that restart, although
        // Windows still shows the workgroup now. Reporting "left" here would be a lie: let the
        // join's restart happen first, then unjoin (two restarts, never a surprise member).
        if let Some(p) = saved.pending.clone().filter(|p| !self.restarted(p)) {
            self.set(State::JoinedPendingReboot, Some(p.domain), None);
            return self.restart_step(now, saved, false);
        }
        // Unjoined and waiting for the restart. Checked for NotJoined too: Windows may
        // already show the workgroup before the restart, and "left" is only true after it.
        if waiting.is_some() {
            self.set(State::LeftPendingReboot, Some(config.domain.clone()), None);
            return self.restart_step(now, saved, true);
        }
        if !ours {
            // A workgroup: done, whether it was always one or the restart just made it one.
            // The notes of a join or leave that is over are dropped (the join time stays).
            if saved.pending.is_some() || saved.leave_pending.is_some() || saved.joined_domain.is_some() {
                self.save_saved(&Saved { pending: None, leave_pending: None, joined_domain: None, joined_netbios: None, ..saved });
            }
            self.set(State::Left, None, None);
            return SLOW;
        }
        // Still in our domain with nothing waiting.
        if saved.leave_pending.is_some() {
            // The restart happened and the unjoin did not stick: note it, then (after the
            // pause) unjoin again.
            self.save_saved(&Saved { leave_pending: None, ..saved });
            return self.back_off(now, State::LeaveFailed, "the computer is still in the domain after the restart".into());
        }
        if let Some(at) = self.retry_at.filter(|&at| now < at) {
            return at - now;
        }
        if let Err(e) = self.backend.leave() {
            return self.back_off(now, State::LeaveFailed, format!("leaving the domain failed: {e:#}"));
        }
        log::info!("domain: left {} (unjoined locally); the computer needs a restart", config.domain);
        let pending = pending_now(self.backend.as_ref(), &config.domain);
        // Written before anything else: an agent restart before the PC restarts must not
        // unjoin again, nor report "left" while Windows still says domain.
        self.save_saved(&Saved { leave_pending: Some(pending), ..saved });
        self.retry_at = None;
        self.retry_delay = FAIL_MIN / 2;
        self.set(State::LeftPendingReboot, Some(config.domain.clone()), None);
        SOON
    }

    /// The server only sends the domain section for SMP's own DC, so a PC that is a member of
    /// it is SMP's, whichever agent build joined it: remember that for a manual uninstall.
    fn remember_ours(&self, config: &DomainConfig, membership: &Membership, saved: &mut Saved) {
        if matches!(membership, Membership::Domain(d) if config.is_ours(d)) && saved.joined_domain.is_none() {
            saved.joined_domain = Some(config.domain.clone());
            saved.joined_netbios = config.netbios.clone();
            self.save_saved(saved);
        }
    }

    fn save_saved(&self, saved: &Saved) {
        if let Err(e) = self.store.save(saved) {
            log::warn!("domain: can't update domainjoin.json: {e:#}");
        }
    }

    fn fail(&mut self, now: Instant, error: String) -> Duration {
        self.back_off(now, State::Failed, error)
    }

    /// Report `state` with `error` and wait longer after every failure in a row (a join
    /// and a leave share the pause, they never run together).
    fn back_off(&mut self, now: Instant, state: State, error: String) -> Duration {
        log::warn!("domain: {error}");
        self.retry_delay = (self.retry_delay * 2).clamp(FAIL_MIN, FAIL_MAX);
        self.retry_at = Some(now + self.retry_delay);
        self.set(state, None, Some(error));
        self.retry_delay
    }

    /// The join (`leave`: the unjoin) is done and waits for a restart: do it when the restart rule allows (`may_restart_now`).
    fn restart_step(&mut self, now: Instant, saved: Saved, leave: bool) -> Duration {
        let Some(config) = self.config.clone() else { return IDLE };
        let mut with_flag = saved.clone();
        if waiting_slot(&mut with_flag, leave).as_ref().is_some_and(|p| p.restart_requested) {
            log::warn!("domain: a restart was asked for but has not happened; it is not asked for again (restart the computer by hand)");
            return SLOW;
        }
        if let Some(at) = self.restart_retry_at.filter(|&at| now < at) {
            return at - now;
        }
        let sessions = match self.backend.sessions() {
            Ok(s) => s,
            Err(e) => {
                log::warn!("domain: can't tell who is logged on ({e:#}); not restarting");
                return TICK;
            }
        };
        if !may_restart_now(&sessions, self.backend.local_minute(), config.nightly) {
            log::debug!("domain: waiting to restart: {} user session(s)", sessions.len());
            return TICK;
        }
        // Written first: if the system goes down inside the call, the note is already there.
        if let Some(p) = waiting_slot(&mut with_flag, leave).as_mut() {
            p.restart_requested = true;
        }
        if let Err(e) = self.store.save(&with_flag) {
            log::warn!("domain: can't write domainjoin.json: {e:#}");
        }
        let message = if leave { LEAVE_RESTART_MESSAGE } else { RESTART_MESSAGE };
        match self.backend.restart(RESTART_GRACE, message) {
            Ok(()) => {
                log::info!("domain: restart asked for ({} user session(s) idle or none)", sessions.len());
                SLOW
            }
            Err(e) => {
                log::warn!("domain: can't restart the computer: {e:#}");
                let _ = self.store.save(&saved);
                self.restart_retry_at = Some(now + RESTART_RETRY);
                RESTART_RETRY
            }
        }
    }

    fn set(&mut self, state: State, domain: Option<String>, error: Option<String>) {
        let status = Status { state, domain, error };
        if self.status.as_ref() != Some(&status) {
            log::info!("domain: state is now {:?}{}", status.state, status.error.as_ref().map(|e| format!(" ({e})")).unwrap_or_default());
        }
        self.status = Some(status);
    }

    fn status_report(&self) -> Option<Report> {
        self.status.as_ref().map(|s| Report {
            state: s.state,
            domain: s.domain.clone(),
            edition: self.edition.clone(),
            error: s.error.clone(),
        })
    }

    /// Tell the server about a changed state (and once after start).
    fn flush_report(&mut self, now: Instant) {
        let Some(report) = self.status_report() else { return };
        if self.last_reported.as_ref() == Some(&report) || self.report_retry_at.is_some_and(|at| now < at) {
            return;
        }
        match self.api.report(&report) {
            Ok(()) => {
                self.last_reported = Some(report);
                self.report_retry_at = None;
                self.report_delay = REPORT_RETRY_MIN;
            }
            Err(e) => {
                log::warn!("domain: can't report the state to the server: {e}");
                self.report_retry_at = Some(now + self.report_delay);
                self.report_delay = (self.report_delay * 2).min(REPORT_RETRY_MAX);
            }
        }
    }
}
