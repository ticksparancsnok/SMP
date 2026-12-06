// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Fakes for the tests: a PC whose sessions, clock, membership and join results the test
//! controls, and a server that records what it is told.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Result};

use super::api::{ApiFailure, Fetched, JoinApi, Report};
use super::backend::{DomainBackend, Membership, Trust};
use super::blob::Secret;
use super::rules::UserSession;

pub struct Os {
    pub edition: Option<String>,
    pub name: String,
    pub membership: Membership,
    /// What join_offline answers (Err = the text).
    pub join_result: Result<(), String>,
    /// The blobs join_offline was given (copies, tests only).
    pub joined_with: Vec<Vec<u8>>,
    pub wait_for_network_set: bool,
    pub sessions: Result<Vec<UserSession>, String>,
    pub local_minute: u16,
    pub uptime: Duration,
    pub unix: u64,
    pub restarts: Vec<(Duration, String)>,
    pub restart_fails: bool,
    pub trust: Trust,
    /// Like Windows: a join applies at the next restart (membership changes then).
    pub join_applied_for: Option<String>,
    /// What leave answers (Err = the text).
    pub leave_result: Result<(), String>,
    /// How often leave was called.
    pub leaves: usize,
    /// Like Windows: an unjoin applies at the next restart (membership changes then).
    pub leave_applied: bool,
}

#[derive(Clone)]
pub struct FakeOs(pub Arc<Mutex<Os>>);

impl FakeOs {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(Os {
            edition: Some("Professional".into()),
            name: "LAB-PC-01".into(),
            membership: Membership::NotJoined,
            join_result: Ok(()),
            joined_with: vec![],
            wait_for_network_set: false,
            sessions: Ok(vec![]),
            local_minute: 14 * 60,
            uptime: Duration::from_secs(3 * 3600),
            unix: 1_800_000_000,
            restarts: vec![],
            restart_fails: false,
            trust: Trust::Ok,
            join_applied_for: None,
            leave_result: Ok(()),
            leaves: 0,
            leave_applied: false,
        })))
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut Os) -> R) -> R {
        f(&mut self.0.lock().unwrap())
    }

    pub fn backend(&self) -> Box<dyn DomainBackend> {
        Box::new(FakeBackend(self.clone()))
    }

    /// Windows restarts: the uptime starts over, and an applied join takes effect.
    pub fn reboot(&self) {
        self.with(|os| {
            os.unix += 120;
            os.uptime = Duration::from_secs(45);
            if let Some(domain) = os.join_applied_for.take() {
                os.membership = Membership::Domain(domain);
            }
            if std::mem::take(&mut os.leave_applied) {
                os.membership = Membership::NotJoined;
            }
        });
    }

    /// Time passes (uptime and clock together).
    pub fn pass(&self, secs: u64) {
        self.with(|os| {
            os.uptime += Duration::from_secs(secs);
            os.unix += secs;
        });
    }
}

pub struct FakeBackend(FakeOs);

impl DomainBackend for FakeBackend {
    fn edition(&self) -> Option<String> {
        self.0.with(|o| o.edition.clone())
    }
    fn computer_name(&self) -> Result<String> {
        Ok(self.0.with(|o| o.name.clone()))
    }
    fn membership(&self) -> Result<Membership> {
        Ok(self.0.with(|o| o.membership.clone()))
    }
    fn join_offline(&self, blob: &Secret) -> Result<()> {
        self.0.with(|o| {
            o.joined_with.push(blob.as_slice().to_vec());
            match &o.join_result {
                Ok(()) => {
                    o.join_applied_for = Some("EXAMPLE".into());
                    Ok(())
                }
                Err(e) => Err(anyhow!("{e}")),
            }
        })
    }
    fn leave(&self) -> Result<()> {
        self.0.with(|o| {
            o.leaves += 1;
            match &o.leave_result {
                Ok(()) => {
                    o.leave_applied = true;
                    Ok(())
                }
                Err(e) => Err(anyhow!("{e}")),
            }
        })
    }
    fn wait_for_network_at_logon(&self) -> Result<()> {
        self.0.with(|o| o.wait_for_network_set = true);
        Ok(())
    }
    fn sessions(&self) -> Result<Vec<UserSession>> {
        self.0.with(|o| o.sessions.clone().map_err(|e| anyhow!("{e}")))
    }
    fn local_minute(&self) -> u16 {
        self.0.with(|o| o.local_minute)
    }
    fn uptime(&self) -> Option<Duration> {
        Some(self.0.with(|o| o.uptime))
    }
    fn unix_now(&self) -> u64 {
        self.0.with(|o| o.unix)
    }
    fn restart(&self, grace: Duration, message: &str) -> Result<()> {
        self.0.with(|o| {
            if o.restart_fails {
                return Err(anyhow!("access denied"));
            }
            o.restarts.push((grace, message.to_string()));
            Ok(())
        })
    }
    fn trust(&self, _domain: &str) -> Trust {
        self.0.with(|o| o.trust)
    }
}

pub struct ApiState {
    /// What fetch_blob answers next (the last entry repeats; empty: 404).
    pub blobs: Vec<Result<(String, String), ApiFailure>>,
    pub fetches: usize,
    pub reports: Vec<Report>,
    pub report_fails: bool,
}

#[derive(Clone)]
pub struct FakeApi(pub Arc<Mutex<ApiState>>);

impl FakeApi {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(ApiState { blobs: vec![], fetches: 0, reports: vec![], report_fails: false })))
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut ApiState) -> R) -> R {
        f(&mut self.0.lock().unwrap())
    }

    pub fn states(&self) -> Vec<String> {
        self.with(|a| a.reports.iter().map(|r| serde_json::to_value(r.state).unwrap().as_str().unwrap().to_string()).collect())
    }
}

impl JoinApi for FakeApi {
    fn fetch_blob(&self) -> Result<Fetched, ApiFailure> {
        self.with(|a| {
            a.fetches += 1;
            let answer = match a.blobs.len() {
                0 => return Err(ApiFailure::NotFound),
                1 => a.blobs[0].clone(),
                _ => a.blobs.remove(0),
            };
            answer.map(|(machine_name, savefile_b64)| Fetched { machine_name, savefile_b64: Secret::new(savefile_b64.into_bytes()) })
        })
    }

    fn report(&self, report: &Report) -> Result<(), ApiFailure> {
        self.with(|a| {
            if a.report_fails {
                return Err(ApiFailure::Other("down".into()));
            }
            a.reports.push(report.clone());
            Ok(())
        })
    }
}
