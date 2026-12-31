// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Software deployment: install and remove the programs SMP assigns to this computer.
//!
//! The server's "software" module sends the list (config.rs has the format): per
//! package what to do (install / remove), the installer's size and SHA-256, its
//! arguments, how to tell it's installed, how to remove it, and whether to restart.
//! Admins decide all of it; whatever a package contains runs here as SYSTEM.
//!
//! A worker thread goes through the list in "rounds": shortly after the list changes
//! (a random wait up to `spread_s`, so a room doesn't start at once), and every 30
//! minutes (to notice a program someone uninstalled, and to retry). Per package:
//!
//!   1. is it installed? (the package's detection rule, plan::decide)
//!   2. if something needs doing: download the installer from SMP (signed, resumable;
//!      SMP lets a few computers download at once, the others wait their turn),
//!      check size and SHA-256, run it without a window and without a shell, wait
//!      at most its timeout, read the exit code (plan::outcome)
//!   3. check again that it's (not) installed, and report the result to SMP
//!
//! One package at a time: Windows Installer runs one installation at a time anyway.
//! A failure waits 1, 2, 4, ... up to 24 hours before the next try (or until an admin
//! changes the package). Failures are also: a download that doesn't match the announced
//! size and SHA-256, an installer file missing on the server, and too little disk space
//! (the download must leave 1 GB free); a download that broke off continues later. An installer that asks for a restart (3010, 1641) may leave a
//! program its rule only finds after the restart: it isn't run again before the restart,
//! and if the rule still doesn't find the program after it, that is a failure.
//! After the round, if a package asks for it (reboot: always,
//! or if_required and the installer said so), Windows is asked to restart, with
//! `reboot_warning_s` of warning for whoever is logged on. The restart is remembered in
//! software.json as soon as the package is done, so a round cut short (a new list, the
//! agent stopping) doesn't lose it: the next round of the same boot asks for it.
//!
//! What it never does: uninstall a program only because it's no longer assigned
//! (only a "remove" assignment does), or restart a computer for a package whose
//! restart setting is "never" (that shows as reboot_pending in SMP instead).
//!
//! The doing is behind the `Installer` trait: Windows (platform/win/software.rs:
//! msiexec, the registry, shutdown.exe), or a fake for test computers on Linux
//! (fake.rs, SMP_AGENT_FAKE_SOFTWARE=1).

pub mod config;
#[cfg(any(not(windows), test))]
pub mod fake;
pub mod local;
pub mod plan;
pub mod report;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::core::api::{ApiError, Client};
use crate::core::capability::Capability;
use crate::core::identity::hex;
use config::{Action, Detection, Kind, Package, SoftwareConfig};
use local::{Failure, Installed, Local};
use plan::{Invocation, Outcome, Step};
use report::{Report, Reporter};

/// How often the list is gone through without a change (detects uninstalled programs).
const RECHECK: Duration = Duration::from_secs(30 * 60);
/// Another installation was running (exit code 1618): try again after this.
const BUSY_RETRY: Duration = Duration::from_secs(5 * 60);
/// A download that broke off continues after this.
const DOWNLOAD_RETRY: Duration = Duration::from_secs(2 * 60);
/// An installer from before the agent's restart is still running: look again after this.
const LEFT_RUNNING_RETRY: Duration = Duration::from_secs(60);
/// Nobody logged on: restart after this short pause instead of the warning time.
const RESTART_NOBODY_THERE: Duration = Duration::from_secs(30);
const STILL_RUNNING: &str = "an installer started before the agent's restart is still running";
const MB: u64 = 1024 * 1024;
/// What a download must leave free on the disk (the installation itself needs room too).
const KEEP_FREE: u64 = 1024 * MB;

/// Where the doing happens (see the top of this file).
pub trait Installer: Send {
    /// Does the detection rule find the program? `product_code`: for an .msi rule
    /// without its own code (read from the file).
    fn is_installed(&self, detection: &Detection, product_code: Option<&str>) -> Result<bool>;
    /// The ProductCode property of an .msi file.
    fn msi_product_code(&self, msi: &Path) -> Result<String>;
    /// Run it and wait at most `timeout`. Ok(Some(exit code)), or Ok(None): it didn't
    /// finish in time and was stopped. `package` is only for logs (and the fake).
    fn run(&self, package: &Package, invocation: &Invocation, timeout: Duration) -> Result<Option<i32>>;
    /// The id of the package whose installer still runs from before this agent started (a restart of the agent doesn't
    /// stop it). None: nothing left running.
    fn left_running(&self) -> Option<String> {
        None
    }
    /// When this computer started (unix seconds, approximate; Windows keeps the value it
    /// gave first in this boot, so a later correction of the clock doesn't change it).
    fn boot_time(&self) -> Option<u64>;
    /// Bytes free for us on the disk that holds `dir` (None: couldn't tell).
    fn free_space(&self, _dir: &Path) -> Option<u64> {
        None
    }
    /// Ask the system to restart after `after`, telling whoever is logged on that
    /// `programs` were installed.
    fn schedule_restart(&self, after: Duration, programs: &[String]) -> Result<()>;
}

pub struct Software {
    configs: Option<Sender<Option<SoftwareConfig>>>,
}

impl Software {
    pub fn new(client: Arc<Client>, state_dir: PathBuf, installer: Box<dyn Installer>) -> Self {
        let (tx, rx) = mpsc::channel::<Option<SoftwareConfig>>();
        std::thread::Builder::new()
            .name("software".into())
            .spawn(move || Worker::new(client, &state_dir, installer).run(&rx))
            .expect("starting the software thread");
        Self { configs: Some(tx) }
    }
}

impl Capability for Software {
    fn name(&self) -> &'static str {
        "software"
    }

    fn apply_config(&mut self, section: Option<&Value>) {
        if let Some(tx) = &self.configs {
            let _ = tx.send(SoftwareConfig::from_section(section));
        }
    }

    fn stop(&mut self) {
        // The worker sees the channel close and ends after the package it's on. An
        // installer that is running keeps running (stopping an installation halfway
        // would leave a broken program); the next start waits for it (`left_running`), then finds it by its rule.
        self.configs = None;
    }
}

/// How a round of the worker ended.
enum RoundEnd {
    /// Go through the list again after this.
    Again(Duration),
    /// The list changed meanwhile.
    NewConfig(Option<SoftwareConfig>),
    /// The agent is stopping.
    Stopped,
}

/// Why a package didn't get done this round.
#[derive(Debug)]
enum Problem {
    /// Not its fault: try again after `after` (reported as "waiting", with `why`).
    Busy { after: Duration, why: String },
    /// It failed: `state` is "failed" or "remove_failed". Waits before the next try.
    Failed { state: &'static str, exit_code: Option<i64>, message: String },
}

fn failed(action: Action, exit_code: Option<i64>, message: impl Into<String>) -> Problem {
    let state = match action {
        Action::Install => "failed",
        Action::Remove => "remove_failed",
    };
    Problem::Failed { state, exit_code, message: message.into() }
}

/// The package got where it should be: its state, and whether it wants a restart.
struct Done {
    state: &'static str,
    restart: bool,
    /// Installed, but the rule finds it only after the restart (if at all): an earlier
    /// failure isn't forgotten yet, so its pause keeps growing if it never shows.
    unconfirmed: bool,
}

impl Done {
    fn state(state: &'static str) -> Self {
        Self { state, restart: false, unconfirmed: false }
    }
}

/// What handling one package means for the round.
#[derive(Default)]
struct Handled {
    /// Come back sooner than the normal recheck.
    again: Option<Duration>,
    /// The computer should restart for it.
    restart: bool,
    /// Keep its downloaded installer (it will be tried again soon).
    keep_file: bool,
}

struct Worker {
    client: Arc<Client>,
    /// state_dir\software: downloaded installers and installation logs
    dir: PathBuf,
    local_path: PathBuf,
    local: Local,
    installer: Box<dyn Installer>,
    reporter: Reporter,
    /// This boot's start time (see local.rs, restart_pending)
    boot: Option<u64>,
}

impl Worker {
    fn new(client: Arc<Client>, state_dir: &Path, installer: Box<dyn Installer>) -> Self {
        let local_path = local::path_in(state_dir);
        Self {
            client,
            dir: state_dir.join("software"),
            local: Local::load(&local_path),
            local_path,
            installer,
            reporter: Reporter::default(),
            boot: None,
        }
    }

    fn run(mut self, configs: &Receiver<Option<SoftwareConfig>>) {
        let mut config: Option<SoftwareConfig> = None;
        let mut next_round: Option<Instant> = None;
        loop {
            let wait = next_round.map(|t| t.saturating_duration_since(Instant::now())).unwrap_or(RECHECK);
            let arrived = match configs.recv_timeout(wait) {
                Ok(first) => Some(newest(first, configs)),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            if let Some(latest) = arrived {
                // Every config change of the agent arrives here, mostly with our section
                // unchanged (e.g. a teacher opened the monitoring page): ignore those.
                if latest != config {
                    next_round = latest.as_ref().map(|c| Instant::now() + spread(c.spread_s));
                    log_new_list(latest.as_ref());
                    config = latest;
                }
                continue;
            }
            let Some(current) = config.clone() else {
                next_round = None;
                continue;
            };
            if next_round.is_some_and(|t| Instant::now() < t) {
                continue;
            }
            match self.round(&current, configs) {
                RoundEnd::Again(after) => next_round = Some(Instant::now() + after),
                RoundEnd::NewConfig(latest) => {
                    next_round = latest.as_ref().map(|c| Instant::now() + spread(c.spread_s));
                    log_new_list(latest.as_ref());
                    config = latest;
                }
                RoundEnd::Stopped => return,
            }
        }
    }

    /// Go through every package once.
    fn round(&mut self, config: &SoftwareConfig, configs: &Receiver<Option<SoftwareConfig>>) -> RoundEnd {
        if let Err(e) = std::fs::create_dir_all(self.dir.join("logs")) {
            log::warn!("software: can't create {}: {e}", self.dir.display());
        }
        self.boot = self.installer.boot_time();
        // Packages this agent won't touch (config.rs): failed, with the reason, not "pending".
        for s in &config.skipped {
            let message = format!("this computer's agent refuses the package: {}", s.why);
            self.reporter.set(Report { sha256: s.sha256.clone(), ..Report::new(&s.id, failed_state(s.action), "") }.with(None, &message));
        }
        let (mut again, mut restart_for, mut keep) = (RECHECK, Vec::new(), HashSet::new());
        for p in &config.packages {
            // A new list while we were busy: start over with it (if it really changed).
            match configs.try_recv() {
                Ok(first) => {
                    let latest = newest(first, configs);
                    if latest.as_ref() != Some(config) {
                        self.save();
                        return RoundEnd::NewConfig(latest);
                    }
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => return RoundEnd::Stopped,
            }
            let handled = self.handle(p, &config.status_path);
            if let Some(after) = handled.again {
                again = again.min(after);
            }
            if handled.restart {
                restart_for.push(p.label());
            }
            if handled.keep_file {
                keep.insert(p.sha256.clone());
            }
            self.reporter.flush(&self.client, &config.status_path);
            self.save();
        }
        // and the restarts earlier rounds of this boot owed but didn't get to ask for
        for program in self.local.restart_owed(self.boot) {
            if !restart_for.contains(&program) {
                restart_for.push(program);
            }
        }
        self.reporter.flush(&self.client, &config.status_path); // (the skipped ones, with an empty list)
        self.restart_if_needed(config, &restart_for);
        self.clean_up(config, &keep);
        self.save();
        RoundEnd::Again(again)
    }

    /// One package: do what's needed, remember and report how it went.
    fn handle(&mut self, p: &Package, status_path: &str) -> Handled {
        let recipe = recipe(p);
        if self.installer.left_running().as_deref() == Some(p.id.as_str()) {
            // Not judged by its rule yet either: it may find a program that is only half there.
            self.reporter.set(Report::new(&p.id, "waiting", &p.sha256).with(None, STILL_RUNNING));
            return Handled { again: Some(LEFT_RUNNING_RETRY), keep_file: true, ..Handled::default() };
        }
        if let Some(f) = self.local.failures.get(&p.id) {
            if f.recipe != recipe || f.state != failed_state(p.action) {
                self.local.failures.remove(&p.id); // the package changed: a new try at once
            } else if (unix_now()..=unix_now() + plan::LONGEST_PAUSE.as_secs()).contains(&f.retry_at) {
                // (a time further away than any pause was set while the clock was wrong: not waited for)
                let report = Report::new(&p.id, failed_state(p.action), &p.sha256).with(f.exit_code, &f.message);
                let again = Duration::from_secs(f.retry_at - unix_now());
                self.reporter.set(report);
                return Handled { again: Some(again), keep_file: true, ..Handled::default() };
            }
        }
        let result = match p.action {
            Action::Install => self.install(p, status_path),
            Action::Remove => self.remove(p, status_path),
        };
        match result {
            Ok(done) => {
                if !done.unconfirmed {
                    self.local.failures.remove(&p.id);
                }
                if done.restart {
                    self.local.owe_restart(p.label(), self.boot); // until Windows is asked (restart_if_needed)
                }
                self.reporter.set(Report::new(&p.id, done.state, &p.sha256));
                Handled { restart: done.restart, ..Handled::default() }
            }
            Err(Problem::Busy { after, why }) => {
                log::info!("software: {}: {why}; trying again in {} s", p.label(), after.as_secs());
                self.reporter.set(Report::new(&p.id, "waiting", &p.sha256).with(None, &why));
                Handled { again: Some(after), keep_file: true, ..Handled::default() }
            }
            Err(Problem::Failed { state, exit_code, message }) => {
                let attempts = self.local.failures.get(&p.id).map_or(0, |f| f.attempts) + 1;
                let pause = plan::retry_after_failure(attempts);
                log::warn!("software: {} {state}: {message} (attempt {attempts}; next in {} h)", p.label(), pause.as_secs() / 3600);
                self.local.failures.insert(p.id.clone(), Failure {
                    recipe,
                    state: state.into(),
                    exit_code,
                    message: message.clone(),
                    attempts,
                    retry_at: unix_now() + pause.as_secs(),
                });
                self.reporter.set(Report::new(&p.id, state, &p.sha256).with(exit_code, &message));
                Handled { again: Some(pause), keep_file: true, ..Handled::default() }
            }
        }
    }

    fn install(&mut self, p: &Package, status_path: &str) -> Result<Done, Problem> {
        let mut file = None;
        // An .msi rule without its own product code: the code comes from the file.
        let code = match &p.detection {
            Detection::Msi { .. } => Some(self.msi_code(p, &mut file, status_path)?),
            _ => None,
        };
        let installed = self.detect(p, code.as_deref())?;
        let ours = self.local.installed.get(&p.id).map(|i| i.sha256.clone());
        if !installed && ours.as_deref() == Some(p.sha256.as_str()) && self.local.installed[&p.id].unconfirmed {
            if self.local.restart_pending(&p.id, self.boot) {
                // This file was installed in this boot and asked for a restart: not again before it.
                return Ok(Done { state: "reboot_pending", restart: false, unconfirmed: true });
            }
            // The computer restarted and the rule still doesn't find it: a failure (with its
            // pause), not a new installation and restart every half hour.
            self.local.installed.remove(&p.id);
            return Err(failed(Action::Install, None,
                "the installer asked for a restart, but after the restart the detection rule still doesn't find the program: check the rule"));
        }
        match plan::decide(Action::Install, installed, ours.as_deref(), &p.sha256) {
            Step::UpToDate => {
                let pending = self.local.restart_pending(&p.id, self.boot);
                if let Some(record) = self.local.installed.get_mut(&p.id) {
                    record.unconfirmed = false; // the rule finds it
                }
                return Ok(Done::state(if pending { "reboot_pending" } else { "installed" }));
            }
            Step::Adopt => {
                log::info!("software: {} is already installed; SMP manages it from now on", p.label());
                self.remember_installed(p, code, None);
                return Ok(Done::state("installed"));
            }
            Step::Install | Step::Remove | Step::Gone => {}
        }
        let file = match file {
            Some(f) => f,
            None => self.fetch(p, status_path)?,
        };
        self.progress(p, "installing", status_path);
        let log_file = self.log_path(p);
        log::info!("software: installing {}", p.label());
        let restart_needed = self.run_installer(p, &plan::install_invocation(p, &file, &log_file), &log_file)?;
        // Removal later needs an .msi's product code even if the rule is a registry/file one:
        // this file's own (an upgrade usually changes it). Read from the file now that it's here,
        // also when SMP sent it: what Windows Installer reads is what counts from now on.
        let code = match (&p.detection, p.kind) {
            (Detection::Msi { product_code: Some(_) }, _) | (_, Kind::Exe) => code,
            (_, Kind::Msi) => self.installer.msi_product_code(&file).ok().inspect(|c| {
                self.local.product_codes.insert(p.sha256.clone(), c.clone());
            }).or(code).or_else(|| p.file_product_code.clone()),
        };
        let found = self.detect(p, code.as_deref())?;
        if !restart_needed && !found {
            return Err(failed(Action::Install, None,
                "the installer finished without an error, but the detection rule doesn't find the program: check the rule"));
        }
        let restart = plan::wants_restart(p, Action::Install, restart_needed);
        let pending_boot = if restart_needed || restart { self.boot } else { None };
        self.remember_installed(p, code, pending_boot);
        if let Some(record) = self.local.installed.get_mut(&p.id) {
            record.unconfirmed = !found; // checked again after the restart
        }
        let _ = std::fs::remove_file(&file);
        log::info!("software: installed {}{}", p.label(), if pending_boot.is_some() { " (restart pending)" } else { "" });
        Ok(Done { state: if pending_boot.is_some() { "reboot_pending" } else { "installed" }, restart, unconfirmed: !found })
    }

    fn remove(&mut self, p: &Package, status_path: &str) -> Result<Done, Problem> {
        let mut file = None;
        // An .msi rule: the code of the package's file, and that of an older file we installed
        // (an upgrade that never got here): it's installed if Windows Installer knows either.
        let codes = match &p.detection {
            Detection::Msi { .. } => self.msi_codes(p, &mut file, status_path)?,
            _ => Vec::new(),
        };
        let mut code = None;
        let installed = if codes.is_empty() {
            self.detect(p, None)?
        } else {
            for c in &codes {
                if self.detect(p, Some(c))? {
                    code = Some(c.clone());
                    break;
                }
            }
            code.is_some()
        };
        if !installed {
            self.local.installed.remove(&p.id);
            return Ok(Done::state("removed"));
        }
        if code.is_none() && p.kind == Kind::Msi {
            code = Some(self.installed_msi_code(p, &mut file, status_path)?); // msiexec /x needs it
        }
        self.progress(p, "removing", status_path);
        let log_file = self.log_path(p);
        let invocation = plan::uninstall_invocation(p, code.as_deref(), &log_file).map_err(|m| failed(Action::Remove, None, m))?;
        log::info!("software: removing {}", p.label());
        let restart_needed = self.run_installer(p, &invocation, &log_file)?;
        let mut still_there = false;
        if !restart_needed {
            for c in if codes.is_empty() { vec![code.clone()] } else { codes.iter().cloned().map(Some).collect() } {
                still_there = still_there || self.detect(p, c.as_deref())?;
            }
        }
        if still_there {
            return Err(failed(Action::Remove, None,
                "the uninstaller finished without an error, but the detection rule still finds the program"));
        }
        self.local.installed.remove(&p.id);
        if let Some(f) = file {
            let _ = std::fs::remove_file(f);
        }
        log::info!("software: removed {}", p.label());
        Ok(Done { state: "removed", restart: plan::wants_restart(p, Action::Remove, restart_needed), unconfirmed: false })
    }

    fn remember_installed(&mut self, p: &Package, product_code: Option<String>, restart_pending_boot: Option<u64>) {
        self.local.installed.insert(p.id.clone(), Installed {
            sha256: p.sha256.clone(), product_code, restart_pending_boot, unconfirmed: false,
        });
    }

    /// An .msi's product code: known already (the rule's, read from this file before, or as
    /// SMP read it at upload), or read from the file (downloaded for it).
    fn msi_code(&mut self, p: &Package, file: &mut Option<PathBuf>, status_path: &str) -> Result<String, Problem> {
        if let Detection::Msi { product_code: Some(code) } = &p.detection {
            return Ok(code.clone());
        }
        if let Some(code) = self.local.known_product_code(&p.id, &p.sha256) {
            return Ok(code);
        }
        if let Some(code) = &p.file_product_code {
            return Ok(code.clone());
        }
        let f = self.fetch(p, status_path)?;
        let code = self.installer.msi_product_code(&f)
            .map_err(|e| failed(p.action, None, format!("couldn't read the product code from the .msi: {e:#}")))?;
        self.local.product_codes.insert(p.sha256.clone(), code.clone());
        *file = Some(f);
        Ok(code)
    }

    /// The product codes an .msi rule may find the package under: its own code (the rule's,
    /// or the file's), then the one recorded for an older file of the package, if different.
    fn msi_codes(&mut self, p: &Package, file: &mut Option<PathBuf>, status_path: &str) -> Result<Vec<String>, Problem> {
        let mut codes = vec![self.msi_code(p, file, status_path)?];
        if let Detection::Msi { product_code: None } = &p.detection {
            codes.extend(self.local.older_product_code(&p.id, &p.sha256).filter(|old| *old != codes[0]));
        }
        Ok(codes)
    }

    /// For removing an .msi whose rule is a registry or file one: the code Windows Installer
    /// knows of this file's and an older file's, else this file's.
    fn installed_msi_code(&mut self, p: &Package, file: &mut Option<PathBuf>, status_path: &str) -> Result<String, Problem> {
        let mine = self.msi_code(p, file, status_path)?;
        let older = self.local.older_product_code(&p.id, &p.sha256).filter(|old| *old != mine);
        for c in [Some(mine.clone()), older].into_iter().flatten() {
            if self.installer.is_installed(&Detection::Msi { product_code: Some(c.clone()) }, None).unwrap_or(false) {
                return Ok(c);
            }
        }
        Ok(mine)
    }

    fn detect(&self, p: &Package, product_code: Option<&str>) -> Result<bool, Problem> {
        self.installer
            .is_installed(&p.detection, product_code)
            .map_err(|e| failed(p.action, None, format!("couldn't check whether it's installed: {e:#}")))
    }

    /// Run an installer or uninstaller; Ok(true): it needs a restart.
    fn run_installer(&self, p: &Package, invocation: &Invocation, log_file: &Path) -> Result<bool, Problem> {
        let see_log = if invocation.program == plan::MSIEXEC {
            format!(" (Windows Installer log on the computer: {})", log_file.display())
        } else {
            String::new()
        };
        if self.installer.left_running().is_some() {
            return Err(Problem::Busy { after: LEFT_RUNNING_RETRY, why: STILL_RUNNING.into() });
        }
        match self.installer.run(p, invocation, Duration::from_secs(p.timeout_s)) {
            Err(e) => Err(failed(p.action, None, format!("couldn't start it: {e:#}"))),
            Ok(None) => Err(failed(p.action, None, format!("it didn't finish within {} minutes and was stopped{see_log}", p.timeout_s / 60))),
            Ok(Some(code)) => match plan::outcome(code, &p.success_codes) {
                Outcome::Done { restart_needed } => Ok(restart_needed),
                Outcome::Busy => Err(Problem::Busy { after: BUSY_RETRY, why: "another installation is running".into() }),
                Outcome::Failed(what) => Err(failed(p.action, Some(i64::from(code as u32)), format!("{what}{see_log}"))),
            },
        }
    }

    /// The package's installer, downloaded (or already here), checked against the
    /// size and SHA-256 SMP announced.
    fn fetch(&mut self, p: &Package, status_path: &str) -> Result<PathBuf, Problem> {
        let ready = self.dir.join(format!("{}.{}", p.sha256, p.kind.extension()));
        if std::fs::metadata(&ready).is_ok_and(|m| m.len() == p.size) {
            return Ok(ready); // checked when it was downloaded (the folder is SYSTEM/admins only)
        }
        let part = self.dir.join(format!("{}.part", p.sha256));
        // The rest of the file, and room left for the installation and for Windows: a full
        // disk breaks updates and logons. Not started at all then (a failure, with its pause).
        let have = std::fs::metadata(&part).map_or(0, |m| m.len()).min(p.size);
        if let Some(free) = self.installer.free_space(&self.dir) {
            let needed = p.size - have + KEEP_FREE;
            if free < needed {
                let _ = std::fs::remove_file(&part);
                return Err(failed(p.action, None, format!(
                    "not enough disk space: the installer needs {} MB and {} MB must stay free, but only {} MB are free",
                    (p.size - have).div_ceil(MB), KEEP_FREE / MB, free / MB,
                )));
            }
        }
        self.progress(p, "downloading", status_path);
        log::info!("software: downloading {} ({} MB)", p.label(), p.size / MB);
        match self.client.download_resumable(&p.url, &part, p.size) {
            Ok((size, sha256)) if size == p.size && sha256 == p.sha256 => {
                std::fs::rename(&part, &ready)
                    .map_err(|e| failed(p.action, None, format!("couldn't store the installer: {e}")))?;
                Ok(ready)
            }
            Ok((size, _)) => {
                // Not what SMP announced: downloading it again at once would most likely give
                // the same file (a damaged upload, a proxy that changes it). A failure, with its pause.
                let _ = std::fs::remove_file(&part);
                Err(failed(p.action, None, format!(
                    "the downloaded installer doesn't match what SMP announced ({size} bytes, expected {}, or a different SHA-256)", p.size,
                )))
            }
            Err(ApiError::Http { status: 503, retry_after, .. }) => Err(Problem::Busy {
                after: Duration::from_secs(retry_after.unwrap_or(60).clamp(5, 600)),
                why: "waiting for a download slot (other computers are downloading)".into(),
            }),
            Err(ApiError::Http { status: 416, .. }) => {
                let _ = std::fs::remove_file(&part); // our partial file is wrong: start over
                Err(Problem::Busy { after: Duration::from_secs(5), why: "restarting the download".into() })
            }
            Err(e @ ApiError::Http { status: 404, .. }) => {
                let _ = std::fs::remove_file(&part);
                let message = if e.code() == Some("software.file_missing") {
                    "the installer file is missing on the SMP server: upload the package's file again".to_string()
                } else {
                    format!("SMP didn't give the installer ({e})")
                };
                Err(failed(p.action, None, message))
            }
            Err(e) => Err(Problem::Busy { after: DOWNLOAD_RETRY, why: format!("the download stopped ({e}); it continues later") }),
        }
    }

    /// Report a step that takes a while right away (SMP shows it as it happens).
    fn progress(&mut self, p: &Package, state: &'static str, status_path: &str) {
        self.reporter.set(Report::new(&p.id, state, &p.sha256));
        self.reporter.flush(&self.client, status_path);
    }

    fn log_path(&self, p: &Package) -> PathBuf {
        self.dir.join("logs").join(format!("{}.log", p.id))
    }

    fn restart_if_needed(&mut self, config: &SoftwareConfig, programs: &[String]) {
        if programs.is_empty() {
            return;
        }
        if self.installer.left_running().is_some() {
            return; // not in the middle of an installation: still owed, asked for in a later round
        }
        if let (Some(boot), Some(asked)) = (self.boot, self.local.restart_requested_boot) {
            if local::same_boot(boot, asked) {
                self.local.restart_owed = None;
                return; // asked already in this boot (it's coming, or someone cancelled it)
            }
        }
        let after = if crate::platform::console_user().is_some() {
            Duration::from_secs(config.reboot_warning_s).max(RESTART_NOBODY_THERE)
        } else {
            RESTART_NOBODY_THERE
        };
        match self.installer.schedule_restart(after, programs) {
            Ok(()) => {
                log::info!("software: restarting in {} s for {}", after.as_secs(), programs.join(", "));
                self.local.restart_requested_boot = self.boot;
                self.local.restart_owed = None;
            }
            Err(e) => log::warn!("software: couldn't schedule the restart: {e:#}"),
        }
    }

    /// Delete installers we don't need any more (finished ones, packages gone from the
    /// list); keep those that will be tried again soon, and partial downloads of
    /// packages still on the list (they continue).
    fn clean_up(&self, config: &SoftwareConfig, keep: &HashSet<String>) {
        let listed: HashSet<&str> = config.packages.iter().map(|p| p.sha256.as_str()).collect();
        let Ok(entries) = std::fs::read_dir(&self.dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue; // logs\
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let (sha, ext) = name.split_once('.').unwrap_or((&name, ""));
            let wanted = keep.contains(sha) || (ext == "part" && listed.contains(sha));
            if !wanted {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    fn save(&self) {
        if let Err(e) = self.local.save(&self.local_path) {
            log::warn!("software: couldn't save {}: {e:#}", self.local_path.display());
        }
    }
}

fn failed_state(action: Action) -> &'static str {
    match action {
        Action::Install => "failed",
        Action::Remove => "remove_failed",
    }
}

/// Everything about the package that decides how it installs: a change means a new try.
fn recipe(p: &Package) -> String {
    hex(&Sha256::digest(serde_json::to_vec(p).unwrap_or_default()))
}

/// The last of the configs waiting in the channel (only the newest matters).
fn newest(first: Option<SoftwareConfig>, configs: &Receiver<Option<SoftwareConfig>>) -> Option<SoftwareConfig> {
    let mut latest = first;
    while let Ok(next) = configs.try_recv() {
        latest = next;
    }
    latest
}

fn log_new_list(config: Option<&SoftwareConfig>) {
    match config {
        None => log::info!("software: nothing assigned to this computer"),
        Some(c) => log::info!("software: {} package(s) assigned; starting within {} s", c.packages.len(), c.spread_s),
    }
}

fn spread(max_s: u64) -> Duration {
    use rand_core::{OsRng, RngCore};
    Duration::from_secs(if max_s == 0 { 0 } else { OsRng.next_u64() % (max_s + 1) })
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::config::tests::{package, section};
    use super::fake::FakeInstaller;
    use super::*;
    use crate::core::identity::Identity;

    /// A worker whose server can't be reached (reports stay queued) and a fake installer.
    fn worker(dir: &Path) -> Worker {
        let client = Arc::new(Client::new("https://127.0.0.1:9", Identity::generate(), None));
        Worker::new(client, dir, Box::new(FakeInstaller::new(dir.join("fake.json"))))
    }

    fn registry_package(action: &str) -> Package {
        let mut v = package("Tool", action, "exe");
        v["detection"] = serde_json::json!({"type": "registry", "key": "HKLM\\SOFTWARE\\Tool"});
        v["uninstall_command"] = "\"C:\\Tool\\uninst.exe\" /S".into();
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn programs_already_there_are_taken_over_and_removed_on_request() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = worker(dir.path());
        let install = registry_package("install");
        let fake = FakeInstaller::new(dir.path().join("fake.json"));
        fake.mark_installed(&install.detection);

        let handled = w.handle(&install, "/api/v1/software/agent/status");
        assert!(!handled.restart && handled.again.is_none());
        assert_eq!(w.local.installed[&install.id].sha256, install.sha256, "adopted");
        assert_eq!(w.reporter.queued().last().unwrap().state, "installed");

        let remove = registry_package("remove");
        w.handle(&remove, "/s");
        assert!(!w.local.installed.contains_key(&remove.id));
        let states: Vec<_> = w.reporter.queued().iter().map(|r| r.state).collect();
        assert_eq!(states, ["removed"], "the newest state per package");
        assert!(!fake.is_installed(&remove.detection, None).unwrap(), "the uninstaller ran");

        w.handle(&remove, "/s"); // and again: nothing left to do
        assert_eq!(w.reporter.queued().last().unwrap().state, "removed");
    }

    #[test]
    fn failures_wait_until_the_package_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = worker(dir.path());
        let mut remove = registry_package("remove");
        let fake = FakeInstaller::new(dir.path().join("fake.json"));
        fake.mark_installed(&remove.detection);
        fake.set_exit_code(1603);

        let handled = w.handle(&remove, "/s");
        assert_eq!(handled.again, Some(Duration::from_secs(3600)));
        let report = w.reporter.queued().last().unwrap().clone();
        assert_eq!((report.state, report.exit_code), ("remove_failed", Some(1603)));
        assert!(report.message.contains("fatal error"), "{}", report.message);

        fake.set_exit_code(0);
        w.handle(&remove, "/s");
        assert_eq!(w.local.failures[&remove.id].attempts, 1, "still waiting: not run again");
        assert!(fake.is_installed(&remove.detection, None).unwrap());

        remove.uninstall_command = "\"C:\\Tool\\uninst.exe\" /S /FORCE".into(); // the admin fixed it
        w.handle(&remove, "/s");
        assert!(!w.local.failures.contains_key(&remove.id));
        assert_eq!(w.reporter.queued().last().unwrap().state, "removed");
    }

    #[test]
    fn a_pause_saved_while_the_clock_was_years_ahead_is_not_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = worker(dir.path());
        let remove = registry_package("remove");
        let fake = FakeInstaller::new(dir.path().join("fake.json"));
        fake.mark_installed(&remove.detection);
        fake.set_exit_code(1603);
        w.handle(&remove, "/s");
        fake.set_exit_code(0);
        w.local.failures.get_mut(&remove.id).unwrap().retry_at = unix_now() + 4 * 365 * 86_400;
        w.handle(&remove, "/s");
        assert_eq!(w.reporter.queued().last().unwrap().state, "removed");
    }

    #[test]
    fn an_installer_left_running_is_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = worker(dir.path());
        let remove = registry_package("remove");
        let fake = FakeInstaller::new(dir.path().join("fake.json"));
        fake.mark_installed(&remove.detection);
        for (running, why) in [(remove.id.as_str(), "its own"), ("another", "another package's")] {
            fake.set_left_running(Some(running));
            assert_eq!(w.handle(&remove, "/s").again, Some(LEFT_RUNNING_RETRY), "{why}");
            assert_eq!(w.reporter.queued().last().unwrap().state, "waiting", "{why}");
            assert!(fake.is_installed(&remove.detection, None).unwrap(), "{why}: nothing was started");
        }
        w.boot = Some(1_000_000);
        w.local.owe_restart("Driver".into(), w.boot);
        let config = SoftwareConfig::from_section(Some(&section(vec![]))).unwrap();
        w.restart_if_needed(&config, &["Driver".into()]);
        assert_eq!(w.local.restart_requested_boot, None, "no restart in the middle of it");
        assert_eq!(w.local.restart_owed(w.boot), ["Driver"], "but later");
        fake.set_left_running(None);
        w.handle(&remove, "/s");
        assert_eq!(w.reporter.queued().last().unwrap().state, "removed");
    }

    #[test]
    fn a_restart_a_package_needs_is_asked_for_by_a_later_round_of_the_same_boot() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = worker(dir.path());
        let Some(boot) = w.installer.boot_time() else { return }; // no /proc/stat: nothing to tell boots apart by
        w.boot = Some(boot);
        let mut driver = registry_package("install");
        driver.reboot = config::Reboot::Always;
        // its installer is here already (no download)
        std::fs::create_dir_all(dir.path().join("software")).unwrap();
        std::fs::write(dir.path().join("software").join(format!("{}.exe", driver.sha256)), vec![0u8; driver.size as usize]).unwrap();
        assert!(w.handle(&driver, "/s").restart);
        assert_eq!(w.reporter.queued().last().unwrap().state, "reboot_pending");
        // the round ends early (a new list arrives, or the agent stops) and the agent starts again
        w.save();
        let mut w = worker(dir.path());
        assert_eq!(w.local.restart_requested_boot, None);
        // the next round has another list: the driver is not on it, its restart is still owed
        let mut other = package("Other", "install", "exe");
        other["id"] = "11111111-2222-3333-4444-555555555555".into();
        other["detection"] = serde_json::json!({"type": "registry", "key": "HKLM\\SOFTWARE\\Other"});
        let config = SoftwareConfig::from_section(Some(&section(vec![other]))).unwrap();
        FakeInstaller::new(dir.path().join("fake.json")).mark_installed(&config.packages[0].detection);
        let (_tx, rx) = mpsc::channel();
        assert!(matches!(w.round(&config, &rx), RoundEnd::Again(_)));
        assert_eq!(w.local.restart_requested_boot, Some(boot), "Windows was asked to restart");
        assert_eq!(w.local.restart_owed, None);
        assert_eq!(Local::load(&local::path_in(dir.path())).restart_owed, None);
    }

    /// An .msi package (product code read from the file), its installer already downloaded.
    fn msi_package(dir: &Path, action: &str, sha_byte: &str, content: u8) -> Package {
        let mut v = package("7-Zip", action, "msi");
        v["sha256"] = sha_byte.repeat(32).into();
        let p: Package = serde_json::from_value(v).unwrap();
        std::fs::create_dir_all(dir.join("software")).unwrap();
        std::fs::write(dir.join("software").join(format!("{}.msi", p.sha256)), vec![content; p.size as usize]).unwrap();
        p
    }

    fn code_of(dir: &Path, p: &Package) -> String {
        FakeInstaller::new(dir.join("fake.json")).msi_product_code(&dir.join("software").join(format!("{}.msi", p.sha256))).unwrap()
    }

    #[test]
    fn an_msi_upgrade_that_changes_the_product_code_is_installed_and_then_removed() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = worker(dir.path());
        let fake = FakeInstaller::new(dir.path().join("fake.json"));
        fake.set_major_upgrade(true); // the new version removes the old one, as most vendors' .msi do
        let v1 = msi_package(dir.path(), "install", "ab", 1);
        let old = code_of(dir.path(), &v1);
        w.handle(&v1, "/s");
        assert_eq!(w.reporter.queued().last().unwrap().state, "installed");
        assert_eq!(w.local.installed[&v1.id].product_code.as_deref(), Some(old.as_str()));

        let v2 = msi_package(dir.path(), "install", "cd", 2); // the admin uploads a new version
        let new = code_of(dir.path(), &v2);
        w.handle(&v2, "/s");
        assert_eq!(w.reporter.queued().last().unwrap().state, "installed", "not failed");
        assert!(!w.local.failures.contains_key(&v2.id));
        assert_eq!(w.local.installed[&v2.id].sha256, v2.sha256);
        assert_eq!(w.local.installed[&v2.id].product_code.as_deref(), Some(new.as_str()), "the new version's code");
        assert!(!fake.is_installed(&v2.detection, Some(&old)).unwrap() && fake.is_installed(&v2.detection, Some(&new)).unwrap());

        let mut remove = v2.clone();
        remove.action = Action::Remove;
        w.handle(&remove, "/s");
        assert_eq!(w.reporter.queued().last().unwrap().state, "removed");
        assert!(!fake.is_installed(&v2.detection, Some(&new)).unwrap(), "really gone");
    }

    #[test]
    fn removing_finds_the_program_under_the_new_files_code_and_an_older_ones() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = worker(dir.path());
        let fake = FakeInstaller::new(dir.path().join("fake.json"));
        let v1 = msi_package(dir.path(), "install", "ab", 1);
        let old = code_of(dir.path(), &v1);
        w.handle(&v1, "/s");
        // The newer version got installed without our record following (an older agent did
        // that after an upgrade): the record still says v1 and its code.
        let v2 = msi_package(dir.path(), "remove", "cd", 2);
        let new = code_of(dir.path(), &v2);
        fake.upgrade_msi_to(&new);
        w.handle(&v2, "/s");
        assert_eq!(w.reporter.queued().last().unwrap().state, "removed");
        assert!(!fake.is_installed(&v2.detection, Some(&new)).unwrap(), "the version that is there was removed");
        assert!(!fake.is_installed(&v2.detection, Some(&old)).unwrap());

        // and the other way round: the record's older version is what's installed
        let mut w = worker(dir.path());
        let v1 = msi_package(dir.path(), "install", "ab", 1);
        w.handle(&v1, "/s");
        assert!(fake.is_installed(&v1.detection, Some(&old)).unwrap());
        let v2 = msi_package(dir.path(), "remove", "cd", 2);
        w.handle(&v2, "/s");
        assert_eq!(w.reporter.queued().last().unwrap().state, "removed");
        assert!(!fake.is_installed(&v1.detection, Some(&old)).unwrap(), "removed, not only reported so");
    }

    #[test]
    fn removing_with_the_code_smp_read_needs_no_download_and_still_finds_an_older_version() {
        // The server can't be reached here: anything that needs the installer would wait for it.
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeInstaller::new(dir.path().join("fake.json"));
        let removal = |w: &mut Worker, upgraded: bool| {
            let v1 = msi_package(dir.path(), "install", "ab", 1);
            let old = code_of(dir.path(), &v1);
            w.handle(&v1, "/s");
            assert!(fake.is_installed(&v1.detection, Some(&old)).unwrap());
            // a newer file, whose code SMP sent: its installer isn't on this computer
            let mut v2 = msi_package(dir.path(), "remove", "cd", 2);
            let new = code_of(dir.path(), &v2);
            std::fs::remove_file(dir.path().join("software").join(format!("{}.msi", v2.sha256))).unwrap();
            v2.file_product_code = Some(new.clone());
            if upgraded {
                fake.upgrade_msi_to(&new); // the newer version got there without our record following
            }
            w.handle(&v2, "/s");
            assert_eq!(w.reporter.queued().last().unwrap().state, "removed");
            assert!(!fake.is_installed(&v2.detection, Some(&new)).unwrap(), "the newer version is gone");
            assert!(!fake.is_installed(&v2.detection, Some(&old)).unwrap(), "the older version is gone too");
            // and again, with nothing there: removed, no download either
            w.handle(&v2, "/s");
            assert_eq!(w.reporter.queued().last().unwrap().state, "removed");
            assert!(!dir.path().join("software").join(format!("{}.part", v2.sha256)).exists());
        };
        removal(&mut worker(dir.path()), true);
        removal(&mut worker(dir.path()), false);
    }

    #[test]
    fn after_installing_the_code_windows_installer_reads_from_the_file_counts() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = worker(dir.path());
        let mut p = msi_package(dir.path(), "install", "ab", 1);
        let own = code_of(dir.path(), &p);
        p.file_product_code = Some("{00000000-0000-0000-0000-000000000000}".into()); // as if misread
        w.handle(&p, "/s");
        assert_eq!(w.reporter.queued().last().unwrap().state, "installed");
        assert_eq!(w.local.installed[&p.id].product_code.as_deref(), Some(own.as_str()));
        assert_eq!(w.local.known_product_code(&p.id, &p.sha256).as_deref(), Some(own.as_str()));
    }

    #[test]
    fn an_installer_asking_for_a_restart_is_not_run_again_and_fails_if_the_rule_never_finds_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = worker(dir.path());
        let Some(boot) = w.installer.boot_time() else { return };
        w.boot = Some(boot);
        let fake = FakeInstaller::new(dir.path().join("fake.json"));
        let tool = registry_package("install"); // reboot: if_required; the rule never matches here
        let installer = dir.path().join("software").join(format!("{}.exe", tool.sha256));
        std::fs::create_dir_all(dir.path().join("software")).unwrap();
        let put_installer = || std::fs::write(&installer, vec![0u8; tool.size as usize]).unwrap();
        put_installer();
        fake.set_exit_code(3010);
        assert!(w.handle(&tool, "/s").restart);
        assert_eq!(w.reporter.queued().last().unwrap().state, "reboot_pending");

        // half an hour later, same boot: waits for the restart, doesn't run the installer again
        fake.set_exit_code(1603); // (it would fail if it ran)
        let handled = w.handle(&tool, "/s");
        assert!(!handled.restart);
        assert_eq!(w.reporter.queued().last().unwrap().state, "reboot_pending");

        // after the restart the rule still finds nothing: a failure with its pause
        w.boot = Some(boot + 10_000);
        let handled = w.handle(&tool, "/s");
        let report = w.reporter.queued().last().unwrap().clone();
        assert_eq!(report.state, "failed");
        assert!(report.message.contains("after the restart"), "{}", report.message);
        assert_eq!(handled.again, Some(Duration::from_secs(3600)));
        assert!(!handled.restart);

        // the pause is over: one more try, and the pause after it is longer
        w.local.failures.get_mut(&tool.id).unwrap().retry_at = 0;
        fake.set_exit_code(3010);
        put_installer();
        assert!(w.handle(&tool, "/s").restart);
        assert_eq!(w.local.failures[&tool.id].attempts, 1, "not forgotten while unconfirmed");
        w.boot = Some(boot + 20_000);
        assert_eq!(w.handle(&tool, "/s").again, Some(Duration::from_secs(2 * 3600)));
        assert_eq!(w.local.failures[&tool.id].attempts, 2);

        // a program the rule finds after the restart is installed, and later misses reinstall it
        w.local.failures.get_mut(&tool.id).unwrap().retry_at = 0;
        put_installer();
        w.handle(&tool, "/s");
        fake.mark_installed(&tool.detection);
        w.boot = Some(boot + 30_000);
        w.handle(&tool, "/s");
        assert_eq!(w.reporter.queued().last().unwrap().state, "installed");
        assert!(!w.local.failures.contains_key(&tool.id));
        assert!(!w.local.installed[&tool.id].unconfirmed);
    }

    /// A worker whose server answers every request with `body` (the download included).
    fn worker_with_server(dir: &Path, body: &'static str) -> (Worker, crate::core::tls::testpki::TestServer) {
        use crate::core::tls::testpki;
        let server = testpki::serve(testpki::GOOD_CERT, testpki::GOOD_KEY, body);
        let pin = hex(&Sha256::digest(testpki::der(testpki::GOOD_CERT)));
        let url = format!("https://localhost:{}", server.addr.port());
        let client = Arc::new(Client::new(&url, Identity::generate(), Some(pin)));
        (Worker::new(client, dir, Box::new(FakeInstaller::new(dir.join("fake.json")))), server)
    }

    #[test]
    fn a_download_that_doesnt_match_is_a_failure_with_its_pause() {
        let dir = tempfile::tempdir().unwrap();
        let (mut w, server) = worker_with_server(dir.path(), "not the installer");
        std::fs::create_dir_all(dir.path().join("software")).unwrap();
        let tool = registry_package("install");
        let handled = w.handle(&tool, "/s");
        assert_eq!(handled.again, Some(Duration::from_secs(3600)), "not every 2 minutes");
        let report = w.reporter.queued().last().unwrap().clone();
        assert_eq!(report.state, "failed");
        assert!(report.message.contains("doesn't match"), "{}", report.message);
        assert!(!dir.path().join("software").join(format!("{}.part", tool.sha256)).exists());
        // while it waits, nothing is downloaded again
        let downloads = |server: &crate::core::tls::testpki::TestServer| server.paths.lock().unwrap().iter().filter(|p| **p == tool.url).count();
        assert_eq!(downloads(&server), 1);
        w.handle(&tool, "/s");
        assert_eq!(downloads(&server), 1);
        assert_eq!(w.local.failures[&tool.id].attempts, 1);
    }

    #[test]
    fn a_download_needs_room_on_the_disk() {
        let dir = tempfile::tempdir().unwrap();
        let (mut w, server) = worker_with_server(dir.path(), "x");
        std::fs::create_dir_all(dir.path().join("software")).unwrap();
        let tool = registry_package("install");
        let part = dir.path().join("software").join(format!("{}.part", tool.sha256));
        std::fs::write(&part, b"partial").unwrap();
        let fake = FakeInstaller::new(dir.path().join("fake.json"));
        fake.set_free_space(Some(KEEP_FREE + tool.size / 2));
        let handled = w.handle(&tool, "/s");
        assert_eq!(handled.again, Some(Duration::from_secs(3600)));
        let report = w.reporter.queued().last().unwrap().clone();
        assert_eq!(report.state, "failed");
        assert!(report.message.contains("not enough disk space"), "{}", report.message);
        assert_eq!(server.answered(), 0, "not even started (nor reported as downloading)");
        assert!(!part.exists(), "the partial file doesn't keep the disk full");

        // with room: it is downloaded (and here doesn't match: the test server's answer)
        w.local.failures.clear();
        fake.set_free_space(Some(KEEP_FREE + tool.size));
        w.handle(&tool, "/s");
        assert!(server.paths.lock().unwrap().contains(&tool.url));
    }

    #[test]
    fn packages_this_agent_refuses_are_reported_as_failed() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = worker(dir.path());
        let mut bad = package("Tool", "install", "msi");
        bad["install_args"] = "/S\u{85}/D".into();
        let mut remove = package("Old", "remove", "exe");
        remove["id"] = "11111111-2222-3333-4444-555555555555".into();
        remove["detection"] = serde_json::json!({"type": "file", "path": "C:\\x.exe"});
        let config = SoftwareConfig::from_section(Some(&section(vec![bad, remove]))).unwrap();
        assert!(config.packages.is_empty());
        let (_tx, rx) = mpsc::channel();
        w.round(&config, &rx);
        let reports = w.reporter.queued();
        assert_eq!(reports.len(), 2);
        assert_eq!((reports[0].state, reports[0].sha256.as_deref()), ("failed", Some("ab".repeat(32).as_str())));
        assert!(reports[0].message.contains("control characters"), "{}", reports[0].message);
        assert_eq!(reports[1].state, "remove_failed");
        assert!(reports[1].message.contains("without an uninstall command"), "{}", reports[1].message);
    }

    #[test]
    fn a_new_list_is_noticed_and_only_real_changes_count() {
        let a = SoftwareConfig::from_section(Some(&section(vec![package("A", "install", "msi")])));
        let b = SoftwareConfig::from_section(Some(&section(vec![package("B", "install", "msi")])));
        let (tx, rx) = mpsc::channel();
        tx.send(a.clone()).unwrap();
        tx.send(b.clone()).unwrap();
        assert_eq!(newest(None, &rx), b);
        assert_ne!(a, b);
        assert_eq!(a, SoftwareConfig::from_section(Some(&section(vec![package("A", "install", "msi")]))));
    }

    #[test]
    fn an_older_copy_put_there_by_hand_is_not_taken_over_by_a_rule_with_a_minimum_version() {
        let path = "C:\\Tool\\tool.exe";
        // What happens to a package whose program someone already put there by hand, at `found`.
        let outcome = |min_version: Option<&str>, found: &str| {
            let dir = tempfile::tempdir().unwrap();
            let mut w = worker(dir.path());
            let mut v = package("Tool", "install", "exe");
            v["detection"] = serde_json::json!({"type": "file", "path": path, "min_version": min_version});
            let p: Package = serde_json::from_value(v).unwrap();
            std::fs::create_dir_all(dir.path().join("software")).unwrap(); // its installer is here (no download)
            std::fs::write(dir.path().join("software").join(format!("{}.exe", p.sha256)), vec![0u8; p.size as usize]).unwrap();
            let fake = FakeInstaller::new(dir.path().join("fake.json"));
            fake.set_file_version(path, found);
            fake.set_exit_code(1603); // so a run shows in the report
            w.handle(&p, "/s");
            let report = w.reporter.queued().last().unwrap().clone();
            (report.state, report.exit_code)
        };
        // an older copy: the package's installer runs
        assert_eq!(outcome(Some("2.0"), "1.5.0.0"), ("failed", Some(1603)));
        // the same version or a newer one (it updated itself): adopted, nothing runs
        assert_eq!(outcome(Some("2.0"), "2.0.0.0"), ("installed", None));
        assert_eq!(outcome(Some("2.0"), "2.1.3.0"), ("installed", None));
        // without a minimum version any copy is taken, as before
        assert_eq!(outcome(None, "1.5.0.0"), ("installed", None));
    }

    #[test]
    fn a_file_rule_without_a_minimum_version_keeps_its_fingerprint() {
        // The recipe of a file-rule package as agents wrote it before `min_version` existed:
        // a changed recipe would retry (and maybe re-run) every installed package after an update.
        let file_package = |detection: Value| {
            let mut v = package("Tool", "install", "exe");
            v["detection"] = detection;
            serde_json::from_value::<Package>(v).unwrap()
        };
        let before = "711d2b1fbd7c3d5c23fe3faf070210cfc573d83df80cf483bf6d0c85c016af6f";
        let old = file_package(serde_json::json!({"type": "file", "path": "C:\\Tool\\tool.exe"}));
        assert_eq!(recipe(&old), before);
        // a newer server sends `min_version: null` for a rule without one: the same package
        let null = file_package(serde_json::json!({"type": "file", "path": "C:\\Tool\\tool.exe", "min_version": null}));
        assert_eq!(recipe(&null), before);
        // with a minimum version it is another recipe (a changed rule is a new try)
        let min = file_package(serde_json::json!({"type": "file", "path": "C:\\Tool\\tool.exe", "min_version": "2.1"}));
        assert_ne!(recipe(&min), before);
    }
}
