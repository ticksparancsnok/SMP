// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Screen lock: a teacher locks a room's computers (or some of them) from the
//! Monitoring page. They then show a full-screen message with the school's logo, and
//! keyboard and mouse do nothing, until the teacher unlocks them.
//!
//! The server's "classroom" module sends it inside its config section, next to the
//! screen monitoring settings:
//!
//!   "classroom": {"active": false,
//!                 "lock": {"message": "Eyes to the front, please!", "language": "en",
//!                          "logo": {"sha256": "...", "size": 48213,
//!                                   "url": "/api/v1/classroom/agent/lock-logo"}}}
//!
//! No "lock" key: not locked. "logo": null: the school has no logo of its own, the
//! SMP logo built into the agent is shown. The server always fills in the message (the
//! teacher's, the school's suggestion, or a built-in sentence); should it ever be
//! empty, the agent shows its own sentence in `language`: the school's block page
//! language ("hu" | "en"), never the PC's Windows language, so one SMP setting decides
//! what every student reads.
//!
//! The logo is downloaded once (a signed request, like every other one) and kept in
//! memory by its SHA-256; the config carries only its fingerprint, since heartbeats
//! repeat the config every half minute.
//!
//! Fail-open, on purpose: the lock is a classroom tool, not a security boundary.
//! Whenever the agent stops (service stopped, crashed, restarted by the watchdog after
//! 15 minutes without the server, uninstalled), the lock goes with it; a school's PCs
//! can never stay locked because SMP is away. See platform/win/lock_window.rs for what
//! the lock does and doesn't stop on Windows, and platform/win/cad_lock.rs for what it does about
//! Ctrl+Alt+Del (blocked by the Keyboard Filter where Windows has it; its screen is trimmed everywhere).
//!
//! The session guard (core/session_guard.rs): the config may also say which user it was
//! decided for, `"session_user": "anna"`. The lock is applied only while nobody else is
//! logged in, so a teacher logging on to a locked PC isn't locked out in the second or
//! two before the server's new config arrives. It is checked here (every second while a
//! lock is wanted) and, on Windows, again by the service when it starts a new helper
//! (platform/win/session.rs), which would otherwise replay the old user's lock to the
//! new user's session.
//!
//! The same goes for a config made for the login screen (no `session_user`) with a
//! `staff_group_sid`: once somebody logs on whose token holds that group, the lock is held
//! off too (the offline staff check, core/session_guard.rs).
//!
//! What the screen really shows is reported back (POST /api/v1/classroom/agent/screen-state,
//! `ScreenReport`), so the teacher sees a PC the lock didn't reach instead of a padlock that
//! isn't there: while a lock is wanted or the room is watched (`"active": true`), the worker
//! asks the platform every 2 s (`LockTarget::status`) and sends the report when it changes,
//! and again every minute while it says something (the server keeps it in memory only, for a
//! few minutes). `lock`: null (no lock wanted), "applied", "not_applied" (wanted, but the lock
//! screen or the keyboard and mouse block isn't up), "held" (the session guard holds it off),
//! "unknown" (nobody to ask yet, e.g. the login screen). `foreign_desktop`: the screen is on
//! a desktop of a program's own, which the lock, the input block and the pictures don't
//! reach (platform/win/input_block.rs switches back from it while input is blocked). A server
//! without the endpoint answers 404: nothing else happens.
//!
//! Threads: like the screen capability, `apply_config` only hands the config to a
//! worker thread, which downloads the logo and talks to the platform; the reports go out
//! from a thread of their own, so a slow server never delays a lock or an unlock.

#[cfg(any(windows, test))]
#[cfg_attr(not(windows), allow(dead_code))] // only Windows uses it outside the tests
pub mod ctrl_alt_del;
pub mod picture;

use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::core::api::Client;
use crate::core::capability::Capability;
use crate::core::identity::hex;
use crate::core::session_guard::{self, SessionGuard};

/// The longest message shown (characters); the server allows less.
const MAX_MESSAGE_CHARS: usize = 1000;
/// The largest logo file accepted (SMP accepts at most 1 MB).
const MAX_LOGO_BYTES: u64 = 2 * 1024 * 1024;
/// A lock without a text of its own shows this, in the school's language (the server
/// has the same sentences: LOCK_DEFAULT_TEXT in server/smp/modules/classroom/__init__.py).
fn default_text(language: &str) -> &'static str {
    match language {
        "en" => "This computer was locked by the teacher.",
        _ => "A számítógépet a tanár zárolta.", // "hu", and SMP's default language
    }
}

/// While a lock is wanted and the config names a `session_user`, who is logged in is
/// checked this often (so a new user is noticed without waiting for a new config).
const GUARD_EVERY: Duration = Duration::from_secs(1);

/// While a lock is wanted or the room is watched, what the screen shows is looked at this often.
const STATUS_EVERY: Duration = Duration::from_secs(2);
/// A report that says something (a lock, another desktop) is sent again after this: the
/// server forgets reports that aren't renewed.
const REPORT_AGAIN: Duration = Duration::from_secs(60);
/// Where the reports go (the server's classroom module).
const REPORT_PATH: &str = "/api/v1/classroom/agent/screen-state";

/// A logo that couldn't be downloaded is tried again after this (the built-in one is
/// shown meanwhile: the lock itself never waits for the logo).
const LOGO_RETRY: Duration = Duration::from_secs(60);

/// What a locked screen shows.
#[derive(Debug, Clone, PartialEq)]
pub struct LockScreen {
    /// The text to show (never empty: see LockConfig::from_section).
    pub message: String,
    /// The school's logo (PNG); None: the SMP logo built into the agent.
    pub logo: Option<Arc<Vec<u8>>>,
}

impl LockScreen {
    /// The PNG to show: the school's logo, or SMP's. (Windows sends SMP's as "none"
    /// and the helper fills it in, so only the other platforms ask here.)
    #[cfg_attr(windows, allow(dead_code))]
    pub fn logo_png(&self) -> &[u8] {
        self.logo.as_deref().map(Vec::as_slice).unwrap_or(picture::SMP_LOGO)
    }
}

/// What the screen really shows, as far as the platform can tell.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScreenStatus {
    /// The lock screen is up and keyboard and mouse are blocked.
    pub locked: bool,
    /// The screen is on a desktop of a program's own (not one of Windows' own): the lock,
    /// the input block and the pictures only reach the user's usual desktop.
    pub foreign_desktop: bool,
}

/// What the agent tells the server about the lock and the screen (see the top of this file).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ScreenReport {
    pub lock: Option<&'static str>,
    pub foreign_desktop: bool,
}

/// Where locking happens. The capability decides *what* to show; the platform how:
///
///   Windows   the session helper (in the user's session) opens a full-screen window
///             on every monitor and blocks keyboard and mouse (platform/win/)
///   Linux     a log line, and the fake screen of test PCs shows the lock picture
pub trait LockTarget: Send {
    /// Lock with `lock` (called again when the message or the logo changes), or
    /// unlock (None).
    fn set_lock(&mut self, lock: Option<&LockScreen>);

    /// The config's `session_user` and `staff_group_sid` (the session guard), called before
    /// `set_lock` with every config. Only the Windows service needs them: it checks the guard
    /// itself when it replays the lock to a new session helper.
    fn set_session_user(&mut self, _user: Option<&str>, _staff_group_sid: Option<&str>) {}

    /// What the screen shows now. None: the platform can't tell (no user session to ask).
    fn status(&mut self) -> Option<ScreenStatus> {
        None
    }
}

/// The school's logo as the config describes it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct LogoRef {
    pub sha256: String,
    pub size: u64,
    pub url: String,
}

/// The "lock" entry of the classroom section.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct LockConfig {
    #[serde(default)]
    pub message: String,
    /// The school's language for locked screens ("hu" | "en"; SMP's block page language).
    #[serde(default)]
    pub language: String,
    #[serde(default)]
    pub logo: Option<LogoRef>,
}

impl LockConfig {
    /// From the "classroom" section; None = not locked. Something unreadable also
    /// counts as "not locked" (fail-open, see the top of this file).
    pub fn from_section(section: Option<&Value>) -> Option<Self> {
        let lock = section?.get("lock")?;
        if lock.is_null() {
            return None;
        }
        let mut config: Self = match serde_json::from_value(lock.clone()) {
            Ok(c) => c,
            Err(e) => {
                log::warn!("ignoring a lock the agent can't read ({e}): {lock}");
                return None;
            }
        };
        config.message = clean_message(&config.message);
        if config.message.is_empty() {
            config.message = default_text(&config.language).to_string();
        }
        // Only from our own API, only a real SHA-256, only a sane size.
        let usable = |l: &LogoRef| {
            l.url.starts_with("/api/")
                && l.sha256.len() == 64
                && l.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                && (1..=MAX_LOGO_BYTES).contains(&l.size)
        };
        if config.logo.as_ref().is_some_and(|l| !usable(l)) {
            log::warn!("ignoring the lock screen logo the server described: {:?}", config.logo);
            config.logo = None;
        }
        Some(config)
    }
}

/// At most MAX_MESSAGE_CHARS, line breaks as "\n", no other control characters.
fn clean_message(text: &str) -> String {
    text.replace("\r\n", "\n")
        .chars()
        .filter(|&c| c == '\n' || !c.is_control())
        .take(MAX_MESSAGE_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

enum Message {
    Config { lock: Option<LockConfig>, session_user: Option<String>, staff_group_sid: Option<String>, monitoring: bool },
    Stop,
}

pub struct Lock {
    to_worker: Sender<Message>,
    worker: Option<JoinHandle<()>>,
}

impl Lock {
    pub fn new(client: Arc<Client>, target: Box<dyn LockTarget>) -> Self {
        let (to_worker, inbox) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("lock".into())
            .spawn(move || {
                let (reports, outbox) = mpsc::channel::<ScreenReport>();
                let reporter = client.clone();
                let sender = std::thread::Builder::new().name("lock-report".into()).spawn(move || send_reports(&reporter, &outbox));
                if let Err(e) = sender {
                    log::warn!("not reporting the lock's state: {e}");
                }
                let fetch = move |r: &LogoRef| download_logo(&client, r);
                let mut worker = Worker::new(target, fetch, SessionGuard::real(Duration::ZERO));
                worker.report = Box::new(move |report: &ScreenReport| {
                    let _ = reports.send(report.clone());
                });
                worker.run(inbox) // dropping the worker ends the report thread
            })
            .expect("starting the lock thread");
        Self { to_worker, worker: Some(worker) }
    }
}

impl Capability for Lock {
    fn name(&self) -> &'static str {
        "lock"
    }

    /// The server's classroom module sends the lock (see the top of this file).
    fn section(&self) -> &'static str {
        "classroom"
    }

    fn apply_config(&mut self, section: Option<&Value>) {
        let _ = self.to_worker.send(Message::Config {
            lock: LockConfig::from_section(section),
            session_user: session_guard::session_user_of(section),
            staff_group_sid: session_guard::staff_group_sid_of(section),
            monitoring: section.and_then(|s| s.get("active")).and_then(Value::as_bool) == Some(true),
        });
    }

    fn stop(&mut self) {
        let _ = self.to_worker.send(Message::Stop);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// The report thread: sends the latest report (older ones still waiting are skipped). A
/// failure is only logged: the worker sends again when something changes, or after a minute.
fn send_reports(client: &Client, reports: &Receiver<ScreenReport>) {
    while let Ok(mut report) = reports.recv() {
        while let Ok(newer) = reports.try_recv() {
            report = newer;
        }
        if let Err(e) = client.post_no_answer(REPORT_PATH, &report) {
            log::debug!("couldn't report the screen's state: {e}");
        }
    }
}

/// Fetch the logo and check it is the one the config describes.
fn download_logo(client: &Client, logo: &LogoRef) -> Result<Vec<u8>, String> {
    let bytes = client.get_bytes(&logo.url, logo.size.min(MAX_LOGO_BYTES)).map_err(|e| e.to_string())?;
    let sha256 = hex(&Sha256::digest(&bytes));
    if bytes.len() as u64 != logo.size || !sha256.eq_ignore_ascii_case(&logo.sha256) {
        return Err(format!("the logo doesn't match its description (size {}, SHA-256 {sha256})", bytes.len()));
    }
    Ok(bytes)
}

/// The worker's state. `fetch` is how a logo is downloaded: a closure, so the tests
/// can hand in a fake instead of a server.
struct Worker<F> {
    target: Box<dyn LockTarget>,
    fetch: F,
    /// What the server wants (None: unlocked).
    wanted: Option<LockConfig>,
    /// The user the server's decision was made for (the session guard), if it says.
    session_user: Option<String>,
    /// The config's `staff_group_sid` (the guard's offline staff check).
    staff_group_sid: Option<String>,
    guard: SessionGuard,
    /// `wanted` is held back because somebody else is logged in.
    held: bool,
    /// What the platform shows now.
    shown: Option<LockScreen>,
    /// The last logo downloaded: (SHA-256, PNG).
    logo: Option<(String, Arc<Vec<u8>>)>,
    /// The last logo download failed: try again later, not at every config.
    logo_error: Option<String>,
    /// The room is watched (the section's `active`): what the screen shows is reported too.
    monitoring: bool,
    /// Where reports go (see the top of this file); the last one sent, and when.
    report: Box<dyn FnMut(&ScreenReport) + Send>,
    sent: Option<(ScreenReport, Instant)>,
}

impl<F: FnMut(&LogoRef) -> Result<Vec<u8>, String>> Worker<F> {
    fn new(target: Box<dyn LockTarget>, fetch: F, guard: SessionGuard) -> Self {
        Self {
            target, fetch, wanted: None, session_user: None, staff_group_sid: None, guard, held: false, shown: None, logo: None, logo_error: None,
            monitoring: false, report: Box::new(|_: &ScreenReport| {}), sent: None,
        }
    }

    fn run(mut self, inbox: Receiver<Message>) {
        loop {
            // While a logo is missing, wake up now and then to try it again; while the
            // session guard applies, to see who is logged in.
            let guarded = self.wanted.is_some() && (self.session_user.is_some() || self.staff_group_sid.is_some());
            let wait = match (self.logo_missing(), guarded) {
                (true, true) => Some(LOGO_RETRY.min(GUARD_EVERY)),
                (true, false) => Some(LOGO_RETRY),
                (false, true) => Some(GUARD_EVERY),
                (false, false) => None,
            };
            // and while there is something to report on, to look at the screen
            let looking = self.wanted.is_some() || self.monitoring || self.sent.as_ref().is_some_and(|(r, _)| *r != ScreenReport::default());
            let wait = if looking { Some(wait.map_or(STATUS_EVERY, |w| w.min(STATUS_EVERY))) } else { wait };
            let message = match wait {
                Some(wait) => inbox.recv_timeout(wait),
                None => inbox.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match message {
                Ok(Message::Config { lock, session_user, staff_group_sid, monitoring }) => {
                    self.target.set_session_user(session_user.as_deref(), staff_group_sid.as_deref()); // before any set_lock
                    self.wanted = lock;
                    self.session_user = session_user;
                    self.staff_group_sid = staff_group_sid;
                    self.monitoring = monitoring;
                }
                Ok(Message::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {}
            }
            self.update();
            self.report_status();
        }
        if self.shown.is_some() {
            log::info!("the agent stops: unlocking the screen");
            self.target.set_lock(None); // never leave a computer locked behind us
        }
    }

    /// The lock to show now: what the server wants, unless the session guard holds it off.
    fn effective(&self) -> Option<&LockConfig> {
        if self.held { None } else { self.wanted.as_ref() }
    }

    fn logo_missing(&self) -> bool {
        let wanted = self.effective().and_then(|w| w.logo.as_ref());
        wanted.is_some_and(|w| self.logo.as_ref().is_none_or(|(sha, _)| !sha.eq_ignore_ascii_case(&w.sha256)))
    }

    /// Bring the platform in line with `wanted`.
    fn update(&mut self) {
        let held = self.wanted.is_some() && self.guard.holds_off_for(self.session_user.as_deref(), self.staff_group_sid.as_deref());
        if held != self.held {
            if held {
                log::info!("another user logged on than the lock was meant for ({:?}): holding the lock off", self.session_user);
            } else if self.wanted.is_some() {
                log::info!("the lock applies to the logged-in user again");
            }
            self.held = held;
        }
        if self.logo_missing() {
            let wanted = self.effective().and_then(|w| w.logo.clone()).expect("checked by logo_missing");
            match (self.fetch)(&wanted) {
                Ok(png) => {
                    log::info!("lock screen logo downloaded ({} bytes)", png.len());
                    self.logo = Some((wanted.sha256.clone(), Arc::new(png)));
                    self.logo_error = None;
                }
                Err(e) => {
                    if self.logo_error.as_ref() != Some(&e) {
                        log::warn!("couldn't get the lock screen logo: {e}; showing SMP's meanwhile");
                    }
                    self.logo_error = Some(e);
                }
            }
        }
        let have_logo = !self.logo_missing();
        let screen = self.effective().map(|w| LockScreen {
            message: w.message.clone(),
            // the school's logo once we have it; SMP's until then, and when it has none
            logo: match (&w.logo, &self.logo) {
                (Some(_), Some((_, png))) if have_logo => Some(png.clone()),
                _ => None,
            },
        });
        if screen != self.shown {
            match (&screen, &self.shown) {
                (Some(s), None) => log::info!("screen locked: {:?}", s.message),
                (Some(s), Some(_)) => log::info!("lock screen changed: {:?}", s.message),
                (None, _) => log::info!("screen unlocked"),
            }
            self.target.set_lock(screen.as_ref());
            self.shown = screen;
        }
    }
}

impl<F> Worker<F> {
    /// Tell the server what the screen really shows, when that changed (or again after
    /// REPORT_AGAIN while it says something). The platform is only asked while a lock is
    /// wanted or the room is watched.
    fn report_status(&mut self) {
        let status = if self.wanted.is_some() || self.monitoring { self.target.status() } else { None };
        let report = ScreenReport {
            lock: self.wanted.as_ref().map(|_| match status {
                _ if self.held => "held",
                None => "unknown",
                Some(s) if s.locked => "applied",
                Some(_) => "not_applied",
            }),
            foreign_desktop: status.is_some_and(|s| s.foreign_desktop),
        };
        let now = Instant::now();
        let due = match &self.sent {
            None => report != ScreenReport::default(), // nothing to say yet: nothing sent
            Some((last, at)) => *last != report || (report != ScreenReport::default() && now >= *at + REPORT_AGAIN),
        };
        if !due {
            return;
        }
        let before = self.sent.as_ref().map(|(r, _)| r.clone()).unwrap_or_default();
        if report.lock == Some("not_applied") && before.lock != report.lock {
            log::warn!("the screen should be locked, but the lock isn't up");
        }
        if report.foreign_desktop != before.foreign_desktop {
            if report.foreign_desktop {
                log::warn!("the screen is on another desktop than the user's own: the lock and the pictures don't reach it");
            } else {
                log::info!("the screen is back on the user's own desktop");
            }
        }
        (self.report)(&report);
        self.sent = Some((report, now));
    }
}

/// For platforms without a real lock: the log says what would happen, and test PCs'
/// fake screens (SMP_AGENT_FAKE_SCREEN) show the lock picture through `shared`.
#[cfg_attr(windows, allow(dead_code))]
pub struct LogLock {
    pub shared: Arc<std::sync::Mutex<Option<LockScreen>>>,
}

impl LockTarget for LogLock {
    fn set_lock(&mut self, lock: Option<&LockScreen>) {
        match lock {
            Some(l) => log::info!("LOCKED (no real lock on this platform): {:?}, logo {} bytes", l.message, l.logo_png().len()),
            None => log::info!("UNLOCKED"),
        }
        *self.shared.lock().unwrap() = lock.cloned();
    }

    fn status(&mut self) -> Option<ScreenStatus> {
        Some(ScreenStatus { locked: self.shared.lock().unwrap().is_some(), foreign_desktop: false })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    #[test]
    fn config_from_the_server() {
        assert_eq!(LockConfig::from_section(None), None);
        assert_eq!(LockConfig::from_section(Some(&json!({"active": false}))), None);
        assert_eq!(LockConfig::from_section(Some(&json!({"active": false, "lock": null}))), None);
        assert_eq!(LockConfig::from_section(Some(&json!({"lock": "garbage"}))), None, "unreadable = unlocked");

        let lock = LockConfig::from_section(Some(&json!({"lock": {"message": "  Figyelj!\r\nKöszi\u{7}  "}}))).unwrap();
        assert_eq!(lock.message, "Figyelj!\nKöszi");
        assert_eq!(lock.logo, None);

        // no text: the school's language decides the built-in one (not Windows')
        let text = |lock: serde_json::Value| LockConfig::from_section(Some(&json!({"lock": lock}))).unwrap().message;
        assert_eq!(text(json!({"message": "", "language": "en"})), "This computer was locked by the teacher.");
        assert_eq!(text(json!({"message": " ", "language": "hu"})), "A számítógépet a tanár zárolta.");
        assert_eq!(text(json!({})), "A számítógépet a tanár zárolta.", "SMP's default language");

        let logo = json!({"sha256": "ab".repeat(32), "size": 1000, "url": "/api/v1/classroom/agent/lock-logo"});
        let lock = LockConfig::from_section(Some(&json!({"lock": {"message": "", "logo": logo}}))).unwrap();
        assert_eq!(lock.logo.unwrap().size, 1000);

        for bad in [
            json!({"sha256": "ab".repeat(32), "size": 1000, "url": "https://elsewhere.example/logo.png"}),
            json!({"sha256": "short", "size": 1000, "url": "/api/x"}),
            json!({"sha256": "ab".repeat(32), "size": 999_999_999, "url": "/api/x"}),
        ] {
            let lock = LockConfig::from_section(Some(&json!({"lock": {"message": "x", "logo": bad}}))).unwrap();
            assert_eq!(lock.logo, None, "still locked, but with the built-in logo");
        }
        let long = "é".repeat(5000);
        assert_eq!(LockConfig::from_section(Some(&json!({"lock": {"message": long}}))).unwrap().message.chars().count(), 1000);
    }

    /// Records what the platform was asked to show.
    struct Recorder(Arc<Mutex<Vec<Option<LockScreen>>>>);
    impl LockTarget for Recorder {
        fn set_lock(&mut self, lock: Option<&LockScreen>) {
            self.0.lock().unwrap().push(lock.cloned());
        }
    }

    /// A guard for tests that don't use it: the config names no `session_user` anyway.
    fn no_guard() -> SessionGuard {
        SessionGuard::new(Box::new(|| None), Duration::ZERO)
    }

    fn lock_with_logo(sha: &str) -> Option<LockConfig> {
        Some(LockConfig {
            message: "Hi".into(),
            language: "en".into(),
            logo: Some(LogoRef { sha256: sha.into(), size: 3, url: "/api/logo".into() }),
        })
    }

    #[test]
    fn locks_at_once_and_adds_the_logo_when_it_arrives() {
        let shown = Arc::new(Mutex::new(vec![]));
        let fetches = Arc::new(Mutex::new(0)); // how often the logo was downloaded
        let server_up = Arc::new(Mutex::new(false));
        let fake_download = {
            let (fetches, server_up) = (fetches.clone(), server_up.clone());
            move |_: &LogoRef| {
                *fetches.lock().unwrap() += 1;
                if *server_up.lock().unwrap() { Ok(b"png".to_vec()) } else { Err("server busy".to_string()) }
            }
        };
        let mut w = Worker::new(Box::new(Recorder(shown.clone())), fake_download, no_guard());

        w.wanted = lock_with_logo("aa");
        w.update(); // the download fails: locked anyway, with SMP's logo
        assert_eq!(shown.lock().unwrap().last().unwrap().as_ref().unwrap().logo, None);
        assert!(w.logo_missing());

        *server_up.lock().unwrap() = true;
        w.update(); // the retry (LOGO_RETRY later in real life) works
        let last = shown.lock().unwrap().last().unwrap().clone().unwrap();
        assert_eq!(last.logo.as_deref().map(Vec::as_slice), Some(&b"png"[..]));

        w.update(); // nothing changed: not shown again, not downloaded again
        assert_eq!((shown.lock().unwrap().len(), *fetches.lock().unwrap()), (2, 2));

        w.wanted = lock_with_logo("bb"); // a new logo
        w.update();
        assert_eq!(*fetches.lock().unwrap(), 3);

        w.wanted = None;
        w.update();
        assert_eq!(shown.lock().unwrap().last().unwrap(), &None);
    }

    /// Records what the platform was told, in order: "user:anna", "lock:Hi", "unlock".
    #[derive(Clone, Default)]
    struct Calls(Arc<Mutex<Vec<String>>>);
    impl LockTarget for Calls {
        fn set_lock(&mut self, lock: Option<&LockScreen>) {
            let call = lock.map_or("unlock".to_string(), |l| format!("lock:{}", l.message));
            self.0.lock().unwrap().push(call);
        }
        fn set_session_user(&mut self, user: Option<&str>, _staff_group_sid: Option<&str>) {
            self.0.lock().unwrap().push(format!("user:{}", user.unwrap_or("-")));
        }
    }

    fn simple_lock() -> Option<LockConfig> {
        Some(LockConfig { message: "Hi".into(), language: "en".into(), logo: None })
    }

    /// A guard whose console user the test changes.
    fn guard_for(who: &Arc<Mutex<Option<String>>>) -> SessionGuard {
        let who = who.clone();
        SessionGuard::new(Box::new(move || who.lock().unwrap().clone()), Duration::ZERO)
    }

    fn logged_in(who: &Arc<Mutex<Option<String>>>, user: Option<&str>) {
        *who.lock().unwrap() = user.map(str::to_string);
    }

    #[test]
    fn another_users_lock_is_held_off_until_the_user_matches() {
        let calls = Calls::default();
        let console = Arc::new(Mutex::new(Some("bela".to_string())));
        let mut w = Worker::new(Box::new(calls.clone()), |_: &LogoRef| Err("unused".to_string()), guard_for(&console));

        // the server decided for anna, but bela is logged in (anna's lock, bela logs on)
        w.wanted = simple_lock();
        w.session_user = Some("anna".into());
        w.update();
        assert!(calls.0.lock().unwrap().is_empty(), "nothing is locked for bela: {:?}", calls.0.lock().unwrap());
        w.update();
        assert!(calls.0.lock().unwrap().is_empty());

        // no new config: the user changes back, the lock comes back by itself
        logged_in(&console, Some("ANNA"));
        w.update();
        assert_eq!(*calls.0.lock().unwrap(), ["lock:Hi"]);

        // and goes again when somebody else logs on, again without a new config
        logged_in(&console, Some("bela"));
        w.update();
        assert_eq!(*calls.0.lock().unwrap(), ["lock:Hi", "unlock"]);

        // the login screen: as before, the lock applies
        logged_in(&console, None);
        w.update();
        assert_eq!(calls.0.lock().unwrap().last().unwrap(), "lock:Hi");
    }

    #[test]
    fn without_a_session_user_nothing_changes() {
        let calls = Calls::default();
        let console = Arc::new(Mutex::new(Some("bela".to_string())));
        let mut w = Worker::new(Box::new(calls.clone()), |_: &LogoRef| Err("unused".to_string()), guard_for(&console));
        w.wanted = simple_lock(); // an older server: no session_user
        w.update();
        assert_eq!(*calls.0.lock().unwrap(), ["lock:Hi"]);
        logged_in(&console, Some("anna"));
        w.update();
        assert_eq!(*calls.0.lock().unwrap(), ["lock:Hi"]);
    }

    #[test]
    fn the_worker_notices_a_user_change_without_a_new_config() {
        let calls = Calls::default();
        let console = Arc::new(Mutex::new(Some("bela".to_string())));
        let w = Worker::new(Box::new(calls.clone()), |_: &LogoRef| Err("unused".to_string()), guard_for(&console));
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || w.run(rx));
        tx.send(Message::Config { lock: simple_lock(), session_user: Some("anna".into()), staff_group_sid: None, monitoring: false }).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(*calls.0.lock().unwrap(), ["user:anna"], "told the platform whom the lock is for, not locked");

        logged_in(&console, Some("anna")); // at most GUARD_EVERY later the worker sees it
        let started = std::time::Instant::now();
        while !calls.0.lock().unwrap().contains(&"lock:Hi".to_string()) {
            assert!(started.elapsed() < Duration::from_secs(5), "never locked: {:?}", calls.0.lock().unwrap());
            std::thread::sleep(Duration::from_millis(50));
        }
        tx.send(Message::Stop).unwrap();
        thread.join().unwrap();
        // the user is told before the lock, and stopping unlocks
        assert_eq!(*calls.0.lock().unwrap(), ["user:anna", "lock:Hi", "unlock"]);
    }

    /// A platform whose status the test sets.
    #[derive(Clone, Default)]
    struct Screen(Arc<Mutex<Option<ScreenStatus>>>);
    impl LockTarget for Screen {
        fn set_lock(&mut self, _: Option<&LockScreen>) {}
        fn status(&mut self) -> Option<ScreenStatus> {
            *self.0.lock().unwrap()
        }
    }

    #[test]
    fn what_the_screen_shows_is_reported_when_it_changes() {
        let screen = Screen::default();
        let reports = Arc::new(Mutex::new(Vec::<ScreenReport>::new()));
        let mut w = Worker::new(Box::new(screen.clone()), |_: &LogoRef| Err("unused".to_string()), no_guard());
        w.report = Box::new({
            let reports = reports.clone();
            move |r: &ScreenReport| reports.lock().unwrap().push(r.clone())
        });
        let sent = |n: usize| reports.lock().unwrap()[n].clone();
        let report = |lock: Option<&'static str>, foreign_desktop: bool| ScreenReport { lock, foreign_desktop };

        w.report_status();
        assert!(reports.lock().unwrap().is_empty(), "nothing to say: nothing sent");

        // a lock, and no user session to ask yet; then the helper says it is up
        w.wanted = simple_lock();
        w.report_status();
        *screen.0.lock().unwrap() = Some(ScreenStatus { locked: true, foreign_desktop: false });
        w.report_status();
        w.report_status(); // unchanged: not sent again (until REPORT_AGAIN)
        assert_eq!(reports.lock().unwrap().len(), 2);
        assert_eq!((sent(0), sent(1)), (report(Some("unknown"), false), report(Some("applied"), false)));

        // the lock screen couldn't start, and the screen went to a desktop of a program's own
        *screen.0.lock().unwrap() = Some(ScreenStatus { locked: false, foreign_desktop: true });
        w.report_status();
        assert_eq!(sent(2), report(Some("not_applied"), true));

        // unlocked, nobody watches: the platform isn't asked, and that is said once
        w.wanted = None;
        w.report_status();
        w.report_status();
        assert_eq!(reports.lock().unwrap().len(), 4);
        assert_eq!(sent(3), report(None, false));

        // watched without a lock: only the desktop
        w.monitoring = true;
        w.report_status();
        assert_eq!(sent(4), report(None, true));

        // said something a minute ago: said again (the server forgets old reports)
        w.sent.as_mut().unwrap().1 = Instant::now().checked_sub(REPORT_AGAIN).unwrap();
        w.report_status();
        assert_eq!(sent(5), report(None, true));
    }

    #[test]
    fn stopping_unlocks() {
        let shown = Arc::new(Mutex::new(vec![]));
        let (tx, rx) = mpsc::channel();
        let w = Worker::new(Box::new(Recorder(shown.clone())), |_: &LogoRef| Err("unused".to_string()), no_guard());
        let lock = Some(LockConfig { message: "x".into(), language: "hu".into(), logo: None });
        tx.send(Message::Config { lock, session_user: None, staff_group_sid: None, monitoring: false }).unwrap();
        tx.send(Message::Stop).unwrap();
        w.run(rx);
        let shown = shown.lock().unwrap();
        assert!(shown[0].is_some() && shown[1].is_none(), "{shown:?}");
    }
}
