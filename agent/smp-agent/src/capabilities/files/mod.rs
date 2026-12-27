// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! My files: the logged-on user's cloud folder (the server's "files" module) kept in step with
//! Documents\SMP on this PC, both ways.
//!
//! The server sends the "files" section only while somebody who may use it is logged on here:
//! `{"user_sid", "revision", "max_file_bytes", "folder"}`. Its `revision` changes with every change in the
//! portal, so a change there wakes the PC at once (the config long poll); changes here are found by a
//! scan every 30 s. No section: nothing is synced (nobody, a guest, the module off).
//!
//! Every server call names the user (`sid`), and the server refuses it unless that is who it last heard
//! is logged on here: a PC only ever reaches the folder of the user at it. Local files are read and
//! written as that user (platform: impersonation), so Windows checks their rights, never the service's.
//! What was synced last (the base of the three-way plan, plan.rs) is kept per user in
//! files-<sid>.json next to agent.json.
//!
//! The user hears of what needs them (a conflict copy, a file too large, a full folder) in one tray
//! balloon, each thing once while the agent runs.

pub mod local;
pub mod plan;
pub mod sync;

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::core::api::{ApiError, Client};
use crate::core::capability::Capability;
use plan::State;
use sync::{Changes, Config, Notice, Outcome, Remote, UserSide, WireEntry};

/// The most a file may be here whatever the server says: agent uploads are signed, so held in memory.
pub const MAX_FILE_BYTES: u64 = 25 * 1024 * 1024;
/// How often Documents\SMP is looked at.
const SCAN_EVERY: Duration = Duration::from_secs(30);
/// Passes in a row that the server's changes may restart (a 409) before waiting for the next scan.
const ATTEMPTS: usize = 3;
const TIMEOUT: Duration = Duration::from_secs(60);

pub struct Files {
    to_worker: Sender<Option<Config>>,
    worker: Option<JoinHandle<()>>,
}

impl Files {
    pub fn new(client: Arc<Client>, state_dir: PathBuf, user: Box<dyn UserSide>) -> Self {
        let (to_worker, inbox) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("files".into())
            .spawn(move || run(&ClientRemote(client), user, &state_dir, &inbox))
            .expect("starting the files thread");
        Self { to_worker, worker: Some(worker) }
    }
}

impl Capability for Files {
    fn name(&self) -> &'static str {
        "files"
    }

    fn apply_config(&mut self, section: Option<&Value>) {
        let cfg = section.and_then(|v| match serde_json::from_value::<Config>(v.clone()) {
            Ok(cfg) => Some(cfg),
            Err(e) => {
                log::warn!("files: bad section from the server: {e}");
                None
            }
        });
        let _ = self.to_worker.send(cfg);
    }

    fn stop(&mut self) {
        let (closed, _) = mpsc::channel();
        self.to_worker = closed;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn run(remote: &dyn Remote, mut user: Box<dyn UserSide>, state_dir: &Path, inbox: &mpsc::Receiver<Option<Config>>) {
    let mut cfg: Option<Config> = None;
    let mut state: Option<(String, State)> = None; // whose
    let mut shown: HashSet<String> = HashSet::new();
    let mut last_error = String::new();
    let mut next = Instant::now() + SCAN_EVERY;
    loop {
        let wait = next.saturating_duration_since(Instant::now());
        match inbox.recv_timeout(wait) {
            Ok(new) => {
                let changed = new != cfg;
                cfg = new;
                // A config message without a change (another module's change) waits for the scan.
                if !changed {
                    continue;
                }
                while let Ok(newer) = inbox.try_recv() {
                    cfg = newer;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        next = Instant::now() + SCAN_EVERY;
        let Some(cfg) = cfg.as_ref() else {
            state = None;
            continue;
        };
        let sid = cfg.user_sid.to_uppercase();
        if state.as_ref().is_none_or(|(s, _)| *s != sid) {
            state = Some((sid.clone(), load(&state_path(state_dir, &sid))));
        }
        let (_, st) = state.as_mut().expect("loaded above");
        let mut notices = vec![];
        let stamp = stamp();
        let result = (|| -> Result<()> {
            for _ in 0..ATTEMPTS {
                let path = state_path(state_dir, &sid);
                let outcome = sync::pass(remote, user.as_mut(), cfg, st, &stamp, &mut notices, &|st| save(&path, st));
                if let Err(e) = save(&path, st) {
                    log::warn!("files: {e:#}");
                }
                if outcome? == Outcome::Done {
                    return Ok(());
                }
            }
            log::info!("files: the server kept changing during the sync; next scan");
            Ok(())
        })();
        match result {
            Ok(()) => last_error.clear(),
            Err(e) => {
                let text = format!("{e:#}");
                if text != last_error {
                    log::info!("files: sync for {sid} not done: {text}");
                    last_error = text;
                }
            }
        }
        tell(user.as_mut(), &mut shown, notices);
    }
}

/// One balloon for what's new among `notices`.
fn tell(user: &mut dyn UserSide, shown: &mut HashSet<String>, notices: Vec<Notice>) {
    let hungarian = user.hungarian();
    let lines: Vec<String> = notices.into_iter().filter(|n| shown.insert(n.key())).map(|n| n.text(hungarian)).collect();
    if lines.is_empty() {
        return;
    }
    let title = if hungarian { "SMP – Saját fájlok" } else { "SMP – My files" };
    let mut text = lines.iter().take(3).cloned().collect::<Vec<_>>().join("\n");
    if lines.len() > 3 {
        text.push_str(&if hungarian { format!("\n…és még {}", lines.len() - 3) } else { format!("\n…and {} more", lines.len() - 3) });
    }
    user.notify(title, &text);
}

/// What conflict copies are named with: this PC and today ("PC-12 2026-12-14").
fn stamp() -> String {
    let name = gethostname::gethostname().to_string_lossy().into_owned();
    let days = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() / 86_400);
    let (y, m, d) = civil_from_days(days as i64);
    format!("{name} {y:04}-{m:02}-{d:02}")
}

/// Days since 1970-01-01 -> (year, month, day) (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn state_path(state_dir: &Path, sid: &str) -> PathBuf {
    let safe: String = sid.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    state_dir.join(format!("files-{safe}.json"))
}

/// The saved state (a missing or unreadable file: start over, as on a new PC; nothing is lost, it's
/// all compared again).
fn load(path: &Path) -> State {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            log::warn!("files: {} unreadable ({e}); comparing everything again", path.display());
            State::default()
        }),
        Err(_) => State::default(),
    }
}

fn save(path: &Path, state: &State) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec(state)?;
    std::fs::File::create(&tmp)
        .and_then(|mut f| f.write_all(&bytes).and_then(|()| f.sync_all())) // on the disk before it replaces the old one
        .with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
}

/// The server's PC endpoints (smp/modules/files/api.py).
struct ClientRemote(Arc<Client>);

/// A query value, every byte but the unreserved ones as %XX: the server checks the signature over the
/// query exactly as sent, so nothing on the way may encode it differently.
fn enc(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn url(endpoint: &str, sid: &str, path: Option<&str>, base: Option<&str>) -> String {
    let mut out = format!("/api/v1/files/agent/{endpoint}?sid={}", enc(sid));
    if let Some(path) = path {
        out += &format!("&path={}", enc(path));
    }
    if let Some(base) = base {
        out += &format!("&base={}", enc(base));
    }
    out
}

fn changes_url(sid: &str, since: i64, epoch: &str) -> String {
    format!("{}&since={since}&epoch={}", url("changes", sid, None, None), enc(epoch))
}

impl Remote for ClientRemote {
    fn changes(&self, sid: &str, since: i64, epoch: &str) -> Result<Changes, ApiError> {
        self.0.get_json(&changes_url(sid, since, epoch), TIMEOUT)
    }

    fn download(&self, sid: &str, path: &str, max_bytes: u64) -> Result<Vec<u8>, ApiError> {
        self.0.get_bytes(&url("content", sid, Some(path), None), max_bytes)
    }

    fn upload(&self, sid: &str, path: &str, base: Option<&str>, body: &[u8]) -> Result<WireEntry, ApiError> {
        self.0.put_bytes_json(&url("content", sid, Some(path), Some(base.unwrap_or("new"))), body, TIMEOUT)
    }

    fn delete(&self, sid: &str, path: &str, base: &str) -> Result<(), ApiError> {
        self.0.delete(&url("content", sid, Some(path), Some(base)), TIMEOUT)
    }

    fn make_folder(&self, sid: &str, path: &str) -> Result<WireEntry, ApiError> {
        self.0.put_bytes_json(&url("folder", sid, Some(path), None), &[], TIMEOUT)
    }

    fn delete_folder(&self, sid: &str, path: &str) -> Result<(), ApiError> {
        self.0.delete(&url("folder", sid, Some(path), None), TIMEOUT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_are_encoded_the_same_way_always() {
        assert_eq!(enc("S-1-5-21-1"), "S-1-5-21-1");
        assert_eq!(enc("a b/ő&=?.txt"), "a%20b%2F%C5%91%26%3D%3F.txt");
        assert_eq!(url("content", "S-1", Some("d/x y"), Some("new")), "/api/v1/files/agent/content?sid=S-1&path=d%2Fx%20y&base=new");
        assert_eq!(changes_url("S-1", 7, ""), "/api/v1/files/agent/changes?sid=S-1&since=7&epoch=");
        assert_eq!(changes_url("S-1", 7, "r 2"), "/api/v1/files/agent/changes?sid=S-1&since=7&epoch=r%202");
    }

    #[test]
    fn dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_801), (2026, 12, 14));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn state_files_round_trip_per_user() {
        let dir = tempfile::tempdir().unwrap();
        let path = state_path(dir.path(), "S-1-5-21-9/../x");
        assert_eq!(path.file_name().unwrap(), "files-S-1-5-21-9x.json");
        let mut st = State { revision: 7, ..Default::default() };
        st.base.insert("a".into(), plan::BaseFile { path: "A".into(), sha256: "s".into(), size: 1, modified_ns: 2 });
        save(&path, &st).unwrap();
        assert_eq!(load(&path), st);
        std::fs::write(&path, b"{broken").unwrap();
        assert_eq!(load(&path), State::default());
    }

    struct Recorder(Vec<(String, String)>, bool);

    impl UserSide for Recorder {
        fn documents(&mut self, _: &str) -> Result<PathBuf> {
            anyhow::bail!("unused")
        }
        fn become_user(&mut self, _: &str) -> Result<sync::UserGuard> {
            Ok(sync::UserGuard::none())
        }
        fn notify(&mut self, title: &str, text: &str) {
            self.0.push((title.into(), text.into()));
        }
        fn hungarian(&self) -> bool {
            self.1
        }
    }

    #[test]
    fn each_notice_once_in_one_balloon() {
        let mut user = Recorder(vec![], false);
        let mut shown = HashSet::new();
        let big = |p: &str| Notice::TooLarge { path: p.into(), limit_bytes: 25 << 20 };
        tell(&mut user, &mut shown, vec![big("a"), Notice::Full, big("b"), big("c"), Notice::Full]);
        tell(&mut user, &mut shown, vec![big("a")]);
        assert_eq!(user.0.len(), 1);
        assert_eq!(user.0[0].0, "SMP – My files");
        assert!(user.0[0].1.ends_with("\n…and 1 more"), "{}", user.0[0].1);
    }
}
