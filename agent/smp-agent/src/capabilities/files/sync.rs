// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! One sync pass: learn the server's changes since the last pass, scan Documents\SMP, plan (plan.rs) and
//! carry the plan out. Generic over the server (`Remote`) and over how the user's folder is reached
//! (`UserSide`), so the tests run it against a fake server and a temporary folder.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use super::local::{self, ScanError, Skip};
use super::plan::{self, key, Action, BaseFile, Local, LocalFile, ServerEntry, State};
use crate::core::api::ApiError;

/// At most this many files are synced; past it, nothing (a partial scan would read as deletions).
pub const MAX_FILES: usize = 2000;

/// The server's "files" section.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Config {
    pub user_sid: String,
    #[serde(default)]
    pub revision: i64,
    pub max_file_bytes: u64,
    pub folder: String,
}

/// A file or folder as the server's PC endpoints send it.
#[derive(Debug, Clone, Deserialize)]
pub struct WireEntry {
    pub path: String,
    pub is_folder: bool,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub deleted: bool,
    /// Written on the server after its last restore (only meaningful in a `reset` answer).
    #[serde(default)]
    pub fresh: bool,
}

impl WireEntry {
    fn server_entry(&self) -> ServerEntry {
        ServerEntry { path: self.path.clone(), sha256: if self.is_folder { None } else { self.sha256.clone() }, size: self.size }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Changes {
    pub revision: i64,
    pub full: bool,
    /// The server went back to a backup older than what this PC synced (always with `full`).
    #[serde(default)]
    pub reset: bool,
    /// The server's restore id ("": never restored).
    #[serde(default)]
    pub epoch: String,
    pub entries: Vec<WireEntry>,
}

/// The server's side of a pass (smp/modules/files/api.py, the PC endpoints). `sid`: whose folder.
pub trait Remote {
    /// `epoch`: the restore id as of the last finished pass ("": none).
    fn changes(&self, sid: &str, since: i64, epoch: &str) -> Result<Changes, ApiError>;
    fn download(&self, sid: &str, path: &str, max_bytes: u64) -> Result<Vec<u8>, ApiError>;
    /// `base` None: a new file.
    fn upload(&self, sid: &str, path: &str, base: Option<&str>, body: &[u8]) -> Result<WireEntry, ApiError>;
    fn delete(&self, sid: &str, path: &str, base: &str) -> Result<(), ApiError>;
    fn make_folder(&self, sid: &str, path: &str) -> Result<WireEntry, ApiError>;
    fn delete_folder(&self, sid: &str, path: &str) -> Result<(), ApiError>;
}

/// Acting as the user (mod.rs `UserGuard`): undone when dropped.
pub struct UserGuard(Option<Box<dyn FnOnce()>>);

impl UserGuard {
    #[cfg_attr(not(windows), allow(dead_code))] // platform/win/userfiles.rs
    pub fn new(undo: impl FnOnce() + 'static) -> Self {
        Self(Some(Box::new(undo)))
    }

    /// Nothing to undo (the tests).
    #[cfg(test)]
    pub fn none() -> Self {
        Self(None)
    }
}

impl Drop for UserGuard {
    fn drop(&mut self) {
        if let Some(undo) = self.0.take() {
            undo();
        }
    }
}

/// The user's side: their folder, and acting as them (platform/win/userfiles.rs).
pub trait UserSide: Send {
    /// The user's Documents folder. Err: `sid` isn't the user at the computer now, or it can't be told.
    fn documents(&mut self, sid: &str) -> Result<PathBuf>;
    /// Act as the user on this thread until the guard is dropped.
    fn become_user(&mut self, sid: &str) -> Result<UserGuard>;
    /// Tell the user (a tray balloon).
    fn notify(&mut self, title: &str, text: &str);
    /// Hungarian texts (the Windows display language)?
    fn hungarian(&self) -> bool;
}

/// Something the user should hear about (once: mod.rs remembers what was shown).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// Both sides changed the file: the local version is kept as `copy`.
    Conflict { copy: String },
    TooLarge { path: String, limit_bytes: u64 },
    BadName { path: String },
    /// The cloud folder (or the school's storage) is full: new files aren't uploaded.
    Full,
    TooMany,
}

impl Notice {
    /// What decides "shown already".
    pub fn key(&self) -> String {
        match self {
            Notice::Conflict { copy } => format!("conflict:{}", key(copy)),
            Notice::TooLarge { path, .. } => format!("large:{}", key(path)),
            Notice::BadName { path } => format!("name:{}", key(path)),
            Notice::Full => "full".into(),
            Notice::TooMany => "many".into(),
        }
    }

    pub fn text(&self, hungarian: bool) -> String {
        let name = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
        match (self, hungarian) {
            (Notice::Conflict { copy }, false) => format!("Changed in both places: your version here is {}", name(copy)),
            (Notice::Conflict { copy }, true) => format!("Mindkét helyen módosult: az itteni változat neve {}", name(copy)),
            (Notice::TooLarge { path, limit_bytes }, false) => {
                format!("{} isn't synced: it's larger than {} MB", name(path), limit_bytes / (1024 * 1024))
            }
            (Notice::TooLarge { path, limit_bytes }, true) => {
                format!("{} nem szinkronizálódik: nagyobb, mint {} MB", name(path), limit_bytes / (1024 * 1024))
            }
            (Notice::BadName { path }, false) => format!("{} isn't synced: its name can't be used", name(path)),
            (Notice::BadName { path }, true) => format!("{} nem szinkronizálódik: a neve nem használható", name(path)),
            (Notice::Full, false) => "Your cloud folder is full: new files aren't uploaded".into(),
            (Notice::Full, true) => "A felhőmappád megtelt: az új fájlok nem töltődnek fel".into(),
            (Notice::TooMany, false) => format!("More than {MAX_FILES} files in Documents\\SMP: syncing is paused"),
            (Notice::TooMany, true) => format!("Több mint {MAX_FILES} fájl van a Dokumentumok\\SMP mappában: a szinkronizálás szünetel"),
        }
    }
}

/// How a pass ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    /// The server changed meanwhile (a 409, a file that's gone): plan again at once.
    Again,
}

/// What a server error means for the pass.
enum Flow {
    Continue,
    Again,
    Stop(ApiError),
}

struct Pass<'a> {
    remote: &'a dyn Remote,
    user: &'a mut dyn UserSide,
    cfg: &'a Config,
    root: PathBuf,
    max: u64,
    notices: &'a mut Vec<Notice>,
    /// The server said it's full: no more uploads this pass.
    full: bool,
}

/// One pass for `cfg.user_sid`, updating `state` as it goes (saved by the caller whatever the outcome).
/// `stamp`: what conflict copies are named with. `save` keeps `state` on the disk at once (see `Pass::scan`).
pub fn pass(
    remote: &dyn Remote,
    user: &mut dyn UserSide,
    cfg: &Config,
    state: &mut State,
    stamp: &str,
    notices: &mut Vec<Notice>,
    save: &dyn Fn(&State) -> Result<()>,
) -> Result<Outcome> {
    if cfg.folder.contains(['/', '\\']) || local::name_problem(&cfg.folder).is_some() {
        bail!("the server named an odd folder {:?}", cfg.folder);
    }
    let sid = cfg.user_sid.as_str();
    let root = user.documents(sid)?.join(&cfg.folder);
    let max = cfg.max_file_bytes.min(super::MAX_FILE_BYTES);
    let mut p = Pass { remote, user, cfg, root, max, notices, full: false };

    // The server first: a scan that waited for the network would be older than it needs to be.
    let changes =
        remote.changes(sid, state.revision, &state.epoch).map_err(|e| anyhow::Error::new(e).context("asking for changes"))?;
    if changes.full {
        state.server.clear();
    }
    for e in &changes.entries {
        if e.deleted {
            state.server.remove(&key(&e.path));
        } else {
            state.server.insert(key(&e.path), e.server_entry());
        }
    }
    state.revision = changes.revision;
    if changes.reset {
        // The server's database went back to a backup older than what this PC synced: what it lacks
        // now isn't deleted, it's lost. Nothing remembered is trusted (the scan hashes everything again)
        // and nothing is deleted on either side this pass; see `restored_base`.
        log::warn!("files: the server went back to a backup; giving back what this PC has for {sid}");
        state.base.clear();
        state.folders.clear();
    } else {
        state.epoch.clone_from(&changes.epoch);
    }

    let Some(local) = p.scan(state, save)? else { return Ok(Outcome::Done) };
    if changes.reset {
        restored_base(state, &changes.entries, &local);
    }
    let actions = plan::plan(state, &local, stamp);
    if !actions.is_empty() {
        log::info!("files: {} change(s) to sync for {sid}", actions.len());
    }
    for action in actions {
        match p.carry_out(state, &local, &action) {
            Ok(Flow::Continue) => {}
            Ok(Flow::Again) => return Ok(Outcome::Again),
            Ok(Flow::Stop(e)) => return Err(anyhow::Error::new(e).context(format!("{action:?}"))),
            // a local problem (a file open in a program, ...): the next pass tries again
            Err(e) => log::info!("files: {action:?} not done now: {e:#}"),
        }
    }
    p.settle(state, &local);
    // Only now: a reset pass that didn't finish is asked for (and done) again.
    state.epoch = changes.epoch;
    Ok(Outcome::Done)
}

/// After a reset, the base is only the backup's files that this PC has too, with the backup's hash: one
/// that differs here is uploaded over it (the PC's is the newer one, and keeps its name), an equal one
/// agrees. Everything else has no base, so it's copied to the side that lacks it, or both are kept (a
/// conflict copy) where a file written on the server since the restore differs from this PC's. Without
/// a base nothing reads as deleted (plan.rs). The impossible size and time keep the next scans from
/// trusting the hash, should the upload not happen in this pass.
fn restored_base(state: &mut State, entries: &[WireEntry], local: &Local) {
    for e in entries.iter().filter(|e| !e.is_folder && !e.deleted && !e.fresh) {
        let k = key(&e.path);
        if let Some(sha) = e.sha256.as_ref().filter(|_| local.files.contains_key(&k)) {
            state.base.insert(k, BaseFile { path: e.path.clone(), sha256: sha.clone(), size: u64::MAX, modified_ns: 0 });
        }
    }
}

impl Pass<'_> {
    fn sid(&self) -> &str {
        &self.cfg.user_sid
    }

    /// Run `f` on the local folder, as the user.
    fn as_user<R>(&mut self, f: impl FnOnce(&Path) -> Result<R>) -> Result<R> {
        let _guard = self.user.become_user(&self.cfg.user_sid)?;
        f(&self.root)
    }

    /// The local folder, hashed (unchanged size and time: the base's hash). None: don't sync now.
    fn scan(&mut self, state: &mut State, save: &dyn Fn(&State) -> Result<()>) -> Result<Option<Local>> {
        let max = self.max;
        let missing = self.as_user(|root| Ok(!root.try_exists().with_context(|| format!("reading {}", root.display()))?))?;
        let root = self.root.to_string_lossy().into_owned();
        let moved = !state.root.is_empty() && key(&state.root) != key(&root);
        if (missing || moved) && !(state.base.is_empty() && state.folders.is_empty()) {
            // The whole folder is gone (deleted, or Documents moved): that's no reason to delete
            // everything on the server. Start over as on a new PC: everything comes back.
            log::warn!("files: {root} is {}; comparing everything again", if missing { "missing" } else { "a new place" });
            state.base.clear();
            state.folders.clear();
            state.root = root;
            // On the disk before the folder is there: were the PC switched off halfway through the downloads, the
            // next start would find the folder, and with the old state take what isn't back yet for deleted.
            save(state).context("saving the sync state")?;
        } else {
            state.root = root;
        }
        let scanned = self.as_user(|root| {
            if missing {
                std::fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
            }
            Ok(local::scan(root, MAX_FILES, max))
        })?;
        let scanned = match scanned {
            Ok(s) => s,
            Err(ScanError::TooMany) => {
                self.notices.push(Notice::TooMany);
                return Ok(None);
            }
            Err(ScanError::Io(e)) => return Err(e),
        };
        let mut out = Local { folders: scanned.folders, hidden: scanned.hidden, ..Default::default() };
        for skip in scanned.skipped {
            let (path, notice) = match skip {
                Skip::TooLarge { path } => (path.clone(), Notice::TooLarge { path, limit_bytes: max }),
                Skip::BadName { path } => (path.clone(), Notice::BadName { path }),
            };
            out.skipped.insert(key(&path));
            self.notices.push(notice);
        }
        for (k, found) in scanned.files {
            let known = state.base.get(&k).filter(|b| b.size == found.size && b.modified_ns == found.modified_ns);
            let sha = match known {
                Some(b) => b.sha256.clone(),
                None => match self.as_user(|root| local::hash(root, &found.path, max)) {
                    Ok(sha) => sha,
                    Err(e) => {
                        log::info!("files: {} skipped this time: {e:#}", found.path);
                        out.skipped.insert(k);
                        continue;
                    }
                },
            };
            // Touched without a change (saved again as it was): the base learns the new time.
            if let Some(b) = state.base.get_mut(&k).filter(|b| b.sha256 == sha) {
                (b.size, b.modified_ns) = (found.size, found.modified_ns);
            }
            out.files.insert(k, LocalFile { path: found.path, sha256: sha, size: found.size, modified_ns: found.modified_ns });
        }
        Ok(Some(out))
    }

    /// What a server error means here.
    fn flow(&mut self, path: &str, e: ApiError) -> Flow {
        match &e {
            ApiError::Http { status: 409 | 404, .. } => Flow::Again,
            ApiError::Http { status: 413, .. } => {
                self.notices.push(Notice::TooLarge { path: path.into(), limit_bytes: self.max });
                Flow::Continue
            }
            ApiError::Http { status: 422, .. } => {
                self.notices.push(Notice::BadName { path: path.into() });
                Flow::Continue
            }
            ApiError::Http { status: 507, .. } => {
                self.notices.push(Notice::Full);
                self.full = true;
                Flow::Continue
            }
            _ => Flow::Stop(e),
        }
    }

    fn carry_out(&mut self, state: &mut State, local: &Local, action: &Action) -> Result<Flow> {
        let seen = |path: &str| local.files.get(&key(path)).map(|f| (f.size, f.modified_ns));
        match action {
            Action::Agree { path } => {
                if let Some(f) = local.files.get(&key(path)) {
                    state.base.insert(key(path), base_of(path, &f.sha256, (f.size, f.modified_ns)));
                }
            }
            Action::MakeLocalFolder { path } => self.as_user(|root| local::make_folder(root, path))?,
            Action::Download { path, server_path, sha256, size } => {
                return self.download(state, path, server_path, sha256, *size, seen(path));
            }
            Action::DeleteLocal { path } => {
                let expect = seen(path).context("not in the scan")?;
                self.as_user(|root| local::delete(root, path, expect))?;
                state.base.remove(&key(path));
            }
            Action::Conflict { path, copy, server_path, sha256, size } => {
                self.as_user(|root| local::rename(root, path, copy))?;
                state.base.remove(&key(path));
                self.notices.push(Notice::Conflict { copy: copy.clone() });
                log::info!("files: {path} changed on both sides; the local version is now {copy}");
                // The copy is uploaded by the next pass (as a new file); the server's version comes now.
                return self.download(state, path, server_path, sha256, *size, None);
            }
            Action::Upload { path, base } => {
                if self.full {
                    return Ok(Flow::Continue);
                }
                let max = self.max;
                let read = self.as_user(|root| {
                    let before = local::stat(root, path)?;
                    let (bytes, sha) = local::read(root, path, max)?;
                    let after = local::stat(root, path)?;
                    match after {
                        Some(now) if before == after => Ok((bytes, sha, now)),
                        _ => bail!("{path} is being written; next pass"),
                    }
                })?;
                let (bytes, sha, now) = read;
                match self.remote.upload(self.sid(), path, base.as_deref(), &bytes) {
                    Ok(e) => {
                        state.server.insert(key(&e.path), e.server_entry());
                        state.base.insert(key(path), base_of(path, &sha, now));
                    }
                    Err(e) => return Ok(self.flow(path, e)),
                }
            }
            Action::MakeRemoteFolder { path } => match self.remote.make_folder(self.sid(), path) {
                Ok(e) => {
                    state.server.insert(key(&e.path), e.server_entry());
                }
                Err(e) => return Ok(self.flow(path, e)),
            },
            Action::DeleteRemote { path, base } => match self.remote.delete(self.sid(), path, base) {
                Ok(()) => {
                    state.server.remove(&key(path));
                    state.base.remove(&key(path));
                }
                Err(e) => return Ok(self.flow(path, e)),
            },
            Action::DeleteRemoteFolder { path } => match self.remote.delete_folder(self.sid(), path) {
                Ok(()) => {
                    state.server.remove(&key(path));
                }
                Err(e) => return Ok(self.flow(path, e)),
            },
            Action::RemoveLocalFolder { path } => {
                self.as_user(|root| local::remove_folder_if_empty(root, path))?;
            }
        }
        Ok(Flow::Continue)
    }

    fn download(
        &mut self,
        state: &mut State,
        path: &str,
        server_path: &str,
        sha256: &str,
        size: u64,
        expect: Option<(u64, u128)>,
    ) -> Result<Flow> {
        if size > self.max {
            // Larger than this PC may take now (the limit was lowered): it stays on the server only.
            self.notices.push(Notice::TooLarge { path: server_path.into(), limit_bytes: self.max });
            return Ok(Flow::Continue);
        }
        let bytes = match self.remote.download(self.sid(), server_path, self.max) {
            Ok(b) => b,
            Err(e) => return Ok(self.flow(server_path, e)),
        };
        let got = crate::core::identity::hex(&<sha2::Sha256 as sha2::Digest>::digest(&bytes));
        if got != sha256 {
            return Ok(Flow::Again); // replaced on the server meanwhile
        }
        let now = self.as_user(|root| local::write(root, path, &bytes, expect))?;
        state.base.insert(key(path), base_of(path, sha256, now));
        Ok(Flow::Continue)
    }

    /// After the actions: the folders both sides have now, and a base without files that are gone on
    /// both sides. What the scan left out (`local`) keeps what is known of it.
    fn settle(&mut self, state: &mut State, local: &Local) {
        let after = self.as_user(|root| local::scan(root, usize::MAX, u64::MAX).map_err(|e| match e {
            ScanError::Io(e) => e,
            ScanError::TooMany => anyhow::anyhow!("too many files"),
        }));
        let Ok(after) = after else { return };
        let server_folders = state.server_folders();
        let left_out = std::mem::take(&mut state.folders).into_iter().filter(|(k, _)| local.left_out(k));
        state.folders = left_out.chain(after.folders).filter(|(k, _)| server_folders.contains_key(k)).collect();
        let present: BTreeSet<&String> = after.files.keys().chain(state.server.keys()).collect();
        state.base.retain(|k, _| present.contains(k) || local.left_out(k));
    }
}

fn base_of(path: &str, sha256: &str, (size, modified_ns): (u64, u128)) -> BaseFile {
    BaseFile { path: path.into(), sha256: sha256.into(), size, modified_ns }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::Mutex;

    use sha2::{Digest, Sha256};

    use crate::core::identity::hex;

    const SID: &str = "S-1-5-21-1-2-3-1001";

    /// The server's PC endpoints, in memory (same rules: `base` must match, revisions count up).
    #[derive(Default)]
    struct FakeServer {
        inner: Mutex<FakeInner>,
    }

    /// key -> (entry, revision, content)
    type Entries = BTreeMap<String, (WireEntry, i64, Vec<u8>)>;

    #[derive(Default)]
    struct FakeInner {
        revision: i64,
        entries: Entries,
        quota_left: Option<u64>,
        /// Saved by "the portal" just before the next upload is looked at.
        race: Option<(String, Vec<u8>)>,
        /// The restore id, and the revision the last restore went back to.
        epoch: String,
        restored_revision: Option<i64>,
        /// A backup of the database (`snapshot`), for `restore`.
        backup: Option<(i64, Entries)>,
        /// Reset answers given.
        resets: usize,
    }

    fn conflict() -> ApiError {
        ApiError::Http { status: 409, code: Some("files.conflict".into()), message: "conflict".into(), retry_after: None }
    }

    impl FakeServer {
        fn put(&self, path: &str, body: &[u8]) {
            let current = self.sha_of(path);
            self.upload(SID, path, current.as_deref(), body).unwrap();
        }

        fn sha_of(&self, path: &str) -> Option<String> {
            let inner = self.inner.lock().unwrap();
            inner.entries.get(&key(path)).filter(|(e, _, _)| !e.deleted && !e.is_folder).and_then(|(e, _, _)| e.sha256.clone())
        }

        fn content(&self, path: &str) -> Option<Vec<u8>> {
            let inner = self.inner.lock().unwrap();
            inner.entries.get(&key(path)).filter(|(e, _, _)| !e.deleted).map(|(_, _, c)| c.clone())
        }

        fn live(&self) -> Vec<String> {
            let inner = self.inner.lock().unwrap();
            inner.entries.values().filter(|(e, _, _)| !e.deleted).map(|(e, _, _)| e.path.clone()).collect()
        }

        fn snapshot(&self) {
            let mut inner = self.inner.lock().unwrap();
            inner.backup = Some((inner.revision, inner.entries.clone()));
        }

        /// The database goes back to the snapshot: what came after is forgotten.
        fn restore(&self) {
            let mut inner = self.inner.lock().unwrap();
            let (revision, entries) = inner.backup.clone().expect("a snapshot");
            (inner.revision, inner.entries) = (revision, entries);
            inner.restored_revision = Some(revision);
            inner.epoch = format!("restore-{}", rand_secs()); // a new id each time
        }

        fn epoch(&self) -> String {
            self.inner.lock().unwrap().epoch.clone()
        }

        fn resets(&self) -> usize {
            self.inner.lock().unwrap().resets
        }

        fn set(&self, path: &str, entry: Option<(WireEntry, Vec<u8>)>) {
            let mut inner = self.inner.lock().unwrap();
            inner.revision += 1;
            let rev = inner.revision;
            match entry {
                Some((e, c)) => {
                    inner.entries.insert(key(path), (e, rev, c));
                }
                None => {
                    if let Some(x) = inner.entries.get_mut(&key(path)) {
                        x.0.deleted = true;
                        x.1 = rev;
                    }
                }
            }
        }
    }

    impl Remote for FakeServer {
        fn changes(&self, sid: &str, since: i64, epoch: &str) -> Result<Changes, ApiError> {
            assert_eq!(sid, SID);
            let mut inner = self.inner.lock().unwrap();
            // the server's rule: this PC synced up to the backup point or past it (or past what the server knows)
            let restored = inner.restored_revision.unwrap_or(0);
            let reset = (since > 0 && epoch != inner.epoch && since >= restored) || since > inner.revision;
            let full = since == 0 || reset;
            inner.resets += usize::from(reset);
            let entries = inner
                .entries
                .values()
                .filter(|(e, rev, _)| if full { !e.deleted } else { *rev > since })
                .map(|(e, rev, _)| WireEntry { fresh: inner.restored_revision.is_some_and(|r| *rev > r), ..e.clone() })
                .collect();
            Ok(Changes { revision: inner.revision, full, reset, epoch: inner.epoch.clone(), entries })
        }

        fn download(&self, _: &str, path: &str, _: u64) -> Result<Vec<u8>, ApiError> {
            self.content(path).ok_or(ApiError::Http { status: 404, code: None, message: "gone".into(), retry_after: None })
        }

        fn upload(&self, _: &str, path: &str, base: Option<&str>, body: &[u8]) -> Result<WireEntry, ApiError> {
            let race = self.inner.lock().unwrap().race.take();
            if let Some((p, content)) = race {
                self.put(&p, &content);
            }
            if self.sha_of(path).as_deref() != base {
                return Err(conflict());
            }
            {
                let mut inner = self.inner.lock().unwrap();
                if let Some(left) = inner.quota_left.as_mut() {
                    if *left < body.len() as u64 {
                        return Err(ApiError::Http { status: 507, code: Some("files.quota_exceeded".into()), message: "full".into(), retry_after: None });
                    }
                    *left -= body.len() as u64;
                }
            }
            let e = WireEntry { path: path.into(), is_folder: false, size: body.len() as u64, sha256: Some(hex(&Sha256::digest(body))), deleted: false, fresh: false };
            self.set(path, Some((e.clone(), body.to_vec())));
            Ok(e)
        }

        fn delete(&self, _: &str, path: &str, base: &str) -> Result<(), ApiError> {
            if self.sha_of(path).as_deref() != Some(base) {
                return Err(conflict());
            }
            self.set(path, None);
            Ok(())
        }

        fn make_folder(&self, _: &str, path: &str) -> Result<WireEntry, ApiError> {
            let e = WireEntry { path: path.into(), is_folder: true, size: 0, sha256: None, deleted: false, fresh: false };
            self.set(path, Some((e.clone(), vec![])));
            Ok(e)
        }

        fn delete_folder(&self, _: &str, path: &str) -> Result<(), ApiError> {
            self.set(path, None);
            Ok(())
        }
    }

    struct FakeUser {
        documents: PathBuf,
        shown: Vec<String>,
    }

    impl UserSide for FakeUser {
        fn documents(&mut self, sid: &str) -> Result<PathBuf> {
            assert_eq!(sid, SID);
            Ok(self.documents.clone())
        }
        fn become_user(&mut self, _: &str) -> Result<UserGuard> {
            Ok(UserGuard::none())
        }
        fn notify(&mut self, _: &str, text: &str) {
            self.shown.push(text.into());
        }
        fn hungarian(&self) -> bool {
            false
        }
    }

    struct World {
        _dir: tempfile::TempDir,
        server: FakeServer,
        user: FakeUser,
        state: State,
        cfg: Config,
    }

    impl World {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let documents = dir.path().to_path_buf();
            Self {
                _dir: dir,
                server: FakeServer::default(),
                user: FakeUser { documents, shown: vec![] },
                state: State::default(),
                cfg: Config { user_sid: SID.into(), revision: 0, max_file_bytes: 100, folder: "SMP".into() },
            }
        }

        fn root(&self) -> PathBuf {
            self.user.documents.join("SMP")
        }

        fn sync(&mut self) -> Vec<Notice> {
            let mut notices = vec![];
            for _ in 0..3 {
                match pass(&self.server, &mut self.user, &self.cfg, &mut self.state, "PC-1 2026-12-14", &mut notices, &|_| Ok(())).unwrap() {
                    Outcome::Done => return notices,
                    Outcome::Again => continue,
                }
            }
            panic!("no end");
        }

        fn write(&self, path: &str, body: &[u8]) {
            let full = self.root().join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, body).unwrap();
            // a different time than the base's, as a real edit would have
            bump(&self.root().join(path));
        }

        fn read(&self, path: &str) -> Option<Vec<u8>> {
            fs::read(self.root().join(path)).ok()
        }

        /// What's in the folder's top level (the work folder left out).
        fn names(&self) -> Vec<String> {
            let mut out: Vec<String> = fs::read_dir(self.root())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n != local::WORK_DIR)
                .collect();
            out.sort();
            out
        }

        fn revision(&self) -> i64 {
            self.server.inner.lock().unwrap().revision
        }

        /// A pass, and the one its own changes on the server wake (it learns their revision: only then
        /// has this PC synced past them).
        fn sync_up(&mut self) {
            self.sync();
            self.sync();
        }
    }

    fn bump(path: &Path) {
        let f = fs::OpenOptions::new().write(true).open(path).unwrap();
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(rand_secs());
        f.set_modified(later).unwrap();
    }

    fn rand_secs() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(1);
        N.fetch_add(1, Ordering::Relaxed)
    }

    #[test]
    fn a_new_pc_gets_everything_and_sends_what_it_has() {
        let mut w = World::new();
        w.server.put("notes/essay.docx", b"from the portal");
        w.server.make_folder(SID, "empty").unwrap();
        fs::create_dir_all(w.root()).unwrap();
        w.write("mine.txt", b"made at school");
        assert_eq!(w.sync(), vec![]);
        assert_eq!(w.read("notes/essay.docx").unwrap(), b"from the portal");
        assert!(w.root().join("empty").is_dir());
        assert_eq!(w.server.content("mine.txt").unwrap(), b"made at school");
        // a second pass has nothing to do
        let before = w.server.inner.lock().unwrap().revision;
        w.sync();
        assert_eq!(w.server.inner.lock().unwrap().revision, before);
    }

    #[test]
    fn edits_go_both_ways() {
        let mut w = World::new();
        w.server.put("a.txt", b"v1");
        w.sync();
        w.write("a.txt", b"v2 here");
        w.sync();
        assert_eq!(w.server.content("a.txt").unwrap(), b"v2 here");
        w.server.put("a.txt", b"v3 there");
        w.sync();
        assert_eq!(w.read("a.txt").unwrap(), b"v3 there");
    }

    #[test]
    fn deletions_go_both_ways() {
        let mut w = World::new();
        w.server.put("d/a.txt", b"1");
        w.server.put("b.txt", b"2");
        w.sync();
        fs::remove_file(w.root().join("b.txt")).unwrap();
        w.server.set("d/a.txt", None); // deleted in the portal (its folder with it)
        w.sync();
        assert_eq!(w.server.live(), Vec::<String>::new());
        assert!(!w.root().join("d").exists(), "the emptied folder goes too");
        w.sync();
        assert_eq!(w.server.live(), Vec::<String>::new(), "and isn't sent back as a new folder");
    }

    #[test]
    fn edits_on_both_sides_keep_both_and_tell() {
        let mut w = World::new();
        w.server.put("essay.docx", b"v1");
        w.sync();
        w.write("essay.docx", b"school version");
        w.server.put("essay.docx", b"home version");
        let notices = w.sync();
        let copy = "essay (conflict PC-1 2026-12-14).docx";
        assert_eq!(notices, vec![Notice::Conflict { copy: copy.into() }]);
        assert_eq!(w.read("essay.docx").unwrap(), b"home version");
        assert_eq!(w.read(copy).unwrap(), b"school version");
        w.sync(); // the copy goes up with the next pass
        assert_eq!(w.server.content(copy).unwrap(), b"school version");
        assert_eq!(w.server.content("essay.docx").unwrap(), b"home version");
    }

    #[test]
    fn a_change_on_the_server_during_the_pass_is_planned_again() {
        let mut w = World::new();
        w.server.put("a.txt", b"v1");
        w.sync();
        w.write("a.txt", b"local edit");
        // the portal saves between the PC's question and its upload: the upload's base is stale -> 409
        w.server.inner.lock().unwrap().race = Some(("a.txt".into(), b"portal edit".to_vec()));
        let notices = w.sync();
        let copy = "a (conflict PC-1 2026-12-14).txt";
        assert_eq!(notices, vec![Notice::Conflict { copy: copy.into() }]);
        assert_eq!(w.read("a.txt").unwrap(), b"portal edit");
        w.sync();
        assert_eq!(w.server.content(copy).unwrap(), b"local edit", "nothing is lost");
    }

    #[test]
    fn too_large_and_bad_names_are_skipped_not_deleted() {
        let mut w = World::new();
        w.server.put("big.bin", &[1u8; 50]);
        w.sync();
        w.cfg.max_file_bytes = 10; // the limit was lowered
        fs::write(w.root().join("con.txt"), b"x").ok();
        let notices = w.sync();
        assert!(notices.contains(&Notice::TooLarge { path: "big.bin".into(), limit_bytes: 10 }), "{notices:?}");
        assert_eq!(w.server.content("big.bin").unwrap(), vec![1u8; 50], "not deleted on the server");
        assert!(w.root().join("big.bin").exists(), "nor here");
    }

    #[test]
    fn a_full_folder_stops_uploads_and_tells() {
        let mut w = World::new();
        fs::create_dir_all(w.root()).unwrap();
        w.server.inner.lock().unwrap().quota_left = Some(3);
        w.write("a.txt", b"12345");
        assert_eq!(w.sync(), vec![Notice::Full]);
        assert!(w.server.content("a.txt").is_none());
        assert!(w.read("a.txt").is_some(), "the local file stays");
    }

    #[test]
    fn a_missing_folder_is_never_a_mass_delete() {
        let mut w = World::new();
        w.server.put("a.txt", b"1");
        w.server.put("d/b.txt", b"2");
        w.sync();
        fs::remove_dir_all(w.root()).unwrap();
        w.sync();
        assert_eq!(w.server.live().len(), 2);
        assert_eq!(w.read("d/b.txt").unwrap(), b"2", "downloaded again");
    }

    #[test]
    fn after_a_restore_new_files_are_given_back() {
        let mut w = World::new();
        w.server.put("old.txt", b"before the backup");
        w.sync();
        w.server.snapshot();
        w.write("new.txt", b"made after the backup");
        w.sync_up();
        w.server.restore();
        assert!(w.server.content("new.txt").is_none());
        assert_eq!(w.sync(), vec![]);
        assert_eq!(w.read("new.txt").unwrap(), b"made after the backup", "not deleted here");
        assert_eq!(w.server.content("new.txt").unwrap(), b"made after the backup", "uploaded again, same name");
        assert_eq!(w.server.live(), ["new.txt", "old.txt"]);
        assert_eq!(w.names(), ["new.txt", "old.txt"]);
        assert_eq!(w.server.resets(), 1);
        assert_eq!(w.state.epoch, w.server.epoch(), "the restore is remembered");
        // the next pass is an ordinary one, with nothing to do
        let before = w.revision();
        assert_eq!(w.sync(), vec![]);
        assert_eq!((w.revision(), w.server.resets()), (before, 1));
    }

    #[test]
    fn a_restore_right_after_an_upload_still_gives_it_back() {
        // the upload's pass doesn't move the PC's revision: it is still the backup's when the restore comes
        let mut w = World::new();
        w.server.put("old.txt", b"before the backup");
        w.sync();
        w.server.snapshot();
        w.write("new.txt", b"uploaded just after the backup");
        assert_eq!(w.sync(), vec![]);
        w.server.restore();
        assert!(w.server.content("new.txt").is_none());
        assert_eq!(w.sync(), vec![]);
        assert_eq!(w.server.content("new.txt").unwrap(), b"uploaded just after the backup");
        assert_eq!(w.names(), ["new.txt", "old.txt"]);
        assert_eq!(w.server.resets(), 1);
    }

    #[test]
    fn after_a_restore_an_edit_made_since_is_uploaded_again() {
        let mut w = World::new();
        w.server.put("a.txt", b"v1");
        w.sync();
        w.server.snapshot();
        w.write("a.txt", b"v2 after the backup");
        w.sync_up();
        w.server.restore();
        assert_eq!(w.server.content("a.txt").unwrap(), b"v1");
        assert_eq!(w.sync(), vec![], "no conflict copy");
        assert_eq!(w.server.content("a.txt").unwrap(), b"v2 after the backup");
        assert_eq!(w.read("a.txt").unwrap(), b"v2 after the backup");
        w.sync();
        assert_eq!(w.server.live(), ["a.txt"]);
        assert_eq!(w.names(), ["a.txt"]);
    }

    #[test]
    fn after_a_restore_a_newer_server_copy_keeps_both() {
        let mut w = World::new();
        w.server.put("a.txt", b"v1");
        w.sync();
        w.server.snapshot();
        w.write("a.txt", b"this PC, after the backup");
        w.sync_up();
        w.server.restore();
        // saved in the portal after the restore: newer than the backup, unknown to this PC
        w.server.put("a.txt", b"portal, after the restore");
        let copy = "a (conflict PC-1 2026-12-14).txt";
        assert_eq!(w.sync(), vec![Notice::Conflict { copy: copy.into() }]);
        assert_eq!(w.read("a.txt").unwrap(), b"portal, after the restore");
        assert_eq!(w.read(copy).unwrap(), b"this PC, after the backup");
        w.sync(); // the copy goes up with the next pass
        assert_eq!(w.server.content("a.txt").unwrap(), b"portal, after the restore");
        assert_eq!(w.server.content(copy).unwrap(), b"this PC, after the backup");
    }

    #[test]
    fn a_pass_after_a_restore_deletes_nothing() {
        let mut w = World::new();
        w.server.put("keep.txt", b"1");
        w.server.put("gone.txt", b"2");
        w.sync();
        w.server.snapshot();
        fs::remove_file(w.root().join("gone.txt")).unwrap();
        fs::create_dir_all(w.root().join("made")).unwrap();
        w.sync_up();
        assert_eq!(w.server.live(), ["keep.txt", "made"]);
        w.server.restore(); // gone.txt is back, "made" is lost
        w.server.set("keep.txt", None); // deleted in the portal after the restore
        w.sync();
        assert_eq!(w.names(), ["gone.txt", "keep.txt", "made"], "a file deleted after the backup comes back");
        assert_eq!(w.read("gone.txt").unwrap(), b"2");
        assert_eq!(w.server.live(), ["gone.txt", "keep.txt", "made"]);
        assert_eq!(w.server.content("keep.txt").unwrap(), b"1");
    }

    #[test]
    fn a_pc_that_synced_before_the_backup_syncs_as_usual() {
        let mut w = World::new();
        w.server.put("a.txt", b"1");
        w.server.put("b.txt", b"2");
        w.sync();
        // the portal, before the backup: still in the restored database
        w.server.set("a.txt", None);
        w.server.put("c.txt", b"3");
        w.server.snapshot();
        w.server.put("d.txt", b"lost by the restore");
        w.server.restore();
        w.sync();
        assert_eq!(w.server.resets(), 0);
        assert_eq!(w.names(), ["b.txt", "c.txt"], "a deletion before the backup is still one");
        assert_eq!(w.server.live(), ["b.txt", "c.txt"]);
        assert_eq!(w.state.epoch, w.server.epoch());
        w.sync();
        assert_eq!(w.server.resets(), 0);
    }

    #[test]
    fn a_missing_folder_is_forgotten_on_the_disk_before_it_is_made_again() {
        let mut w = World::new();
        w.server.put("a.txt", b"1");
        w.server.put("d/b.txt", b"2");
        w.sync();
        fs::remove_dir_all(w.root()).unwrap();
        // The disk's state when the PC is switched off right after the folder is made.
        let on_disk = Mutex::new(w.state.clone());
        let root = w.root();
        let save = |st: &State| -> Result<()> {
            assert!(!root.exists(), "saved before the folder is there");
            *on_disk.lock().unwrap() = st.clone();
            Ok(())
        };
        pass(&w.server, &mut w.user, &w.cfg, &mut w.state, "x", &mut vec![], &save).unwrap();
        fs::remove_dir_all(w.root()).unwrap();
        fs::create_dir_all(w.root()).unwrap();
        w.state = on_disk.into_inner().unwrap();
        w.sync();
        assert_eq!(w.server.live(), ["a.txt", "d/b.txt"], "nothing is deleted on the server");
        assert_eq!(w.read("d/b.txt").unwrap(), b"2");
        // when it can't be saved, the folder isn't made
        fs::remove_dir_all(w.root()).unwrap();
        let fails = |_: &State| -> Result<()> { bail!("disk full") };
        assert!(pass(&w.server, &mut w.user, &w.cfg, &mut w.state, "x", &mut vec![], &fails).is_err());
        assert!(!w.root().exists());
    }

    #[test]
    fn documents_moved_to_where_an_older_folder_is_deletes_nothing() {
        let mut w = World::new();
        w.server.put("a.txt", b"1");
        w.server.put("b.txt", b"new");
        w.sync();
        let elsewhere = tempfile::tempdir().unwrap();
        w.user.documents = elsewhere.path().to_path_buf();
        w.write("b.txt", b"old");
        w.sync_up();
        assert_eq!(w.server.content("a.txt").unwrap(), b"1");
        assert_eq!(w.server.content("b.txt").unwrap(), b"new", "the older one doesn't replace it");
        assert_eq!(w.server.content("b (conflict PC-1 2026-12-14).txt").unwrap(), b"old");
        assert_eq!(w.read("a.txt").unwrap(), b"1");
    }

    /// Hidden on Windows; here a link stands in for it (left out by the same rule).
    #[cfg(unix)]
    #[test]
    fn a_synced_file_or_folder_that_is_hidden_now_stays_on_the_server() {
        let mut w = World::new();
        w.server.put("a.txt", b"1");
        w.server.put("d/b.txt", b"2");
        w.sync();
        let aside = tempfile::tempdir().unwrap();
        for name in ["a.txt", "d"] {
            fs::rename(w.root().join(name), aside.path().join(name)).unwrap();
            std::os::unix::fs::symlink(aside.path().join(name), w.root().join(name)).unwrap();
        }
        w.sync();
        w.sync();
        assert_eq!(w.server.live(), ["a.txt", "d/b.txt"]);
        // shown again: known as before; then really deleted
        for name in ["a.txt", "d"] {
            fs::remove_file(w.root().join(name)).unwrap();
            fs::rename(aside.path().join(name), w.root().join(name)).unwrap();
        }
        assert_eq!(w.sync(), vec![]);
        assert_eq!(w.names(), ["a.txt", "d"]);
        fs::remove_file(w.root().join("a.txt")).unwrap();
        w.sync();
        assert_eq!(w.server.live(), ["d/b.txt"]);
    }

    #[test]
    fn a_folder_deleted_in_the_portal_does_not_come_back_for_a_file_that_is_not_synced() {
        let mut w = World::new();
        w.server.put("d/a.txt", b"1");
        w.sync();
        w.write("d/desktop.ini", b"Explorer's own");
        w.server.set("d/a.txt", None);
        for _ in 0..3 {
            w.sync();
        }
        assert_eq!(w.names(), ["d"], "it still has a file of its own");
        assert!(w.server.live().is_empty(), "{:?}", w.server.live());
    }

    #[cfg(windows)]
    #[test]
    fn a_synced_file_or_folder_hidden_in_explorer_stays_on_the_server() {
        let mut w = World::new();
        w.server.put("a.txt", b"1");
        w.server.put("d/b.txt", b"2");
        w.sync();
        let attrib = |how: &str, name: &str| {
            assert!(std::process::Command::new("attrib").arg(how).arg(w.user.documents.join("SMP").join(name)).status().unwrap().success());
        };
        attrib("+h", "a.txt");
        attrib("+h", "d");
        attrib("-h", "a.txt");
        attrib("+s", "a.txt");
        w.sync();
        w.sync();
        assert_eq!(w.server.live(), ["a.txt", "d/b.txt"]);
        assert_eq!((w.read("a.txt").unwrap(), w.read("d/b.txt").unwrap()), (b"1".to_vec(), b"2".to_vec()));
    }

    #[test]
    fn a_file_the_scan_ignores_is_not_deleted_on_the_server() {
        let mut w = World::new();
        w.server.put("desktop.ini", b"put there in the portal");
        w.sync();
        w.sync();
        assert_eq!(w.server.live(), ["desktop.ini"]);
    }

    #[test]
    fn too_many_files_pauses() {
        let mut w = World::new();
        fs::create_dir_all(w.root()).unwrap();
        for i in 0..=MAX_FILES {
            fs::write(w.root().join(format!("{i}.txt")), b"").unwrap();
        }
        assert_eq!(w.sync(), vec![Notice::TooMany]);
        assert!(w.server.live().is_empty());
    }

    #[test]
    fn a_folder_with_a_slash_is_refused() {
        let mut w = World::new();
        w.cfg.folder = "../x".into();
        let mut notices = vec![];
        assert!(pass(&w.server, &mut w.user, &w.cfg, &mut w.state, "x", &mut notices, &|_| Ok(())).is_err());
    }

    #[test]
    fn notice_texts() {
        let n = Notice::TooLarge { path: "d/big.bin".into(), limit_bytes: 25 * 1024 * 1024 };
        assert_eq!(n.text(false), "big.bin isn't synced: it's larger than 25 MB");
        assert_eq!(n.text(true), "big.bin nem szinkronizálódik: nagyobb, mint 25 MB");
        assert_eq!(n.key(), "large:d/big.bin");
    }
}
