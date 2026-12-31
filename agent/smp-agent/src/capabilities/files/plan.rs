// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The three-way plan: what to do so Documents\SMP and the user's cloud folder agree again. Pure (no
//! files, no network), so every case is tested here.
//!
//! Three views of every path: the **base** (what both sides held after the last pass), the **local**
//! folder now, and the **server** now. A side that differs from the base changed:
//!
//!   local     server    ->
//!   changed   same         upload (with the base's version, so a change on the server meanwhile is a 409)
//!   same      changed      download, or delete the local file
//!   changed   changed      both edited: keep the server's version at the name, the local one as a
//!                          conflict copy "name (conflict PC 2026-12-14).ext" (uploaded as a new file);
//!                          edited on one side and deleted on the other: the edit wins
//!   = each other           nothing to do (the base learns it)
//!
//! Paths are matched without regard to case (Windows doesn't either; the server's key is the same).
//! Paths the scan skipped (too large, a name the server refuses, hidden, can't be read now) take no part at all:
//! their absence must never read as "deleted here".

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::local::{MAX_NAME, MAX_PATH};

/// The key a path is matched by on both sides.
pub fn key(path: &str) -> String {
    path.to_lowercase()
}

/// A file as the server has it (or a folder marker: `sha256` None).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerEntry {
    pub path: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub size: u64,
}

impl ServerEntry {
    pub fn is_folder(&self) -> bool {
        self.sha256.is_none()
    }
}

/// A file as it was on both sides at the end of the last pass, with the local file's size and time
/// then (unchanged size and time: unchanged content, no need to hash it again).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseFile {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub modified_ns: u128,
}

/// A local file, hashed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalFile {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub modified_ns: u128,
}

/// The local folder now.
#[derive(Debug, Default, Clone)]
pub struct Local {
    pub files: BTreeMap<String, LocalFile>,
    /// Every folder (key -> path), nested ones included.
    pub folders: BTreeMap<String, String>,
    /// Keys left out of this pass (see the top of this file).
    pub skipped: BTreeSet<String>,
    /// The same without a word to the user: hidden files, links... (local.rs `Scan::hidden`). Of a folder, all in it.
    pub hidden: BTreeSet<String>,
}

impl Local {
    /// Does this key take no part in the pass (itself, or a folder it is in)?
    pub fn left_out(&self, k: &str) -> bool {
        self.skipped.contains(k) || self.hidden.contains(k) || parents(k).any(|p| self.skipped.contains(p) || self.hidden.contains(p))
    }
}

/// What a pass remembers (files-<sid>.json).
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct State {
    /// The server's revision `server` is as of (0: nothing known yet, ask for everything).
    pub revision: i64,
    pub server: BTreeMap<String, ServerEntry>,
    pub base: BTreeMap<String, BaseFile>,
    /// Folders both sides had (key -> path), marker or not.
    pub folders: BTreeMap<String, String>,
    /// The server's restore id as of the last finished pass ("": none), so it can tell this PC that it
    /// went back to a backup older than what this PC synced (sync.rs).
    #[serde(default)]
    pub epoch: String,
    /// The folder on this PC all this is about ("": saved by an older agent). Another one (Documents was moved):
    /// what it lacks was never there, so `base` and `folders` say nothing about it (sync.rs).
    #[serde(default)]
    pub root: String,
}

impl State {
    /// Every folder the server has: its markers and the folders above its files.
    pub fn server_folders(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for e in self.server.values() {
            if e.is_folder() {
                out.insert(key(&e.path), e.path.clone());
            }
            for parent in parents(&e.path) {
                out.entry(key(parent)).or_insert_with(|| parent.to_string());
            }
        }
        out
    }

    fn server_file(&self, k: &str) -> Option<&ServerEntry> {
        self.server.get(k).filter(|e| !e.is_folder())
    }
}

/// "a/b/c.txt" -> "a", "a/b".
pub fn parents(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(move |(i, _)| &path[..i])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Both sides hold the same file already: the base learns it.
    Agree { path: String },
    MakeLocalFolder { path: String },
    /// The server's version to `path` (the local spelling if there is a local file of that name).
    Download { path: String, server_path: String, sha256: String, size: u64 },
    DeleteLocal { path: String },
    /// Both edited: rename the local file to `copy` and upload it as a new file, then download the
    /// server's version to `path`.
    Conflict { path: String, copy: String, server_path: String, sha256: String, size: u64 },
    /// `base`: the server's version this replaces (None: a new file there).
    Upload { path: String, base: Option<String> },
    MakeRemoteFolder { path: String },
    DeleteRemote { path: String, base: String },
    /// Deleted here: the server's folder marker goes (only the marker: its files go one by one).
    DeleteRemoteFolder { path: String },
    /// Gone on the server: the local folder goes too, if it's empty by then.
    RemoveLocalFolder { path: String },
}

impl Action {
    /// The order a pass runs them in: first what only adds here, then what changes the server, and
    /// the removals of folders last (deepest first), after the files in them.
    fn rank(&self) -> u8 {
        match self {
            Action::Agree { .. } => 0,
            Action::MakeLocalFolder { .. } => 1,
            Action::Download { .. } => 2,
            Action::Conflict { .. } => 3,
            Action::DeleteLocal { .. } => 4,
            Action::Upload { .. } => 5,
            Action::MakeRemoteFolder { .. } => 6,
            Action::DeleteRemote { .. } => 7,
            Action::DeleteRemoteFolder { .. } => 8,
            Action::RemoveLocalFolder { .. } => 9,
        }
    }

    fn path(&self) -> &str {
        match self {
            Action::Agree { path }
            | Action::MakeLocalFolder { path }
            | Action::Download { path, .. }
            | Action::DeleteLocal { path }
            | Action::Conflict { path, .. }
            | Action::Upload { path, .. }
            | Action::MakeRemoteFolder { path }
            | Action::DeleteRemote { path, .. }
            | Action::DeleteRemoteFolder { path }
            | Action::RemoveLocalFolder { path } => path,
        }
    }
}

/// What to do. `stamp`: what a conflict copy's name carries ("PC-12 2026-12-14").
pub fn plan(state: &State, local: &Local, stamp: &str) -> Vec<Action> {
    let mut actions = vec![];
    // Names already taken on either side (conflict copies must not land on one).
    let mut taken: BTreeSet<String> = local.files.keys().chain(local.folders.keys()).chain(state.server.keys()).cloned().collect();
    taken.extend(state.server_folders().into_keys());

    let keys: BTreeSet<&String> = state
        .base
        .keys()
        .chain(local.files.keys())
        .chain(state.server.iter().filter(|(_, e)| !e.is_folder()).map(|(k, _)| k))
        .filter(|k| !local.left_out(k))
        .collect();
    for k in keys {
        let b = state.base.get(k).map(|b| b.sha256.as_str());
        let l = local.files.get(k);
        let s = state.server_file(k);
        let (l_sha, s_sha) = (l.map(|f| f.sha256.as_str()), s.and_then(|e| e.sha256.as_deref()));
        if l_sha == s_sha {
            if let Some(l) = l {
                if b != l_sha {
                    actions.push(Action::Agree { path: l.path.clone() });
                }
            }
            continue; // both gone: the base forgets it (see `next_base`)
        }
        let download = |s: &ServerEntry| Action::Download {
            path: l.map_or_else(|| s.path.clone(), |l| l.path.clone()),
            server_path: s.path.clone(),
            sha256: s.sha256.clone().unwrap_or_default(),
            size: s.size,
        };
        let action = if b == s_sha {
            // only the local side changed
            match (l, s) {
                (Some(l), _) => Action::Upload { path: l.path.clone(), base: s_sha.map(str::to_string) },
                (None, Some(s)) => Action::DeleteRemote { path: s.path.clone(), base: s_sha.unwrap_or_default().to_string() },
                (None, None) => continue,
            }
        } else if b == l_sha {
            // only the server changed
            match (s, l) {
                (Some(s), _) => download(s),
                (None, Some(l)) => Action::DeleteLocal { path: l.path.clone() },
                (None, None) => continue,
            }
        } else {
            match (l, s) {
                (Some(l), Some(s)) => {
                    let copy = conflict_name(&l.path, stamp, &taken);
                    taken.insert(key(&copy));
                    Action::Conflict {
                        path: l.path.clone(),
                        copy,
                        server_path: s.path.clone(),
                        sha256: s_sha.unwrap_or_default().to_string(),
                        size: s.size,
                    }
                }
                // edited here, deleted there (or new on both sides... only here): keep it
                (Some(l), None) => Action::Upload { path: l.path.clone(), base: None },
                // deleted here, edited there: keep the server's
                (None, Some(s)) => download(s),
                (None, None) => continue,
            }
        };
        actions.push(action);
    }

    // Folders. Files bring their folders along (a download creates them, an upload implies them on the
    // server); these rules are for empty folders and for folders deleted as a whole.
    let server_folders = state.server_folders();
    let keys: BTreeSet<&String> = state.folders.keys().chain(local.folders.keys()).chain(server_folders.keys()).filter(|k| !local.left_out(k)).collect();
    // Also one that isn't synced: a folder deleted on the server stays here for its sake, and must not go back there.
    let local_file_under = |k: &str| {
        let prefix = format!("{k}/");
        local.files.keys().chain(&local.skipped).chain(&local.hidden).any(|f| f.starts_with(&prefix))
    };
    for k in keys {
        let b = state.folders.contains_key(k);
        match (local.folders.get(k), server_folders.get(k)) {
            (Some(_), Some(_)) | (None, None) => {}
            (Some(path), None) => {
                if b {
                    actions.push(Action::RemoveLocalFolder { path: path.clone() }); // deleted on the server
                } else if !local_file_under(k) {
                    actions.push(Action::MakeRemoteFolder { path: path.clone() }); // new and empty here
                }
            }
            (None, Some(path)) => {
                if !b {
                    actions.push(Action::MakeLocalFolder { path: path.clone() }); // new on the server
                } else if state.server.get(k).is_some_and(ServerEntry::is_folder) {
                    actions.push(Action::DeleteRemoteFolder { path: path.clone() }); // deleted here
                }
            }
        }
    }

    // A folder that's removed must not get a file at the same time (a download into a folder the user
    // deleted here wins: the folder isn't removed on the server then).
    let downloads: Vec<String> = actions
        .iter()
        .filter_map(|a| match a {
            Action::Download { path, .. } | Action::Conflict { path, .. } => Some(key(path)),
            _ => None,
        })
        .collect();
    actions.retain(|a| match a {
        Action::DeleteRemoteFolder { path } => {
            let prefix = format!("{}/", key(path));
            !downloads.iter().any(|d| d.starts_with(&prefix))
        }
        _ => true,
    });

    actions.sort_by(|a, b| {
        a.rank().cmp(&b.rank()).then_with(|| {
            let depth = |x: &Action| x.path().matches('/').count();
            if a.rank() >= 8 {
                depth(b).cmp(&depth(a)) // deepest first
            } else {
                depth(a).cmp(&depth(b))
            }
            .then_with(|| a.path().cmp(b.path()))
        })
    });
    actions
}

/// "notes/essay.docx" -> "notes/essay (conflict PC-12 2026-12-14).docx", or with " 2", " 3"... when that
/// name is taken.
pub fn conflict_name(path: &str, stamp: &str, taken: &BTreeSet<String>) -> String {
    let (dir, name) = match path.rfind('/') {
        Some(i) => (&path[..=i], &path[i + 1..]),
        None => ("", path),
    };
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 && name.len() - i <= 32 => (&name[..i], &name[i..]),
        _ => (name, ""), // (a longer "extension" is a name with a dot in it)
    };
    // A long name is cut so that the copy's is still one Windows and the server take.
    let room = MAX_NAME.min(MAX_PATH.saturating_sub(dir.chars().count()));
    let stamp: String = stamp.chars().filter(|c| !"<>:\"|?*\\/".contains(*c) && !c.is_control()).collect();
    (1..)
        .map(|n| {
            let suffix = if n == 1 { String::new() } else { format!(" {n}") };
            let end = format!(" (conflict {stamp}{suffix}){ext}");
            let mut left = room.saturating_sub(end.encode_utf16().count());
            let fits = |c: &char| {
                let fits = c.len_utf16() <= left;
                left = if fits { left - c.len_utf16() } else { 0 };
                fits
            };
            format!("{dir}{}{end}", stem.chars().take_while(fits).collect::<String>())
        })
        .find(|candidate| !taken.contains(&key(candidate)))
        .expect("an unused name")
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAMP: &str = "PC-1 2026-12-14";

    fn sf(path: &str, sha: &str) -> (String, ServerEntry) {
        (key(path), ServerEntry { path: path.into(), sha256: Some(sha.into()), size: 1 })
    }

    fn marker(path: &str) -> (String, ServerEntry) {
        (key(path), ServerEntry { path: path.into(), sha256: None, size: 0 })
    }

    fn bf(path: &str, sha: &str) -> (String, BaseFile) {
        (key(path), BaseFile { path: path.into(), sha256: sha.into(), size: 1, modified_ns: 1 })
    }

    fn lf(path: &str, sha: &str) -> (String, LocalFile) {
        (key(path), LocalFile { path: path.into(), sha256: sha.into(), size: 1, modified_ns: 1 })
    }

    fn folders(paths: &[&str]) -> BTreeMap<String, String> {
        paths.iter().map(|p| (key(p), p.to_string())).collect()
    }

    fn state(server: Vec<(String, ServerEntry)>, base: Vec<(String, BaseFile)>) -> State {
        State { revision: 5, server: server.into_iter().collect(), base: base.into_iter().collect(), ..Default::default() }
    }

    fn local(files: Vec<(String, LocalFile)>) -> Local {
        let mut l = Local { files: files.into_iter().collect(), ..Default::default() };
        let all: Vec<String> = l.files.values().flat_map(|f| parents(&f.path).map(str::to_string).collect::<Vec<_>>()).collect();
        l.folders = all.iter().map(|p| (key(p), p.clone())).collect();
        l
    }

    #[test]
    fn a_long_names_conflict_copy_is_cut_to_fit() {
        let none = BTreeSet::new();
        for path in ["é".repeat(250) + ".docx", "😀".repeat(125) + ".docx", ["d".repeat(200), "n".repeat(195)].join("/")] {
            let copy = conflict_name(&path, STAMP, &none);
            assert_eq!(crate::capabilities::files::local::name_problem(&copy), None, "{copy}");
            assert!(copy.rsplit('/').next().unwrap().encode_utf16().count() <= 255 && copy.contains(" (conflict PC-1 2026-12-14)"));
            // a second one of the same day still gets its own name
            assert_ne!(conflict_name(&path, STAMP, &BTreeSet::from([key(&copy)])), copy);
        }
        assert_eq!(conflict_name("a.txt", STAMP, &none), "a (conflict PC-1 2026-12-14).txt");
    }

    #[test]
    fn what_was_synced_and_is_hidden_now_takes_no_part() {
        let mut s = state(vec![sf("a.txt", "1"), sf("d/b.txt", "1"), marker("d")], vec![bf("a.txt", "1"), bf("d/b.txt", "1")]);
        s.folders = folders(&["d"]);
        let mut l = local(vec![]);
        l.hidden = BTreeSet::from(["a.txt".to_string(), "d".to_string()]);
        assert_eq!(plan(&s, &l, STAMP), vec![]);
        // nor when the server changed or deleted them meanwhile
        s.server = [sf("a.txt", "2")].into();
        assert_eq!(plan(&s, &l, STAMP), vec![]);
    }

    #[test]
    fn same_everywhere_is_nothing_to_do() {
        let s = state(vec![sf("a.txt", "1")], vec![bf("a.txt", "1")]);
        assert_eq!(plan(&s, &local(vec![lf("a.txt", "1")]), STAMP), vec![]);
        // both gone: nothing either (the base forgets it)
        assert_eq!(plan(&state(vec![], vec![bf("a.txt", "1")]), &local(vec![]), STAMP), vec![]);
    }

    #[test]
    fn equal_sides_without_a_base_just_agree() {
        let s = state(vec![sf("a.txt", "1")], vec![]);
        assert_eq!(plan(&s, &local(vec![lf("A.txt", "1")]), STAMP), vec![Action::Agree { path: "A.txt".into() }]);
    }

    #[test]
    fn changed_here_is_uploaded_with_the_base() {
        let s = state(vec![sf("a.txt", "1")], vec![bf("a.txt", "1")]);
        assert_eq!(plan(&s, &local(vec![lf("a.txt", "2")]), STAMP),
                   vec![Action::Upload { path: "a.txt".into(), base: Some("1".into()) }]);
        // new here
        let s = state(vec![], vec![]);
        assert_eq!(plan(&s, &local(vec![lf("n.txt", "9")]), STAMP), vec![Action::Upload { path: "n.txt".into(), base: None }]);
    }

    #[test]
    fn deleted_here_is_deleted_there() {
        let s = state(vec![sf("a.txt", "1")], vec![bf("a.txt", "1")]);
        assert_eq!(plan(&s, &local(vec![]), STAMP), vec![Action::DeleteRemote { path: "a.txt".into(), base: "1".into() }]);
    }

    #[test]
    fn changed_there_is_downloaded() {
        let s = state(vec![sf("a.txt", "2")], vec![bf("a.txt", "1")]);
        assert_eq!(plan(&s, &local(vec![lf("A.TXT", "1")]), STAMP),
                   vec![Action::Download { path: "A.TXT".into(), server_path: "a.txt".into(), sha256: "2".into(), size: 1 }]);
        // new there
        let s = state(vec![sf("d/n.txt", "3")], vec![]);
        let got = plan(&s, &local(vec![]), STAMP);
        assert_eq!(got, vec![
            Action::MakeLocalFolder { path: "d".into() },
            Action::Download { path: "d/n.txt".into(), server_path: "d/n.txt".into(), sha256: "3".into(), size: 1 },
        ]);
    }

    #[test]
    fn deleted_there_is_deleted_here() {
        let s = state(vec![], vec![bf("a.txt", "1")]);
        assert_eq!(plan(&s, &local(vec![lf("a.txt", "1")]), STAMP), vec![Action::DeleteLocal { path: "a.txt".into() }]);
    }

    #[test]
    fn edited_on_both_sides_keeps_both() {
        let s = state(vec![sf("notes/essay.docx", "2")], vec![bf("notes/essay.docx", "1")]);
        let mut s = s;
        s.folders = folders(&["notes"]);
        assert_eq!(plan(&s, &local(vec![lf("notes/essay.docx", "3")]), STAMP), vec![Action::Conflict {
            path: "notes/essay.docx".into(),
            copy: "notes/essay (conflict PC-1 2026-12-14).docx".into(),
            server_path: "notes/essay.docx".into(),
            sha256: "2".into(),
            size: 1,
        }]);
        // first pass, different files of the same name on both sides: the same
        let s = state(vec![sf("a.txt", "2")], vec![]);
        assert!(matches!(&plan(&s, &local(vec![lf("a.txt", "3")]), STAMP)[..], [Action::Conflict { .. }]));
    }

    #[test]
    fn an_edit_wins_over_a_delete() {
        // edited here, deleted there: uploaded as a new file
        let s = state(vec![], vec![bf("a.txt", "1")]);
        assert_eq!(plan(&s, &local(vec![lf("a.txt", "2")]), STAMP), vec![Action::Upload { path: "a.txt".into(), base: None }]);
        // deleted here, edited there: downloaded again
        let s = state(vec![sf("a.txt", "2")], vec![bf("a.txt", "1")]);
        assert!(matches!(&plan(&s, &local(vec![]), STAMP)[..], [Action::Download { .. }]));
    }

    #[test]
    fn skipped_paths_take_no_part() {
        let s = state(vec![sf("big.iso", "1")], vec![bf("big.iso", "1")]);
        let mut l = local(vec![]);
        l.skipped.insert("big.iso".into());
        assert_eq!(plan(&s, &l, STAMP), vec![], "not deleted on the server because it's missing from the scan");
    }

    #[test]
    fn empty_folders_go_both_ways() {
        // a new empty folder here
        let mut l = local(vec![]);
        l.folders = folders(&["new"]);
        assert_eq!(plan(&state(vec![], vec![]), &l, STAMP), vec![Action::MakeRemoteFolder { path: "new".into() }]);
        // a new marker there
        assert_eq!(plan(&state(vec![marker("m")], vec![]), &local(vec![]), STAMP), vec![Action::MakeLocalFolder { path: "m".into() }]);
        // a known marker deleted here
        let mut s = state(vec![marker("m")], vec![]);
        s.folders = folders(&["m"]);
        assert_eq!(plan(&s, &local(vec![]), STAMP), vec![Action::DeleteRemoteFolder { path: "m".into() }]);
        // a known folder gone there: removed here (if empty by then)
        let mut s = state(vec![], vec![]);
        s.folders = folders(&["m", "m/sub"]);
        let mut l = local(vec![]);
        l.folders = folders(&["m", "m/sub"]);
        assert_eq!(plan(&s, &l, STAMP), vec![
            Action::RemoveLocalFolder { path: "m/sub".into() },
            Action::RemoveLocalFolder { path: "m".into() },
        ]);
    }

    #[test]
    fn a_folder_emptied_by_the_server_isnt_sent_back() {
        // The portal deleted folder "d" with its file: the file goes here, and then the folder, which the
        // base knows; it's never offered to the server as a new empty folder.
        let mut s = state(vec![], vec![bf("d/f.txt", "1")]);
        s.folders = folders(&["d"]);
        let got = plan(&s, &local(vec![lf("d/f.txt", "1")]), STAMP);
        assert_eq!(got, vec![Action::DeleteLocal { path: "d/f.txt".into() }, Action::RemoveLocalFolder { path: "d".into() }]);
    }

    #[test]
    fn a_folder_with_new_files_here_isnt_marked() {
        let s = state(vec![], vec![]);
        let got = plan(&s, &local(vec![lf("d/f.txt", "1")]), STAMP);
        assert_eq!(got, vec![Action::Upload { path: "d/f.txt".into(), base: None }]);
    }

    #[test]
    fn a_folder_deleted_here_stays_when_the_server_added_to_it() {
        let mut s = state(vec![marker("m"), sf("m/new.txt", "1")], vec![]);
        s.folders = folders(&["m"]);
        let got = plan(&s, &local(vec![]), STAMP);
        assert_eq!(got, vec![Action::Download { path: "m/new.txt".into(), server_path: "m/new.txt".into(), sha256: "1".into(), size: 1 }]);
    }

    #[test]
    fn conflict_names() {
        let none = BTreeSet::new();
        assert_eq!(conflict_name("a.txt", STAMP, &none), "a (conflict PC-1 2026-12-14).txt");
        assert_eq!(conflict_name("d/Makefile", STAMP, &none), "d/Makefile (conflict PC-1 2026-12-14)");
        assert_eq!(conflict_name(".profile", STAMP, &none), ".profile (conflict PC-1 2026-12-14)");
        assert_eq!(conflict_name("x.tar.gz", "A:B", &none), "x.tar (conflict AB).gz");
        let taken = BTreeSet::from([key("a (conflict PC-1 2026-12-14).txt"), key("a (conflict PC-1 2026-12-14 2).txt")]);
        assert_eq!(conflict_name("a.txt", STAMP, &taken), "a (conflict PC-1 2026-12-14 3).txt");
    }

    #[test]
    fn two_conflicts_dont_share_a_copy_name() {
        // a copy of that name is on the server already (an earlier conflict the same day)
        let s = state(vec![sf("a.txt", "2"), sf("A (conflict PC-1 2026-12-14).txt", "x")], vec![bf("a.txt", "1")]);
        let mut l = local(vec![lf("a.txt", "3")]);
        l.files.extend([lf("a (conflict PC-1 2026-12-14).txt", "x")]);
        let got = plan(&s, &l, STAMP);
        assert!(got.iter().any(|a| matches!(a, Action::Conflict { copy, .. } if copy == "a (conflict PC-1 2026-12-14 2).txt")), "{got:?}");
    }

    #[test]
    fn a_state_file_from_before_restores_loads() {
        let st: State = serde_json::from_str(r#"{"revision":3,"server":{},"base":{},"folders":{}}"#).unwrap();
        assert_eq!((st.revision, st.epoch.as_str()), (3, ""));
    }

    #[test]
    fn server_folders_include_parents() {
        let s = state(vec![sf("a/b/c.txt", "1"), marker("e")], vec![]);
        assert_eq!(s.server_folders().into_values().collect::<Vec<_>>(), ["a", "a/b", "e"]);
    }
}
