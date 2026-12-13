// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Which folder the agent keeps its identity and logs in (Windows: under C:\ProgramData).
//!
//! Anyone may create folders in C:\ProgramData, and whoever creates one owns it. A
//! student who makes C:\ProgramData\SMP before the agent is installed would own the
//! agent's folder: an owner can always change its permissions back, read the device key
//! (and the SYSTEM service would be writing into a folder they control). So:
//!
//!   1. The folder the agent was installed into: the first of SMP, SMP-1, SMP-2, ...
//!      (then the fallback under Program Files) that is ours and holds the agent's
//!      identity (agent.json). Only SYSTEM and administrators can write into our own
//!      folders, so nobody else can make one look like this.
//!   2. Not installed yet: SMP, SMP-1, SMP-2, ...: the first one that is ours (a real
//!      folder, not a link, owned by SYSTEM or Administrators) or doesn't exist yet
//!      (then it's created with that owner and SYSTEM/Administrators-only permissions
//!      in one step).
//!
//! So an update or restart never moves the agent. Without step 1, a student who made
//! SMP before the install (the agent then lives in SMP-1) could delete it later: at the
//! next start SMP would be missing, so it would be created and chosen, without the
//! identity. A folder someone else made is skipped and left alone (it is reported in
//! the log).
//!
//! Plain Rust with the file system checks passed in, so it's tested here; the Windows
//! checks are in win/security.rs.

use std::io;
use std::path::{Path, PathBuf};

/// What's at a candidate path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum Found {
    Missing,
    /// a real folder owned by SYSTEM or Administrators
    Ours,
    /// someone else's folder, a link/junction, or a file
    Foreign,
}

/// How many SMP-n names are tried before giving up.
const MAX_CANDIDATES: usize = 10;

pub fn candidate(base: &Path, n: usize) -> PathBuf {
    if n == 0 {
        base.join("SMP")
    } else {
        base.join(format!("SMP-{n}"))
    }
}

/// The file in the agent's folder that holds its identity (core/state.rs).
#[cfg_attr(not(windows), allow(dead_code))]
pub const STATE_FILE: &str = "agent.json";

/// The folder to use under `base` (or `fallback`, a folder the agent may have been
/// installed into when every name was taken), and notes for the log (folders skipped
/// and why). `holds_state`: is the agent's identity in this folder? None only if every
/// candidate is taken or can't be created (the caller then creates `fallback`).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn choose(
    base: &Path,
    fallback: &Path,
    mut inspect: impl FnMut(&Path) -> Found,
    mut holds_state: impl FnMut(&Path) -> bool,
    mut create: impl FnMut(&Path) -> io::Result<()>,
) -> (Option<PathBuf>, Vec<String>) {
    let mut notes = vec![];
    let skipped = |path: &Path| format!("{} isn't SMP's own (made by someone else, or a link): not using it", path.display());

    // 1. the folder the agent was installed into
    for path in (0..MAX_CANDIDATES).map(|n| candidate(base, n)).chain([fallback.to_path_buf()]) {
        match inspect(&path) {
            Found::Ours if holds_state(&path) => return (Some(path), notes),
            Found::Foreign if path != fallback => notes.push(skipped(&path)),
            _ => {}
        }
    }
    notes.clear(); // step 2 says it again

    // 2. not installed yet: the first free or own name
    for n in 0..MAX_CANDIDATES {
        let path = candidate(base, n);
        // A few rounds: if creating fails because someone made it just now, look again.
        for _ in 0..3 {
            match inspect(&path) {
                Found::Ours => return (Some(path), notes),
                Found::Foreign => {
                    notes.push(skipped(&path));
                    break;
                }
                Found::Missing => match create(&path) {
                    Ok(()) => return (Some(path), notes),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        notes.push(format!("can't create {}: {e}", path.display()));
                        break;
                    }
                },
            }
        }
    }
    (None, notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// A pretend file system: name -> what's there; creating makes it ours. `installed`:
    /// the folders that hold an agent.json. The fallback folder is called "data".
    fn run_with(start: &[(&str, Found)], installed: &[&str]) -> (Option<String>, usize, HashMap<String, Found>) {
        let fs = RefCell::new(start.iter().map(|(k, v)| (k.to_string(), *v)).collect::<HashMap<_, _>>());
        let name = |p: &Path| p.file_name().unwrap().to_string_lossy().into_owned();
        let (chosen, notes) = choose(
            Path::new("/data"),
            Path::new("/programs/SMP/data"),
            |p| *fs.borrow().get(&name(p)).unwrap_or(&Found::Missing),
            |p| installed.contains(&name(p).as_str()),
            |p| {
                fs.borrow_mut().insert(name(p), Found::Ours);
                Ok(())
            },
        );
        (chosen.map(|p| name(&p)), notes.len(), fs.into_inner())
    }

    fn run(start: &[(&str, Found)]) -> (Option<String>, usize, HashMap<String, Found>) {
        run_with(start, &[])
    }

    #[test]
    fn a_fresh_machine_gets_smp() {
        assert_eq!(run(&[]).0.as_deref(), Some("SMP"));
    }

    #[test]
    fn a_folder_someone_else_made_is_skipped() {
        let (chosen, notes, _) = run(&[("SMP", Found::Foreign)]);
        assert_eq!((chosen.as_deref(), notes), (Some("SMP-1"), 1));
        let (chosen, ..) = run(&[("SMP", Found::Foreign), ("SMP-1", Found::Foreign)]);
        assert_eq!(chosen.as_deref(), Some("SMP-2"));
    }

    #[test]
    fn every_start_finds_the_same_folder() {
        // first start: SMP was squatted, SMP-1 is created and ours from then on
        let (first, _, fs) = run(&[("SMP", Found::Foreign)]);
        let state: Vec<_> = fs.into_iter().collect();
        let refs: Vec<(&str, Found)> = state.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        // restart / update: the same one, not SMP-2
        assert_eq!(run(&refs).0, first);
        // our own SMP (the normal case) stays SMP
        assert_eq!(run(&[("SMP", Found::Ours)]).0.as_deref(), Some("SMP"));
    }

    #[test]
    fn someone_creating_it_at_the_same_moment_is_handled() {
        let tries = RefCell::new(0);
        let (chosen, _) = choose(
            Path::new("/data"),
            Path::new("/programs/SMP/data"),
            |p| match (p.ends_with("SMP"), *tries.borrow()) {
                (true, 0) => Found::Missing,
                (true, _) => Found::Foreign, // a student made it between the look and the create
                (false, _) => Found::Missing,
            },
            |_| false,
            |p| {
                if p.ends_with("SMP") {
                    *tries.borrow_mut() += 1;
                    Err(io::Error::from(io::ErrorKind::AlreadyExists))
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(chosen, Some(PathBuf::from("/data/SMP-1")));
    }

    #[test]
    fn the_folder_with_the_identity_is_kept_when_a_squatted_one_goes_away() {
        use Found::*;
        // installed into SMP-1 (SMP was someone else's)
        let (chosen, notes, _) = run_with(&[("SMP", Foreign), ("SMP-1", Ours)], &["SMP-1"]);
        assert_eq!((chosen.as_deref(), notes), (Some("SMP-1"), 1));
        // they deleted SMP: still SMP-1, and nothing is created
        let (chosen, _, fs) = run_with(&[("SMP-1", Ours)], &["SMP-1"]);
        assert_eq!(chosen.as_deref(), Some("SMP-1"));
        assert!(!fs.contains_key("SMP"), "no new, empty SMP folder");
        // a PC where that already happened (an empty SMP of ours was made): back to SMP-1
        assert_eq!(run_with(&[("SMP", Ours), ("SMP-1", Ours)], &["SMP-1"]).0.as_deref(), Some("SMP-1"));
        // the fallback under Program Files, after every name was taken at install
        assert_eq!(run_with(&[("SMP-2", Ours), ("data", Ours)], &["data"]).0.as_deref(), Some("data"));
        // someone else's folder never counts, whatever is in it
        assert_eq!(run_with(&[("SMP", Foreign)], &["SMP"]).0.as_deref(), Some("SMP-1"));
        assert_eq!(run_with(&[("data", Foreign)], &["data"]).0.as_deref(), Some("SMP"));
        // both ours with an identity: the first, as before
        assert_eq!(run_with(&[("SMP", Ours), ("SMP-1", Ours)], &["SMP", "SMP-1"]).0.as_deref(), Some("SMP"));
    }
}
