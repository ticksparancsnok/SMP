// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Operating-system specific pieces behind one small interface. The core only calls
//! these functions; the Windows implementations live in win/, everything else
//! (Linux, used for development and tests) in generic.rs.

#[cfg(not(windows))]
mod generic;
#[cfg(not(windows))]
pub use generic::*;

#[cfg(windows)]
pub mod win;
#[cfg(windows)]
pub use win::*;

/// How the Windows service and its session helper talk (plain Rust, tested on Linux).
#[cfg(any(windows, test))]
pub mod helper_protocol;

/// Which folder the agent's identity and logs go in (Windows; tested on Linux).
#[cfg(any(windows, test))]
pub mod state_dir;

/// The service's log files, switched by size while writing (Windows; tested on Linux).
#[cfg(any(windows, test))]
pub mod log_file;
/// The plain-Rust parts of the Windows window (which mode to start in, the log tail).
#[cfg(any(windows, test))]
pub mod gui_core;

/// This program's path as it was started. main() asks first thing: an update renames
/// the running file later, and the path the OS reports may then change with it.
pub fn exe_path() -> std::path::PathBuf {
    started().0.clone()
}

/// The path this program was started from, and that file's size and modification time then.
fn started() -> &'static (std::path::PathBuf, Option<FileStamp>) {
    static EXE: std::sync::OnceLock<(std::path::PathBuf, Option<FileStamp>)> = std::sync::OnceLock::new();
    EXE.get_or_init(|| {
        let path = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("smp-agent"));
        let stamp = FileStamp::of(&path);
        (path, stamp)
    })
}

/// What tells this program's file from another one at the same path: its size and when it
/// was written (a rename keeps both; an update's new file has others).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    len: u64,
    modified: std::time::SystemTime,
}

impl FileStamp {
    pub fn of(path: &std::path::Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        Some(Self { len: meta.len(), modified: meta.modified().ok()? })
    }
}

/// The file to start another process of this very program from (the session helper, which
/// must speak the same pipe protocol as this process). While an update is installed the
/// running file is renamed and the new version put in its place: the path we were started
/// from then holds another program. So: the first of that path and the one the OS reports
/// now whose file is still ours. None: neither is (the update's restart is due any moment).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn own_program() -> Option<std::path::PathBuf> {
    let (path, stamp) = started();
    let now = std::env::current_exe().ok();
    match stamp {
        Some(stamp) => first_with_stamp(std::iter::once(path.clone()).chain(now), *stamp),
        None => now.or_else(|| Some(path.clone())), // couldn't tell at start: as before
    }
}

fn first_with_stamp(candidates: impl IntoIterator<Item = std::path::PathBuf>, stamp: FileStamp) -> Option<std::path::PathBuf> {
    candidates.into_iter().find(|p| FileStamp::of(p) == Some(stamp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_helper_is_started_from_whichever_file_is_still_this_program() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("smp-agent.exe");
        let old = dir.path().join("smp-agent.old.exe");
        std::fs::write(&exe, b"the running version").unwrap();
        let stamp = FileStamp::of(&exe).unwrap();
        assert_eq!(first_with_stamp([exe.clone(), old.clone()], stamp), Some(exe.clone()), "nothing changed");

        // an update: the running file is moved aside and the new one takes its place
        std::fs::rename(&exe, &old).unwrap();
        std::fs::write(&exe, b"the new version, another size").unwrap();
        assert_eq!(first_with_stamp([exe.clone(), old.clone()], stamp), Some(old.clone()), "the renamed file is ours");
        assert_eq!(first_with_stamp([exe.clone(), exe.clone()], stamp), None, "only the new one: none");
        std::fs::remove_file(&old).unwrap();
        assert_eq!(first_with_stamp([exe, old], stamp), None);
    }
}
