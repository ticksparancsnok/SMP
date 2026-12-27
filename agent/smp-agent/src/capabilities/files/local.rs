// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The local side: Documents\SMP read and written with std::fs. On Windows every call here runs while the
//! worker impersonates the logged-on user (mod.rs), so Windows checks the user's own rights and the files
//! they get are theirs; nothing here runs with the service's.
//!
//! Links (symbolic links, junctions, any reparse point) are never followed, neither by the scan nor on
//! the way to a file that's written: what's synced is what's really in the folder.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

use super::plan::{key, parents};
use crate::core::identity::hex;

/// Partial downloads, in the synced folder itself (a rename within one volume can't fail halfway).
/// The server refuses this name for a user's own files.
pub const WORK_DIR: &str = ".smp-sync";
/// The server's limits (smp/modules/files/storage.py), checked here first so a name it would refuse is
/// skipped with a notice instead of failing on every pass.
const MAX_DEPTH: usize = 8;
pub const MAX_NAME: usize = 255;
pub const MAX_PATH: usize = 400;
const RESERVED: &[&str] = &["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];

/// A file the scan found (not hashed yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub path: String,
    pub size: u64,
    pub modified_ns: u128,
}

/// Why a file is left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skip {
    TooLarge { path: String },
    BadName { path: String },
}

#[derive(Debug, Default)]
pub struct Scan {
    pub files: BTreeMap<String, Found>,
    pub folders: BTreeMap<String, String>,
    pub skipped: Vec<Skip>,
    /// Keys of what is there but not looked at: hidden and system ones, links, Office's and Explorer's own files,
    /// what can't be read now. Of a folder, everything in it too.
    pub hidden: BTreeSet<String>,
}

/// Why a scan gave up.
#[derive(Debug)]
pub enum ScanError {
    TooMany,
    Io(anyhow::Error),
}

/// Why the server would refuse this path (see smp/modules/files/storage.py `clean_path`), if it would.
pub fn name_problem(path: &str) -> Option<&'static str> {
    if path.chars().count() > MAX_PATH {
        return Some("too_long");
    }
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() > MAX_DEPTH + 1 {
        return Some("too_deep");
    }
    for part in &parts {
        if part.is_empty() || *part == "." || *part == ".." {
            return Some("empty_part");
        }
        if part.chars().count() > MAX_NAME {
            return Some("name_too_long");
        }
        if part.chars().any(|c| "<>:\"|?*\\".contains(c) || (c as u32) < 32 || c as u32 == 127) {
            return Some("bad_character");
        }
        if part.ends_with(['.', ' ']) {
            return Some("trailing_dot_or_space");
        }
        let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ').to_uppercase();
        let numbered = |prefix: &str| {
            stem.strip_prefix(prefix).is_some_and(|n| n.chars().count() == 1 && "123456789¹²³".contains(n))
        };
        if RESERVED.contains(&stem.as_str()) || numbered("COM") || numbered("LPT") {
            return Some("reserved_name");
        }
    }
    if key(parts[0]) == WORK_DIR {
        return Some("reserved_name");
    }
    None
}

/// Files nobody means to sync: Office's lock and temporary files, Explorer's.
fn ignored(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.starts_with("~$")
        || lower.starts_with(".~lock.")
        || (lower.starts_with("~wr") && lower.ends_with(".tmp"))
        || matches!(lower.as_str(), "desktop.ini" | "thumbs.db" | ".ds_store")
}

/// A link of any kind (not followed), or on Windows a hidden or system file (Office's own, Windows').
fn not_ours(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const HIDDEN: u32 = 0x2;
        const SYSTEM: u32 = 0x4;
        const REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & (HIDDEN | SYSTEM | REPARSE_POINT) != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

fn modified_ns(meta: &fs::Metadata) -> u128 {
    meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos())
}

/// Everything in `root` (which exists), at most `max_files` files; files over `max_bytes` and names the
/// server refuses are listed as skipped.
pub fn scan(root: &Path, max_files: usize, max_bytes: u64) -> Result<Scan, ScanError> {
    let mut out = Scan::default();
    let mut todo = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = todo.pop() {
        let entries = fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display())).map_err(ScanError::Io)?;
        for entry in entries {
            let entry = entry.with_context(|| format!("reading {}", dir.display())).map_err(ScanError::Io)?;
            let Ok(name) = entry.file_name().into_string() else { continue }; // not Unicode: can't be named on the server
            if rel.is_empty() && key(&name) == WORK_DIR {
                continue;
            }
            let path = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            // Left out, but there: a file that was synced and is hidden now must not read as deleted.
            let meta = match entry.path().symlink_metadata() {
                Ok(meta) if !ignored(&name) && !not_ours(&meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue, // gone meanwhile
                _ => {
                    out.hidden.insert(key(&path));
                    continue;
                }
            };
            if meta.is_dir() {
                if name_problem(&path).is_some() {
                    out.skipped.push(Skip::BadName { path: path.clone() });
                    continue;
                }
                out.folders.insert(key(&path), path.clone());
                todo.push((entry.path(), path));
            } else if meta.is_file() {
                if name_problem(&path).is_some() {
                    out.skipped.push(Skip::BadName { path });
                } else if meta.len() > max_bytes {
                    out.skipped.push(Skip::TooLarge { path });
                } else {
                    if out.files.len() >= max_files {
                        return Err(ScanError::TooMany);
                    }
                    out.files.insert(key(&path), Found { path, size: meta.len(), modified_ns: modified_ns(&meta) });
                }
            }
        }
    }
    Ok(out)
}

/// `root` joined with a "/"-separated path, which must be one the server accepts (no ".." etc.).
pub fn full_path(root: &Path, path: &str) -> Result<PathBuf> {
    if let Some(problem) = name_problem(path) {
        bail!("refusing the path {path:?} ({problem})");
    }
    Ok(path.split('/').fold(root.to_path_buf(), |p, part| p.join(part)))
}

/// Size and time of a file now (None: it's gone).
pub fn stat(root: &Path, path: &str) -> Result<Option<(u64, u128)>> {
    match full_path(root, path)?.symlink_metadata() {
        Ok(m) if m.is_file() && !not_ours(&m) => Ok(Some((m.len(), modified_ns(&m)))),
        Ok(_) => bail!("{path} isn't a plain file"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {path}")),
    }
}

/// A file's content and SHA-256 (hex), at most `max_bytes`.
pub fn read(root: &Path, path: &str, max_bytes: u64) -> Result<(Vec<u8>, String)> {
    let full = full_path(root, path)?;
    let mut bytes = vec![];
    fs::File::open(&full)
        .and_then(|f| f.take(max_bytes + 1).read_to_end(&mut bytes))
        .with_context(|| format!("reading {path}"))?;
    if bytes.len() as u64 > max_bytes {
        bail!("{path} grew past {max_bytes} bytes");
    }
    let sha = hex(&Sha256::digest(&bytes));
    Ok((bytes, sha))
}

/// The folders on the way to `path` (below `root`) are real folders, not links: create the missing ones.
fn make_parents(root: &Path, path: &str) -> Result<()> {
    for parent in parents(path) {
        make_folder(root, parent)?;
    }
    Ok(())
}

/// A folder (and those above it); an existing one is fine, a link or a file there is refused.
pub fn make_folder(root: &Path, path: &str) -> Result<()> {
    let mut at = root.to_path_buf();
    for part in path.split('/') {
        at.push(part);
        match at.symlink_metadata() {
            Ok(m) if m.is_dir() && !not_ours(&m) => {}
            Ok(_) => bail!("{} is in the way (not a plain folder)", at.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&at).with_context(|| format!("creating {}", at.display()))?;
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", at.display())),
        }
    }
    full_path(root, path).map(|_| ())
}

/// Write a downloaded file: to the work folder first, then renamed over `path`, but only if the file
/// there is still the one the plan saw (`expect`: its size and time, None: no file). Returns the new
/// file's size and time.
pub fn write(root: &Path, path: &str, bytes: &[u8], expect: Option<(u64, u128)>) -> Result<(u64, u128)> {
    let target = full_path(root, path)?;
    make_parents(root, path)?;
    let work = root.join(WORK_DIR);
    match work.symlink_metadata() {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
        Ok(_) => bail!("{} is in the way", work.display()),
        Err(_) => fs::create_dir(&work).with_context(|| format!("creating {}", work.display()))?,
    }
    let part = work.join(format!("{:016x}.part", rand_u64()));
    let written = (|| -> Result<()> {
        let mut f = fs::File::create(&part).with_context(|| format!("creating {}", part.display()))?;
        f.write_all(bytes).and_then(|()| f.sync_all()).with_context(|| format!("writing {}", part.display()))?;
        drop(f);
        if stat(root, path)? != expect {
            bail!("{path} changed meanwhile; next pass");
        }
        fs::rename(&part, &target).with_context(|| format!("replacing {path} (open in a program?)"))?;
        mark_downloaded(&target);
        Ok(())
    })();
    if written.is_err() {
        let _ = fs::remove_file(&part);
    }
    written?;
    stat(root, path)?.with_context(|| format!("{path} is gone right after writing it"))
}

/// Windows asks before it runs a program that came from here, as for any download (Mark of the Web).
fn mark_downloaded(target: &Path) {
    #[cfg(windows)]
    {
        let mut stream = target.as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        if let Err(e) = fs::write(PathBuf::from(stream), b"[ZoneTransfer]\r\nZoneId=3\r\n") {
            log::debug!("couldn't mark {} as downloaded: {e}", target.display());
        }
    }
    #[cfg(not(windows))]
    let _ = target;
}

/// Delete a file, only if it's still the one the plan saw.
pub fn delete(root: &Path, path: &str, expect: (u64, u128)) -> Result<()> {
    match stat(root, path)? {
        None => Ok(()),
        Some(now) if now == expect => fs::remove_file(full_path(root, path)?).with_context(|| format!("deleting {path}")),
        Some(_) => bail!("{path} changed meanwhile; next pass"),
    }
}

/// Rename a file (a conflict copy); the new name must be free.
pub fn rename(root: &Path, from: &str, to: &str) -> Result<()> {
    let target = full_path(root, to)?;
    if target.symlink_metadata().is_ok() {
        bail!("{to} exists already");
    }
    make_parents(root, to)?;
    fs::rename(full_path(root, from)?, &target).with_context(|| format!("renaming {from} (open in a program?)"))
}

/// Remove a folder if it's empty (else leave it: it has something new or unsynced).
pub fn remove_folder_if_empty(root: &Path, path: &str) -> Result<bool> {
    let full = full_path(root, path)?;
    match full.symlink_metadata() {
        Ok(m) if m.is_dir() && !not_ours(&m) => {}
        _ => return Ok(false),
    }
    if fs::read_dir(&full).with_context(|| format!("reading {path}"))?.next().is_some() {
        return Ok(false);
    }
    fs::remove_dir(&full).with_context(|| format!("removing {path}"))?;
    Ok(true)
}

/// Hash a file the scan found.
pub fn hash(root: &Path, path: &str, max_bytes: u64) -> Result<String> {
    read(root, path, max_bytes).map(|(_, sha)| sha)
}

fn rand_u64() -> u64 {
    use rand_core::{OsRng, RngCore};
    OsRng.next_u64()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_the_server_refuses() {
        for ok in ["a.txt", "notes/essay.docx", "Ünnepek/ő.txt", "a/b/c/d/e/f/g/h/i.txt", "COM10.txt", "console.txt", ".profile"] {
            assert_eq!(name_problem(ok), None, "{ok}");
        }
        let bad = [
            ("a/b/c/d/e/f/g/h/i/j.txt", "too_deep"),
            ("a:b", "bad_character"),
            ("a\u{1}", "bad_character"),
            ("x/y.", "trailing_dot_or_space"),
            ("y ", "trailing_dot_or_space"),
            ("con", "reserved_name"),
            ("d/NUL.txt", "reserved_name"),
            ("lpt1 .txt", "reserved_name"),
            ("COM²", "reserved_name"),
            (".smp-sync/x", "reserved_name"),
            ("a//b", "empty_part"),
            ("../x", "empty_part"),
        ];
        for (path, why) in bad {
            assert_eq!(name_problem(path), Some(why), "{path}");
        }
        assert_eq!(name_problem(&"x".repeat(256)), Some("name_too_long"));
        assert_eq!(name_problem(&["y".repeat(200), "z".repeat(201)].join("/")), Some("too_long"));
    }

    #[test]
    fn scan_lists_files_folders_and_skips() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("notes/empty")).unwrap();
        fs::write(root.join("notes/a.txt"), b"hello").unwrap();
        fs::write(root.join("big.bin"), vec![0u8; 11]).unwrap();
        fs::write(root.join("~$a.docx"), b"lock").unwrap();
        #[cfg(not(windows))] // Windows drops the dot: it would be a good file named "bad"
        fs::write(root.join("bad."), b"x").unwrap();
        fs::create_dir_all(root.join(WORK_DIR)).unwrap();
        fs::write(root.join(WORK_DIR).join("x.part"), b"partial").unwrap();
        let s = scan(root, 10, 10).unwrap();
        assert_eq!(s.files.keys().collect::<Vec<_>>(), ["notes/a.txt"]);
        assert_eq!(s.files["notes/a.txt"].size, 5);
        assert_eq!(s.folders.values().collect::<Vec<_>>(), ["notes", "notes/empty"]);
        assert!(s.skipped.contains(&Skip::TooLarge { path: "big.bin".into() }));
        assert!(matches!(scan(root, 0, 10), Err(ScanError::TooMany)));
    }

    #[cfg(unix)]
    #[test]
    fn links_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), b"s").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), dir.path().join("f.txt")).unwrap();
        let s = scan(dir.path(), 10, 10).unwrap();
        assert!(s.files.is_empty() && s.folders.is_empty());
        assert_eq!(s.hidden.iter().collect::<Vec<_>>(), ["f.txt", "link"]);
        // nor written through
        assert!(write(dir.path(), "link/new.txt", b"x", None).is_err());
        assert!(!outside.path().join("new.txt").exists());
    }

    #[test]
    fn write_replaces_only_what_the_plan_saw() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (size, time) = write(root, "d/a.txt", b"one", None).unwrap();
        assert_eq!(fs::read(root.join("d/a.txt")).unwrap(), b"one");
        assert_eq!(size, 3);
        // the plan saw no file, but there is one now: not overwritten
        assert!(write(root, "d/a.txt", b"two", None).is_err());
        write(root, "d/a.txt", b"two", Some((size, time))).unwrap();
        assert_eq!(fs::read(root.join("d/a.txt")).unwrap(), b"two");
        assert_eq!(fs::read_dir(root.join(WORK_DIR)).unwrap().count(), 0, "no partial file left");
        // delete checks the same way
        assert!(delete(root, "d/a.txt", (99, 0)).is_err());
        let now = stat(root, "d/a.txt").unwrap().unwrap();
        delete(root, "d/a.txt", now).unwrap();
        assert!(remove_folder_if_empty(root, "d").unwrap());
        assert!(full_path(root, "../x").is_err());
    }

    #[test]
    fn rename_and_read() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "a.txt", b"abc", None).unwrap();
        rename(root, "a.txt", "sub/b.txt").unwrap();
        let (bytes, sha) = read(root, "sub/b.txt", 10).unwrap();
        assert_eq!(bytes, b"abc");
        assert_eq!(sha, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert!(read(root, "sub/b.txt", 2).is_err());
        write(root, "c.txt", b"", None).unwrap();
        assert!(rename(root, "c.txt", "sub/b.txt").is_err(), "never over another file");
    }
}
