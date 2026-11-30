// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Putting the embedded wintun.dll on disk (Windows loads it from there; the code that
//! loads it is platform/win/tunnel.rs). The bytes are written exactly as they were
//! downloaded and embedded at build time (tools/fetch-wintun.sh checks their SHA-256):
//! Wintun's licence forbids modifying the DLL. The file is rewritten only when it is
//! missing or its SHA-256 differs (an older agent left an older one, or somebody
//! changed it), so each new agent version brings its own copy along with the single exe.

use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// `dir`/`name` holds exactly `bytes` afterwards; returns its path. A rewrite goes
/// through a temporary file and a rename, so a power cut leaves no half a DLL.
pub fn ensure(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    let path = dir.join(name);
    let wanted = Sha256::digest(bytes);
    if std::fs::read(&path).map(|have| Sha256::digest(&have) == wanted).unwrap_or(false) {
        return Ok(path);
    }
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{name}.tmp"));
    std::fs::write(&tmp, bytes)?;
    // A loaded DLL can't be replaced on Windows (sharing violation): the error says so.
    std::fs::rename(&tmp, &path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_when_missing_untouched_when_identical_rewritten_when_different() {
        let dir = tempfile::tempdir().unwrap();
        let path = ensure(dir.path(), "wintun.dll", b"ONE").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"ONE");

        let before = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        ensure(dir.path(), "wintun.dll", b"ONE").unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(), before, "identical: not rewritten");

        std::fs::write(&path, b"tampered").unwrap();
        ensure(dir.path(), "wintun.dll", b"ONE").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"ONE", "different: put back");

        ensure(dir.path(), "wintun.dll", b"TWO").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"TWO", "a newer agent brings its own copy");
        assert!(!dir.path().join("wintun.dll.tmp").exists());
    }

    #[test]
    fn creates_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let path = ensure(&dir.path().join("a").join("b"), "wintun.dll", b"X").unwrap();
        assert!(path.exists());
    }
}
