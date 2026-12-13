// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The log files of the Windows service, its session helpers and the update watcher (they
//! have no console): <name> and one older file, <name>.old. The size is checked while
//! writing, not only when the process starts: the service runs for weeks between restarts.
//!
//! Each log line is written in one piece (env_logger formats a record, then writes it), so
//! a file is only switched between lines.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;

/// A log file that moves itself to <name>.old once it holds `limit` bytes.
pub struct RotatingLog {
    path: PathBuf,
    file: File,
    /// What the file holds, as far as we know (other processes may write to it too:
    /// that only makes it switch a little later).
    size: u64,
    limit: u64,
}

impl RotatingLog {
    pub fn open(path: PathBuf, limit: u64) -> io::Result<Self> {
        let mut log = Self { file: append(&path)?, path, size: 0, limit };
        log.size = log.file.metadata().map_or(0, |m| m.len());
        if log.size >= limit {
            log.rotate()?;
        }
        Ok(log)
    }

    fn rotate(&mut self) -> io::Result<()> {
        let mut old = self.path.clone().into_os_string();
        old.push(".old");
        // (Windows: the file stays open meanwhile; Rust opens files so they can be renamed.)
        let _ = std::fs::rename(&self.path, old);
        self.file = append(&self.path)?;
        self.size = self.file.metadata().map_or(0, |m| m.len());
        Ok(())
    }
}

fn append(path: &PathBuf) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

impl Write for RotatingLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.size >= self.limit {
            // A log that can't switch files keeps writing to the one it has.
            let _ = self.rotate();
        }
        let n = self.file.write(buf)?;
        self.size += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_switches_to_a_new_file_while_writing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        let old = dir.path().join("agent.log.old");
        let mut log = RotatingLog::open(path.clone(), 100).unwrap();
        // whole lines, as env_logger writes them: 20 bytes each
        let line = |log: &mut RotatingLog, text: String| log.write_all(format!("{text:.<19}\n").as_bytes()).unwrap();
        for i in 0..10 {
            line(&mut log, format!("line {i:02} "));
        }
        log.flush().unwrap();
        // 5 lines (100 bytes) filled the first file; the 6th went to a new one
        let first = std::fs::read_to_string(&old).unwrap();
        assert_eq!(first.lines().count(), 5);
        assert!(first.starts_with("line 00") && first.ends_with("line 04 ...........\n"), "{first}");
        assert!(std::fs::read_to_string(&path).unwrap().starts_with("line 05"));

        // the next switch replaces the older file: at most two files
        for _ in 0..3 {
            line(&mut log, "more ".into());
        }
        assert!(std::fs::read_to_string(&old).unwrap().starts_with("line 05"));
        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 2, "{names:?}");
    }

    #[test]
    fn a_full_file_from_an_earlier_run_is_switched_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("helper.log");
        std::fs::write(&path, vec![b'x'; 150]).unwrap();
        let mut log = RotatingLog::open(path.clone(), 100).unwrap();
        log.write_all(b"new\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new\n");
        assert_eq!(std::fs::metadata(dir.path().join("helper.log.old")).unwrap().len(), 150);

        // a smaller one is appended to
        let mut log = RotatingLog::open(path.clone(), 100).unwrap();
        log.write_all(b"again\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new\nagain\n");
    }
}
