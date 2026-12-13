// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The plain-Rust parts of the Windows window (win/gui.rs), so Linux tests cover them.

use std::ffi::OsString;
use std::io::{self, Read, Seek, SeekFrom};

/// Started with no arguments (a double-click, the Start menu) opens the window; any argument
/// at all is the command line, exactly as before (`install --server X` stays silent: the
/// repair GPO's boot script relies on it).
pub fn starts_gui(args: &[OsString]) -> bool {
    args.len() <= 1
}

/// The last `max_lines` lines of a log, reading at most `max_bytes` from its end (a log can be
/// megabytes), joined with CR LF as an edit control wants them.
pub fn log_tail<R: Read + Seek>(file: &mut R, max_lines: usize, max_bytes: u64) -> io::Result<String> {
    let len = file.seek(SeekFrom::End(0))?;
    let start = len.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.by_ref().take(max_bytes).read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<&str> = text.lines().collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0); // cut in the middle
    }
    let skip = lines.len().saturating_sub(max_lines);
    Ok(lines[skip..].join("\r\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn no_arguments_open_the_window_any_argument_is_the_command_line() {
        assert!(starts_gui(&args(&["smp-agent.exe"])));
        assert!(!starts_gui(&args(&["smp-agent.exe", "install", "--server", "x"])));
        assert!(!starts_gui(&args(&["smp-agent.exe", "install", "--silent"])));
        assert!(!starts_gui(&args(&["smp-agent.exe", "--help"])));
    }

    #[test]
    fn the_tail_is_the_last_lines_with_crlf() {
        let log: String = (1..=10).map(|i| format!("line {i}\n")).collect();
        assert_eq!(log_tail(&mut Cursor::new(log.as_bytes()), 3, 1000).unwrap(), "line 8\r\nline 9\r\nline 10");
        assert_eq!(log_tail(&mut Cursor::new(b"".as_slice()), 3, 1000).unwrap(), "");
        assert_eq!(log_tail(&mut Cursor::new(b"one\r\ntwo".as_slice()), 5, 1000).unwrap(), "one\r\ntwo");
    }

    #[test]
    fn a_huge_log_is_read_only_from_its_end_and_the_cut_line_is_dropped() {
        let log: String = (1..=100_000).map(|i| format!("line {i}\n")).collect();
        let tail = log_tail(&mut Cursor::new(log.as_bytes()), 500, 4096).unwrap();
        let lines: Vec<&str> = tail.split("\r\n").collect();
        assert!(lines.len() < 500, "limited by the bytes");
        assert_eq!(lines.last(), Some(&"line 100000"));
        assert!(lines[0].starts_with("line ") && lines[0].len() >= 6, "never a cut line: {:?}", lines[0]);
        assert!(tail.len() <= 4096 + lines.len(), "the CRs are the only growth");
    }

    #[test]
    fn bytes_that_are_not_utf8_do_not_fail() {
        let tail = log_tail(&mut Cursor::new([b'a', 0xFF, b'\n', b'b'].as_slice()), 5, 100).unwrap();
        assert!(tail.ends_with("\r\nb"));
    }
}
