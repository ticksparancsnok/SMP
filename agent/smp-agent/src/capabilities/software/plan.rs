// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The decisions, without doing anything: what to do with a package, which command
//! line runs, what an installer's exit code means. Kept free of I/O so it's all
//! unit-tested on Linux (the doing is in mod.rs and the platform).

use std::path::Path;

use super::config::{Action, Kind, Package};

/// What a package needs on this computer, given whether it's installed now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Installed, and it's the file we installed ourselves: nothing to do.
    UpToDate,
    /// Installed, but not by us (by hand, an image, another tool): take it as it is.
    Adopt,
    /// Not installed, or we installed an older file of this package: install this one.
    Install,
    /// To be removed and still there.
    Remove,
    /// To be removed and not there (any more).
    Gone,
}

/// `installed`: what the detection rule says now. `installed_sha256`: the file this
/// agent last installed for the package (None: never, or forgotten after removal).
pub fn decide(action: Action, installed: bool, installed_sha256: Option<&str>, current_sha256: &str) -> Step {
    match (action, installed) {
        (Action::Install, false) => Step::Install,
        (Action::Install, true) => match installed_sha256 {
            Some(sha) if sha == current_sha256 => Step::UpToDate,
            // A new file for the package = a new version: install it over the old one.
            // (The detection rule may well find the old version, e.g. a file rule.)
            Some(_) => Step::Install,
            None => Step::Adopt,
        },
        (Action::Remove, true) => Step::Remove,
        (Action::Remove, false) => Step::Gone,
    }
}

/// Is the version `have` (e.g. a DisplayVersion read from the registry) at least `want`?
/// Compared number by number: the runs of digits in each, in order, so "24.9" < "24.10",
/// "24.08" = "24.8" = "24.8.0", and "v3.0.21" is 3, 0, 21. Whatever isn't a digit only
/// separates the numbers. Data without a single digit is no version: false.
pub fn version_at_least(have: &str, want: &str) -> bool {
    use std::cmp::Ordering;
    fn numbers(text: &str) -> Vec<&str> {
        text.split(|c: char| !c.is_ascii_digit()).filter(|n| !n.is_empty()).map(|n| n.trim_start_matches('0')).collect()
    }
    // Two runs of digits without their leading zeros: the longer is bigger, else as text.
    let compare = |a: &str, b: &str| a.len().cmp(&b.len()).then_with(|| a.cmp(b));
    let (have, want) = (numbers(have), numbers(want));
    if have.is_empty() {
        return false;
    }
    for i in 0..have.len().max(want.len()) {
        // a missing number is 0: "24.8" is "24.8.0"
        match compare(have.get(i).copied().unwrap_or(""), want.get(i).copied().unwrap_or("")) {
            Ordering::Equal => continue,
            other => return other == Ordering::Greater,
        }
    }
    true
}

/// A file's version as its version resource holds it (VS_FIXEDFILEINFO's dwFileVersionMS
/// and dwFileVersionLS: four 16-bit numbers) -> "a.b.c.d", as Explorer's Details tab shows it.
#[cfg_attr(not(windows), allow(dead_code))] // version resources are read on Windows only
pub fn file_version_text(ms: u32, ls: u32) -> String {
    format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff)
}

/// Does a file rule find the program? `version`: the file's version (None: the file has no
/// version resource, or it couldn't be read). Without `min_version` the file only has to
/// exist. With one, a file whose version can't be read counts as not installed: we can't
/// tell it from an older copy someone put there by hand, and taking that as the package
/// would leave the old program in place for good, while installing over it is what the
/// admin asked for. A rule naming a file that has no version at all then fails after the
/// installation ("the detection rule doesn't find the program: check the rule"), and is
/// fixed by dropping its minimum version.
pub fn file_rule_matches(exists: bool, version: Option<&str>, min_version: Option<&str>) -> bool {
    match min_version {
        None => exists,
        Some(want) => exists && version.is_some_and(|have| version_at_least(have.trim(), want.trim())),
    }
}

/// A program to start: `args` are quoted the normal way (paths with spaces), `raw` is
/// the admin's text, passed on exactly as typed (installers parse their own command
/// lines, often not the way Windows quoting expects). No shell is involved, so `raw`
/// can't run other commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// May contain %VARIABLES% (the platform expands them).
    pub program: String,
    pub args: Vec<String>,
    pub raw: String,
}

/// Windows Installer, quietly and never restarting by itself (SMP decides that), with a
/// verbose log for when something fails.
pub const MSIEXEC: &str = r"%SystemRoot%\System32\msiexec.exe";

pub fn install_invocation(p: &Package, file: &Path, log: &Path) -> Invocation {
    match p.kind {
        Kind::Msi => Invocation {
            program: MSIEXEC.into(),
            args: vec![
                "/i".into(),
                file.display().to_string(),
                "/qn".into(),
                "/norestart".into(),
                "/l*v".into(),
                log.display().to_string(),
            ],
            raw: p.install_args.trim().to_string(),
        },
        Kind::Exe => Invocation { program: file.display().to_string(), args: vec![], raw: p.install_args.trim().to_string() },
    }
}

/// How to remove it: `msiexec /x {product code}` for an .msi, the admin's uninstall
/// command for an .exe. Err: there's no way (no product code / no command).
pub fn uninstall_invocation(p: &Package, product_code: Option<&str>, log: &Path) -> Result<Invocation, String> {
    match p.kind {
        Kind::Msi => {
            let code = product_code.ok_or("the package's product code is unknown")?;
            Ok(Invocation {
                program: MSIEXEC.into(),
                args: vec!["/x".into(), code.into(), "/qn".into(), "/norestart".into(), "/l*v".into(), log.display().to_string()],
                raw: String::new(),
            })
        }
        Kind::Exe => {
            let (program, raw) = split_command(&p.uninstall_command).ok_or("the package has no uninstall command")?;
            if !p.uninstall_command.trim_start().starts_with('"') && !unquoted_program_is_whole(&program) {
                return Err(format!(
                    "the uninstall command's program path must be in quotes (\"...\") if it may contain spaces: \
                     without them Windows would start {program}"
                ));
            }
            Ok(Invocation { program, args: vec![], raw })
        }
    }
}

/// An unquoted program ends at the first space. That is only certainly the whole program if
/// it is a bare name (`msiexec`) or a path that ends in `.exe`: `C:\Program Files\X\un.exe`
/// would start `C:\Program` (or `C:\Program.exe`, which anyone may be able to create there).
fn unquoted_program_is_whole(program: &str) -> bool {
    let is_path = program.contains(['\\', '/', ':']);
    !is_path || program.to_ascii_lowercase().ends_with(".exe")
}

/// `"C:\Program Files\X\uninst.exe" /S` -> (`C:\Program Files\X\uninst.exe`, `/S`):
/// the program is the quoted part, or everything up to the first space.
pub fn split_command(command: &str) -> Option<(String, String)> {
    let command = command.trim();
    let (program, rest) = if let Some(quoted) = command.strip_prefix('"') {
        let end = quoted.find('"')?;
        (&quoted[..end], &quoted[end + 1..])
    } else {
        command.split_once(' ').unwrap_or((command, ""))
    };
    let program = program.trim();
    (!program.is_empty()).then(|| (program.to_string(), rest.trim().to_string()))
}

/// What an installer's exit code means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Done { restart_needed: bool },
    /// Another installation is running (Windows Installer allows one at a time): later.
    Busy,
    Failed(String),
}

/// `code` as the process reported it (Windows exit codes are 32-bit; tools show them
/// signed or unsigned, so the admin's `success_codes` may be either).
pub fn outcome(code: i32, success_codes: &[i64]) -> Outcome {
    let unsigned = i64::from(code as u32);
    match unsigned {
        0 => Outcome::Done { restart_needed: false },
        // ERROR_SUCCESS_REBOOT_REQUIRED, ERROR_SUCCESS_REBOOT_INITIATED
        3010 | 1641 => Outcome::Done { restart_needed: true },
        1618 => Outcome::Busy, // ERROR_INSTALL_ALREADY_RUNNING
        _ if success_codes.iter().any(|&c| c == unsigned || c == i64::from(code)) => {
            Outcome::Done { restart_needed: false }
        }
        _ => Outcome::Failed(describe(unsigned)),
    }
}

/// The exit code in words, for the ones Windows Installer (and many setup programs) use.
fn describe(code: i64) -> String {
    let meaning = match code {
        1602 => "the installation was cancelled",
        1603 => "fatal error during installation",
        1605 => "this product isn't installed",
        1619 => "the installation package couldn't be opened",
        1620 => "the installation package isn't valid",
        1625 => "a system policy forbids this installation",
        1633 => "this package isn't supported on this platform (32/64-bit?)",
        1638 => "another version of this product is already installed",
        1639 => "invalid command line arguments",
        _ => "",
    };
    if meaning.is_empty() {
        format!("exit code {code}")
    } else {
        format!("exit code {code}: {meaning}")
    }
}

/// The longest `retry_after_failure`.
pub const LONGEST_PAUSE: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// How long to wait before trying a failed package again: 1 h, 2 h, 4 h, ... at most a
/// day. Failing installers shouldn't download hundreds of MB every half hour, and an
/// admin who fixes the package (a changed recipe) gets a retry at once anyway.
pub fn retry_after_failure(attempts: u32) -> std::time::Duration {
    let hours = 1u64 << attempts.saturating_sub(1).min(5);
    std::time::Duration::from_secs(hours * 3600).min(LONGEST_PAUSE)
}

/// Does the computer restart after this installation? (`restart_needed`: the
/// installer said so.)
pub fn wants_restart(p: &Package, action: Action, restart_needed: bool) -> bool {
    use super::config::Reboot;
    match (p.reboot, action) {
        (Reboot::Never, _) => false,
        (Reboot::Always, Action::Install) => true,
        // A removal that needs a restart follows the package's choice, "always" too.
        (Reboot::Always | Reboot::IfRequired, _) => restart_needed,
    }
}

#[cfg(test)]
mod tests {
    use super::super::config::tests::package;
    use super::super::config::Reboot;
    use super::*;

    fn pkg(kind: &str, f: impl FnOnce(&mut serde_json::Value)) -> Package {
        let mut v = package("X", "install", kind);
        if kind == "exe" {
            v["detection"] = serde_json::json!({"type": "file", "path": "C:\\x.exe"});
        }
        f(&mut v);
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn what_to_do() {
        let (new, old) = ("a".repeat(64), "b".repeat(64));
        assert_eq!(decide(Action::Install, false, None, &new), Step::Install);
        assert_eq!(decide(Action::Install, false, Some(&new), &new), Step::Install, "someone uninstalled it");
        assert_eq!(decide(Action::Install, true, Some(&new), &new), Step::UpToDate);
        assert_eq!(decide(Action::Install, true, Some(&old), &new), Step::Install, "a new version");
        assert_eq!(decide(Action::Install, true, None, &new), Step::Adopt);
        assert_eq!(decide(Action::Remove, true, None, &new), Step::Remove);
        assert_eq!(decide(Action::Remove, false, Some(&new), &new), Step::Gone);
    }

    #[test]
    fn versions_at_least() {
        assert!(version_at_least("24.08", "24.08"));
        assert!(version_at_least("24.8", "24.08"), "the same number");
        assert!(version_at_least("24.8.0", "24.08"));
        assert!(version_at_least("24.09", "24.08"), "self-updated to a newer version");
        assert!(version_at_least("24.10", "24.9"), "numbers, not text");
        assert!(version_at_least("124.0.6367.91", "123.0.6312.122"));
        assert!(version_at_least("3.0.21.0", "v3.0.21"));
        assert!(version_at_least("25", "24.99.99"));
        assert!(version_at_least("99999999999999999999999.1", "99999999999999999999999"), "no overflow");
        assert!(!version_at_least("24.07", "24.08"), "older");
        assert!(!version_at_least("9.9", "24.0"));
        assert!(!version_at_least("24", "24.0.1"));
        assert!(!version_at_least("", "1.0"));
        assert!(!version_at_least("unknown", "1.0"), "no digits: not a version");
    }

    #[test]
    fn file_versions_and_file_rules() {
        // 3.0.21.0: 0x0003_0000, 0x0015_0000; every part is 16 bits
        assert_eq!(file_version_text(0x0003_0000, 0x0015_0000), "3.0.21.0");
        assert_eq!(file_version_text(0x007c_0000, 0x18df_005b), "124.0.6367.91");
        assert_eq!(file_version_text(0xffff_ffff, 0), "65535.65535.0.0");
        assert_eq!(file_version_text(0, 0), "0.0.0.0");

        // without a minimum version: the file only has to be there, as before
        assert!(file_rule_matches(true, None, None));
        assert!(file_rule_matches(true, Some("1.0.0.0"), None));
        assert!(!file_rule_matches(false, None, None));
        // with one: new enough
        assert!(file_rule_matches(true, Some("3.0.21.0"), Some("3.0.21")));
        assert!(file_rule_matches(true, Some("3.0.22.0"), Some(" 3.0.21 ")), "updated itself: still installed");
        // an older copy someone put there by hand is not the package
        assert!(!file_rule_matches(true, Some("3.0.20.0"), Some("3.0.21")));
        // no version resource: can't tell it from an older copy
        assert!(!file_rule_matches(true, None, Some("3.0.21")));
        assert!(!file_rule_matches(false, Some("9.0.0.0"), Some("3.0.21")), "not there at all");
    }

    #[test]
    fn command_lines() {
        let msi = pkg("msi", |v| v["install_args"] = "ALLUSERS=1 INSTALLDIR=\"C:\\Program Files\\X\"".into());
        let inv = install_invocation(&msi, Path::new(r"C:\ProgramData\SMP\software\ab.msi"), Path::new(r"C:\l.log"));
        assert_eq!(inv.program, MSIEXEC);
        assert_eq!(inv.args, ["/i", r"C:\ProgramData\SMP\software\ab.msi", "/qn", "/norestart", "/l*v", r"C:\l.log"]);
        assert_eq!(inv.raw, "ALLUSERS=1 INSTALLDIR=\"C:\\Program Files\\X\"");
        let un = uninstall_invocation(&msi, Some("{11111111-2222-3333-4444-555555555555}"), Path::new("l")).unwrap();
        assert_eq!(un.args[..2], ["/x", "{11111111-2222-3333-4444-555555555555}"]);
        assert!(uninstall_invocation(&msi, None, Path::new("l")).is_err());

        let exe = pkg("exe", |v| v["uninstall_command"] = r#""%ProgramFiles%\VLC\uninstall.exe" /S /NCRC"#.into());
        let inv = install_invocation(&exe, Path::new(r"C:\x\vlc.exe"), Path::new("l"));
        assert_eq!((inv.program.as_str(), inv.raw.as_str()), (r"C:\x\vlc.exe", "/S"));
        let un = uninstall_invocation(&exe, None, Path::new("l")).unwrap();
        assert_eq!((un.program.as_str(), un.raw.as_str()), (r"%ProgramFiles%\VLC\uninstall.exe", "/S /NCRC"));
    }

    #[test]
    fn unquoted_uninstall_programs_must_be_whole() {
        let un = |command: &str| uninstall_invocation(&pkg("exe", |v| v["uninstall_command"] = command.into()), None, Path::new("l"));
        // `D:\Apps\My Tool\uninst.exe /S` would start D:\Apps\My(.exe)
        let refused = un(r"D:\Apps\My Tool\uninst.exe /S").unwrap_err();
        assert!(refused.contains("quotes") && refused.contains(r"D:\Apps\My"), "{refused}");
        assert!(un(r"C:\Program Files\X\un.exe").is_err());
        assert!(un(r"%ProgramFiles%\My App\un.exe /S").is_err());
        // whole programs, as before
        assert_eq!(un(r"C:\Tools\un.exe /S").unwrap().program, r"C:\Tools\un.exe");
        assert_eq!(un(r"C:\Tools\UN.EXE").unwrap().program, r"C:\Tools\UN.EXE");
        assert_eq!(un(r#""D:\Apps\My Tool\uninst.exe" /S"#).unwrap().program, r"D:\Apps\My Tool\uninst.exe");
        assert_eq!(un("msiexec /x {11111111-2222-3333-4444-555555555555} /qn").unwrap().program, "msiexec");
    }

    #[test]
    fn splitting_uninstall_commands() {
        assert_eq!(split_command(r"C:\x\un.exe /S"), Some((r"C:\x\un.exe".into(), "/S".into())));
        assert_eq!(split_command(r#" "C:\a b\un.exe"  --quiet "#), Some((r"C:\a b\un.exe".into(), "--quiet".into())));
        assert_eq!(split_command(r"C:\x\un.exe"), Some((r"C:\x\un.exe".into(), "".into())));
        assert_eq!(split_command(r#""C:\unterminated"#), None);
        assert_eq!(split_command("  "), None);
    }

    #[test]
    fn exit_codes() {
        assert_eq!(outcome(0, &[]), Outcome::Done { restart_needed: false });
        assert_eq!(outcome(3010, &[]), Outcome::Done { restart_needed: true });
        assert_eq!(outcome(1641, &[]), Outcome::Done { restart_needed: true });
        assert_eq!(outcome(1618, &[]), Outcome::Busy);
        assert_eq!(outcome(1603, &[]), Outcome::Failed("exit code 1603: fatal error during installation".into()));
        assert_eq!(outcome(1, &[1]), Outcome::Done { restart_needed: false });
        // 0x80070005 as Windows reports it (negative as i32), listed either way
        let access_denied = 0x8007_0005u32 as i32;
        assert_eq!(outcome(access_denied, &[0x8007_0005]), Outcome::Done { restart_needed: false });
        assert_eq!(outcome(access_denied, &[i64::from(access_denied)]), Outcome::Done { restart_needed: false });
        assert_eq!(outcome(access_denied, &[]), Outcome::Failed("exit code 2147942405".into()));
    }

    #[test]
    fn restarts_and_retries() {
        let p = |r: Reboot| pkg("msi", |v| v["reboot"] = serde_json::to_value(r).unwrap());
        assert!(!wants_restart(&p(Reboot::Never), Action::Install, true));
        assert!(wants_restart(&p(Reboot::IfRequired), Action::Install, true));
        assert!(!wants_restart(&p(Reboot::IfRequired), Action::Install, false));
        assert!(wants_restart(&p(Reboot::Always), Action::Install, false));
        assert!(!wants_restart(&p(Reboot::Always), Action::Remove, false));
        let hours: Vec<u64> = (1..=8).map(|n| retry_after_failure(n).as_secs() / 3600).collect();
        assert_eq!(hours, [1, 2, 4, 8, 16, 24, 24, 24]);
    }
}
