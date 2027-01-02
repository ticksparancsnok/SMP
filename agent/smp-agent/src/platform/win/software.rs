// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Installing software on Windows (what to do is decided in capabilities/software/).
//!
//!   detection   .msi: Windows Installer's own record of the product code
//!               (MsiQueryProductStateW); registry: HKLM, 64-bit view first, then the
//!               32-bit one (32-bit installers write to WOW6432Node), the value's data
//!               equal to a text or at least a version; file: exists, and with a
//!               minimum version its version resource says at least that (a file
//!               without one then counts as not installed: plan::file_rule_matches).
//!   running     CreateProcess (Rust's Command) without a window, as SYSTEM in session
//!               0, never through cmd.exe: the admin's arguments reach the installer
//!               as typed (`raw_arg`) and can't chain other commands. An installer that
//!               shows a dialog anyway would wait for a click nobody can give: the
//!               package's timeout stops it, with the processes it started (a job object).
//!               An installer outlives a restart of the agent: which one runs is noted in the
//!               registry (gone at the next boot), so the next start waits for it (for its first
//!               process: which others it started is not known any more by then). Each run gets a temporary folder of its own
//!               (TEMP, TMP and the working folder) that only SYSTEM and administrators can
//!               write to: setup programs unpack there and load DLLs from there, and in
//!               SYSTEM's usual C:\Windows\Temp users can create files. Later runs
//!               delete such folders once they are 6 hours old.
//!   restarting  shutdown.exe /r /t <seconds> /c <message>: Windows itself warns the
//!               logged-on user with a countdown and the message.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, FILETIME, HANDLE, WAIT_TIMEOUT};
use windows::Win32::System::ApplicationInstallationAndServicing::{
    MsiCloseHandle, MsiDatabaseOpenViewW, MsiOpenDatabaseW, MsiQueryProductStateW, MsiRecordGetStringW,
    MsiViewExecute, MsiViewFetch, INSTALLSTATE_DEFAULT, MSIDBOPEN_READONLY, MSIHANDLE,
};
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_BREAKAWAY_OK,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    REG_DWORD, REG_EXPAND_SZ, REG_QWORD, REG_SZ, REG_VALUE_TYPE, RRF_NOEXPAND, RRF_RT_ANY,
};
use windows::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FFI_SIGNATURE,
    VS_FIXEDFILEINFO,
};

use crate::capabilities::software::config::{Detection, Package};
use crate::capabilities::software::plan::{file_rule_matches, file_version_text, version_at_least, Invocation};
use crate::capabilities::software::Installer;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct WindowsInstaller;

impl Installer for WindowsInstaller {
    fn is_installed(&self, detection: &Detection, product_code: Option<&str>) -> Result<bool> {
        match detection {
            Detection::Msi { product_code: own } => {
                let code = own.as_deref().or(product_code).context("no product code to look for")?;
                // SAFETY: a plain query with a NUL-terminated string we own.
                let state = unsafe { MsiQueryProductStateW(&HSTRING::from(code)) };
                Ok(state == INSTALLSTATE_DEFAULT)
            }
            Detection::Registry { key, value, equals, at_least } => {
                registry_matches(key, value.as_deref(), equals.as_deref(), at_least.as_deref())
            }
            Detection::File { path, min_version } => {
                let path = expand(path);
                let exists = Path::new(&path).exists();
                // Only read when it matters: the file has to be there and have a minimum.
                let version = if exists && min_version.is_some() { file_version(&path) } else { None };
                Ok(file_rule_matches(exists, version.as_deref(), min_version.as_deref()))
            }
        }
    }

    fn msi_product_code(&self, msi: &Path) -> Result<String> {
        msi_property(msi, "ProductCode")
    }

    fn run(&self, package: &Package, invocation: &Invocation, timeout: Duration) -> Result<Option<i32>> {
        let program = expand(&invocation.program);
        let mut command = Command::new(&program);
        command.args(&invocation.args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        if !invocation.raw.is_empty() {
            command.raw_arg(&invocation.raw); // exactly as the admin typed it (see the top)
        }
        command.creation_flags(CREATE_NO_WINDOW);
        let temp = RunTemp::create()?;
        command.env("TEMP", &temp.0).env("TMP", &temp.0).current_dir(&temp.0);
        let mut child = command.spawn().with_context(|| format!("starting {program}"))?;
        let job = Job::around(&child);
        let _note = RunNote::write(&package.id, &child, timeout);
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(Some(status.code().unwrap_or(-1)));
            }
            if Instant::now() > deadline {
                log::warn!("software: {} ran longer than {} s; stopping it", package.label(), timeout.as_secs());
                if let Some(job) = &job {
                    job.terminate(); // a setup that only started another one, and what that started
                }
                let _ = child.kill();
                let _ = child.wait();
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    fn left_running(&self) -> Option<String> {
        RunNote::left_running()
    }

    fn boot_time(&self) -> Option<u64> {
        super::boot_time()
    }

    fn free_space(&self, dir: &Path) -> Option<u64> {
        let mut free = 0u64;
        // SAFETY: a NUL-terminated path we own and a valid out pointer.
        unsafe { GetDiskFreeSpaceExW(&HSTRING::from(dir.as_os_str()), Some(&raw mut free), None, None) }.ok()?;
        Some(free)
    }

    fn schedule_restart(&self, after: Duration, programs: &[String]) -> Result<()> {
        let minutes = after.as_secs().div_ceil(60);
        let list = programs.join(", ");
        let message = if super::system_language_is_hungarian() {
            format!("Az SMP programot telepített ({list}). A számítógép {minutes} perc múlva újraindul: mentsd el a munkádat!")
        } else {
            format!("SMP installed software ({list}). This computer restarts in {minutes} minute(s): please save your work.")
        };
        // shutdown.exe allows at most 512 characters of comment.
        let message: String = message.chars().take(500).collect();
        let status = Command::new(expand(r"%SystemRoot%\System32\shutdown.exe"))
            // /d p:4:1 = planned, "Application: Maintenance" (shows in the event log)
            .args(["/r", "/t", &after.as_secs().to_string(), "/d", "p:4:1", "/c", &message])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("starting shutdown.exe")?;
        match status.code() {
            Some(0) => Ok(()),
            Some(1190) => Ok(()), // ERROR_SHUTDOWN_IS_SCHEDULED: a restart is already coming
            other => bail!("shutdown.exe ended with {other:?}"),
        }
    }
}

/// A run's own temporary folder, state folder\software\tmp\run-<random>: made for it with
/// SYSTEM and administrators only. Not deleted when the run ends: some uninstallers copy
/// themselves there and carry on after the program we started has ended. Later runs delete
/// the folders older than the longest a run may take.
struct RunTemp(PathBuf);

/// The longest a run may take (config.rs clamps the packages' timeouts to it).
const RUN_TEMP_KEPT: Duration = Duration::from_secs(6 * 3600);

impl RunTemp {
    fn create() -> Result<Self> {
        use rand_core::{OsRng, RngCore};
        let parent = super::state_dir().join("software").join("tmp");
        std::fs::create_dir_all(&parent).with_context(|| format!("creating {}", parent.display()))?;
        if let Ok(entries) = std::fs::read_dir(&parent) {
            for entry in entries.flatten() {
                let old = entry.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
                if old.is_some_and(|age| age > RUN_TEMP_KEPT) {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
        let dir = parent.join(format!("run-{:016x}", OsRng.next_u64()));
        super::security::create_private_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
        Ok(Self(dir))
    }
}

/// `%ProgramFiles%\X` -> `C:\Program Files\X` (the service's, i.e. SYSTEM's, variables).
fn expand(text: &str) -> String {
    let source = HSTRING::from(text);
    // SAFETY: first call asks for the size, the second fills a buffer of that size.
    unsafe {
        let needed = ExpandEnvironmentStringsW(&source, None);
        if needed == 0 {
            return text.to_string();
        }
        let mut buf = vec![0u16; needed as usize];
        let written = ExpandEnvironmentStringsW(&source, Some(&mut buf));
        if written == 0 || written > needed {
            return text.to_string();
        }
        String::from_utf16_lossy(&buf[..written as usize - 1]) // without the NUL
    }
}

/// The file version in a file's version resource ("a.b.c.d", as Explorer's Details tab
/// shows it), or None if it has none (scripts, data files, some setup-made programs) or it
/// can't be read. The numeric one (VS_FIXEDFILEINFO), not the FileVersion text, which is
/// free-form and sometimes out of date.
fn file_version(path: &str) -> Option<String> {
    let name = HSTRING::from(path);
    // SAFETY: the size call reads the path; the buffer is the size it asked for; VerQueryValueW
    // points into that buffer (alive until the end), and we check the length before reading.
    unsafe {
        let size = GetFileVersionInfoSizeW(&name, None);
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        GetFileVersionInfoW(&name, None, size, data.as_mut_ptr().cast()).ok()?;
        let mut info: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        if !VerQueryValueW(data.as_ptr().cast(), &HSTRING::from("\\"), &mut info, &mut len).as_bool()
            || info.is_null()
            || (len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>()
        {
            return None;
        }
        let fixed = std::ptr::read_unaligned(info.cast::<VS_FIXEDFILEINFO>());
        if fixed.dwSignature != VS_FFI_SIGNATURE as u32 {
            return None;
        }
        Some(file_version_text(fixed.dwFileVersionMS, fixed.dwFileVersionLS))
    }
}

/// "HKLM\SOFTWARE\X" or "HKEY_LOCAL_MACHINE\SOFTWARE\X" -> "SOFTWARE\X".
fn hklm_subkey(key: &str) -> Option<&str> {
    let upper = key.to_ascii_uppercase();
    ["HKLM\\", "HKEY_LOCAL_MACHINE\\"].iter().find(|p| upper.starts_with(*p)).map(|p| &key[p.len()..])
}

/// The rule matches in the 64-bit or the 32-bit registry view.
fn registry_matches(key: &str, value: Option<&str>, equals: Option<&str>, at_least: Option<&str>) -> Result<bool> {
    let subkey = hklm_subkey(key).context("only keys under HKLM\\ can be checked")?;
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        let mut hkey = HKEY::default();
        // SAFETY: hkey is a valid out pointer; the key is closed below.
        let opened = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, &HSTRING::from(subkey), None, KEY_READ | view, &mut hkey) };
        if opened == ERROR_FILE_NOT_FOUND {
            continue;
        }
        if opened != ERROR_SUCCESS {
            bail!("can't open {key}: error {}", opened.0);
        }
        let found = match value {
            None => Some(true),
            Some(name) => read_value(hkey, name).map(|data| {
                equals.is_none_or(|want| data.trim() == want.trim())
                    && at_least.is_none_or(|want| version_at_least(data.trim(), want.trim()))
            }),
        };
        // SAFETY: hkey was opened above.
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if found == Some(true) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A value's data as text (strings as they are, numbers in decimal), or None if the
/// value doesn't exist (or is of another type).
fn read_value(hkey: HKEY, name: &str) -> Option<String> {
    let mut kind = REG_VALUE_TYPE::default();
    let mut buf = vec![0u8; 4096];
    let mut size = buf.len() as u32;
    // SAFETY: buf/size describe a buffer we own; kind is a valid out pointer.
    let read = unsafe {
        RegGetValueW(
            hkey,
            PCWSTR::null(),
            &HSTRING::from(name),
            RRF_RT_ANY | RRF_NOEXPAND,
            Some(&mut kind),
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    if read != ERROR_SUCCESS {
        return None;
    }
    let data = &buf[..size as usize];
    match kind {
        REG_SZ | REG_EXPAND_SZ => {
            let wide: Vec<u16> = data.as_chunks::<2>().0.iter().map(|&pair| u16::from_le_bytes(pair)).collect();
            Some(String::from_utf16_lossy(&wide).trim_end_matches('\0').to_string())
        }
        REG_DWORD if data.len() >= 4 => Some(u32::from_le_bytes(data[..4].try_into().ok()?).to_string()),
        REG_QWORD if data.len() >= 8 => Some(u64::from_le_bytes(data[..8].try_into().ok()?).to_string()),
        _ => None,
    }
}

/// Closes an MSI handle when it goes out of scope (also on early returns).
struct MsiHandle(MSIHANDLE);

impl Drop for MsiHandle {
    fn drop(&mut self) {
        if self.0 .0 != 0 {
            // SAFETY: a handle MSI gave us, closed once.
            unsafe {
                MsiCloseHandle(self.0);
            }
        }
    }
}

/// A property of an .msi file (its Property table), e.g. ProductCode.
fn msi_property(msi: &Path, property: &str) -> Result<String> {
    let check = |what: &str, code: u32| if code == 0 { Ok(()) } else { Err(anyhow::anyhow!("{what}: error {code}")) };
    let (mut db, mut view, mut record) = (MsiHandle(MSIHANDLE(0)), MsiHandle(MSIHANDLE(0)), MsiHandle(MSIHANDLE(0)));
    // `property` is ours (a constant), not the admin's: safe to put in the query.
    let query = format!("SELECT `Value` FROM `Property` WHERE `Property` = '{property}'");
    // SAFETY: each call gets valid strings and out pointers; the handles close on drop.
    unsafe {
        check("opening the .msi", MsiOpenDatabaseW(&HSTRING::from(msi.as_os_str()), MSIDBOPEN_READONLY, &mut db.0))?;
        check("reading its properties", MsiDatabaseOpenViewW(db.0, &HSTRING::from(query), &mut view.0))?;
        check("reading its properties", MsiViewExecute(view.0, MSIHANDLE(0)))?;
        check(&format!("finding {property}"), MsiViewFetch(view.0, &mut record.0))?;
        let mut buf = vec![0u16; 128];
        let mut len = buf.len() as u32;
        check("reading the value", MsiRecordGetStringW(record.0, 1, Some(PWSTR(buf.as_mut_ptr())), Some(&mut len)))?;
        Ok(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// The installer and every process it starts, so that a timeout can stop them all. Closing it stops nothing: an
/// uninstaller that copies itself and carries on after its first process ended still finishes.
struct Job(OwnedHandle);

impl Job {
    fn around(child: &std::process::Child) -> Option<Self> {
        // SAFETY: an unnamed job with default security, ours alone; the child's handle is open.
        let job = unsafe {
            let job = CreateJobObjectW(None, PCWSTR::null()).map(|h| Self(OwnedHandle::from_raw_handle(h.0)));
            // An installer may ask for a process outside its job: without this, starting that one would fail.
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_BREAKAWAY_OK;
            let size = size_of_val(&limits) as u32;
            job.and_then(|job| {
                SetInformationJobObject(job.handle(), JobObjectExtendedLimitInformation, (&raw const limits).cast(), size).map(|()| job)
            })
            .and_then(|job| AssignProcessToJobObject(job.handle(), HANDLE(child.as_raw_handle())).map(|()| job))
        };
        job.inspect_err(|e| log::warn!("software: a timeout would only stop the installer's first process: {e}")).ok()
    }

    fn handle(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }

    fn terminate(&self) {
        // SAFETY: a valid job handle.
        if let Err(e) = unsafe { TerminateJobObject(self.handle(), 1) } {
            log::warn!("software: couldn't stop everything the installer started: {e}");
        }
    }
}

fn uptime_ms() -> u64 {
    // SAFETY: a plain query.
    unsafe { windows::Win32::System::SystemInformation::GetTickCount64() }
}

/// When a process started (100 ns units since 1601): with its id, that names it for good (ids are used again).
fn started_at(process: HANDLE) -> Option<u64> {
    let (mut created, mut exited, mut kernel, mut user) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    // SAFETY: a valid handle and out pointers of ours.
    unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) }.ok()?;
    Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// The installer that runs now, as `<process id> <start> <deadline> <package id>` (the deadline in ms of uptime: a clock
/// that is corrected must not end a healthy installer) in the volatile key of
/// `platform::boot_time` (only SYSTEM and administrators write there). Taken out when the run is over; what an agent
/// that stopped meanwhile left there tells the next one what to wait for.
struct RunNote;

impl RunNote {
    const KEY: &'static str = r"SOFTWARE\SMP\Boot";
    const VALUE: &'static str = "Installer";

    fn write(package: &str, child: &std::process::Child, timeout: Duration) -> Self {
        if super::boot_time().is_some() {
            // (that made the key: made here, it would outlive the boot)
            let start = started_at(HANDLE(child.as_raw_handle())).unwrap_or_default();
            let note = format!("{} {start} {} {package}", child.id(), uptime_ms() + timeout.as_millis() as u64);
            if let Err(e) = super::registry::set_string(HKEY_LOCAL_MACHINE, Self::KEY, Self::VALUE, &note) {
                log::warn!("software: couldn't note the running installer: {e}");
            }
        }
        Self
    }

    fn left_running() -> Option<String> {
        let note = super::registry::get_string(HKEY_LOCAL_MACHINE, Self::KEY, Self::VALUE)?;
        let running = Self::package_if_running(&note);
        if running.is_none() {
            super::registry::delete_value(HKEY_LOCAL_MACHINE, Self::KEY, Self::VALUE);
        }
        running
    }

    fn package_if_running(note: &str) -> Option<String> {
        let mut parts = note.splitn(4, ' ');
        let (pid, start, deadline) = (parts.next()?.parse().ok()?, parts.next()?.parse::<u64>().ok()?, parts.next()?.parse::<u64>().ok()?);
        let package = parts.next()?.to_string();
        let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE;
        // SAFETY: a plain call; the handle is ours to close.
        let process = unsafe { OpenProcess(access, false, pid).map(|h| OwnedHandle::from_raw_handle(h.0)) }.ok()?;
        let handle = HANDLE(process.as_raw_handle());
        // SAFETY: a valid process handle; 0 ms = just check.
        if started_at(handle) != Some(start) || unsafe { WaitForSingleObject(handle, 0) } != WAIT_TIMEOUT {
            return None; // over (another process has the id now, or it ended and somebody still holds it)
        }
        if uptime_ms() > deadline {
            log::warn!("software: the installer of package {package} from before the agent's restart is past its timeout; stopping it");
            // SAFETY: a valid handle with the right to end it.
            let _ = unsafe { TerminateProcess(handle, 1) };
            return None;
        }
        Some(package)
    }
}

impl Drop for RunNote {
    fn drop(&mut self) {
        super::registry::delete_value(HKEY_LOCAL_MACHINE, Self::KEY, Self::VALUE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sleeper(seconds: u32) -> std::process::Child {
        Command::new("ping").args(["-n", &(seconds + 1).to_string(), "127.0.0.1"]).stdout(Stdio::null()).spawn().unwrap()
    }

    #[test]
    fn a_timeout_stops_what_the_installer_started_too() {
        // cmd starts ping and waits for it: killing cmd alone would leave ping running
        let mut parent = Command::new("cmd").args(["/c", "ping -n 60 127.0.0.77"]).stdout(Stdio::null()).spawn().unwrap();
        let job = Job::around(&parent).expect("a job");
        let pings = || {
            let list = Command::new("wmic").args(["process", "where", "name='ping.exe'", "get", "commandline"]).output();
            let list = list.or_else(|_| Command::new("powershell").args(["-NoProfile", "-Command",
                "(Get-CimInstance Win32_Process -Filter \"name='ping.exe'\").CommandLine"]).output()).unwrap();
            String::from_utf8_lossy(&list.stdout).contains("127.0.0.77")
        };
        std::thread::sleep(Duration::from_secs(1));
        assert!(pings(), "the child runs");
        job.terminate();
        parent.wait().unwrap();
        std::thread::sleep(Duration::from_secs(1));
        assert!(!pings(), "the child was stopped too");
    }

    #[test]
    fn an_installer_is_recognised_by_its_id_and_start() {
        let mut child = sleeper(60);
        let start = started_at(HANDLE(child.as_raw_handle())).unwrap();
        let pid = child.id();
        let note = |start: u64, deadline: u64| format!("{pid} {start} {deadline} pkg 1");
        let later = uptime_ms() + 3_600_000;
        assert_eq!(RunNote::package_if_running(&note(start, later)).as_deref(), Some("pkg 1"));
        assert_eq!(RunNote::package_if_running(&note(start + 1, later)), None, "another process with the same id");
        assert_eq!(RunNote::package_if_running("rubbish"), None);
        assert_eq!(RunNote::package_if_running(&note(start, uptime_ms() - 1)), None, "past its timeout");
        assert!(!child.wait().unwrap().success(), "and stopped");
        assert_eq!(RunNote::package_if_running(&note(start, later)), None, "over");
    }

    #[test]
    fn hklm_prefixes() {
        assert_eq!(hklm_subkey(r"HKLM\SOFTWARE\X"), Some(r"SOFTWARE\X"));
        assert_eq!(hklm_subkey(r"hkey_local_machine\SOFTWARE\X"), Some(r"SOFTWARE\X"));
        assert_eq!(hklm_subkey(r"HKCU\SOFTWARE\X"), None);
    }
}
