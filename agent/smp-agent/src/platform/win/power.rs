// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Teacher actions (capabilities/power) on Windows.
//!
//!   shut down, restart  InitiateShutdownW with SHUTDOWN_POWEROFF / SHUTDOWN_RESTART, forced (the
//!                       teacher confirmed that unsaved work is lost), no grace, a planned reason
//!   sign out            WTSLogoffSession on the session at the screen, if someone is signed in there
//!   open a link         a process started as the signed-in user (never as SYSTEM): their logon
//!                       token, their environment, their desktop. No shell: Explorer for the default
//!                       browser, or the browser's own exe (from its App Paths key).

use std::ffi::c_void;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows::Win32::System::RemoteDesktop::{WTSLogoffSession, WTS_CURRENT_SERVER_HANDLE};
use windows::Win32::System::Shutdown::{
    InitiateShutdownW, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_OTHER, SHTDN_REASON_MINOR_OTHER, SHUTDOWN_FLAGS,
    SHUTDOWN_FORCE_OTHERS, SHUTDOWN_FORCE_SELF, SHUTDOWN_POWEROFF, SHUTDOWN_REASON, SHUTDOWN_RESTART,
};
use windows::Win32::System::Threading::{CreateProcessAsUserW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW};

use super::{domain, registry, userfiles, wts};
use crate::capabilities::power::{launch, Browser, PowerBackend};

pub struct WindowsPower;

impl PowerBackend for WindowsPower {
    fn shutdown(&self, restart: bool) -> Result<()> {
        domain::enable_shutdown_privilege()?;
        let how = if restart { SHUTDOWN_RESTART } else { SHUTDOWN_POWEROFF };
        let flags = SHUTDOWN_FLAGS(how.0 | SHUTDOWN_FORCE_OTHERS.0 | SHUTDOWN_FORCE_SELF.0);
        let reason = SHUTDOWN_REASON(SHTDN_REASON_MAJOR_OTHER.0 | SHTDN_REASON_MINOR_OTHER.0 | SHTDN_REASON_FLAG_PLANNED.0);
        // SAFETY: no pointers but the null machine name and message (this PC, no text).
        let code = unsafe { InitiateShutdownW(PCWSTR::null(), PCWSTR::null(), 0, flags, reason) };
        if code == 0 {
            Ok(())
        } else {
            bail!("InitiateShutdownW failed with error {code}")
        }
    }

    fn logoff(&self) -> Result<()> {
        let Some(session) = wts::interactive_session().filter(|&s| wts::session_user(s).is_some()) else {
            log::info!("power: nobody is signed in, nothing to sign out");
            return Ok(());
        };
        // SAFETY: plain call; false: don't wait for the sign-out to finish.
        unsafe { WTSLogoffSession(Some(WTS_CURRENT_SERVER_HANDLE), session, false) }.context("WTSLogoffSession")
    }

    fn open_url(&self, url: &str, browser: Browser) -> Result<()> {
        let windows_dir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let (exe, command_line) = launch::launch_for(browser, url, installed, &windows_dir);
        start_as_user(&exe, &command_line)
    }
}

/// The full path of an installed browser (HKLM App Paths, the key's default value), if the file is there.
fn installed(exe_name: &str) -> Option<String> {
    let key = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}");
    let path = registry::get_string(HKEY_LOCAL_MACHINE, &key, "")?;
    let path = path.trim().trim_matches('"').to_string();
    Path::new(&path).is_file().then_some(path)
}

/// Start `exe` with `command_line` as the user at the screen, on their desktop.
fn start_as_user(exe: &str, command_line: &str) -> Result<()> {
    let token = userfiles::screen_token()?;
    let mut environment: *mut c_void = std::ptr::null_mut();
    // SAFETY: the block is freed below on every path.
    unsafe { CreateEnvironmentBlock(&mut environment, Some(token.0), false) }.context("the user's environment")?;
    let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        lpDesktop: PWSTR(desktop.as_mut_ptr()),
        ..Default::default()
    };
    let mut command: Vec<u16> = command_line.encode_utf16().chain([0]).collect();
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: the token, the environment block, the strings and the structures outlive the call.
    let started = unsafe {
        CreateProcessAsUserW(
            Some(token.0),
            &HSTRING::from(exe),
            Some(PWSTR(command.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT,
            Some(environment),
            None,
            &startup,
            &mut process,
        )
    };
    // SAFETY: the block came from CreateEnvironmentBlock; the process handles are ours (valid after success).
    unsafe {
        let _ = DestroyEnvironmentBlock(environment);
        if started.is_ok() {
            let _ = CloseHandle(process.hThread);
            let _ = CloseHandle(process.hProcess);
        }
    }
    started.map_err(|e| anyhow!("starting {exe} as the user: {e}"))
}
