// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Windows sessions ("WTS" = Windows Terminal Services, the API's old name).
//!
//! Session 0 belongs to services. Each logged-in user (or the login screen) has its
//! own session: 1, 2, ... The physical screen and keyboard are the "console"
//! session; remote desktop users get other sessions.

use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::Path;

use anyhow::{Context, Result};
use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, SecurityIdentification, SetTokenInformation, TokenPrimary, TokenSessionId,
    TokenUser, TOKEN_ALL_ACCESS, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
    TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSActive, WTSDomainName, WTSEnumerateSessionsW, WTSFreeMemory, WTSGetActiveConsoleSessionId,
    WTSQuerySessionInformationW, WTSQueryUserToken, WTSSessionInfo, WTSUserName, WTSINFOW, WTS_CURRENT_SERVER_HANDLE,
    WTS_INFO_CLASS, WTS_SESSION_INFOW,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetCurrentProcessId, OpenProcessToken, CREATE_NO_WINDOW, PROCESS_INFORMATION,
    STARTUPINFOW,
};

/// The session whose screen we should show: the console if someone is logged in
/// there, else an active remote desktop session with a user (labs used over RDP,
/// virtual machines), else the console's login screen. None: no session at all.
pub fn interactive_session() -> Option<u32> {
    // SAFETY: no arguments; returns 0xFFFFFFFF when there is no console session.
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    if console != u32::MAX && session_user(console).is_some() {
        return Some(console);
    }
    let remote = sessions(true).into_iter().find(|&id| id != 0 && id != console && session_user(id).is_some());
    remote.or((console != u32::MAX && console != 0).then_some(console))
}

fn sessions(only_active: bool) -> Vec<u32> {
    let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: Windows allocates the list; we copy what we need and free it.
    unsafe {
        if WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut list, &mut count).is_err() {
            return vec![];
        }
        let ids = std::slice::from_raw_parts(list, count as usize)
            .iter()
            .filter(|s| !only_active || s.State == WTSActive)
            .map(|s| s.SessionId)
            .collect();
        WTSFreeMemory(list.cast());
        ids
    }
}

/// The user name logged in to a session (None: nobody, e.g. the login screen), without
/// surrounding blanks. Its letter case is Windows' (account names are matched without regard
/// to case everywhere they are compared: core/session_guard.rs, the server).
pub fn session_user(session: u32) -> Option<String> {
    session_string(session, WTSUserName)
}

/// The domain of the user logged in to a session: the PC's own name for a local account (None: nobody there).
pub fn session_domain(session: u32) -> Option<String> {
    session_string(session, WTSDomainName)
}

/// Who is logged in to a session, as the per-session caches (mod.rs) tell logons apart: the
/// account as "DOMAIN\name" (a local account's domain is the PC's name, so a local and a domain
/// account of the same name differ) and when that logon began (so two logons one after the
/// other in the same session differ too; 0 when Windows doesn't say). None: nobody there.
pub fn session_logon(session: u32) -> Option<(String, i64)> {
    let name = session_user(session)?;
    let account = format!("{}\\{}", session_domain(session).unwrap_or_default(), name).to_lowercase();
    let mut buf = PWSTR::null();
    let mut bytes = 0u32;
    // SAFETY: Windows allocates a WTSINFOW; we copy the one field out (unaligned read, the
    // buffer is only as aligned as Windows made it) and free it.
    let logon_time = unsafe {
        match WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), session, WTSSessionInfo, &mut buf, &mut bytes) {
            Ok(()) if !buf.is_null() => {
                let time = if bytes as usize >= std::mem::size_of::<WTSINFOW>() {
                    std::ptr::read_unaligned(buf.0.cast::<WTSINFOW>()).LogonTime
                } else {
                    0
                };
                WTSFreeMemory(buf.0.cast());
                time
            }
            _ => 0,
        }
    };
    Some((account, logon_time))
}

fn session_string(session: u32, class: WTS_INFO_CLASS) -> Option<String> {
    let mut buf = PWSTR::null();
    let mut bytes = 0u32;
    // SAFETY: Windows allocates the string; we copy it and free it.
    unsafe {
        WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), session, class, &mut buf, &mut bytes).ok()?;
        let name = buf.to_string().ok();
        WTSFreeMemory(buf.0.cast());
        name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty())
    }
}

/// "S-1-5-21-..." of the user logged in to `session` (needs SYSTEM). None: nobody is
/// logged in there, or we may not ask.
pub fn session_user_sid(session: u32) -> Option<String> {
    // SAFETY: the token is closed right after reading it.
    unsafe {
        let mut token = HANDLE::default();
        WTSQueryUserToken(session, &mut token).ok()?;
        let sid = token_user_sid(token);
        let _ = CloseHandle(token);
        sid
    }
}

/// "S-1-5-21-..." of the user a token belongs to.
pub fn token_user_sid(token: HANDLE) -> Option<String> {
    // SAFETY: the buffer is big enough (we ask for the size first) and 8-byte aligned (u64s),
    // as TOKEN_USER (pointers) needs; `token` stays the caller's.
    unsafe {
        let mut size = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut size);
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr().cast()), size, &mut size).ok()?;
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut text).ok()?;
        let sid = text.to_string().ok();
        let _ = LocalFree(Some(HLOCAL(text.0.cast())));
        sid
    }
}

/// The SIDs of everybody logged on to any session (also disconnected ones), for capabilities/guest.
/// None: a session has a user whose SID couldn't be read, so nobody may be called "not logged on".
pub fn logged_on_sids() -> Option<Vec<String>> {
    let mut sids = vec![];
    for id in sessions(false).into_iter().filter(|&id| id != 0) {
        if session_user(id).is_some() {
            sids.push(session_user_sid(id)?);
        }
    }
    Some(sids)
}

/// The session this process runs in (0 = we are a service).
pub fn current_session() -> u32 {
    let mut session = 0;
    // SAFETY: plain out-parameter.
    let _ = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
    session
}

/// Start `exe` in another session, as SYSTEM (like this service), on the user's
/// desktop. Only the service (SYSTEM) can do this. Returns the process handle and id.
///
/// Why SYSTEM and not as the logged-in user: a student could kill or tamper with a
/// process running under their own account (e.g. to show the teacher a fake
/// screen). They can't touch a SYSTEM process.
pub fn spawn_in_session(session: u32, exe: &Path, command_line: &str) -> Result<(OwnedHandle, u32)> {
    // SAFETY: every handle is closed on every path; buffers outlive the calls.
    unsafe {
        let mut own = HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_DEFAULT | TOKEN_ASSIGN_PRIMARY,
            &mut own,
        )
        .context("opening our token")?;
        let mut token = HANDLE::default();
        let duplicated = DuplicateTokenEx(own, TOKEN_ALL_ACCESS, None, SecurityIdentification, TokenPrimary, &mut token);
        let _ = CloseHandle(own);
        duplicated.context("copying our token")?;

        let result = (|| {
            SetTokenInformation(token, TokenSessionId, (&session as *const u32).cast(), 4)
                .context("moving the token to the user's session")?;
            let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
            let startup = STARTUPINFOW {
                cb: std::mem::size_of::<STARTUPINFOW>() as u32,
                lpDesktop: PWSTR(desktop.as_mut_ptr()),
                ..Default::default()
            };
            let mut command: Vec<u16> = command_line.encode_utf16().chain([0]).collect();
            let mut process = PROCESS_INFORMATION::default();
            CreateProcessAsUserW(
                Some(token),
                &HSTRING::from(exe.as_os_str()),
                Some(PWSTR(command.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_NO_WINDOW,
                None,
                None,
                &startup,
                &mut process,
            )
            .context("starting the session helper")?;
            let _ = CloseHandle(process.hThread);
            Ok((OwnedHandle::from_raw_handle(process.hProcess.0), process.dwProcessId))
        })();
        let _ = CloseHandle(token);
        result
    }
}
