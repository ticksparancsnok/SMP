// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! What the `domain` capability needs from Windows (capabilities/domain/backend.rs):
//!
//!   edition        registry EditionID ("Core" = Home)
//!   membership     NetGetJoinInformation
//!   join           NetRequestOfflineDomainJoin(blob, NETSETUP_PROVISION_ONLINE_CALLER, %SystemRoot%):
//!                  the blob goes straight from memory into the call; no file is written
//!   leave          NetUnjoinDomain(no server, no account, no options): local-only unjoin to the
//!                  workgroup; the computer account in the domain is kept (no NETSETUP_ACCT_DELETE)
//!   sessions       WTSEnumerateSessionsW + WTSSessionInfoEx (locked? last input? disconnected since?)
//!   restart        InitiateShutdownW, planned (OS / reconfiguration), with a short grace
//!   trust          I_NetLogonControl2(NETLOGON_CONTROL_TC_VERIFY): verifies the secure channel against a DC
//!
//! Compile-checked only so far: this needs a test on a real PC (see docs/agent.md,
//! "Domain join").

use std::ffi::c_void;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
use windows::Win32::NetworkManagement::NetManagement::{
    I_NetLogonControl2, NetApiBufferFree, NetGetJoinInformation, NetRequestOfflineDomainJoin, NetUnjoinDomain,
    NETLOGON_CONTROL_TC_VERIFY, NETLOGON_INFO_2, NETSETUP_JOIN_STATUS, NETSETUP_PROVISION_ONLINE_CALLER,
    NetSetupDomainName, NetSetupUnjoined, NetSetupWorkgroupName,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, SE_SHUTDOWN_NAME,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows::Win32::System::RemoteDesktop::{
    WTSActive, WTSConnectQuery, WTSConnected, WTSDisconnected, WTSEnumerateSessionsW, WTSFreeMemory, WTSIdle,
    WTSQuerySessionInformationW, WTSSessionInfoEx, WTSShadow, WTS_CURRENT_SERVER_HANDLE, WTS_SESSIONSTATE_LOCK,
    WTS_SESSION_INFOW, WTSINFOEXW,
};
use windows::Win32::System::Shutdown::{
    InitiateShutdownW, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_OPERATINGSYSTEM, SHTDN_REASON_MINOR_RECONFIG,
    SHUTDOWN_REASON, SHUTDOWN_RESTART,
};
use windows::Win32::System::SystemInformation::{
    ComputerNamePhysicalDnsHostname, GetComputerNameExW, GetLocalTime, GetTickCount64, GetWindowsDirectoryW,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::registry;
use crate::capabilities::domain::backend::{trust_from_verify, DomainBackend, Membership, Trust};
use crate::capabilities::domain::blob::Secret;
use crate::capabilities::domain::rules::UserSession;

/// "Always wait for the network at computer startup and logon" (the group policy setting's
/// registry value; the agent writes it itself at join time).
const WINLOGON_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon";

pub struct WindowsDomain;

impl DomainBackend for WindowsDomain {
    fn edition(&self) -> Option<String> {
        super::reg_string("EditionID")
    }

    fn computer_name(&self) -> Result<String> {
        let mut buf = [0u16; 256];
        let mut size = buf.len() as u32;
        // SAFETY: buf and size describe a buffer we own.
        unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, Some(PWSTR(buf.as_mut_ptr())), &mut size) }
            .map_err(|e| anyhow!("GetComputerNameExW: {e}"))?;
        Ok(String::from_utf16_lossy(&buf[..size as usize]))
    }

    fn membership(&self) -> Result<Membership> {
        let mut name = PWSTR::null();
        let mut status = NETSETUP_JOIN_STATUS(0);
        // SAFETY: Windows allocates the name; we copy it and free it with NetApiBufferFree.
        let (code, text) = unsafe {
            let code = NetGetJoinInformation(PCWSTR::null(), &mut name, &mut status);
            let text = if name.is_null() { String::new() } else { name.to_string().unwrap_or_default() };
            if !name.is_null() {
                let _ = NetApiBufferFree(Some(name.0 as *const c_void));
            }
            (code, text)
        };
        if code != 0 {
            bail!("NetGetJoinInformation failed with error {code}");
        }
        match status {
            s if s == NetSetupDomainName => Ok(Membership::Domain(text)),
            s if s == NetSetupWorkgroupName || s == NetSetupUnjoined => Ok(Membership::NotJoined),
            other => bail!("NetGetJoinInformation says the join status is unknown ({})", other.0),
        }
    }

    fn join_offline(&self, blob: &Secret) -> Result<()> {
        let mut dir = [0u16; 260];
        // SAFETY: plain query into our buffer.
        let len = unsafe { GetWindowsDirectoryW(Some(&mut dir)) } as usize;
        if len == 0 || len >= dir.len() {
            bail!("can't find the Windows directory");
        }
        dir[len] = 0;
        // ONLINE_CALLER: required because the "image" is the running Windows (and then the
        // caller must be an administrator: this runs as SYSTEM).
        // SAFETY: the blob slice and the NUL-terminated path outlive the call.
        let code = unsafe { NetRequestOfflineDomainJoin(blob.as_slice(), NETSETUP_PROVISION_ONLINE_CALLER, PCWSTR(dir.as_ptr())) };
        if code == 0 {
            Ok(())
        } else {
            bail!("NetRequestOfflineDomainJoin failed with error {code} ({})", join_error_meaning(code))
        }
    }

    fn leave(&self) -> Result<()> {
        // No account and no password: Windows then doesn't talk to the domain controller, so
        // this works away from the school network. Options 0 (not NETSETUP_ACCT_DELETE):
        // the computer account stays in the domain, so a later join reuses it. The PC is a
        // member of WORKGROUP after the next restart.
        // SAFETY: all four arguments are "none"; nothing is borrowed.
        let code = unsafe { NetUnjoinDomain(PCWSTR::null(), PCWSTR::null(), PCWSTR::null(), 0) };
        if code == 0 {
            Ok(())
        } else {
            bail!("NetUnjoinDomain failed with error {code} ({})", unjoin_error_meaning(code))
        }
    }

    fn wait_for_network_at_logon(&self) -> Result<()> {
        registry::set_dword(HKEY_LOCAL_MACHINE, WINLOGON_POLICY, "SyncForegroundPolicy", 1).map_err(|e| anyhow!(e))
    }

    fn sessions(&self) -> Result<Vec<UserSession>> {
        let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        // SAFETY: Windows allocates the list; we copy what we need and free it.
        let sessions = unsafe {
            WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut list, &mut count)
                .map_err(|e| anyhow!("WTSEnumerateSessionsW: {e}"))?;
            let found: Vec<(u32, bool)> = std::slice::from_raw_parts(list, count as usize)
                .iter()
                .filter(|s| s.SessionId != 0) // session 0 is for services
                .filter(|s| {
                    s.State == WTSActive
                        || s.State == WTSConnected
                        || s.State == WTSConnectQuery
                        || s.State == WTSShadow
                        || s.State == WTSDisconnected
                        || s.State == WTSIdle
                })
                .map(|s| (s.SessionId, s.State == WTSDisconnected))
                .collect();
            WTSFreeMemory(list.cast());
            found
        };
        let mut users = Vec::new();
        for (id, disconnected) in sessions {
            if let Some(session) = session_info(id, disconnected)? {
                users.push(session);
            }
        }
        Ok(users)
    }

    fn local_minute(&self) -> u16 {
        // SAFETY: plain query.
        let now = unsafe { GetLocalTime() };
        now.wHour * 60 + now.wMinute
    }

    fn uptime(&self) -> Option<Duration> {
        // SAFETY: plain query.
        Some(Duration::from_millis(unsafe { GetTickCount64() }))
    }

    fn boot_time(&self) -> Option<u64> {
        super::boot_time()
    }

    fn restart(&self, grace: Duration, message: &str) -> Result<()> {
        enable_shutdown_privilege()?;
        let message: Vec<u16> = message.encode_utf16().chain([0]).collect();
        let reason = SHUTDOWN_REASON(
            SHTDN_REASON_MAJOR_OPERATINGSYSTEM.0 | SHTDN_REASON_MINOR_RECONFIG.0 | SHTDN_REASON_FLAG_PLANNED.0,
        );
        // Not forced: an application with unsaved work may hold the restart back rather
        // than lose it (the Devices page then keeps showing "waiting for restart").
        // SAFETY: the message is a NUL-terminated string that outlives the call.
        let code = unsafe {
            InitiateShutdownW(PCWSTR::null(), PCWSTR(message.as_ptr()), grace.as_secs() as u32, SHUTDOWN_RESTART, reason)
        };
        if code == 0 {
            Ok(())
        } else {
            bail!("InitiateShutdownW failed with error {code}")
        }
    }

    fn trust(&self, domain: &str) -> Trust {
        let name: Vec<u16> = domain.encode_utf16().chain([0]).collect();
        let name_ptr: *const u16 = name.as_ptr();
        let mut buffer: *mut u8 = std::ptr::null_mut();
        // SAFETY: Data is a pointer to the LPWSTR naming the domain (as documented for
        // TC_QUERY and TC_VERIFY); the answer buffer is freed with NetApiBufferFree.
        // TC_VERIFY (not TC_QUERY, which only returns the cached status of a channel that is
        // already up) really checks the channel against a DC, so a reset machine password shows.
        unsafe {
            let code = I_NetLogonControl2(
                PCWSTR::null(),
                NETLOGON_CONTROL_TC_VERIFY,
                2,
                (&name_ptr as *const *const u16).cast(),
                &mut buffer,
            );
            if code != 0 || buffer.is_null() {
                return Trust::Unknown;
            }
            let info = *(buffer as *const NETLOGON_INFO_2);
            let _ = NetApiBufferFree(Some(buffer as *const c_void));
            trust_from_verify(info.netlog2_flags, info.netlog2_pdc_connection_status, info.netlog2_tc_connection_status)
        }
    }
}

fn join_error_meaning(code: u32) -> &'static str {
    match code {
        5 => "access denied",
        50 => "not supported",
        87 => "the join data was not accepted",
        740 => "needs elevation",
        2138 => "the Workstation service is not running",
        2691 => "this computer is already joined to a domain",
        _ => "see the Windows system error codes",
    }
}

fn unjoin_error_meaning(code: u32) -> &'static str {
    match code {
        5 => "access denied",
        50 => "not supported",
        740 => "needs elevation",
        2138 => "the Workstation service is not running",
        2685 => "this computer is a domain controller",
        2692 => "this computer is not joined to a domain",
        _ => "see the Windows system error codes",
    }
}

/// Windows' 100-ns ticks since 1601 -> seconds apart (None when either is unset or backwards).
fn seconds_between(earlier: i64, later: i64) -> Option<Duration> {
    (earlier > 0 && later >= earlier).then(|| Duration::from_secs(((later - earlier) / 10_000_000) as u64))
}

/// One session's details; None when nobody is logged on in it (the login screen).
fn session_info(id: u32, disconnected: bool) -> Result<Option<UserSession>> {
    let mut buf = PWSTR::null();
    let mut bytes = 0u32;
    // SAFETY: Windows allocates the structure; we copy what we need and free it.
    unsafe {
        if WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), id, WTSSessionInfoEx, &mut buf, &mut bytes).is_err() {
            // Can't read this one. A session we can't see might hold a user: say so, and
            // the PC is not restarted.
            bail!("can't read the details of session {id}");
        }
        if (bytes as usize) < std::mem::size_of::<WTSINFOEXW>() || buf.is_null() {
            WTSFreeMemory(buf.0.cast());
            bail!("session {id}: unexpected size of its details");
        }
        let info = *(buf.0 as *const WTSINFOEXW);
        WTSFreeMemory(buf.0.cast());
        if info.Level != 1 {
            bail!("session {id}: unexpected level {} of its details", info.Level);
        }
        let level1 = info.Data.WTSInfoExLevel1;
        let user_len = level1.UserName.iter().position(|&c| c == 0).unwrap_or(level1.UserName.len());
        if user_len == 0 {
            return Ok(None);
        }
        let quiet_for = if disconnected {
            seconds_between(level1.DisconnectTime, level1.CurrentTime)
        } else {
            seconds_between(level1.LastInputTime, level1.CurrentTime)
        };
        Ok(Some(UserSession { id, disconnected, locked: level1.SessionFlags == WTS_SESSIONSTATE_LOCK as i32, quiet_for }))
    }
}

/// The restart API needs SeShutdownPrivilege, which SYSTEM has but disabled by default.
pub(super) fn enable_shutdown_privilege() -> Result<()> {
    // SAFETY: the token handle is closed on every path; the structures are ours.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token)
            .map_err(|e| anyhow!("opening our token: {e}"))?;
        let result = (|| {
            let mut luid = LUID::default();
            LookupPrivilegeValueW(PCWSTR::null(), SE_SHUTDOWN_NAME, &mut luid).map_err(|e| anyhow!("LookupPrivilegeValueW: {e}"))?;
            let privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
            };
            AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None)
                .map_err(|e| anyhow!("enabling the shutdown privilege: {e}"))
        })();
        let _ = CloseHandle(token);
        result
    }
}
