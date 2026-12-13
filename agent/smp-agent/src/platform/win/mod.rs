// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Windows 10/11.
//!
//! How the pieces fit:
//!
//!   service.rs   `smp-agent install` registers the "SMPAgent" service (runs as SYSTEM,
//!                starts with Windows). The service runs the normal agent loop.
//!   session.rs   Services run in session 0, which has no screen. So the service
//!                starts a helper (this same exe: `smp-agent session-helper`) in the
//!                session of whoever sits at the computer, and restarts it when the
//!                user logs off/on. They talk over a private named pipe.
//!   helper.rs    The helper: grabs the screen when asked (capture.rs) and always
//!                shows the SMP tray icon (tray.rs): grey = agent running,
//!                coloured = a teacher is watching. The icon is the GDPR notice.
//!                It also shows the lock screen when a teacher locks the computer
//!                (lock_window.rs, with keyboard and mouse blocked by input_block.rs).
//!   cad_lock.rs  Ctrl+Alt+Del while locked: Keyboard Filter keys, a trimmed Ctrl+Alt+Del screen.
//!   tray_visibility.rs  keeps that icon on the taskbar (not in the "^" overflow)
//!   wts.rs       Windows sessions: which one is active, who is logged in, starting
//!                a process in it.
//!   token.rs     is the console user in a group (their token's TokenGroups): the offline staff check.
//!   profile.rs   deleting a user's profile (capabilities/guest).
//!   security.rs  DPAPI for the key file, and file permissions (SYSTEM + admins only).
//!   tunnel.rs    the device tunnel's network adapter (Wintun, loaded at run time).
//!   dns.rs       the DNS resolver's sockets, the adapters' DNS servers (with a snapshot to
//!                restore) and the browsers' secure-DNS policies; registry.rs: small helpers.
//!   domain.rs    joining the domain (capabilities/domain): NetRequestOfflineDomainJoin in memory,
//!                sessions for the restart decision, InitiateShutdownW, the secure channel's status.
//!   gui.rs       `smp-agent.exe` without arguments: the install / logs / uninstall window;
//!                app_entry.rs: its Start-menu shortcut.
//!   software.rs  installing software for capabilities/software: msiexec, detection
//!                rules (Windows Installer, registry), restarts (shutdown.exe).

mod app_entry;
mod cad_lock;
mod capture;
pub mod dns;
mod domain;
pub mod gui;
pub mod helper;
mod input_block;
mod input_inject;
mod lock_window;
mod profile;
mod registry;
mod security;
mod session;
mod software;
pub mod service;
mod token;
mod tray;
mod tray_visibility;
mod tunnel;
pub mod update;
mod wts;

use std::path::{Path, PathBuf};

use windows::core::HSTRING;
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ};

use windows::Win32::Globalization::GetSystemDefaultUILanguage;

use crate::capabilities::lock::LockTarget;
use crate::capabilities::screen::source::ScreenSource;

pub use security::{protect, restrict_file, unprotect};

/// End this process so Windows' service manager starts the agent again (its recovery
/// actions restart it after 5 s): the watchdog's restart. Never returns. (Run by hand,
/// `smp-agent run`, it just ends.)
pub fn restart_self() -> ! {
    log::logger().flush();
    std::process::exit(3)
}

/// C:\ProgramData\SMP (identity and logs). Only SYSTEM and administrators can read it.
pub fn state_dir() -> PathBuf {
    chosen_state_dir().0.clone()
}

/// What choosing the folder had to say (folders someone else made, skipped), for the
/// log: logging can only start once the folder (where the log files go) is known.
pub fn startup_notes() -> Vec<String> {
    chosen_state_dir().1.clone()
}

/// C:\ProgramData\SMP, or SMP-1, SMP-2, ... if someone else made that one before the
/// agent was installed (platform/state_dir.rs). Decided once per process; the same rule
/// finds the same folder at every start, also after an update.
fn chosen_state_dir() -> &'static (PathBuf, Vec<String>) {
    static CHOSEN: std::sync::OnceLock<(PathBuf, Vec<String>)> = std::sync::OnceLock::new();
    CHOSEN.get_or_init(|| {
        let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        let (dir, mut notes) = crate::platform::state_dir::choose(&base, security::inspect_dir, security::create_private_dir);
        if let Some(dir) = dir {
            let _ = security::restrict_dir(&dir); // our permissions, also on folders made by older versions
            return (dir, notes);
        }
        // Someone took every name (a student scripting it, to keep the agent from
        // starting): a folder under Program Files, where only administrators create things.
        let program_files = std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let fallback = program_files.join("SMP").join("data");
        if security::inspect_dir(&fallback) == crate::platform::state_dir::Found::Missing {
            let _ = std::fs::create_dir_all(program_files.join("SMP"));
            let _ = security::create_private_dir(&fallback);
        }
        let _ = security::restrict_dir(&fallback);
        notes.push(format!("every SMP folder name in {} is taken; using {}", base.display(), fallback.display()));
        (fallback, notes)
    })
}

/// A log file under C:\ProgramData\SMP\logs (the service has no console). Keeps
/// one older file: <name>.old.
pub fn log_file(name: &str) -> Option<std::fs::File> {
    let dir = state_dir().join("logs");
    std::fs::create_dir_all(&dir).ok()?;
    let path = dir.join(name);
    if std::fs::metadata(&path).map(|m| m.len() > 5 * 1024 * 1024).unwrap_or(false) {
        let _ = std::fs::rename(&path, dir.join(format!("{name}.old")));
    }
    std::fs::OpenOptions::new().create(true).append(true).open(path).ok()
}

/// The Windows build number, e.g. 19045 (Windows 10 22H2) or 26100 (Windows 11 24H2).
fn windows_build() -> u32 {
    reg_string("CurrentBuildNumber").and_then(|b| b.parse().ok()).unwrap_or(0)
}

/// ("Windows 11 Pro", "23H2 (build 22631.4317)") from the registry.
pub fn os_info() -> (String, String) {
    let build = windows_build();
    // ProductName still says "Windows 10" on Windows 11; the build number tells them apart.
    let name = if build >= 22000 { "Windows 11" } else { "Windows 10" };
    let edition = match reg_string("EditionID").as_deref() {
        Some("Professional") => "Pro".to_string(),
        Some("Core") => "Home".to_string(),
        Some(other) => other.to_string(),
        None => String::new(),
    };
    let display = reg_string("DisplayVersion").or_else(|| reg_string("ReleaseId")).unwrap_or_default();
    let ubr = reg_dword("UBR").map(|u| format!(".{u}")).unwrap_or_default();
    (format!("{name} {edition}").trim().to_string(), format!("{display} (build {build}{ubr})").trim().to_string())
}

/// The user at the computer right now (None: nobody, or the login screen).
pub fn console_user() -> Option<String> {
    wts::interactive_session().and_then(wts::session_user)
}

/// The user at the computer and their SID, for the heartbeat. The main loop asks every
/// second, so the SID (a token lookup) is remembered per (session, user name) and only
/// looked up again when one of them changes. A failed lookup isn't remembered: the token
/// may not be ready yet during a logon, and asking again is cheap.
pub fn console_account() -> (Option<String>, Option<String>) {
    use std::sync::Mutex;
    static CACHE: Mutex<Option<(u32, String, String)>> = Mutex::new(None);

    let session = wts::interactive_session();
    let user = session.and_then(wts::session_user);
    let (Some(session), Some(name)) = (session, user.as_deref()) else { return (user, None) };
    let mut cache = CACHE.lock().unwrap();
    if let Some((s, u, sid)) = cache.as_ref() {
        if *s == session && u == name {
            return (user, Some(sid.clone()));
        }
    }
    let sid = wts::session_user_sid(session);
    *cache = sid.clone().map(|sid| (session, name.to_string(), sid));
    (user, sid)
}

/// Is the user at the computer in the domain group `group_sid`, according to their logon token (not the
/// server)? Remembered per (session, user, group): the token's groups don't change during a logon, and the
/// workers ask on every pass. A failed lookup isn't remembered (the token may not be ready during a logon).
pub fn console_user_in_group(group_sid: &str) -> bool {
    use std::sync::Mutex;
    static CACHE: Mutex<Option<(u32, String, String, bool)>> = Mutex::new(None);

    let session = wts::interactive_session();
    let (Some(session), Some(name)) = (session, session.and_then(wts::session_user)) else { return false };
    let mut cache = CACHE.lock().unwrap();
    if let Some((s, u, g, answer)) = cache.as_ref() {
        if *s == session && *u == name && g == group_sid {
            return *answer;
        }
    }
    let answer = token::session_user_in_group(session, group_sid);
    if let Some(answer) = answer {
        *cache = Some((session, name, group_sid.to_string(), answer));
    }
    answer.unwrap_or(false)
}

/// Is the user at the computer a local account (not a domain one) that is a member of the PC's Administrators group
/// (S-1-5-32-544, nested groups included: the logon token has them all; UAC's filtering doesn't matter, see
/// token::session_user_is_member)? None: a domain account (the directory decides those), nobody there, or couldn't
/// tell. Remembered per (session, user) like `console_user_in_group`; a failed lookup isn't.
pub fn console_user_local_admin() -> Option<bool> {
    use std::sync::Mutex;
    static CACHE: Mutex<Option<(u32, String, Option<bool>)>> = Mutex::new(None);

    let session = wts::interactive_session()?;
    let name = wts::session_user(session)?;
    let mut cache = CACHE.lock().unwrap();
    if let Some((s, u, answer)) = cache.as_ref() {
        if *s == session && *u == name {
            return *answer;
        }
    }
    // A local account's domain is the PC's name.
    let local = wts::session_domain(session)
        .zip(std::env::var("COMPUTERNAME").ok())
        .map(|(domain, pc)| domain.eq_ignore_ascii_case(&pc))?;
    let answer = if local { Some(token::session_user_is_member(session, "S-1-5-32-544")?) } else { None };
    *cache = Some((session, name, answer));
    answer
}

/// The SID of the user at the computer if their logon token holds the guest group `group_sid`
/// (capabilities/guest); None: not a guest, nobody there, or couldn't tell. Remembered per (session, user,
/// group) like `console_user_in_group`; the SID and the group come from the same token.
pub fn console_guest_sid(group_sid: &str) -> Option<String> {
    use std::sync::Mutex;
    /// (session, user name, group, the user's SID if they are in the group)
    type Answer = (u32, String, String, Option<String>);
    static CACHE: Mutex<Option<Answer>> = Mutex::new(None);

    let session = wts::interactive_session()?;
    let name = wts::session_user(session)?;
    let mut cache = CACHE.lock().unwrap();
    if let Some((s, u, g, answer)) = cache.as_ref() {
        if *s == session && *u == name && g == group_sid {
            return answer.clone();
        }
    }
    let (sid, found) = token::session_user_sid_in_group(session, group_sid)?;
    let answer = found.then_some(sid);
    *cache = Some((session, name, group_sid.to_string(), answer.clone()));
    answer
}

/// The SIDs of everybody logged on (any session). None: couldn't tell.
pub fn logged_on_sids() -> Option<Vec<String>> {
    wts::logged_on_sids()
}

/// The SIDs that have a profile on this PC (the ProfileList). None: couldn't tell.
pub fn installed_profile_sids() -> Option<Vec<String>> {
    profile::installed_sids()
}

/// Delete a user's profile: Ok when it is gone or never existed (see profile.rs).
pub fn delete_profile(sid: &str) -> Result<(), String> {
    profile::delete_profile(sid)
}

/// Screen pictures come from the session helper (started here, once). Starting it
/// also puts the tray icon on the screen, whether or not anyone ever watches.
pub fn screen_source() -> Box<dyn ScreenSource> {
    Box::new(session::start())
}

/// The screen lock is shown by the same session helper (the same one helper: the
/// manager thread is started only once).
pub fn lock_target() -> Box<dyn LockTarget> {
    Box::new(session::start())
}

/// Installing and removing programs (capabilities/software): msiexec, the registry, shutdown.exe.
pub fn software_installer() -> Box<dyn crate::capabilities::software::Installer> {
    Box::new(software::WindowsInstaller)
}

/// Remote control goes through the same session helper: pictures with the pointer,
/// the tray's "controlled" state, and the teacher's input (its own pipe).
pub fn remote_screen() -> Box<dyn crate::capabilities::remote::RemoteScreen> {
    Box::new(session::start())
}

pub fn input_sink() -> Box<dyn crate::capabilities::remote::InputSink> {
    Box::new(session::start())
}

/// The device tunnel's network adapter (capabilities/tunnel): Wintun, from the service.
pub fn tun_backend() -> Box<dyn crate::capabilities::tunnel::tun::TunBackend> {
    Box::new(tunnel::WintunBackend::new(state_dir()))
}

/// The DNS resolver's sockets, adapters and browser policies (capabilities/dns).
pub fn dns_backend(state_dir: PathBuf) -> Box<dyn crate::capabilities::dns::backend::DnsBackend> {
    Box::new(dns::WindowsDnsBackend::new(state_dir))
}

/// Joining the school's domain (capabilities/domain): the Windows side.
pub fn domain_backend() -> Box<dyn crate::capabilities::domain::backend::DomainBackend> {
    Box::new(domain::WindowsDomain)
}

/// Is Windows' display language Hungarian? (The tray tooltip is Hungarian or English;
/// the lock screen follows SMP's block page language instead, see capabilities/lock.)
pub fn system_language_is_hungarian() -> bool {
    // SAFETY: plain query.
    unsafe { GetSystemDefaultUILanguage() & 0x3FF == 0x0E } // LANG_HUNGARIAN
}

const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

fn reg_string(value: &str) -> Option<String> {
    let mut buf = [0u16; 256];
    let mut size = std::mem::size_of_val(&buf) as u32;
    // SAFETY: buf and size describe a valid buffer we own.
    unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(CURRENT_VERSION),
            &HSTRING::from(value),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
        .ok()
        .ok()?;
    }
    let chars = (size as usize / 2).saturating_sub(1); // without the terminating NUL
    Some(String::from_utf16_lossy(&buf[..chars])).filter(|s| !s.is_empty())
}

fn reg_dword(value: &str) -> Option<u32> {
    let mut data = 0u32;
    let mut size = 4u32;
    // SAFETY: data is a valid u32 and size says so.
    unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(CURRENT_VERSION),
            &HSTRING::from(value),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut data as *mut u32).cast()),
            Some(&mut size),
        )
        .ok()
        .ok()?;
    }
    Some(data)
}

/// "C:\path" as a NUL-terminated wide string for Windows APIs.
fn wide(path: &Path) -> HSTRING {
    HSTRING::from(path.as_os_str())
}
