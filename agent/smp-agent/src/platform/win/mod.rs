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
//!   power.rs     shut down, restart, sign out, open a link as the user (capabilities/power).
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
mod power;
mod profile;
mod registry;
mod registry_values;
mod security;
mod session;
mod software;
pub mod service;
mod sockets;
mod token;
mod tray;
mod tray_visibility;
mod tunnel;
pub mod update;
mod userfiles;
mod wts;

use std::path::{Path, PathBuf};

use windows::core::HSTRING;
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ};

use windows::Win32::Globalization::GetSystemDefaultUILanguage;

use crate::capabilities::lock::LockTarget;
use crate::capabilities::screen::source::ScreenSource;

pub use security::{protect, restrict_file, unprotect};
pub use sockets::wait_readable;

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
/// agent was installed (platform/state_dir.rs). Decided once per process; the folder
/// that holds the agent's identity is found again at every start, also after an update.
fn chosen_state_dir() -> &'static (PathBuf, Vec<String>) {
    static CHOSEN: std::sync::OnceLock<(PathBuf, Vec<String>)> = std::sync::OnceLock::new();
    CHOSEN.get_or_init(|| {
        use crate::platform::state_dir::{choose, STATE_FILE};
        let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        // Where the agent lives when someone took every name (a student scripting it, to
        // keep the agent from starting): under Program Files, where only administrators
        // create things.
        let program_files = std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let fallback = program_files.join("SMP").join("data");
        let holds_state = |dir: &Path| dir.join(STATE_FILE).is_file();
        let (dir, mut notes) = choose(&base, &fallback, security::inspect_dir, holds_state, security::create_private_dir);
        if let Some(dir) = dir {
            let _ = security::restrict_dir(&dir); // our permissions, also on folders made by older versions
            return (dir, notes);
        }
        // every name is taken: the fallback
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
/// one older file: <name>.old, switched to whenever the file reaches 5 MB
/// (platform/log_file.rs).
pub fn log_file(name: &str) -> Option<crate::platform::log_file::RotatingLog> {
    let dir = state_dir().join("logs");
    std::fs::create_dir_all(&dir).ok()?;
    crate::platform::log_file::RotatingLog::open(dir.join(name), 5 * 1024 * 1024).ok()
}

/// The Windows build number, e.g. 19045 (Windows 10 22H2) or 26100 (Windows 11 24H2).
fn windows_build() -> u32 {
    reg_string("CurrentBuildNumber").and_then(|b| b.parse().ok()).unwrap_or(0)
}

/// ("Windows 11 Pro", "23H2 (build 22631.4317)") from the registry.
pub fn os_info() -> (String, String) {
    let build = windows_build();
    let server = reg_string("InstallationType").is_some_and(|t| t.starts_with("Server")); // "Server", "Server Core"
    let product = reg_string("ProductName").unwrap_or_default();
    if server && product.starts_with("Windows Server") {
        // Windows Server's ProductName is right ("Windows Server 2022 Datacenter"); its builds
        // overlap the desktop's (Server 2022 is 20348, Server 2025 is 26100).
        let ubr = reg_dword("UBR").map(|u| format!(".{u}")).unwrap_or_default();
        let display = reg_string("DisplayVersion").unwrap_or_default();
        return (product, format!("{display} (build {build}{ubr})").trim().to_string());
    }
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

/// When this boot of Windows began (unix seconds): now minus the uptime, as worked out the
/// first time in this boot and then kept in a volatile registry key (HKLM\SOFTWARE\SMP\Boot,
/// gone at the next restart; Fast Startup keeps it, as it keeps the uptime). A later
/// correction of the clock doesn't change it, so records that outlive the process
/// (software.json, update.json) can tell this boot from another. Without the key (not
/// SYSTEM or an administrator): worked out now. None: the clock is before 1970.
pub fn boot_time() -> Option<u64> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE,
        REG_QWORD, RRF_RT_REG_QWORD,
    };
    use windows::Win32::System::SystemInformation::GetTickCount64;
    const PARENT: &str = r"SOFTWARE\SMP";
    const KEY: &str = r"SOFTWARE\SMP\Boot";
    const VALUE: &str = "Time";

    let stored = || {
        let (mut value, mut size) = (0u64, 8u32);
        // SAFETY: value is a u64 and size says so.
        let err = unsafe {
            RegGetValueW(HKEY_LOCAL_MACHINE, &HSTRING::from(KEY), &HSTRING::from(VALUE), RRF_RT_REG_QWORD, None,
                         Some((&mut value as *mut u64).cast()), Some(&mut size))
        };
        (err == ERROR_SUCCESS).then_some(value)
    };
    if let Some(boot) = stored() {
        return Some(boot);
    }
    // SAFETY: plain query (milliseconds since Windows started).
    let uptime_s = unsafe { GetTickCount64() } / 1000;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    let boot = now.saturating_sub(uptime_s);
    let create = |path: &str, options| {
        let mut key = HKEY::default();
        // SAFETY: `key` is a valid out pointer; the caller closes the key.
        let err = unsafe {
            RegCreateKeyExW(HKEY_LOCAL_MACHINE, &HSTRING::from(path), None, None, options, KEY_SET_VALUE, None, &mut key, None)
        };
        (err == ERROR_SUCCESS).then_some(key)
    };
    // The parent first, as a normal key: created as part of a volatile one it would be
    // volatile too, and no normal key (AgentDnsPolicies) could be made under it any more.
    let Some(parent) = create(PARENT, REG_OPTION_NON_VOLATILE) else { return Some(boot) };
    // SAFETY: opened above.
    let _ = unsafe { RegCloseKey(parent) };
    if let Some(key) = create(KEY, REG_OPTION_VOLATILE) {
        // Another process of the agent may have written it meanwhile: its value wins.
        if let Some(boot) = stored() {
            // SAFETY: opened above.
            let _ = unsafe { RegCloseKey(key) };
            return Some(boot);
        }
        // SAFETY: the key was opened above; the data is the u64's 8 bytes.
        unsafe {
            let _ = RegSetValueExW(key, &HSTRING::from(VALUE), None, REG_QWORD, Some(&boot.to_le_bytes()));
            let _ = RegCloseKey(key);
        }
    }
    Some(boot)
}

/// The user at the computer right now (None: nobody, or the login screen).
pub fn console_user() -> Option<String> {
    wts::interactive_session().and_then(wts::session_user)
}

/// One logon, as the per-session caches below remember their answers: the session, the account
/// ("domain\\name", lower case) and when the logon began (wts::session_logon). Not the session and
/// the user name alone: a local and a domain account of the same name, signing in one after the
/// other in the same session, must never share an answer (an administrator's, a guest's).
type Logon = (u32, String, i64);

fn logon(session: u32) -> Option<Logon> {
    wts::session_logon(session).map(|(account, at)| (session, account, at))
}

/// The user at the computer and their SID, for the heartbeat. The main loop asks every
/// second, so the SID (a token lookup) is remembered per logon (`Logon`) and only looked up
/// again when that changes. A failed lookup isn't remembered: the token may not be ready yet
/// during a logon, and asking again is cheap.
pub fn console_account() -> (Option<String>, Option<String>) {
    use std::sync::Mutex;
    static CACHE: Mutex<Option<(Logon, String)>> = Mutex::new(None);

    let session = wts::interactive_session();
    let user = session.and_then(wts::session_user);
    let (Some(session), Some(_)) = (session, user.as_deref()) else { return (user, None) };
    let Some(key) = logon(session) else { return (user, None) };
    let mut cache = CACHE.lock().unwrap();
    if let Some((k, sid)) = cache.as_ref() {
        if *k == key {
            return (user, Some(sid.clone()));
        }
    }
    let sid = wts::session_user_sid(session);
    *cache = sid.clone().map(|sid| (key, sid));
    (user, sid)
}

/// Is the user at the computer in the domain group `group_sid`, according to their logon token (not the
/// server)? Remembered per (logon, group): the token's groups don't change during a logon, and the
/// workers ask on every pass. A failed lookup isn't remembered (the token may not be ready during a logon).
pub fn console_user_in_group(group_sid: &str) -> bool {
    use std::sync::Mutex;
    static CACHE: Mutex<Option<(Logon, String, bool)>> = Mutex::new(None);

    let Some(key) = wts::interactive_session().and_then(logon) else { return false };
    let session = key.0;
    let mut cache = CACHE.lock().unwrap();
    if let Some((k, g, answer)) = cache.as_ref() {
        if *k == key && g == group_sid {
            return *answer;
        }
    }
    let answer = token::session_user_in_group(session, group_sid);
    if let Some(answer) = answer {
        *cache = Some((key, group_sid.to_string(), answer));
    }
    answer.unwrap_or(false)
}

/// Is the user at the computer a local account (not a domain one) that is a member of the PC's Administrators group
/// (S-1-5-32-544, nested groups included: the logon token has them all; UAC's filtering doesn't matter, see
/// token::session_user_is_member)? None: a domain account (the directory decides those), nobody there, or couldn't
/// tell. Remembered per logon like `console_user_in_group`; a failed lookup isn't.
pub fn console_user_local_admin() -> Option<bool> {
    use std::sync::Mutex;
    static CACHE: Mutex<Option<(Logon, Option<bool>)>> = Mutex::new(None);

    let key = logon(wts::interactive_session()?)?;
    let session = key.0;
    let mut cache = CACHE.lock().unwrap();
    if let Some((k, answer)) = cache.as_ref() {
        if *k == key {
            return *answer;
        }
    }
    // A local account's domain is the PC's name.
    let local = wts::session_domain(session)
        .zip(std::env::var("COMPUTERNAME").ok())
        .map(|(domain, pc)| domain.eq_ignore_ascii_case(&pc))?;
    let answer = if local { Some(token::session_user_is_member(session, "S-1-5-32-544")?) } else { None };
    *cache = Some((key, answer));
    answer
}

/// The SID of the user at the computer if their logon token holds the guest group `group_sid`
/// (capabilities/guest); None: not a guest, nobody there, or couldn't tell. Remembered per (logon, group)
/// like `console_user_in_group`; the SID and the group come from the same token.
pub fn console_guest_sid(group_sid: &str) -> Option<String> {
    use std::sync::Mutex;
    /// (logon, group, the user's SID if they are in the group)
    type Answer = (Logon, String, Option<String>);
    static CACHE: Mutex<Option<Answer>> = Mutex::new(None);

    let key = logon(wts::interactive_session()?)?;
    let session = key.0;
    let mut cache = CACHE.lock().unwrap();
    if let Some((k, g, answer)) = cache.as_ref() {
        if *k == key && g == group_sid {
            return answer.clone();
        }
    }
    let (sid, found) = token::session_user_sid_in_group(session, group_sid)?;
    let answer = found.then_some(sid);
    *cache = Some((key, group_sid.to_string(), answer.clone()));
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

/// Registry policy values (capabilities/registry_values): HKLM.
pub fn registry_ops() -> Box<dyn crate::capabilities::registry_values::RegOps> {
    Box::new(registry_values::WinRegOps)
}

/// My files (capabilities/files): the Documents folder of the user at the screen, as that user.
pub fn user_files() -> Box<dyn crate::capabilities::files::sync::UserSide> {
    Box::new(userfiles::WindowsUserFiles::new())
}

/// Shut down, restart, sign out, open a link (capabilities/power): the Windows side.
pub fn power_backend() -> Box<dyn crate::capabilities::power::PowerBackend> {
    Box::new(power::WindowsPower)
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
