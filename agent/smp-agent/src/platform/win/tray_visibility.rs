// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Keeping the SMP tray icon on the taskbar, not hidden in the "^" overflow.
//!
//! The icon is the GDPR notice, so it must be visible without clicking anything.
//! Windows hides new tray icons by default, differently per version:
//!
//!   Windows 11  Explorer keeps a registry entry per tray icon and user:
//!               HKCU\Control Panel\NotifyIconSettings\<number>, with the program's
//!               path (ExecutablePath) and IsPromoted (1 = shown on the taskbar).
//!               The helper finds ours in the logged-in user's registry and sets
//!               IsPromoted = 1, and checks again every 30 s, so turning it off in
//!               Settings doesn't stick.
//!   Windows 10  No per-icon switch Explorer picks up. There is a documented machine
//!               policy, "Turn off notification area cleanup" (NoAutoTrayNotify = 1),
//!               which shows every tray icon. The service sets it unless the school's
//!               own policy already decides; it applies from the next logon.
//!               Uninstalling removes it again, if we were the ones who set it.

use std::path::Path;
use std::time::Duration;

use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ,
};

use super::registry::{delete_value, get_dword, get_string, set_dword};
use super::tray::TrayNotifier;
use super::wts;

/// Windows 11 starts at build 22000.
fn is_windows_11() -> bool {
    super::windows_build() >= 22000
}

// ------------------------------------------------------------------ Windows 11

/// Start a thread that keeps our icon promoted (Windows 11 only; does nothing on 10).
/// Explorer creates our entry only after the icon first appeared, so the first
/// minute it looks every 5 s, then every 30 s.
///
/// Whose registry is asked again every round: the helper often starts at the login
/// screen (at boot, after a logoff) and keeps running when the user logs on in the same
/// session, so the user known at the start may be nobody, or someone who logged off.
/// A new user starts the fast first minute again.
pub fn keep_promoted(tray: TrayNotifier) {
    if !is_windows_11() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else { return };
    let _ = std::thread::Builder::new().name("tray-visibility".into()).spawn(move || {
        let session = wts::current_session();
        let mut anchored: Option<String> = None; // the hive the rounds below are for
        let mut round = 0u32; // runs as long as the helper does
        loop {
            // The login screen (nobody logged on): there is no taskbar to keep the icon on.
            if let Some(user) = UserHive::of_session(session) {
                if anchored.as_deref() != Some(user.prefix.as_str()) {
                    anchored = Some(user.prefix.clone());
                    round = 0;
                }
                match promote(&user, &exe) {
                    Ok(true) => {
                        log::info!("tray icon set to always visible");
                        tray.refresh(); // re-add the icon so Explorer shows it at once
                    }
                    Ok(false) => {}
                    Err(e) if round == 12 => log::warn!("couldn't make the tray icon always visible: {e}"),
                    Err(_) => {}
                }
            }
            std::thread::sleep(Duration::from_secs(if round < 12 { 5 } else { 30 }));
            round = round.saturating_add(1);
        }
    });
}

/// The registry of the user in front of the screen. The helper runs as SYSTEM, whose
/// own HKEY_CURRENT_USER is not the user's: we go through HKEY_USERS\<user's SID>.
pub(super) struct UserHive {
    pub(super) root: HKEY,
    pub(super) prefix: String, // "<SID>\" under HKEY_USERS, or "" for HKEY_CURRENT_USER
}

impl UserHive {
    /// None: nobody is logged on to `session` (the login screen).
    pub(super) fn of_session(session: u32) -> Option<Self> {
        wts::session_user(session)?;
        Some(match wts::session_user_sid(session) {
            Some(sid) => Self { root: HKEY_USERS, prefix: format!("{sid}\\") },
            // `smp-agent run` by hand: the helper runs as the user, HKCU is right (also for a
            // round during a logon, before the user's token is ready: that round just fails)
            None => Self { root: HKEY_CURRENT_USER, prefix: String::new() },
        })
    }
}

/// Set IsPromoted = 1 on our icon's entry. Ok(true) if something changed.
fn promote(user: &UserHive, exe: &Path) -> Result<bool, String> {
    const ICONS: &str = r"Control Panel\NotifyIconSettings";
    let parent = format!("{}{ICONS}", user.prefix);
    let mut found = false;
    let mut changed = false;
    for id in subkeys(user.root, &parent)? {
        let entry = format!("{parent}\\{id}");
        let Some(path) = get_string(user.root, &entry, "ExecutablePath") else { continue };
        if !same_program(&path, exe) {
            continue;
        }
        found = true;
        if get_dword(user.root, &entry, "IsPromoted") != Some(1) {
            set_dword(user.root, &entry, "IsPromoted", 1)?;
            changed = true;
        }
    }
    if found { Ok(changed) } else { Err("Explorer has no entry for the icon yet".into()) }
}

/// Explorer may write the path with a folder GUID instead of "C:\Program Files"
/// ("{6D809377-...}\SMP\smp-agent.exe"), so compare the folder and file name only.
fn same_program(registered: &str, exe: &Path) -> bool {
    let tail = |p: &Path| -> Option<String> {
        let file = p.file_name()?.to_string_lossy().to_lowercase();
        let dir = p.parent()?.file_name()?.to_string_lossy().to_lowercase();
        Some(format!("{dir}\\{file}"))
    };
    match tail(exe) {
        Some(ours) => registered.to_lowercase().replace('/', "\\").ends_with(&format!("\\{ours}")),
        None => false,
    }
}

// ------------------------------------------------------------------ Windows 10

const EXPLORER_POLICY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
const SHOW_ALL_ICONS: &str = "NoAutoTrayNotify";
/// Where we remember that the policy value is ours (not the school's GPO).
const OUR_KEY: &str = r"SOFTWARE\SMP";
const OUR_MARK: &str = "SetNoAutoTrayNotify";

/// Windows 10: "Turn off notification area cleanup" for this computer, unless that
/// policy is already set (then the school's IT decided; we leave it alone).
pub fn ensure_windows10_policy() {
    if is_windows_11() {
        return;
    }
    if get_dword(HKEY_LOCAL_MACHINE, EXPLORER_POLICY, SHOW_ALL_ICONS).is_some() {
        return; // set before: by us earlier, or by the school's policy
    }
    match set_dword(HKEY_LOCAL_MACHINE, EXPLORER_POLICY, SHOW_ALL_ICONS, 1)
        .and_then(|_| set_dword(HKEY_LOCAL_MACHINE, OUR_KEY, OUR_MARK, 1))
    {
        Ok(()) => log::info!("Windows 10: all tray icons are shown from the next logon (NoAutoTrayNotify)"),
        Err(e) => log::warn!("couldn't set the tray icon policy: {e}"),
    }
}

/// Uninstalling: take the policy back if we set it.
pub fn remove_windows10_policy() {
    if get_dword(HKEY_LOCAL_MACHINE, OUR_KEY, OUR_MARK) == Some(1) {
        delete_value(HKEY_LOCAL_MACHINE, EXPLORER_POLICY, SHOW_ALL_ICONS);
        delete_value(HKEY_LOCAL_MACHINE, OUR_KEY, OUR_MARK);
    }
}

// ------------------------------------------------------------------ small registry helpers

fn subkeys(root: HKEY, path: &str) -> Result<Vec<String>, String> {
    let mut key = HKEY::default();
    // SAFETY: the key is closed before returning; name buffers are ours.
    unsafe {
        let err = RegOpenKeyExW(root, &HSTRING::from(path), None, KEY_READ, &mut key);
        if err != ERROR_SUCCESS {
            return Err(format!("can't open {path} ({})", err.0));
        }
        let mut names = vec![];
        for index in 0.. {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            let err = RegEnumKeyExW(key, index, Some(PWSTR(name.as_mut_ptr())), &mut len, None, None, None, None);
            if err != ERROR_SUCCESS {
                break; // ERROR_NO_MORE_ITEMS
            }
            names.push(String::from_utf16_lossy(&name[..len as usize]));
        }
        let _ = RegCloseKey(key);
        Ok(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_our_program() {
        let exe = Path::new(r"C:\Program Files\SMP\smp-agent.exe");
        assert!(same_program(r"{6D809377-6AF0-444B-8957-A3773F02200E}\SMP\smp-agent.exe", exe));
        assert!(same_program(r"C:\PROGRAM FILES\smp\SMP-AGENT.EXE", exe));
        assert!(!same_program(r"C:\Program Files\Other\smp-agent.exe", exe));
        assert!(!same_program(r"C:\Windows\explorer.exe", exe));
    }
}
