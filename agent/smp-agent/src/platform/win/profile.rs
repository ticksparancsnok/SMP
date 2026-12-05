// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Deleting a user's Windows profile (capabilities/guest: nothing of a guest stays on the PC).

use windows::core::{HRESULT, HSTRING, PCWSTR};
use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows::Win32::UI::Shell::DeleteProfileW;

const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

/// Delete the profile (folder and registry entry) of the user with this SID. Ok: it is gone, or there was
/// none. Err: Windows refused (typically the profile is still loaded, right after a logoff): try again later.
/// The caller makes sure nobody is logged on as that user; Windows refuses a loaded profile anyway.
pub fn delete_profile(sid: &str) -> Result<(), String> {
    // `sid` is digits and dashes only (core::session_guard::is_domain_sid), so it can't change the key path.
    let key = format!(r"{PROFILE_LIST}\{sid}");
    if super::registry::get_string(HKEY_LOCAL_MACHINE, &key, "ProfileImagePath").is_none() {
        return Ok(());
    }
    // SAFETY: the string outlives the call; null profile path and computer name mean "the default, this PC".
    match unsafe { DeleteProfileW(&HSTRING::from(sid), PCWSTR::null(), PCWSTR::null()) } {
        Ok(()) => Ok(()),
        Err(e) if e.code() == HRESULT::from_win32(ERROR_FILE_NOT_FOUND.0) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Every SID with a key under ProfileList (any kind: the caller only uses the ones it knows). None: the key
/// can't be read.
pub fn installed_sids() -> Option<Vec<String>> {
    super::registry::list_subkeys(HKEY_LOCAL_MACHINE, PROFILE_LIST)
}
