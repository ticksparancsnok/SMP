// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Group membership of a logged-in user, read from their logon token (session guard's
//! offline staff check, core/session_guard.rs).

use windows::core::HSTRING;
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{EqualSid, GetTokenInformation, TokenGroups, PSID, TOKEN_GROUPS};
use windows::Win32::System::RemoteDesktop::WTSQueryUserToken;

/// SE_GROUP_ENABLED and SE_GROUP_USE_FOR_DENY_ONLY (winnt.h): a group counts only when the first is set
/// and the second is not (a deny-only group can only take rights away).
const ENABLED: u32 = 0x4;
const DENY_ONLY: u32 = 0x10;

/// Does the token of the user logged in to `session` hold the group `group_sid` ("S-1-5-21-...") as an
/// enabled group? None: couldn't tell (nobody logged in there, we aren't SYSTEM, a SID that doesn't parse).
pub fn session_user_in_group(session: u32, group_sid: &str) -> Option<bool> {
    session_user_sid_in_group(session, group_sid).map(|(_, found)| found)
}

/// `session_user_in_group`, with the user's own SID read from the same token (so the two belong together).
pub fn session_user_sid_in_group(session: u32, group_sid: &str) -> Option<(String, bool)> {
    user_sid_in_group(session, group_sid, false)
}

/// Is the user a member of `group_sid`, filtered or not? Under UAC the token WTSQueryUserToken gives for an
/// administrator is the filtered one, where Administrators is "deny only": the user is still a member of the group
/// (what we ask here), just not elevated. None: couldn't tell.
pub fn session_user_is_member(session: u32, group_sid: &str) -> Option<bool> {
    user_sid_in_group(session, group_sid, true).map(|(_, found)| found)
}

fn user_sid_in_group(session: u32, group_sid: &str, deny_only_counts: bool) -> Option<(String, bool)> {
    // SAFETY: every handle and allocation made here is released before returning; the buffer is
    // 8-byte aligned and sized by the first GetTokenInformation call, and `GroupCount` entries of
    // TOKEN_GROUPS.Groups lie inside it (that is how Windows lays the variable-length struct out).
    unsafe {
        let mut token = HANDLE::default();
        WTSQueryUserToken(session, &mut token).ok()?;
        let user_sid = super::wts::token_user_sid(token);
        let mut size = 0u32;
        let _ = GetTokenInformation(token, TokenGroups, None, 0, &mut size);
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let got = GetTokenInformation(token, TokenGroups, Some(buf.as_mut_ptr().cast()), size, &mut size);
        let _ = CloseHandle(token);
        let user_sid = user_sid?;
        got.ok()?;
        let mut wanted = PSID::default();
        ConvertStringSidToSidW(&HSTRING::from(group_sid), &mut wanted).ok()?;
        let groups = &*(buf.as_ptr() as *const TOKEN_GROUPS);
        let found = std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize).iter().any(|g| {
            (g.Attributes & ENABLED != 0 && (deny_only_counts || g.Attributes & DENY_ONLY == 0)
                || deny_only_counts && g.Attributes & DENY_ONLY != 0)
                && EqualSid(g.Sid, wanted).is_ok()
        });
        let _ = LocalFree(Some(HLOCAL(wanted.0)));
        Some((user_sid, found))
    }
}
