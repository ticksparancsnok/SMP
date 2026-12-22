// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! My files (capabilities/files) on Windows: the Documents folder of the user at the screen, and acting
//! as them while their files are read and written.
//!
//! Only the user of the interactive session (the one at the screen), and only when that is the user the
//! server named: someone logged on over Remote Desktop, or a user who has just switched, is never synced
//! for. Their own logon token (WTSQueryUserToken) finds their Documents (redirected or OneDrive folders
//! included: SHGetKnownFolderPath) and is impersonated around every local file operation, so Windows
//! checks the user's rights and the files they make are owned by them.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{ImpersonateLoggedOnUser, RevertToSelf};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::RemoteDesktop::WTSQueryUserToken;
use windows::Win32::UI::Shell::{FOLDERID_Documents, SHGetKnownFolderPath, KF_FLAG_DEFAULT};

use super::session::HelperLink;
use super::wts;
use crate::capabilities::files::sync::{UserGuard, UserSide};

pub struct WindowsUserFiles {
    helper: HelperLink,
}

impl WindowsUserFiles {
    pub fn new() -> Self {
        Self { helper: super::session::start() }
    }
}

/// A logon token, closed when dropped.
pub(super) struct Token(pub(super) HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: a handle we opened.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// The logon token of whoever is at the screen (an error when nobody is signed in).
pub(super) fn screen_token() -> Result<Token> {
    let session = wts::interactive_session().context("nobody is at the screen")?;
    let mut handle = HANDLE::default();
    // SAFETY: plain call; the handle is closed by `Token`.
    unsafe { WTSQueryUserToken(session, &mut handle) }.context("asking for the user's logon")?;
    Ok(Token(handle))
}

/// The token of the user at the screen, if that is `sid`.
fn token_of(sid: &str) -> Result<Token> {
    let token = screen_token()?;
    match wts::token_user_sid(token.0) {
        Some(at_screen) if at_screen.eq_ignore_ascii_case(sid) => Ok(token),
        Some(_) => bail!("another user is at the screen now"),
        None => bail!("can't tell who is at the screen"),
    }
}

impl UserSide for WindowsUserFiles {
    fn documents(&mut self, sid: &str) -> Result<PathBuf> {
        let token = token_of(sid)?;
        // SAFETY: the returned string is freed with CoTaskMemFree right after copying it.
        unsafe {
            let raw = SHGetKnownFolderPath(&FOLDERID_Documents, KF_FLAG_DEFAULT, Some(token.0))
                .context("finding the user's Documents folder")?;
            let path = raw.to_string();
            CoTaskMemFree(Some(raw.0 as *const _));
            Ok(PathBuf::from(path.context("the Documents path isn't Unicode")?))
        }
    }

    fn become_user(&mut self, sid: &str) -> Result<UserGuard> {
        let token = token_of(sid)?;
        // SAFETY: impersonates on this thread only; the guard reverts it.
        unsafe { ImpersonateLoggedOnUser(token.0) }.context("acting as the user")?;
        Ok(UserGuard::new(|| {
            // SAFETY: ends this thread's impersonation. If it failed the thread would keep the user's
            // rights instead of the service's, which is only less: still, say so.
            if let Err(e) = unsafe { RevertToSelf() } {
                log::error!("files: couldn't stop acting as the user: {e}");
            }
        }))
    }

    fn notify(&mut self, title: &str, text: &str) {
        self.helper.notify(title, text);
    }

    fn hungarian(&self) -> bool {
        super::system_language_is_hungarian()
    }
}
