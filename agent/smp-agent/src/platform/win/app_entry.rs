// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The Start-menu entry "SMP Agent" (all users): a shortcut to the installed exe with no
//! arguments, which opens the window (gui.rs; it asks for administrator rights itself).
//! `install` makes it, `uninstall` removes it.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use windows::core::{Interface, HSTRING};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

fn shortcut_path() -> PathBuf {
    let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join(r"Microsoft\Windows\Start Menu\Programs\SMP Agent.lnk")
}

/// Make (or replace) the shortcut to `exe`.
pub fn create(exe: &Path) -> Result<()> {
    let path = shortcut_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    // SAFETY: plain COM use on this thread; every interface is released when it goes out of
    // scope, and CoUninitialize only follows a CoInitializeEx that succeeded.
    unsafe {
        let initialized = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let made = (|| -> windows::core::Result<()> {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            let exe_text = HSTRING::from(exe.to_string_lossy().as_ref());
            link.SetPath(&exe_text)?;
            link.SetIconLocation(&exe_text, 0)?;
            link.SetDescription(&HSTRING::from("SMP Agent: status, logs and uninstall"))?;
            let file: IPersistFile = link.cast()?;
            file.Save(&HSTRING::from(path.to_string_lossy().as_ref()), true)
        })();
        if initialized {
            CoUninitialize();
        }
        made.with_context(|| format!("creating {}", path.display()))
    }
}

/// Delete the shortcut (not there: nothing to do).
pub fn remove() {
    let _ = std::fs::remove_file(shortcut_path());
}
