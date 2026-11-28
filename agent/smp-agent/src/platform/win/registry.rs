// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Small registry helpers shared by the tray icon policy (tray_visibility.rs) and the DNS
//! resolver's backend (dns.rs): one value at a time, by key path, creating keys on write.

use windows::core::HSTRING;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY, REG_DWORD, REG_SZ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};

pub(super) fn get_string(root: HKEY, path: &str, name: &str) -> Option<String> {
    let mut buf = [0u16; 2048];
    let mut size = std::mem::size_of_val(&buf) as u32;
    // SAFETY: buf and size describe our buffer.
    let err = unsafe {
        RegGetValueW(root, &HSTRING::from(path), &HSTRING::from(name), RRF_RT_REG_SZ, None,
                     Some(buf.as_mut_ptr().cast()), Some(&mut size))
    };
    (err == ERROR_SUCCESS).then(|| String::from_utf16_lossy(&buf[..(size as usize / 2).saturating_sub(1)]))
}

pub(super) fn get_dword(root: HKEY, path: &str, name: &str) -> Option<u32> {
    let (mut value, mut size) = (0u32, 4u32);
    // SAFETY: value is a u32 and size says so.
    let err = unsafe {
        RegGetValueW(root, &HSTRING::from(path), &HSTRING::from(name), RRF_RT_REG_DWORD, None,
                     Some((&mut value as *mut u32).cast()), Some(&mut size))
    };
    (err == ERROR_SUCCESS).then_some(value)
}

/// Creates the key if it doesn't exist.
pub(super) fn set_dword(root: HKEY, path: &str, name: &str, value: u32) -> Result<(), String> {
    // SAFETY: we pass a pointer to a u32 and its size.
    let err = unsafe {
        RegSetKeyValueW(root, &HSTRING::from(path), &HSTRING::from(name), REG_DWORD.0,
                        Some((&value as *const u32).cast()), 4)
    };
    if err == ERROR_SUCCESS { Ok(()) } else { Err(format!("writing {path}\\{name} ({})", err.0)) }
}

/// A REG_SZ value. Creates the key if it doesn't exist.
pub(super) fn set_string(root: HKEY, path: &str, name: &str, value: &str) -> Result<(), String> {
    let wide: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` is a NUL-terminated string we own; the size is its length in bytes.
    let err = unsafe {
        RegSetKeyValueW(root, &HSTRING::from(path), &HSTRING::from(name), REG_SZ.0,
                        Some(wide.as_ptr().cast()), (wide.len() * 2) as u32)
    };
    if err == ERROR_SUCCESS { Ok(()) } else { Err(format!("writing {path}\\{name} ({})", err.0)) }
}

pub(super) fn delete_value(root: HKEY, path: &str, name: &str) {
    // SAFETY: plain registry call with valid strings.
    unsafe {
        let _ = RegDeleteKeyValueW(root, &HSTRING::from(path), &HSTRING::from(name));
    }
}
