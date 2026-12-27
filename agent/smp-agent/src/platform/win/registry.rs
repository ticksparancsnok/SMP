// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Small registry helpers shared by the tray icon policy (tray_visibility.rs) and the DNS
//! resolver's backend (dns.rs): one value at a time, by key path, creating keys on write.

use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteKeyValueW, RegDeleteKeyW, RegEnumKeyExW, RegEnumValueW, RegGetValueW, RegOpenKeyExW, RegSetKeyValueW, HKEY,
    KEY_READ, REG_DWORD, REG_SZ, REG_VALUE_TYPE, RRF_NOEXPAND, RRF_RT_ANY, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};

/// The longest string `get_string` reads (UTF-16 units; the registry itself allows more).
const MAX_STRING: usize = 1 << 20;

/// A value found by `list_values`.
pub(super) enum Value {
    String(String),
    Dword(u32),
    /// Another type (binary, REG_EXPAND_SZ, multi-string...), or too big to read here.
    Other,
}

pub(super) fn get_string(root: HKEY, path: &str, name: &str) -> Option<String> {
    let mut buf = vec![0u16; 2048];
    loop {
        let mut size = (buf.len() * 2) as u32;
        // SAFETY: buf and size describe our buffer.
        let err = unsafe {
            RegGetValueW(root, &HSTRING::from(path), &HSTRING::from(name), RRF_RT_REG_SZ, None,
                         Some(buf.as_mut_ptr().cast()), Some(&mut size))
        };
        if err == ERROR_MORE_DATA && buf.len() < MAX_STRING {
            // A long one (a policy's JSON): it must never read as absent, or somebody else's would be written over.
            buf.resize((buf.len() * 2).max(size as usize / 2 + 1), 0);
            continue;
        }
        return (err == ERROR_SUCCESS).then(|| String::from_utf16_lossy(&buf[..(size as usize / 2).saturating_sub(1)]));
    }
}

/// The type (REG_*) of a value, whatever it is, without reading it; None: no such value.
/// Not expanded, so a REG_EXPAND_SZ shows as itself.
pub(super) fn value_type(root: HKEY, path: &str, name: &str) -> Option<u32> {
    let mut kind = REG_VALUE_TYPE(0);
    // SAFETY: kind is ours; no data is asked for.
    let err = unsafe {
        RegGetValueW(root, &HSTRING::from(path), &HSTRING::from(name), RRF_RT_ANY | RRF_NOEXPAND, Some(&mut kind), None, None)
    };
    (err == ERROR_SUCCESS).then_some(kind.0)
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
    let _ = try_delete_value(root, path, name);
}

/// Like `delete_value`, but says when it failed. A value (or key) that isn't there is fine.
pub(super) fn try_delete_value(root: HKEY, path: &str, name: &str) -> Result<(), String> {
    // SAFETY: plain registry call with valid strings.
    let err = unsafe { RegDeleteKeyValueW(root, &HSTRING::from(path), &HSTRING::from(name)) };
    if err == ERROR_SUCCESS || err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("deleting {path}\\{name} ({})", err.0))
    }
}

/// Every value of a key (name and data), in the registry's order; None if the key can't be
/// opened (it doesn't exist).
pub(super) fn list_values(root: HKEY, path: &str) -> Option<Vec<(String, Value)>> {
    let mut key = HKEY::default();
    // SAFETY: the key is closed before returning; every buffer below is ours and its size is passed.
    unsafe {
        if RegOpenKeyExW(root, &HSTRING::from(path), None, KEY_READ, &mut key) != ERROR_SUCCESS {
            return None;
        }
        let mut values = Vec::new();
        let mut name = vec![0u16; 16_384]; // the longest a value name can be
        let mut data = vec![0u8; 8192];
        for index in 0.. {
            let (mut name_len, mut data_len, mut kind) = (name.len() as u32, data.len() as u32, 0u32);
            let err = RegEnumValueW(key, index, Some(PWSTR(name.as_mut_ptr())), &mut name_len, None, Some(&mut kind),
                                    Some(data.as_mut_ptr()), Some(&mut data_len));
            let text = String::from_utf16_lossy(&name[..name_len as usize]);
            if err == ERROR_MORE_DATA {
                values.push((text, Value::Other)); // a value bigger than our buffer is no value of ours
                continue;
            }
            if err != ERROR_SUCCESS {
                break; // ERROR_NO_MORE_ITEMS
            }
            let bytes = &data[..data_len as usize];
            values.push((text, match kind {
                k if k == REG_SZ.0 && bytes.len() & 1 == 0 => {
                    let wide: Vec<u16> = bytes.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    Value::String(String::from_utf16_lossy(&wide).trim_end_matches('\0').to_string())
                }
                k if k == REG_DWORD.0 && bytes.len() == 4 => Value::Dword(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
                _ => Value::Other,
            }));
        }
        let _ = RegCloseKey(key);
        Some(values)
    }
}

/// Delete a key that has no subkeys (its values go with it). Fails quietly otherwise.
pub(super) fn delete_key(root: HKEY, path: &str) {
    // SAFETY: plain registry call with a valid string.
    unsafe {
        let _ = RegDeleteKeyW(root, &HSTRING::from(path));
    }
}

/// The names of the subkeys of a key; None if the key can't be opened (it doesn't exist).
pub(super) fn list_subkeys(root: HKEY, path: &str) -> Option<Vec<String>> {
    let mut key = HKEY::default();
    // SAFETY: the key is closed before returning; the name buffer is ours and its size is passed.
    unsafe {
        if RegOpenKeyExW(root, &HSTRING::from(path), None, KEY_READ, &mut key) != ERROR_SUCCESS {
            return None;
        }
        let mut names = Vec::new();
        let mut name = vec![0u16; 256]; // a key name is at most 255 characters
        for index in 0.. {
            let mut name_len = name.len() as u32;
            if RegEnumKeyExW(key, index, Some(PWSTR(name.as_mut_ptr())), &mut name_len, None, None, None, None) != ERROR_SUCCESS {
                break; // ERROR_NO_MORE_ITEMS
            }
            names.push(String::from_utf16_lossy(&name[..name_len as usize]));
        }
        let _ = RegCloseKey(key);
        Some(names)
    }
}

#[cfg(test)]
mod tests {
    use windows::Win32::System::Registry::HKEY_CURRENT_USER;

    use super::*;

    #[test]
    fn strings_of_any_length_are_read_back() {
        let key = r"SOFTWARE\SMP-test-strings";
        for len in [0, 1, 2046, 2047, 2048, 5000, 100_000] {
            let text = "á".repeat(len);
            set_string(HKEY_CURRENT_USER, key, "v", &text).unwrap();
            assert_eq!(get_string(HKEY_CURRENT_USER, key, "v").as_deref(), Some(text.as_str()), "{len}");
        }
        delete_key(HKEY_CURRENT_USER, key);
        assert_eq!(get_string(HKEY_CURRENT_USER, key, "v"), None);
    }
}
