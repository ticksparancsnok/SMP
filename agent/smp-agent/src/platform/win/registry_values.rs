// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The registry under HKEY_LOCAL_MACHINE for registry policies (capabilities/registry_values).

use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, REG_DWORD, REG_SZ};

use super::registry;
use crate::capabilities::registry_values::{Data, Found, RegOps};

pub struct WinRegOps;

impl RegOps for WinRegOps {
    fn get(&self, key: &str, name: &str) -> Option<Found> {
        let kind = registry::value_type(HKEY_LOCAL_MACHINE, key, name)?;
        let found = match kind {
            k if k == REG_DWORD.0 => registry::get_dword(HKEY_LOCAL_MACHINE, key, name).map(Found::Dword),
            // a string longer than get_string's buffer reads as None: unreadable
            k if k == REG_SZ.0 => registry::get_string(HKEY_LOCAL_MACHINE, key, name).map(Found::Str),
            _ => None,
        };
        Some(found.unwrap_or(Found::Other))
    }

    fn set(&self, key: &str, name: &str, data: &Data) -> Result<(), String> {
        match data {
            Data::String(s) => registry::set_string(HKEY_LOCAL_MACHINE, key, name, s),
            Data::Dword(d) => registry::set_dword(HKEY_LOCAL_MACHINE, key, name, *d),
        }
    }

    fn delete(&self, key: &str, name: &str) -> Result<(), String> {
        registry::try_delete_value(HKEY_LOCAL_MACHINE, key, name)
    }
}
