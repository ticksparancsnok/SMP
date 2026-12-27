// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Ctrl+Alt+Del while a PC is locked (the lock window can't stop it: Windows handles that
//! key below any program). Two things, both undone on unlock, at every start and when the
//! agent stops (fail-open); what to set and remove is decided in capabilities/lock/ctrl_alt_del.rs.
//!
//!   A  Windows Keyboard Filter (Education, Enterprise, IoT Enterprise): while locked, its
//!      predefined keys Ctrl+Alt+Del and Win+L are blocked (WMI, root\standardcimv2\embedded).
//!      The optional feature Client-KeyboardFilter is switched on by the service at start (DISM,
//!      once per agent version) where Windows has it; it works after the next restart. The
//!      filter exempts administrator accounts by default; we leave that as it is.
//!   B  Every edition: while locked, the Ctrl+Alt+Del screen is trimmed with policies (no Task
//!      Manager, lock, password change, sign-out, user switching). Only values that weren't
//!      there are set, and remembered under HKLM\SOFTWARE\SMP\CadLockMarks; only those come out.
//!      The user's values are in their hive (HKEY_USERS\<SID>); if they log off while locked, the
//!      marks stay and the values go as soon as that hive is loaded again (the next `release`).

use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use windows::core::{w, BSTR, PCWSTR};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, EOAC_NONE,
    RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::System::Wmi::{IWbemClassObject, IWbemContext, IWbemLocator, IWbemServices, WbemLocator, WBEM_GENERIC_FLAG_TYPE};

use super::registry::{delete_value, get_dword, get_string, list_subkeys, list_values, set_dword, set_string};
use super::tray_visibility::UserHive;
use super::wts;
use crate::capabilities::lock::ctrl_alt_del::{
    items_of, mark_name, should_enable_feature, to_remove, Feature, Item, FEATURE, HKLM_OWNER, KEYS,
};
use crate::core::api::AGENT_VERSION;

const SMP_KEY: &str = r"SOFTWARE\SMP";
const MARKS_KEY: &str = r"SOFTWARE\SMP\CadLockMarks";
/// The agent version that last tried to switch the feature on (success or not).
const TRIED: &str = "KeyboardFilterTried";
/// 1 = SMP switched the feature on, so uninstalling switches it off again.
const BY_SMP: &str = "KeyboardFilterBySmp";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const ERROR_SUCCESS_REBOOT_REQUIRED: i32 = 3010;

// ------------------------------------------------------------------ lock and unlock (the helper)

/// The screen is locked: block the keys (A) and trim the Ctrl+Alt+Del screen (B). Safe to repeat.
pub fn lock() {
    let user = UserHive::of_session(wts::current_session()); // None: the login screen, the machine's part only
    let sid = user.as_ref().map_or("", |u| u.prefix.trim_end_matches('\\'));
    let mut owners = vec![HKLM_OWNER];
    if !sid.is_empty() {
        owners.push(sid); // empty: `smp-agent run` by hand, no user hive we can name
    }
    for owner in owners {
        for item in items_of(owner) {
            let (root, path) = location(owner, item);
            if get_dword(root, &path, item.name).is_some() {
                continue; // set before: by the school's policy, or by us earlier (its mark is there)
            }
            let mark = mark_name(owner, item);
            // the mark first: a value without its mark would stay forever
            if let Err(e) = set_dword(HKEY_LOCAL_MACHINE, MARKS_KEY, &mark, 1).and_then(|_| set_dword(root, &path, item.name, 1)) {
                delete_value(HKEY_LOCAL_MACHINE, MARKS_KEY, &mark);
                log::warn!("lock: couldn't set {}: {e}", item.name);
            }
        }
    }
    match set_keys(true) {
        Ok(()) => log::info!("lock: Keyboard Filter blocks {}", KEYS.join(", ")),
        Err(e) => log::info!("lock: Keyboard Filter isn't active here ({e}); the Ctrl+Alt+Del screen is trimmed only"),
    }
}

/// Unlock, and at every start of the service and of the helper: undo A and B. Removes the
/// values SMP set for everyone whose registry is loaded now.
pub fn release() {
    if let Err(e) = set_keys(false) {
        log::debug!("Keyboard Filter keys not reset: {e}");
    }
    let marks: Vec<String> = list_values(HKEY_LOCAL_MACHINE, MARKS_KEY)
        .map(|values| values.into_iter().map(|(name, _)| name).collect())
        .unwrap_or_default();
    for (owner, item) in to_remove(&marks, |sid| list_subkeys(HKEY_USERS, sid).is_some()) {
        let (root, path) = location(owner, item);
        delete_value(root, &path, item.name);
        delete_value(HKEY_LOCAL_MACHINE, MARKS_KEY, &mark_name(owner, item));
    }
}

fn location(owner: &str, item: &Item) -> (HKEY, String) {
    if owner == HKLM_OWNER {
        (HKEY_LOCAL_MACHINE, item.path.to_string())
    } else {
        (HKEY_USERS, format!("{owner}\\{}", item.path))
    }
}

// ------------------------------------------------------------------ the optional feature (the service)

/// Service start: switch Client-KeyboardFilter on where Windows has it and it is off. Takes
/// a while (DISM), so it runs on a thread of its own.
pub fn ensure_keyboard_filter() {
    let _ = std::thread::Builder::new().name("keyboard-filter".into()).spawn(|| {
        let state = feature_state();
        let tried = get_string(HKEY_LOCAL_MACHINE, SMP_KEY, TRIED);
        if !should_enable_feature(state, tried.as_deref(), AGENT_VERSION) {
            return;
        }
        // remember the attempt first: a DISM that fails (or hangs) must not run at every start
        if let Err(e) = set_string(HKEY_LOCAL_MACHINE, SMP_KEY, TRIED, AGENT_VERSION) {
            log::warn!("Keyboard Filter: {e}");
            return;
        }
        if dism("enable") {
            let _ = set_dword(HKEY_LOCAL_MACHINE, SMP_KEY, BY_SMP, 1);
            log::info!("Keyboard Filter switched on; it works after the next restart");
        }
    });
}

/// Uninstall: switch the feature off again, if SMP switched it on.
pub fn remove_keyboard_filter() {
    if get_dword(HKEY_LOCAL_MACHINE, SMP_KEY, BY_SMP) == Some(1) && dism("disable") {
        delete_value(HKEY_LOCAL_MACHINE, SMP_KEY, BY_SMP);
    }
    delete_value(HKEY_LOCAL_MACHINE, SMP_KEY, TRIED);
}

/// `dism.exe /online /<verb>-feature` (absolute path, no shell). True: done (3010 = restart needed).
fn dism(verb: &str) -> bool {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let status = Command::new(format!(r"{root}\System32\dism.exe"))
        .args(["/online", &format!("/{verb}-feature"), &format!("/featurename:{FEATURE}"), "/norestart", "/quiet"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match status {
        Ok(s) if s.success() || s.code() == Some(ERROR_SUCCESS_REBOOT_REQUIRED) => true,
        Ok(s) => {
            log::warn!("Keyboard Filter: dism {verb}-feature failed ({s})");
            false
        }
        Err(e) => {
            log::warn!("Keyboard Filter: couldn't start dism.exe: {e}");
            false
        }
    }
}

// ------------------------------------------------------------------ WMI

/// Win32_OptionalFeature.InstallState of Client-KeyboardFilter; absent = Unavailable.
fn feature_state() -> Feature {
    let state = with_wmi(r"ROOT\CIMV2", |svc| {
        let object = get_object(svc, &format!("Win32_OptionalFeature.Name=\"{FEATURE}\""))?;
        let mut value = VARIANT::default();
        // SAFETY: `value` is ours; the property name is a constant.
        unsafe { object.Get(w!("InstallState"), 0, &mut value, None, None) }.map_err(|e| e.to_string())?;
        u32::try_from(&value).map_err(|e| e.to_string())
    });
    Feature::from_install_state(state.ok())
}

/// Enable or disable every predefined key in `KEYS`. Err: Keyboard Filter isn't there (yet).
fn set_keys(enabled: bool) -> Result<(), String> {
    static LATEST: AtomicU64 = AtomicU64::new(0);
    let mine = LATEST.fetch_add(1, Ordering::SeqCst) + 1;
    with_wmi(r"ROOT\StandardCimv2\embedded", move |svc| {
        for key in KEYS {
            let object = get_object(svc, &format!("WEKF_PredefinedKey.Id=\"{key}\""))?;
            // One that was given up on (WMI_TIMEOUT) and goes on now must not undo a newer one: a lock after the unlock.
            if LATEST.load(Ordering::SeqCst) != mine {
                return Err("overtaken by a newer change".into());
            }
            // SAFETY: the object and the VARIANT are ours; the property name is a constant.
            unsafe {
                object.Put(w!("Enabled"), 0, &VARIANT::from(enabled), 0).map_err(|e| e.to_string())?;
                svc.PutInstance(&object, WBEM_GENERIC_FLAG_TYPE(0), None::<&IWbemContext>, None).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    })
}

fn get_object(svc: &IWbemServices, path: &str) -> Result<IWbemClassObject, String> {
    let mut object = None;
    // SAFETY: `object` is ours; the path is a BSTR we own.
    unsafe { svc.GetObject(&BSTR::from(path), WBEM_GENERIC_FLAG_TYPE(0), None::<&IWbemContext>, Some(&mut object), None) }
        .map_err(|e| e.to_string())?;
    object.ok_or_else(|| format!("{path}: not found"))
}

/// How long an answer from WMI is waited for. It can hang for good; the service must start and the helper must answer
/// all the same (a thread stuck in WMI is left behind).
const WMI_TIMEOUT: Duration = Duration::from_secs(30);

/// Run `f` against a WMI namespace on a thread of its own (so its COM apartment is ours alone).
fn with_wmi<T: Send + 'static>(namespace: &'static str, f: impl FnOnce(&IWbemServices) -> Result<T, String> + Send + 'static) -> Result<T, String> {
    let (done, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // SAFETY: CoUninitialize follows a CoInitializeEx that succeeded, after every COM object is dropped.
        let result = unsafe {
            let initialized = CoInitializeEx(None, COINIT_MULTITHREADED).is_ok();
            let result = (|| {
                let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER).map_err(|e| e.to_string())?;
                let svc = locator
                    .ConnectServer(&BSTR::from(namespace), &BSTR::new(), &BSTR::new(), &BSTR::new(), 0, &BSTR::new(), None::<&IWbemContext>)
                    .map_err(|e| e.to_string())?;
                // 10 = RPC_C_AUTHN_WINNT, 0 = RPC_C_AUTHZ_NONE
                let _ = CoSetProxyBlanket(&svc, 10, 0, PCWSTR::null(), RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, None, EOAC_NONE);
                f(&svc)
            })();
            if initialized {
                CoUninitialize();
            }
            result
        };
        let _ = done.send(result);
    });
    answer.recv_timeout(WMI_TIMEOUT).unwrap_or_else(|e| Err(match e {
        RecvTimeoutError::Timeout => format!("WMI didn't answer within {} s", WMI_TIMEOUT.as_secs()),
        RecvTimeoutError::Disconnected => "WMI thread panicked".into(),
    }))
}
