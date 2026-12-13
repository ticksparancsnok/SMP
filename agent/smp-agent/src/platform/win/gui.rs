// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! `smp-agent.exe` started without arguments (a double-click, the Start-menu entry): a small
//! window, so installing and uninstalling need no command line. Any argument at all is the
//! command line as before (main.rs decides; platform/gui_core.rs).
//!
//!   * Not elevated: relaunch itself with the "runas" verb (UAC) and end; a refused prompt
//!     ends quietly. So only administrators get in.
//!   * The exe stays a console program (the command line needs it): when this process is
//!     the console's only one (a double-click), the console is freed, so only the window shows.
//!   * Not installed: Server and Building fields, Install (the same code as `install --server`).
//!   * Installed: the service's state, the server and version, the tail of agent.log, Refresh,
//!     and Uninstall (the same full removal as `smp-agent uninstall`, started detached because
//!     the exe runs from the folder that gets deleted).
//!
//! The icon (SMP's logo) and the visual-styles manifest are resources of the exe (assets/smp.rc,
//! compiled in by build.rs). DPI awareness is set here, at the start of the window only, never in
//! the manifest: the same exe is the session helper, whose screen capture and input coordinates
//! must stay as they are. System-DPI aware: layout and font are scaled once at start.
//!
//! shortcut: the window doesn't follow a move to a monitor with another scaling (it keeps the
//! system's; Windows then stretches it); per-monitor awareness would need WM_DPICHANGED handling.

use std::cell::RefCell;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use std::sync::Mutex;

use anyhow::{Context, Result};
use windows::core::{w, HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    CreateFontW, GetStockObject, CLIP_DEFAULT_PRECIS, COLOR_WINDOW, DEFAULT_CHARSET, DEFAULT_GUI_FONT, DEFAULT_QUALITY, FF_DONTCARE,
    FW_NORMAL, HBRUSH, HFONT, OUT_DEFAULT_PRECIS,
};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Controls::{EM_LIMITTEXT, EM_SCROLLCARET, EM_SETSEL};
use windows::Win32::UI::HiDpi::{GetDpiForSystem, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_SYSTEM_AWARE};
use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, GetSystemMetrics, LoadImageW, MessageBoxIndirectW, GetWindowTextLengthW, GetWindowTextW,
    IsDialogMessageW, LoadCursorW, PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW, SetWindowTextW,
    TranslateMessage, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CW_USEDEFAULT, ES_AUTOHSCROLL,
    ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY, HMENU, IDC_ARROW, IDYES, MB_DEFBUTTON2, MB_ICONERROR, MB_ICONINFORMATION,
    MB_ICONMASK, MESSAGEBOX_STYLE, MB_ICONQUESTION, MB_OK, MB_USERICON, MB_YESNO, MSG, MSGBOXPARAMSW, HICON, IMAGE_ICON, LR_DEFAULTCOLOR, SM_CXICON, SM_CXSMICON, SM_CYICON, SM_CYSMICON, SW_SHOWNORMAL, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_DESTROY,
    WM_SETFONT, WNDCLASSEXW, WS_BORDER, WS_CHILD, WS_CLIPCHILDREN, WS_EX_CLIENTEDGE, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU,
    WS_TABSTOP, WS_VISIBLE, WS_VSCROLL, WS_CAPTION,
};

use super::service;
use crate::core::state;
use crate::platform::gui_core::log_tail;

const TITLE: PCWSTR = w!("SMP Agent");
const ID_SERVER: i32 = 101;
const ID_BUILDING: i32 = 102;
const ID_INSTALL: i32 = 103;
const ID_CANCEL: i32 = 104;
const ID_REFRESH: i32 = 201;
const ID_UNINSTALL: i32 = 202;
const ID_CLOSE: i32 = 203;
const ID_LOG: i32 = 204;
const ID_STATUS: i32 = 205;
/// Posted by the install thread when it is done (the result is in INSTALL_RESULT).
const WM_INSTALL_DONE: u32 = WM_APP + 1;
const LOG_LINES: usize = 500;
const LOG_BYTES: u64 = 128 * 1024;

/// The system's DPI (96 = 100 %) and the font made for it (an HFONT, as a number).
static DPI: AtomicU32 = AtomicU32::new(96);
static FONT: AtomicIsize = AtomicIsize::new(0);
/// The icon's resource id in the exe (assets/smp.rc).
const ICON_ID: usize = 1;

static INSTALL_RESULT: Mutex<Option<Result<String, String>>> = Mutex::new(None);

struct Ui {
    /// The controls of the view that is showing (destroyed when the view changes).
    controls: Vec<HWND>,
}

thread_local! {
    static UI: RefCell<Ui> = const { RefCell::new(Ui { controls: Vec::new() }) };
}

/// The window's whole life, on the main thread.
pub fn run() -> Result<()> {
    free_console_if_alone();
    if !is_elevated() {
        relaunch_elevated();
        return Ok(());
    }
    // SAFETY: standard window class and window creation; the procedure is 'static.
    let window = unsafe {
        // Before any window exists, or it has no effect.
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
        DPI.store(GetDpiForSystem().max(96), Ordering::Relaxed);
        FONT.store(make_font().0 as isize, Ordering::Relaxed);
        let instance = GetModuleHandleW(None)?;
        let class = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(window_proc),
            hInstance: instance.into(),
            lpszClassName: w!("SMPAgentWindow"),
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            hIcon: load_icon(SM_CXICON, SM_CYICON),
            hIconSm: load_icon(SM_CXSMICON, SM_CYSMICON),
            hbrBackground: HBRUSH((COLOR_WINDOW.0 + 1) as usize as *mut _),
            ..Default::default()
        };
        RegisterClassExW(&class);
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN | WS_VISIBLE;
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("SMPAgentWindow"),
            TITLE,
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            scaled(640),
            scaled(470),
            None,
            None,
            Some(instance.into()),
            None,
        )
        .context("creating the window")?
    };
    show_view(window);
    let mut message = MSG::default();
    // SAFETY: the standard message loop; IsDialogMessageW gives Tab and Enter their usual meaning.
    unsafe {
        while GetMessageW(&mut message, None, 0, 0).as_bool() {
            if !IsDialogMessageW(window, &message).as_bool() {
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }
    Ok(())
}

/// For main(): an error before or outside the window has no console to go to.
pub fn show_error(text: &str) {
    message_box(None, text, MB_OK | MB_ICONERROR);
}

fn scaled(value: i32) -> i32 {
    (value as i64 * DPI.load(Ordering::Relaxed) as i64 / 96) as i32
}

/// Segoe UI 9 pt at the system's DPI (the stock font doesn't scale).
fn make_font() -> HFONT {
    let height = -(9 * DPI.load(Ordering::Relaxed) as i32 / 72);
    // SAFETY: plain GDI font creation; the font lives as long as the process.
    unsafe {
        let font = CreateFontW(
            height,
            0,
            0,
            0,
            FW_NORMAL.0 as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            DEFAULT_QUALITY,
            FF_DONTCARE.0 as u32,
            w!("Segoe UI"),
        );
        if font.is_invalid() { HFONT(GetStockObject(DEFAULT_GUI_FONT).0) } else { font }
    }
}

/// SMP's icon from the exe's resources, at the size Windows asks for (the .ico holds several).
fn load_icon(cx: windows::Win32::UI::WindowsAndMessaging::SYSTEM_METRICS_INDEX, cy: windows::Win32::UI::WindowsAndMessaging::SYSTEM_METRICS_INDEX) -> HICON {
    // SAFETY: loads a resource of this exe; MAKEINTRESOURCE(1) is the id as a pointer.
    unsafe {
        let instance = GetModuleHandleW(None).unwrap_or_default();
        LoadImageW(Some(instance.into()), PCWSTR(ICON_ID as *const u16), IMAGE_ICON, GetSystemMetrics(cx), GetSystemMetrics(cy), LR_DEFAULTCOLOR)
            .map(|handle| HICON(handle.0))
            .unwrap_or_default()
    }
}

/// An information box wears SMP's icon; errors and questions keep the system's (they mean something).
fn message_box(parent: Option<HWND>, text: &str, style: windows::Win32::UI::WindowsAndMessaging::MESSAGEBOX_STYLE) -> i32 {
    let text = HSTRING::from(text);
    let user_icon = style.0 & MB_ICONMASK.0 == MB_ICONINFORMATION.0;
    // SAFETY: the strings outlive the call; with MB_USERICON, lpszIcon is a resource id of this exe.
    unsafe {
        let params = MSGBOXPARAMSW {
            cbSize: std::mem::size_of::<MSGBOXPARAMSW>() as u32,
            hwndOwner: parent.unwrap_or_default(),
            hInstance: GetModuleHandleW(None).unwrap_or_default().into(),
            lpszText: PCWSTR(text.as_ptr()),
            lpszCaption: TITLE,
            dwStyle: if user_icon { MESSAGEBOX_STYLE((style.0 & !MB_ICONMASK.0) | MB_USERICON.0) } else { style },
            lpszIcon: PCWSTR(ICON_ID as *const u16),
            ..Default::default()
        };
        MessageBoxIndirectW(&params).0
    }
}

// ------------------------------------------------------------------ elevation and console

/// Double-clicked: this process is the console's only one, so the black window goes away.
fn free_console_if_alone() {
    let mut list = [0u32; 2];
    // SAFETY: the buffer is as long as it says.
    unsafe {
        if GetConsoleProcessList(&mut list) == 1 {
            let _ = FreeConsole();
        }
    }
}

fn is_elevated() -> bool {
    // SAFETY: the token handle is closed again; the buffer is the size it is told.
    unsafe {
        let mut token = Default::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

/// The UAC prompt; a refusal (or any failure) just ends this process.
fn relaunch_elevated() {
    let exe = HSTRING::from(crate::platform::exe_path().to_string_lossy().as_ref());
    // SAFETY: the strings outlive the call.
    unsafe {
        ShellExecuteW(None, w!("runas"), &exe, PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL);
    }
}

// ------------------------------------------------------------------ views

/// (Re)build the controls: the install form, or the installed view.
fn show_view(window: HWND) {
    UI.with(|ui| {
        for control in ui.borrow_mut().controls.drain(..) {
            // SAFETY: our own child windows.
            let _ = unsafe { DestroyWindow(control) };
        }
    });
    let installed = service::service_state_text().is_some();
    let mut made = Vec::new();
    if installed {
        made.push(label(window, &status_line(), (16, 14, 600, 20), ID_STATUS));
        made.push(edit(window, "", (16, 44, 600, 310), ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL.0 as i32, ID_LOG));
        made.push(button(window, "Refresh", (16, 372, 100, 28), BS_PUSHBUTTON, ID_REFRESH));
        made.push(button(window, "Uninstall", (126, 372, 100, 28), BS_PUSHBUTTON, ID_UNINSTALL));
        made.push(button(window, "Close", (516, 372, 100, 28), BS_DEFPUSHBUTTON, ID_CLOSE));
        refresh_log(made[1]);
    } else {
        made.push(label(window, "SMP Agent is not installed on this computer.", (16, 14, 600, 20), 0));
        made.push(label(window, "Server (address of SMP, e.g. 192.168.1.10 or smp.school.example):", (16, 54, 600, 20), 0));
        made.push(edit(window, crate::core::api::built_for_server().unwrap_or(""), (16, 76, 600, 24), ES_AUTOHSCROLL, ID_SERVER));
        made.push(label(window, "Building in SMP (id or name, optional):", (16, 116, 600, 20), 0));
        made.push(edit(window, "", (16, 138, 600, 24), ES_AUTOHSCROLL, ID_BUILDING));
        made.push(button(window, "Install", (410, 372, 100, 28), BS_DEFPUSHBUTTON, ID_INSTALL));
        made.push(button(window, "Cancel", (516, 372, 100, 28), BS_PUSHBUTTON, ID_CANCEL));
    }
    UI.with(|ui| ui.borrow_mut().controls = made);
}

fn status_line() -> String {
    let server = state::State::load(&state::default_path()).ok().flatten().map_or("(not set)".to_string(), |s| s.server);
    format!(
        "Service: {}    Server: {server}    Agent {}",
        service::service_state_text().unwrap_or("not installed"),
        crate::core::api::AGENT_VERSION
    )
}

/// The tail of agent.log into the edit control, scrolled to the end.
fn refresh_log(edit: HWND) {
    let path = super::state_dir().join("logs").join("agent.log");
    let text = match std::fs::File::open(&path).and_then(|mut f| log_tail(&mut f, LOG_LINES, LOG_BYTES)) {
        Ok(text) if !text.is_empty() => text,
        Ok(_) => "(the log is empty)".to_string(),
        Err(e) => format!("(can't read {}: {e})", path.display()),
    };
    let units = text.encode_utf16().count();
    // SAFETY: our own edit control; the text outlives the calls.
    unsafe {
        SendMessageW(edit, EM_LIMITTEXT, Some(WPARAM(1_000_000)), Some(LPARAM(0)));
        let _ = SetWindowTextW(edit, &HSTRING::from(text));
        SendMessageW(edit, EM_SETSEL, Some(WPARAM(units)), Some(LPARAM(units as isize)));
        SendMessageW(edit, EM_SCROLLCARET, Some(WPARAM(0)), Some(LPARAM(0)));
    }
}

fn control(parent: HWND, class: PCWSTR, text: &str, style: WINDOW_STYLE, ex: WINDOW_EX_STYLE, rect: (i32, i32, i32, i32), id: i32) -> HWND {
    // SAFETY: a child window of ours; the strings outlive the call.
    unsafe {
        let instance = GetModuleHandleW(None).unwrap_or_default();
        let window = CreateWindowExW(
            ex,
            class,
            &HSTRING::from(text),
            WS_CHILD | WS_VISIBLE | style,
            scaled(rect.0),
            scaled(rect.1),
            scaled(rect.2),
            scaled(rect.3),
            Some(parent),
            Some(HMENU(id as usize as *mut _)),
            Some(instance.into()),
            None,
        )
        .unwrap_or_default();
        SendMessageW(window, WM_SETFONT, Some(WPARAM(FONT.load(Ordering::Relaxed) as usize)), Some(LPARAM(1)));
        window
    }
}

fn label(parent: HWND, text: &str, rect: (i32, i32, i32, i32), id: i32) -> HWND {
    control(parent, w!("STATIC"), text, WINDOW_STYLE(0), WINDOW_EX_STYLE(0), rect, id)
}

fn edit(parent: HWND, text: &str, rect: (i32, i32, i32, i32), style: i32, id: i32) -> HWND {
    let style = WS_TABSTOP | WS_BORDER | WINDOW_STYLE(style as u32);
    control(parent, w!("EDIT"), text, style, WS_EX_CLIENTEDGE, rect, id)
}

fn button(parent: HWND, text: &str, rect: (i32, i32, i32, i32), style: i32, id: i32) -> HWND {
    control(parent, w!("BUTTON"), text, WS_TABSTOP | WINDOW_STYLE(style as u32), WINDOW_EX_STYLE(0), rect, id)
}

fn field_text(window: HWND, id: i32) -> String {
    // SAFETY: our own edit control; the buffer is one longer than the text.
    unsafe {
        let Some(edit) = child(window, id) else { return String::new() };
        let len = GetWindowTextLengthW(edit).max(0) as usize;
        let mut buffer = vec![0u16; len + 1];
        let copied = GetWindowTextW(edit, &mut buffer).max(0) as usize;
        String::from_utf16_lossy(&buffer[..copied])
    }
}

fn child(window: HWND, id: i32) -> Option<HWND> {
    UI.with(|ui| {
        ui.borrow().controls.iter().copied().find(|&c| {
            // SAFETY: reads the id of one of our own controls.
            unsafe { windows::Win32::UI::WindowsAndMessaging::GetDlgCtrlID(c) == id && windows::Win32::UI::WindowsAndMessaging::GetParent(c).is_ok_and(|p| p == window) }
        })
    })
}

// ------------------------------------------------------------------ actions

fn install_clicked(window: HWND) {
    let server = field_text(window, ID_SERVER);
    let building = field_text(window, ID_BUILDING);
    let building = (!building.trim().is_empty()).then_some(building);
    if server.trim().is_empty() {
        message_box(Some(window), "Enter the address of the SMP server first.", MB_OK | MB_ICONINFORMATION);
        return;
    }
    for id in [ID_INSTALL, ID_CANCEL, ID_SERVER, ID_BUILDING] {
        if let Some(c) = child(window, id) {
            // SAFETY: our own control.
            unsafe {
                let _ = EnableWindow(c, false);
            }
        }
    }
    if let Some(c) = child(window, ID_INSTALL) {
        // SAFETY: our own control.
        unsafe {
            let _ = SetWindowTextW(c, w!("Installing..."));
        }
    }
    let handle = window.0 as isize;
    // The join request can take its time (a wrong address waits for the network): not on the window's thread.
    std::thread::spawn(move || {
        let result = service::install(Some(server), building, false).map(|()| installed_note()).map_err(|e| format!("{e:#}"));
        *INSTALL_RESULT.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
        // SAFETY: posting to a window handle is allowed from any thread (and harmless if it is gone).
        unsafe {
            let _ = PostMessageW(Some(HWND(handle as *mut _)), WM_INSTALL_DONE, WPARAM(0), LPARAM(0));
        }
    });
}

/// What the install dialog says: waiting for approval, with the fingerprint to compare.
fn installed_note() -> String {
    let fingerprint = crate::core::runner::Agent::open(&state::default_path(), None)
        .ok()
        .filter(|a| a.state.device_id.is_none())
        .map(|a| a.client.identity().display_fingerprint());
    match fingerprint {
        Some(fp) => format!("Installed. In SMP, open Devices -> Waiting for approval and approve this computer only if SMP shows this fingerprint:\n\n{fp}"),
        None => "Installed.".to_string(),
    }
}

fn install_done(window: HWND) {
    let result = INSTALL_RESULT.lock().unwrap_or_else(|e| e.into_inner()).take();
    match result {
        Some(Ok(note)) => {
            message_box(Some(window), &note, MB_OK | MB_ICONINFORMATION);
            show_view(window);
        }
        other => {
            let why = other.and_then(Result::err).unwrap_or_default();
            message_box(Some(window), &format!("Installing failed: {why}"), MB_OK | MB_ICONERROR);
            show_view(window); // the form again
        }
    }
}

fn uninstall_clicked(window: HWND) {
    let ask = "Uninstall SMP Agent?\n\nThe PC leaves SMP's domain if it is in it, its DNS is reset and the agent and all its files are removed.";
    if message_box(Some(window), ask, MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES.0 {
        return;
    }
    match service::start_remote_uninstall() {
        Ok(()) => {
            message_box(
                Some(window),
                "The uninstall has started and finishes in the background. If the PC was in SMP's domain, restart it to finish leaving.",
                MB_OK | MB_ICONINFORMATION,
            );
            // SAFETY: our own window.
            let _ = unsafe { DestroyWindow(window) };
        }
        Err(e) => {
            message_box(Some(window), &format!("Couldn't start the uninstall: {e:#}"), MB_OK | MB_ICONERROR);
        }
    }
}

unsafe extern "system" fn window_proc(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_COMMAND => {
            match (wparam.0 & 0xFFFF) as i32 {
                ID_INSTALL => install_clicked(window),
                ID_REFRESH => {
                    if let Some(status) = child(window, ID_STATUS) {
                        // SAFETY: our own control.
                        let _ = unsafe { SetWindowTextW(status, &HSTRING::from(status_line())) };
                    }
                    if let Some(log) = child(window, ID_LOG) {
                        refresh_log(log);
                    }
                }
                ID_UNINSTALL => uninstall_clicked(window),
                ID_CANCEL | ID_CLOSE => {
                    // SAFETY: our own window.
                    let _ = unsafe { DestroyWindow(window) };
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_INSTALL_DONE => {
            install_done(window);
            LRESULT(0)
        }
        WM_CLOSE => {
            // SAFETY: our own window.
            let _ = unsafe { DestroyWindow(window) };
            LRESULT(0)
        }
        WM_DESTROY => {
            // SAFETY: ends this thread's message loop.
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        // SAFETY: default handling for everything else.
        _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
}
