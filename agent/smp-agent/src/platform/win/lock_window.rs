// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The lock screen: a window over every monitor with the school's logo and the
//! teacher's message. Keyboard and mouse are blocked meanwhile by the helper
//! (helper.rs decides all input blocking; input_block.rs does it).
//!
//! It runs in the session helper (helper.rs), which runs as SYSTEM on the user's
//! desktop: the student can't close or kill it (Task Manager can't end SYSTEM
//! processes for a normal user), and a new helper after logoff/logon gets the lock
//! again from the service (session.rs).
//!
//! How it stays in front:
//!   * one borderless "topmost" window covering the whole virtual screen (all
//!     monitors, wherever they are), no taskbar button;
//!   * every half second it puts itself on top again (another topmost window, e.g.
//!     Task Manager set to "always on top", could have come up) and follows changes of
//!     the monitor layout;
//!   * the mouse pointer is hidden over it;
//!   * a fullscreen game draws straight to the display, past every topmost window, until
//!     it loses the focus. So a foreground window of another program that covers a whole
//!     monitor is minimized, and the lock takes the focus, on a thread of its own: if that
//!     program hangs just then, the call may never return (seen on Windows 11);
//!   * the Start menu, search and the other shell panels (StartMenuExperienceHost.exe,
//!     SearchHost.exe, ...) sit in a window band above every topmost window, so
//!     re-raising can't beat them (and a touch swipe, or a menu that was already open
//!     when the lock came, can still show one). So every 150 ms the foreground window's
//!     program is checked by its file name: a shell panel gets an Esc (sent with the
//!     lock's own stamp, so our hooks let it through) and the lock takes the focus
//!     back; one that is still there half a second later is ended (Windows starts it
//!     again on demand).
//!
//! What the lock does NOT fully stop (Windows doesn't let any program): Ctrl+Alt+Del. See
//! cad_lock.rs: where the Keyboard Filter exists the key is blocked, everywhere the secure
//! screen it opens is trimmed to little more than shutting down (the power button stays). The lock is a classroom tool ("eyes to the front"), not
//! a security boundary; it goes away whenever the agent stops (fail-open, see
//! capabilities/lock/mod.rs).
//!
//! Like the tray icon, the window lives on its own thread with a message loop; other
//! threads talk to it by messages. The unlock is sent, not posted: a thread that waits for
//! a hung program still handles sent messages, but no posted ones.

use std::cell::RefCell;
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use windows::core::{w, BOOL, PWSTR};
use windows::Win32::Foundation::{CloseHandle, COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint, EnumDisplayMonitors, FillRect,
    GetMonitorInfoW, InvalidateRect, MonitorFromWindow, SelectObject, MONITORINFO, MONITOR_DEFAULTTONEAREST, SetBkMode, SetTextColor, StretchDIBits, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DIB_RGB_COLORS, DRAW_TEXT_FORMAT, DT_CALCRECT, DT_CENTER,
    DT_NOPREFIX, DT_WORDBREAK, FF_SWISS, FW_SEMIBOLD, HDC, HMONITOR, OUT_DEFAULT_PRECIS, PAINTSTRUCT, SRCCOPY,
    TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{
    AttachThreadInput, GetCurrentThreadId, OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClassNameW,
    GetForegroundWindow, GetMessageW, GetSystemMetrics, ShowWindowAsync, SW_MINIMIZE, GetWindowRect, GetWindowThreadProcessId, PostMessageW, PostQuitMessage, RegisterClassW, SetCursor, SetForegroundWindow,
    SetTimer, SetWindowPos, ShowWindow, TranslateMessage, HWND_TOPMOST, MSG, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
    SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SWP_NOACTIVATE, SWP_SHOWWINDOW, SW_SHOWNA, WM_APP, WM_CLOSE, WM_DESTROY,
    WM_DISPLAYCHANGE, WM_ERASEBKGND, WM_PAINT, WM_SETCURSOR, WM_TIMER, WNDCLASSW, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
    WS_POPUP, PeekMessageW, PM_NOREMOVE,
    SendNotifyMessageW, SWP_HIDEWINDOW, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
};

use super::input_inject;
use crate::capabilities::lock::picture::{self, Image, BACKGROUND, TEXT};

const WM_UPDATE: u32 = WM_APP + 1; // the message or logo changed
const WM_UNLOCK: u32 = WM_APP + 2; // close for good
const KEEP_ON_TOP_TIMER: usize = 1;
/// A focus attempt that takes longer hangs with a program: try again, on another thread.
const FOCUS_GIVE_UP: Duration = Duration::from_secs(30);
/// Longest wait for the lock's thread to end after an unlock.
const UNLOCK_WAIT: Duration = Duration::from_secs(2);
const KEEP_ON_TOP_MS: u32 = 500;
const SHELL_WATCH_TIMER: usize = 2;
const SHELL_WATCH_MS: u32 = 150;
/// Checks in a row with a shell panel in front before its program is ended.
const SHELL_STRIKES_TO_END: u32 = 4;
/// Programs whose windows are the Start menu, search and the other shell panels.
const SHELL_PANELS: [&str; 5] =
    ["startmenuexperiencehost.exe", "searchhost.exe", "searchapp.exe", "searchui.exe", "shellexperiencehost.exe"];

/// What the lock screen shows.
struct Content {
    text: String,
    png: Vec<u8>,
}

/// A shown lock screen. Dropping it unlocks: the window closes and keyboard and
/// mouse work again.
pub struct LockWindow {
    window: isize, // HWND as a number: HWND itself may not cross threads
    content: Arc<Mutex<Content>>,
    /// Closed when the window's thread ends.
    ended: mpsc::Receiver<()>,
}

impl LockWindow {
    /// Show the lock screen with `text` (the capability always gives one) and `png` (the logo).
    pub fn start(text: String, png: Vec<u8>) -> Result<Self> {
        let content = Arc::new(Mutex::new(Content { text, png }));
        let (started, result) = mpsc::channel();
        let for_thread = content.clone();
        let (alive, ended) = mpsc::channel::<()>();
        std::thread::Builder::new().name("lock-window".into()).spawn(move || {
            let _alive = alive;
            match create_window(for_thread) {
                Ok(window) => {
                    let _ = started.send(Ok(window.0 as isize));
                    keep_on_top(window); // takes the focus
                    message_loop();
                }
                Err(e) => {
                    let _ = started.send(Err(e));
                }
            }
        })?;
        let window = result.recv().map_err(|_| anyhow!("the lock window thread ended"))??;
        log::info!("lock screen shown");
        Ok(Self { window, content, ended })
    }

    /// Show another message or logo.
    pub fn update(&self, text: String, png: Vec<u8>) {
        *self.content.lock().unwrap() = Content { text, png };
        // SAFETY: posting to our own window; ignored if it's already gone.
        let _ = unsafe { PostMessageW(Some(self.hwnd()), WM_UPDATE, WPARAM(0), LPARAM(0)) };
    }

    fn hwnd(&self) -> HWND {
        HWND(self.window as *mut _)
    }
}

impl Drop for LockWindow {
    fn drop(&mut self) {
        // SAFETY: sent to our own window; its thread destroys it and ends.
        let _ = unsafe { SendNotifyMessageW(self.hwnd(), WM_UNLOCK, WPARAM(0), LPARAM(0)) };
        if self.ended.recv_timeout(UNLOCK_WAIT) == Err(mpsc::RecvTimeoutError::Timeout) {
            // it handled the unlock while waiting for a hung program, and ends when that call returns
            log::warn!("the lock screen's thread is still busy; going on without it");
        }
        log::info!("lock screen closed");
    }
}

/// Everything the window procedure needs (it runs on the window's thread only).
struct State {
    content: Arc<Mutex<Content>>,
    /// The logo prepared for each monitor size seen: (width, height) -> picture.
    /// Emptied when the content changes.
    logos: Vec<((i32, i32), Option<Image>)>,
    /// Checks in a row that found a shell panel in front (see `watch_shell_panels`).
    shell_strikes: u32,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
    /// The last attempt to take the focus (see `take_focus`); each lock starts without one.
    static FOCUSING: RefCell<Option<(JoinHandle<()>, Instant)>> = const { RefCell::new(None) };
}

/// The whole virtual screen (all monitors): x, y, width, height.
fn virtual_screen() -> (i32, i32, i32, i32) {
    // SAFETY: plain queries.
    unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        )
    }
}

fn create_window(content: Arc<Mutex<Content>>) -> Result<HWND> {
    STATE.with(|s| {
        *s.borrow_mut() = Some(State { content, logos: vec![], shell_strikes: 0 })
    });
    // SAFETY: standard window creation; the class name and procedure are 'static.
    unsafe {
        let instance = GetModuleHandleW(None)?;
        let class = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: instance.into(),
            lpszClassName: w!("SMPAgentLock"),
            ..Default::default()
        };
        RegisterClassW(&class); // fails harmlessly if an earlier lock registered it
        let (x, y, width, height) = virtual_screen();
        let window = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW, // above normal windows; no taskbar button
            w!("SMPAgentLock"),
            w!("SMP"),
            WS_POPUP, // no border, no title bar
            x,
            y,
            width,
            height,
            None,
            None,
            Some(instance.into()),
            None,
        )
        .context("creating the lock window")?;
        let _ = ShowWindow(window, SW_SHOWNA); // the focus comes later: it could hang
        SetTimer(Some(window), KEEP_ON_TOP_TIMER, KEEP_ON_TOP_MS, None);
        SetTimer(Some(window), SHELL_WATCH_TIMER, SHELL_WATCH_MS, None);
        Ok(window)
    }
}

/// On top of every other topmost window, covering all monitors (they may have changed).
fn keep_on_top(window: HWND) {
    let (x, y, width, height) = virtual_screen();
    // SAFETY: our own window.
    unsafe {
        let _ = SetWindowPos(window, Some(HWND_TOPMOST), x, y, width, height, SWP_NOACTIVATE | SWP_SHOWWINDOW);
        let foreground = GetForegroundWindow();
        if foreground == window {
            return;
        }
        if is_fullscreen(foreground) {
            let _ = ShowWindowAsync(foreground, SW_MINIMIZE); // async: a hung game can't stall the lock
        }
    }
    take_focus(window);
}

/// Take the focus, never on the lock's own thread: with a program that hangs just then, the
/// calls may not return. One at a time; a stuck one is given up after `FOCUS_GIVE_UP`.
fn take_focus(window: HWND) {
    let busy = |(thread, since): &(JoinHandle<()>, Instant)| !thread.is_finished() && since.elapsed() < FOCUS_GIVE_UP;
    if FOCUSING.with(|f| f.borrow().as_ref().is_some_and(busy)) {
        return;
    }
    let window = window.0 as isize; // HWND itself may not cross threads
    let spawned = std::thread::Builder::new().name("lock-focus".into()).spawn(move || {
        let window = HWND(window as *mut _);
        // SAFETY: plain calls; a window that is gone meanwhile only makes them fail.
        unsafe {
            let _ = SetForegroundWindow(window);
            let foreground = GetForegroundWindow();
            // refused: Windows allows it to a thread that shares the foreground's input
            if foreground != window {
                let mut message = MSG::default();
                let _ = PeekMessageW(&mut message, None, 0, 0, PM_NOREMOVE); // sharing needs a message queue
                let ours = GetCurrentThreadId();
                let theirs = GetWindowThreadProcessId(foreground, None);
                if theirs != 0 && AttachThreadInput(ours, theirs, true).as_bool() {
                    let _ = SetForegroundWindow(window);
                    let _ = AttachThreadInput(ours, theirs, false);
                }
            }
        }
    });
    FOCUSING.with(|f| *f.borrow_mut() = spawned.ok().map(|thread| (thread, Instant::now())));
}

/// Does this window (another program's) cover its whole monitor, like a fullscreen game?
/// The desktop itself (Progman, WorkerW) does too, and is left alone.
fn is_fullscreen(window: HWND) -> bool {
    // SAFETY: plain queries; the buffer outlives the call.
    unsafe {
        let mut class = [0u16; 16];
        let len = GetClassNameW(window, &mut class) as usize;
        if matches!(String::from_utf16_lossy(&class[..len]).as_str(), "Progman" | "WorkerW") {
            return false;
        }
        let mut rect = RECT::default();
        let mut monitor = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };
        GetWindowRect(window, &mut rect).is_ok()
            && GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), &mut monitor).as_bool()
            && covers(rect, monitor.rcMonitor)
    }
}

fn covers(window: RECT, monitor: RECT) -> bool {
    window.left <= monitor.left && window.top <= monitor.top && window.right >= monitor.right && window.bottom >= monitor.bottom
}

/// Is this program file (full path) one of the shell's Start/search/panel hosts?
fn is_shell_panel(image_path: &str) -> bool {
    let name = image_path.rsplit(['\\', '/']).next().unwrap_or(image_path).to_ascii_lowercase();
    SHELL_PANELS.contains(&name.as_str())
}

/// The program file of the foreground window's process, and that process opened for
/// ending it (the caller closes the handle).
fn foreground_program() -> Option<(String, windows::Win32::Foundation::HANDLE)> {
    // SAFETY: plain queries; the handle is closed by the caller, or here when unusable.
    unsafe {
        let mut pid = 0u32;
        GetWindowThreadProcessId(GetForegroundWindow(), Some(&mut pid));
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, false, pid).ok()?;
        let mut buffer = [0u16; 520];
        let mut len = buffer.len() as u32;
        match QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut len) {
            Ok(()) => Some((String::from_utf16_lossy(&buffer[..len as usize]), process)),
            Err(_) => {
                let _ = CloseHandle(process);
                None
            }
        }
    }
}

/// While locked, no Start menu or search panel may stay in front (see the top of this
/// file): Esc and the focus back, and after `SHELL_STRIKES_TO_END` checks in a row the
/// program itself is ended.
fn watch_shell_panels(window: HWND) {
    let panel = foreground_program().filter(|(path, handle)| {
        let is = is_shell_panel(path);
        if !is {
            // SAFETY: the handle we just opened.
            let _ = unsafe { CloseHandle(*handle) };
        }
        is
    });
    let strikes = STATE.with(|s| {
        s.borrow_mut().as_mut().map(|state| {
            state.shell_strikes = if panel.is_some() { state.shell_strikes + 1 } else { 0 };
            state.shell_strikes
        })
    });
    let (Some((path, process)), Some(strikes)) = (panel, strikes) else { return };
    if strikes >= SHELL_STRIKES_TO_END {
        log::warn!("a shell panel stayed in front of the lock; ending {path}");
        // SAFETY: the process handle opened with PROCESS_TERMINATE just above.
        let _ = unsafe { TerminateProcess(process, 1) };
    } else {
        input_inject::tap_escape_for_lock();
        keep_on_top(window);
    }
    // SAFETY: the handle we opened.
    let _ = unsafe { CloseHandle(process) };
}

extern "system" fn window_proc(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_PAINT => {
            paint(window);
            LRESULT(0)
        }
        WM_ERASEBKGND => LRESULT(1), // paint() fills everything; no flicker
        WM_SETCURSOR => {
            // SAFETY: hides the pointer over our window.
            unsafe { SetCursor(None) };
            LRESULT(1)
        }
        WM_TIMER => {
            if wparam.0 == SHELL_WATCH_TIMER {
                watch_shell_panels(window);
            } else {
                keep_on_top(window);
            }
            LRESULT(0)
        }
        WM_DISPLAYCHANGE => {
            keep_on_top(window); // a monitor came or went: cover the new layout
            invalidate(window);
            LRESULT(0)
        }
        WM_UPDATE => {
            STATE.with(|s| {
                if let Some(state) = s.borrow_mut().as_mut() {
                    state.logos.clear();
                }
            });
            invalidate(window);
            LRESULT(0)
        }
        WM_CLOSE => LRESULT(0), // only the teacher closes it (WM_UNLOCK)
        WM_UNLOCK => {
            // SAFETY: our own window, on its own thread. Hidden first, without touching the focus:
            // destroying the active window activates another program's, which may hang.
            unsafe {
                let _ = SetWindowPos(window, None, 0, 0, 0, 0, SWP_HIDEWINDOW | SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER);
                let _ = DestroyWindow(window);
            }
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

fn invalidate(window: HWND) {
    // SAFETY: our own window; None = all of it.
    let _ = unsafe { InvalidateRect(Some(window), None, false) };
}

fn message_loop() {
    let mut message = MSG::default();
    // SAFETY: the standard Windows message loop.
    unsafe {
        while GetMessageW(&mut message, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
}

// ---------------------------------------------------------------------- painting

/// COLORREF is 0x00BBGGRR.
fn colorref([r, g, b]: [u8; 3]) -> COLORREF {
    COLORREF(r as u32 | (g as u32) << 8 | (b as u32) << 16)
}

fn paint(window: HWND) {
    let mut ps = PAINTSTRUCT::default();
    // SAFETY: BeginPaint/EndPaint pair on our own window; every GDI object made here
    // is deleted again.
    unsafe {
        let dc = BeginPaint(window, &mut ps);
        let brush = CreateSolidBrush(colorref(BACKGROUND));
        FillRect(dc, &ps.rcPaint, brush);
        let _ = DeleteObject(brush.into());

        // Monitors are in screen coordinates; the window starts at the virtual
        // screen's corner (which can be negative: a monitor left of the main one).
        let mut origin = RECT::default();
        let _ = GetWindowRect(window, &mut origin);
        for m in monitors() {
            let area = RECT { left: m.left - origin.left, top: m.top - origin.top, right: m.right - origin.left, bottom: m.bottom - origin.top };
            paint_monitor(dc, area);
        }
        let _ = EndPaint(window, &ps);
    }
}

/// Every monitor's rectangle (screen coordinates).
fn monitors() -> Vec<RECT> {
    unsafe extern "system" fn add(_: HMONITOR, _: HDC, rect: *mut RECT, list: LPARAM) -> BOOL {
        // SAFETY: `list` is the Vec passed below; `rect` is valid during the call.
        unsafe { (*(list.0 as *mut Vec<RECT>)).push(*rect) };
        true.into()
    }
    let mut list: Vec<RECT> = vec![];
    // SAFETY: the callback only runs during this call, while `list` exists.
    let _ = unsafe { EnumDisplayMonitors(None, None, Some(add), LPARAM(&mut list as *mut Vec<RECT> as isize)) };
    list
}

/// The logo and the message, centred on one monitor (`area`, window coordinates).
fn paint_monitor(dc: HDC, area: RECT) {
    let (width, height) = (area.right - area.left, area.bottom - area.top);
    if width <= 0 || height <= 0 {
        return;
    }
    let (text, logo) = STATE.with(|s| {
        let mut s = s.borrow_mut();
        let state = s.as_mut().expect("set when the window was created");
        let content = state.content.lock().unwrap();
        let text = content.text.clone();
        let logo = match state.logos.iter().find(|(size, _)| *size == (width, height)) {
            Some((_, logo)) => logo.clone(),
            None => {
                let logo = prepare_logo(&content.png, width, height);
                state.logos.push(((width, height), logo.clone()));
                logo
            }
        };
        (text, logo)
    });

    // The message: wide lines, big letters; smaller letters while it's too tall.
    let text_width = width * 7 / 10;
    let mut font_height = (height / 16).max(16);
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    let format = DT_CENTER | DT_WORDBREAK | DT_NOPREFIX;
    let mut text_height;
    loop {
        text_height = draw_text(dc, &mut wide, font_height, RECT { left: 0, top: 0, right: text_width, bottom: 0 }, format | DT_CALCRECT);
        if text_height <= height / 2 || font_height <= 16 {
            break;
        }
        font_height = (font_height * 4 / 5).max(16);
    }

    // Logo above the text, the two together centred vertically.
    let gap = if logo.is_some() { height / 20 } else { 0 };
    let logo_height = logo.as_ref().map(|l| l.height as i32).unwrap_or(0);
    let top = area.top + ((height - logo_height - gap - text_height) / 2).max(0);
    if let Some(logo) = &logo {
        draw_image(dc, logo, area.left + (width - logo.width as i32) / 2, top);
    }
    let left = area.left + (width - text_width) / 2;
    let text_top = top + logo_height + gap;
    draw_text(dc, &mut wide, font_height, RECT { left, top: text_top, right: left + text_width, bottom: text_top + text_height }, format);
}

/// The logo at most 40 % of the monitor's width and 30 % of its height; SMP's when the
/// school's can't be read (logged), nothing if even that fails.
fn prepare_logo(png: &[u8], width: i32, height: i32) -> Option<Image> {
    let (max_w, max_h) = ((width * 2 / 5).max(1) as u32, (height * 3 / 10).max(1) as u32);
    picture::logo_on_background(png, max_w, max_h)
        .or_else(|e| {
            log::warn!("the lock screen logo can't be shown ({e:#}); showing SMP's");
            picture::logo_on_background(picture::SMP_LOGO, max_w, max_h)
        })
        .ok()
}

/// Draw (or with DT_CALCRECT only measure) `text`; returns the height it takes.
fn draw_text(dc: HDC, text: &mut [u16], font_height: i32, mut rect: RECT, format: DRAW_TEXT_FORMAT) -> i32 {
    // SAFETY: the font is selected only for this call and deleted afterwards.
    unsafe {
        let font = CreateFontW(
            -font_height, // negative: the letters' height, not the cell's
            0,
            0,
            0,
            FW_SEMIBOLD.0 as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            FF_SWISS.0 as u32,
            w!("Segoe UI"),
        );
        let previous = SelectObject(dc, font.into());
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, colorref(TEXT));
        let height = DrawTextW(dc, text, &mut rect, format);
        SelectObject(dc, previous);
        let _ = DeleteObject(font.into());
        height
    }
}

/// An opaque BGRA picture at (x, y), pixel for pixel.
fn draw_image(dc: HDC, image: &Image, x: i32, y: i32) {
    let (w, h) = (image.width as i32, image.height as i32);
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w,
            biHeight: -h, // negative: top row first
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: `image.bgra` holds w * h * 4 bytes, as the header says.
    unsafe {
        StretchDIBits(dc, x, y, w, h, 0, 0, w, h, Some(image.bgra.as_ptr().cast()), &info, DIB_RGB_COLORS, SRCCOPY);
    }
}

#[cfg(test)]
mod tests {
    use super::{covers, is_shell_panel};
    use windows::Win32::Foundation::RECT;

    #[test]
    fn a_window_covering_its_monitor_is_fullscreen() {
        let monitor = RECT { left: 1920, top: 0, right: 3840, bottom: 1080 };
        assert!(covers(monitor, monitor));
        assert!(covers(RECT { left: 1912, top: -8, right: 3848, bottom: 1088 }, monitor), "a borderless window a little larger");
        assert!(!covers(RECT { left: 1920, top: 0, right: 3840, bottom: 1040 }, monitor), "taskbar left free");
    }

    #[test]
    fn shell_panels_are_found_by_file_name() {
        assert!(is_shell_panel(r"C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHost.exe"));
        assert!(is_shell_panel(r"c:\windows\systemapps\x\SEARCHHOST.EXE"));
        assert!(!is_shell_panel(r"C:\Windows\explorer.exe"));
        assert!(!is_shell_panel(r"C:\Users\a\NotSearchHost.exe"));
    }
}
