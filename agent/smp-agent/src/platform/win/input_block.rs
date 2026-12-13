// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Blocking keyboard and mouse: everything while the screen is locked, or only the
//! student's own during remote control when the teacher asks for it.
//!
//! "Low-level" hooks (WH_KEYBOARD_LL, WH_MOUSE_LL): Windows asks our hook about every
//! key press and mouse event on this desktop before any program sees it; we answer
//! "handled" (1), and it goes nowhere. Keys like Win, Alt+Tab, Alt+F4 or Ctrl+Esc are
//! swallowed too; the mouse pointer doesn't even move. The hook runs in the session
//! helper, which is SYSTEM, so it also sees input meant for elevated programs.
//!
//! What it can't stop, by Windows' design: Ctrl+Alt+Del. It opens Windows' own secure
//! screen, where a student can lock the PC, sign out, switch user or shut down. That's
//! fine for a classroom: everything there ends the student's session or leaves the
//! lock as it was (Task Manager opens behind the lock screen, and the hook keeps the
//! mouse away from it). See lock_window.rs for the whole picture.
//!
//! Another desktop: Windows lets any user make a desktop of their own and switch the
//! screen to it (Sysinternals Desktops does, without admin rights). The hooks and the
//! lock window are on the user's "Default" desktop, so input on another one would not be
//! blocked. While an `InputBlock` exists a thread looks at the desktop that has the
//! screen and keyboard (the "input desktop") every 250 ms, and switches back to "Default"
//! when it is any but Windows' own ("Winlogon": Ctrl+Alt+Del and UAC prompts;
//! "Screen-saver"). Without a block it is only told (`foreign_input_desktop`): the helper
//! answers the service's STATUS with it, and the lock capability reports it to SMP while
//! the room is watched or a lock is wanted, so the teacher sees why the pictures stopped.
//!
//! Two details that matter:
//!   * The hook procedure must answer fast: Windows skips a hook that takes too long
//!     and, since Windows 7, silently removes it. So the hooks get a thread of their
//!     own that does nothing else (the lock window's painting can't delay them), and
//!     they are installed again every few seconds in case Windows removed them anyway.
//!   * A hook belongs to the thread that installed it and is called through that
//!     thread's message loop; the thread ending removes it. Dropping `InputBlock`
//!     ends the thread: keyboard and mouse work again.
//!
//! Letting the teacher through (Mode::OnlyTeacher, remote control): Windows marks
//! input that a program made up (SendInput) as "injected", but any program can do
//! that, also a student's. Two checks, both needed:
//!   * Windows also marks input injected by a process of a lower integrity level
//!     ("lower IL injected"). The helper runs as SYSTEM, the highest level, so its own
//!     input never carries that mark; input that does never passes.
//!   * The helper puts a random number (`teacher_stamp`) on every event it injects for
//!     the teacher (the events' dwExtraInfo, input_inject.rs); the hooks let through
//!     injected events that carry exactly that number. The number is not a secret that
//!     holds by itself: a window the teacher types into can read it back
//!     (GetMessageExtraInfo), and so can a student's own low-level hook. It only tells
//!     the teacher's events from other input that a higher-integrity process (an
//!     administrator's tool, say) injects, and it is drawn again for every remote
//!     control block (`set_mode`), so a number read during one is no use in the next.
//!
//! The lock's own Esc (lock_window.rs) carries `lock_stamp`, drawn again for every block.
//!
//! Mouse events carry the stamp too, but the mouse hook only compares its low 32 bits
//! (found live, GitHub #26: with the full 64-bit stamp the teacher's keys passed and the
//! clicks didn't). The likely reason (not verified on Windows): its mouse path is built
//! on the mouse driver's input record, whose `ExtraInformation` is 32 bits, so a 64-bit
//! dwExtraInfo arrives cut. Keys keep the full comparison.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use windows::core::w;
use windows::Win32::Foundation::{HANDLE, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetUserObjectInformationW, OpenDesktopW, OpenInputDesktop, SwitchDesktop, DESKTOP_CONTROL_FLAGS,
    DESKTOP_READOBJECTS, DESKTOP_SWITCHDESKTOP, UOI_NAME,
};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetMessageW, KillTimer, PeekMessageW, PostThreadMessageW, SetTimer,
    SetWindowsHookExW, UnhookWindowsHookEx, HHOOK, HOOKPROC, KBDLLHOOKSTRUCT, LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED,
    LLMHF_INJECTED, LLMHF_LOWER_IL_INJECTED, MSG, MSLLHOOKSTRUCT, PM_NOREMOVE, WH_KEYBOARD_LL, WH_MOUSE_LL, WINDOWS_HOOK_ID, WM_QUIT, WM_TIMER, WM_USER,
};

/// How often the hooks are installed again (milliseconds).
const REINSTALL_EVERY_MS: u32 = 5000;
/// How often the input desktop is looked at while input is blocked.
const DESKTOP_CHECK: Duration = Duration::from_millis(250);
/// Windows' own desktops, which the screen may be on: the user's, the secure one
/// (Ctrl+Alt+Del, UAC prompts) and the screen saver's.
const WINDOWS_DESKTOPS: [&str; 3] = ["Default", "Winlogon", "Screen-saver"];

/// What gets through while an `InputBlock` exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Nothing (the screen lock).
    All,
    /// Only the teacher's remote control input (see the top of this file).
    OnlyTeacher,
}

/// The stamp injected events must carry to pass in Mode::OnlyTeacher; 0 = none passes.
/// A static because the hook procedures are plain functions without any context.
static LET_THROUGH: AtomicUsize = AtomicUsize::new(0);
/// The current stamps (0 = none drawn yet): see `teacher_stamp`, `lock_stamp`.
static TEACHER: AtomicUsize = AtomicUsize::new(0);
static LOCK: AtomicUsize = AtomicUsize::new(0);

/// Never 0, and its low 32 bits never 0 either (the mouse hook compares only those).
fn random_stamp() -> usize {
    use rand_core::{OsRng, RngCore};
    loop {
        let stamp = OsRng.next_u64() as usize;
        if stamp as u32 != 0 {
            return stamp;
        }
    }
}

/// The stamp in `cell`, drawn now if there is none yet (never 0).
fn stamp_in(cell: &AtomicUsize) -> usize {
    match cell.load(Ordering::SeqCst) {
        0 => {
            let fresh = random_stamp();
            match cell.compare_exchange(0, fresh, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => fresh,
                Err(other) => other,
            }
        }
        stamp => stamp,
    }
}

/// The random stamp on the teacher's input now (never 0); drawn again for every remote
/// control block (`set_mode`).
pub fn teacher_stamp() -> usize {
    stamp_in(&TEACHER)
}

/// The stamp of the lock's own keys (lock_window.rs closes a Start menu with Esc):
/// they pass in every mode, the teacher's stamp only in `Mode::OnlyTeacher`. Another
/// number than the teacher's, so a locked PC still takes no remote input. Drawn again
/// whenever the hooks start.
pub fn lock_stamp() -> usize {
    stamp_in(&LOCK)
}

/// Switch what gets through (takes effect with the next key or mouse event). Coming to
/// `OnlyTeacher` from anything else draws a new teacher stamp.
pub fn set_mode(mode: Mode) {
    let stamp = match mode {
        Mode::All => 0,
        Mode::OnlyTeacher if LET_THROUGH.load(Ordering::SeqCst) != 0 => teacher_stamp(),
        Mode::OnlyTeacher => {
            let fresh = random_stamp();
            TEACHER.store(fresh, Ordering::SeqCst);
            fresh
        }
    };
    LET_THROUGH.store(stamp, Ordering::SeqCst);
}

/// Keyboard and mouse are blocked while this exists.
pub struct InputBlock {
    thread_id: u32,
    thread: Option<JoinHandle<()>>,
    desktop_guard: Option<DesktopGuard>,
}

impl InputBlock {
    pub fn start() -> Result<Self> {
        LOCK.store(random_stamp(), Ordering::SeqCst); // made now, not inside a hook procedure (which must answer fast)
        let (started, result) = mpsc::channel();
        let thread = std::thread::Builder::new().name("input-block".into()).spawn(move || {
            let mut hooks = match Hooks::install() {
                Ok(h) => h,
                Err(e) => {
                    let _ = started.send(Err(e));
                    return;
                }
            };
            // SAFETY: plain calls; PeekMessage makes sure this thread has a message
            // queue before anyone posts WM_QUIT to it.
            let thread_id = unsafe {
                let mut message = MSG::default();
                let _ = PeekMessageW(&mut message, None, WM_USER, WM_USER, PM_NOREMOVE);
                GetCurrentThreadId()
            };
            let _ = started.send(Ok(thread_id));
            run(&mut hooks);
        })?;
        let thread_id = result.recv().map_err(|_| anyhow!("the input-block thread ended"))??;
        log::info!("keyboard and mouse blocked");
        let desktop_guard = DesktopGuard::start().map_err(|e| log::warn!("not watching for other desktops: {e}")).ok();
        Ok(Self { thread_id, thread: Some(thread), desktop_guard })
    }
}

impl Drop for InputBlock {
    fn drop(&mut self) {
        self.desktop_guard = None; // stops its thread
        // SAFETY: posting to the thread we started; WM_QUIT ends its message loop.
        let _ = unsafe { PostThreadMessageW(self.thread_id, WM_QUIT, WPARAM(0), LPARAM(0)) };
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        // the next remote control block draws a new teacher stamp (`set_mode`)
        LET_THROUGH.store(0, Ordering::SeqCst);
        log::info!("keyboard and mouse work again");
    }
}

/// The thread that keeps the screen on the user's own desktop (see the top of this file).
/// Dropping it ends the thread.
struct DesktopGuard {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl DesktopGuard {
    fn start() -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::Builder::new().name("desktop-guard".into()).spawn(move || {
            let mut said: Option<String> = None;
            while !flag.load(Ordering::SeqCst) {
                if let Some(name) = foreign_input_desktop() {
                    let result = switch_to_default();
                    if said.as_deref() != Some(name.as_str()) {
                        match result {
                            Ok(()) => log::warn!("the screen was switched to another desktop ({name:?}) while keyboard and mouse are blocked; switched back"),
                            Err(e) => log::warn!("the screen is on another desktop ({name:?}) and can't be switched back: {e}"),
                        }
                        said = Some(name);
                    }
                }
                std::thread::park_timeout(DESKTOP_CHECK);
            }
        })?;
        Ok(Self { stop, thread: Some(thread) })
    }
}

impl Drop for DesktopGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

/// The desktop that has the screen and keyboard now, when it is none of Windows' own (a
/// program made it and switched to it): its name. None: one of Windows' own, or it can't be
/// told (the secure desktop can't be opened).
pub fn foreign_input_desktop() -> Option<String> {
    input_desktop_name().filter(|n| !WINDOWS_DESKTOPS.iter().any(|d| d.eq_ignore_ascii_case(n)))
}

/// The name of the desktop that has the screen and keyboard now. None: it can't be opened
/// (also while the secure desktop is up), which is left alone.
fn input_desktop_name() -> Option<String> {
    // SAFETY: the desktop handle is closed right after; the buffer outlives the call and its
    // size in bytes is what is passed.
    unsafe {
        let desktop = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS).ok()?;
        let mut name = [0u16; 256];
        let mut needed = 0u32;
        let read = GetUserObjectInformationW(
            HANDLE(desktop.0),
            UOI_NAME,
            Some(name.as_mut_ptr().cast()),
            std::mem::size_of_val(&name) as u32,
            Some(&mut needed),
        );
        let _ = CloseDesktop(desktop);
        read.ok()?;
        let len = name.iter().position(|c| *c == 0).unwrap_or(name.len());
        Some(String::from_utf16_lossy(&name[..len]))
    }
}

/// Show the user's own desktop ("Default" of this process's window station, WinSta0).
fn switch_to_default() -> windows::core::Result<()> {
    // SAFETY: the handle is closed right after use.
    unsafe {
        let desktop = OpenDesktopW(w!("Default"), DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_SWITCHDESKTOP.0)?;
        let switched = SwitchDesktop(desktop);
        let _ = CloseDesktop(desktop);
        switched
    }
}

/// The message loop the hooks need, plus the timer that re-installs them.
fn run(hooks: &mut Hooks) {
    // SAFETY: a thread timer (no window): WM_TIMER arrives in this thread's loop.
    let timer = unsafe { SetTimer(None, 0, REINSTALL_EVERY_MS, None) };
    let mut message = MSG::default();
    // SAFETY: the standard message loop; it ends on WM_QUIT (InputBlock's drop).
    unsafe {
        while GetMessageW(&mut message, None, 0, 0).as_bool() {
            if message.message == WM_TIMER {
                hooks.reinstall();
            }
            DispatchMessageW(&message);
        }
        let _ = KillTimer(None, timer);
    }
    // `hooks` is dropped by our caller right after: unhooked.
}

/// The two installed hooks. Dropping removes them.
struct Hooks {
    keyboard: HHOOK,
    mouse: HHOOK,
}

impl Hooks {
    fn install() -> Result<Self> {
        let keyboard = install(WH_KEYBOARD_LL).context("blocking the keyboard")?;
        match install(WH_MOUSE_LL) {
            Ok(mouse) => Ok(Self { keyboard, mouse }),
            Err(e) => {
                // SAFETY: the hook we installed just above.
                let _ = unsafe { UnhookWindowsHookEx(keyboard) };
                Err(e).context("blocking the mouse")
            }
        }
    }

    /// New hooks first, then the old ones off: no moment without a block. (If
    /// Windows had removed one, unhooking it again just fails, harmlessly.)
    fn reinstall(&mut self) {
        for (id, hook) in [(WH_KEYBOARD_LL, &mut self.keyboard), (WH_MOUSE_LL, &mut self.mouse)] {
            match install(id) {
                Ok(new) => {
                    // SAFETY: a hook this thread installed.
                    let _ = unsafe { UnhookWindowsHookEx(*hook) };
                    *hook = new;
                }
                Err(e) => log::warn!("couldn't renew an input hook: {e:#}"),
            }
        }
    }
}

impl Drop for Hooks {
    fn drop(&mut self) {
        // SAFETY: hooks this thread installed.
        unsafe {
            let _ = UnhookWindowsHookEx(self.keyboard);
            let _ = UnhookWindowsHookEx(self.mouse);
        }
    }
}

fn install(id: WINDOWS_HOOK_ID) -> Result<HHOOK> {
    let procedure: HOOKPROC = if id == WH_KEYBOARD_LL { Some(keyboard_hook) } else { Some(mouse_hook) };
    // SAFETY: the hook procedures are 'static functions with the hook signature;
    // low-level hooks need our module's handle but no DLL (they're called in this
    // thread, not injected into others).
    unsafe {
        let module = GetModuleHandleW(None)?;
        Ok(SetWindowsHookExW(id, procedure, Some(module.into()), 0)?)
    }
}

/// Does an event with these properties get through? Only the teacher's: injected, not by a
/// process of a lower integrity level than ours (a student's program), and carrying the
/// current stamp, while that is allowed (LET_THROUGH not 0), or (keys
/// only) the lock's own. Mouse events are compared on the low 32 bits of the stamp: on
/// the mouse path Windows probably hands the hook just 32 bits of dwExtraInfo (see the top
/// of this file), so a mouse event stamped in full never matched in full.
fn lets_through(injected: bool, lower_il: bool, extra_info: usize, mouse: bool) -> bool {
    !lower_il && passes(injected, extra_info, LET_THROUGH.load(Ordering::Relaxed), lock_stamp(), mouse)
}

/// `lets_through` with the stamps given (0 = the teacher's isn't allowed now).
fn passes(injected: bool, extra_info: usize, teacher: usize, lock: usize, mouse: bool) -> bool {
    if !injected {
        return false;
    }
    if mouse {
        return teacher as u32 != 0 && extra_info as u32 == teacher as u32;
    }
    (teacher != 0 && extra_info == teacher) || extra_info == lock
}

/// The keyboard hook: every key ends here. `code` < 0 means "not for you, pass it on"
/// (Windows' rule for hooks); anything else is swallowed unless `lets_through`.
unsafe extern "system" fn keyboard_hook(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 {
        // SAFETY: for WH_KEYBOARD_LL, lparam points to a KBDLLHOOKSTRUCT during the call.
        let event = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
        if !lets_through(event.flags.contains(LLKHF_INJECTED), event.flags.contains(LLKHF_LOWER_IL_INJECTED), event.dwExtraInfo, false) {
            return LRESULT(1);
        }
    }
    // SAFETY: forwarding exactly what Windows gave us.
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

/// Once per run: an injected mouse event was blocked while the teacher is let through.
/// If remote clicks ever fail again, the helper log then shows what Windows passed (never
/// the value itself: parts of the stamp are secret).
fn note_blocked_injected_mouse(injected: bool, extra_info: usize) {
    static NOTED: AtomicBool = AtomicBool::new(false);
    if injected && LET_THROUGH.load(Ordering::Relaxed) != 0 && !NOTED.swap(true, Ordering::Relaxed) {
        log::warn!(
            "input hook: blocked an injected mouse event (extra info {}); a student's program, or the teacher's stamp got lost",
            if extra_info == 0 { "0" } else { "not 0" }
        );
    }
}

/// The mouse hook, the same for every mouse event (moves, buttons, wheel).
unsafe extern "system" fn mouse_hook(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 {
        // SAFETY: for WH_MOUSE_LL, lparam points to an MSLLHOOKSTRUCT during the call.
        let event = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
        let injected = event.flags & LLMHF_INJECTED != 0;
        if !lets_through(injected, event.flags & LLMHF_LOWER_IL_INJECTED != 0, event.dwExtraInfo, true) {
            note_blocked_injected_mouse(injected, event.dwExtraInfo);
            return LRESULT(1);
        }
    }
    // SAFETY: forwarding exactly what Windows gave us.
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEACHER: usize = 0x1234_5678_9ABC_DEF0;
    const LOCK: usize = 0x0FED_CBA9_8765_4321;

    #[test]
    fn keys_need_the_full_stamp() {
        assert!(passes(true, TEACHER, TEACHER, LOCK, false));
        assert!(!passes(true, TEACHER as u32 as usize, TEACHER, LOCK, false), "cut stamp");
        assert!(!passes(false, TEACHER, TEACHER, LOCK, false), "not injected");
        assert!(!passes(true, TEACHER, 0, LOCK, false), "teacher not allowed now");
        assert!(passes(true, LOCK, 0, LOCK, false), "the lock's own keys pass always");
    }

    #[test]
    fn mouse_takes_the_stamp_cut_to_32_bits() {
        assert!(passes(true, TEACHER, TEACHER, LOCK, true));
        assert!(passes(true, TEACHER as u32 as usize, TEACHER, LOCK, true), "zero-extended");
        assert!(passes(true, TEACHER as u32 as i32 as isize as usize, TEACHER, LOCK, true), "sign-extended");
        assert!(!passes(true, 0, TEACHER, LOCK, true));
        assert!(!passes(true, 0x1234, TEACHER, LOCK, true));
        assert!(!passes(false, TEACHER, TEACHER, LOCK, true), "not injected");
        assert!(!passes(true, TEACHER, 0, LOCK, true), "teacher not allowed now (lock mode)");
        assert!(!passes(true, LOCK, 0, LOCK, true), "the lock never sends mouse events");
    }

    #[test]
    fn stamps_are_usable_for_the_mouse() {
        for _ in 0..1000 {
            assert_ne!(random_stamp() as u32, 0);
        }
    }
}
