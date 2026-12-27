// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Non-Windows implementations (development, tests, a future Linux agent).

use std::path::{Path, PathBuf};

/// Start this program again in the same process (same arguments): the watchdog's
/// restart, and how an update hands over. Never returns.
pub fn restart_self() -> ! {
    use std::os::unix::process::CommandExt;
    let exe = super::exe_path();
    let error = std::process::Command::new(&exe).args(std::env::args_os().skip(1)).exec();
    log::error!("restarting {} failed: {error}", exe.display());
    std::process::exit(1)
}

/// Before a read with a read timeout: only Windows needs it (win/sockets.rs); here the timeout does the waiting.
#[allow(clippy::unnecessary_wraps)]
pub fn wait_readable<S>(_socket: &S, _timeout: std::time::Duration) -> std::io::Result<()> {
    Ok(())
}

/// Updates here: replace the binary, then restart into it. There is no service manager
/// to fall back on, so no watcher either: this is for development and test machines
/// (the Windows version, platform/win/update.rs, can undo an update that fails).
pub mod update {
    use std::path::{Path, PathBuf};

    use anyhow::{Context, Result};

    use crate::core::api::AGENT_VERSION;
    use crate::core::update::UpdateState;

    pub fn staging_path(state_dir: &Path) -> Result<PathBuf> {
        Ok(state_dir.join("update").join("smp-agent.download"))
    }

    pub fn install(staging: &Path, to: &str, _state_dir: &Path) -> Result<()> {
        let exe = crate::platform::exe_path();
        // Next to the binary first (the same file system), then renamed over it: the
        // running process keeps its own copy, and the path never holds half a file.
        let next = exe.with_file_name(".smp-agent.update");
        std::fs::copy(staging, &next).with_context(|| format!("copying the update next to {}", exe.display()))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o755))?;
        }
        std::fs::rename(&next, &exe).with_context(|| format!("replacing {}", exe.display()))?;
        let _ = std::fs::remove_file(staging);
        log::info!("replaced {} with {to}; restarting into it", exe.display());
        super::restart_self()
    }

    /// A confirmed update leaves nothing behind here but its bookkeeping.
    pub fn clean_up(_state_dir: &Path, state_path: &Path) {
        let mut state = UpdateState::load(state_path);
        if state.pending.as_ref().is_some_and(|p| p.confirmed && p.to == AGENT_VERSION) {
            state.pending = None;
            let _ = state.save(state_path);
        }
    }
}

use anyhow::{bail, Result};

/// Wrap the secret key for storage. Here: stored as is, in a file only we can read.
pub fn protect(secret: &[u8]) -> Result<(&'static str, Vec<u8>)> {
    Ok(("none", secret.to_vec()))
}

pub fn unprotect(protection: &str, data: &[u8]) -> Result<Vec<u8>> {
    match protection {
        "none" => Ok(data.to_vec()),
        other => bail!("this build can't unwrap a key protected with {other:?}"),
    }
}

pub fn restrict_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub fn state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("SMP_AGENT_STATE_DIR") {
        return dir.into();
    }
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("smp-agent")
}

/// ("Debian GNU/Linux 13 (trixie)", "13") from /etc/os-release.
pub fn os_info() -> (String, String) {
    let text = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let get = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .map(|v| v.trim_matches('"').to_string())
    };
    (get("PRETTY_NAME").unwrap_or_else(|| std::env::consts::OS.into()), get("VERSION_ID").unwrap_or_default())
}

/// Nothing to report here (Windows: platform/state_dir.rs).
pub fn startup_notes() -> Vec<String> {
    vec![]
}

pub fn console_user() -> Option<String> {
    std::env::var("SMP_AGENT_USER").or_else(|_| std::env::var("USER")).ok().filter(|u| !u.is_empty())
}

/// The console user and their "SID". There are no SIDs here: tests and demo PCs can
/// make one up with SMP_AGENT_SID (unset or empty: none).
pub fn console_account() -> (Option<String>, Option<String>) {
    let user = console_user();
    let sid = user.as_ref().and_then(|_| std::env::var("SMP_AGENT_SID").ok()).filter(|s| !s.is_empty());
    (user, sid)
}

/// No local accounts to tell apart here: unknown.
pub fn console_user_local_admin() -> Option<bool> {
    None
}

/// There are no logon tokens here: nobody is in the staff group (the session guard's offline check).
pub fn console_user_in_group(_group_sid: &str) -> bool {
    false
}

/// No logon tokens here either: nobody is a guest, so nothing is ever recorded or wiped (capabilities/guest).
pub fn console_guest_sid(_group_sid: &str) -> Option<String> {
    None
}

pub fn logged_on_sids() -> Option<Vec<String>> {
    Some(console_account().1.into_iter().collect())
}

/// No profile list here: nothing is found, nothing is wiped (capabilities/guest).
pub fn installed_profile_sids() -> Option<Vec<String>> {
    Some(vec![])
}

pub fn delete_profile(_sid: &str) -> Result<(), String> {
    Err("there are no profiles on this platform".into())
}

/// No real screen capture here. SMP_AGENT_FAKE_SCREEN=1920x1080 gives a generated test
/// picture of that size (development, and demo "PCs" in containers).
pub fn screen_source() -> Box<dyn crate::capabilities::screen::source::ScreenSource> {
    use crate::capabilities::screen::source::{FakeScreen, NoScreen};
    match std::env::var("SMP_AGENT_FAKE_SCREEN").ok().and_then(|s| FakeScreen::parse(&s)) {
        Some(mut fake) => {
            log::info!("using a generated {}x{} test screen", fake.width, fake.height);
            fake.locked = fake_lock();
            Box::new(fake)
        }
        None => Box::new(NoScreen),
    }
}

/// No software installation here. SMP_AGENT_FAKE_SOFTWARE=1 pretends to install
/// (capabilities/software/fake.rs), so test PCs show a whole rollout in SMP.
pub fn software_installer() -> Box<dyn crate::capabilities::software::Installer> {
    use crate::capabilities::software::fake::{FakeInstaller, Unsupported};
    if std::env::var_os("SMP_AGENT_FAKE_SOFTWARE").is_some_and(|v| v != "0" && !v.is_empty()) {
        log::info!("pretending to install software (SMP_AGENT_FAKE_SOFTWARE)");
        return Box::new(FakeInstaller::new(state_dir().join("fake-software.json")));
    }
    Box::new(Unsupported)
}

/// No real screen lock here: the log says what would be shown, and a fake screen shows
/// the lock picture (so a teacher sees test PCs lock on the Monitoring page).
pub fn lock_target() -> Box<dyn crate::capabilities::lock::LockTarget> {
    Box::new(crate::capabilities::lock::LogLock { shared: fake_lock() })
}

/// Remote control without Windows: the fake screen (if there is one) with the teacher's
/// pointer drawn in, and input only logged (RUST_LOG=debug) and used to move it.
pub fn remote_screen() -> Box<dyn crate::capabilities::remote::RemoteScreen> {
    use crate::capabilities::screen::source::FakeScreen;
    let screen = std::env::var("SMP_AGENT_FAKE_SCREEN").ok().and_then(|s| FakeScreen::parse(&s)).map(|mut fake| {
        fake.locked = fake_lock();
        fake
    });
    Box::new(crate::capabilities::remote::FakeRemote { screen, pointer: fake_pointer() })
}

pub fn input_sink() -> Box<dyn crate::capabilities::remote::InputSink> {
    Box::new(crate::capabilities::remote::LogInput { pointer: fake_pointer() })
}

/// Where the teacher's pointer is on the fake screen (one per process).
fn fake_pointer() -> std::sync::Arc<std::sync::Mutex<(u16, u16)>> {
    use std::sync::{Arc, Mutex, OnceLock};
    static SHARED: OnceLock<Arc<Mutex<(u16, u16)>>> = OnceLock::new();
    SHARED.get_or_init(|| Arc::new(Mutex::new((32768, 32768)))).clone()
}

/// No network adapter here: the tunnel runs with a fake one (nothing reaches an operating
/// system), enough to complete the handshake with the gateway on a Linux test PC.
pub fn tun_backend() -> Box<dyn crate::capabilities::tunnel::tun::TunBackend> {
    Box::new(crate::capabilities::tunnel::tun::fake::FakeBackend::default())
}

/// No adapters or browser policies to change here: a fake that records what it was asked
/// (the resolver itself runs for real, on the port the config names: 53 needs root).
pub fn dns_backend(_state_dir: std::path::PathBuf) -> Box<dyn crate::capabilities::dns::backend::DnsBackend> {
    Box::new(crate::capabilities::dns::backend::fake::FakeBackend::default())
}

/// No registry here: nothing can be written, so a registry policy only logs.
pub fn registry_ops() -> Box<dyn crate::capabilities::registry_values::RegOps> {
    use crate::capabilities::registry_values::{Data, Found, RegOps};
    struct NoRegistry;
    impl RegOps for NoRegistry {
        fn get(&self, _key: &str, _name: &str) -> Option<Found> {
            None
        }
        fn set(&self, _key: &str, _name: &str, _data: &Data) -> Result<(), String> {
            Err("registry policies need Windows".into())
        }
        fn delete(&self, _key: &str, _name: &str) -> Result<(), String> {
            Ok(())
        }
    }
    Box::new(NoRegistry)
}

/// The lock state the fake screen and the lock share (one per process).
fn fake_lock() -> std::sync::Arc<std::sync::Mutex<Option<crate::capabilities::lock::LockScreen>>> {
    use std::sync::{Arc, Mutex, OnceLock};
    static SHARED: OnceLock<Arc<Mutex<Option<crate::capabilities::lock::LockScreen>>>> = OnceLock::new();
    SHARED.get_or_init(Arc::default).clone()
}

/// No logged-on Windows user here: My files (capabilities/files) stays idle.
pub fn user_files() -> Box<dyn crate::capabilities::files::sync::UserSide> {
    struct NoUser;
    impl crate::capabilities::files::sync::UserSide for NoUser {
        fn documents(&mut self, _sid: &str) -> Result<PathBuf> {
            bail!("syncing My files needs Windows")
        }
        fn become_user(&mut self, _sid: &str) -> Result<crate::capabilities::files::sync::UserGuard> {
            bail!("syncing My files needs Windows")
        }
        fn notify(&mut self, _title: &str, text: &str) {
            log::info!("files: {text}");
        }
        fn hungarian(&self) -> bool {
            false
        }
    }
    Box::new(NoUser)
}

/// No shutting down, signing out or opening links on someone's desktop here: the actions
/// (capabilities/power) are only logged.
pub fn power_backend() -> Box<dyn crate::capabilities::power::PowerBackend> {
    struct NotHere;
    impl crate::capabilities::power::PowerBackend for NotHere {
        fn shutdown(&self, restart: bool) -> Result<()> {
            log::info!("power: {} is not supported here", if restart { "restart" } else { "shut down" });
            Ok(())
        }
        fn logoff(&self) -> Result<()> {
            log::info!("power: sign out is not supported here");
            Ok(())
        }
        fn open_url(&self, _url: &str, _browser: crate::capabilities::power::Browser) -> Result<()> {
            log::info!("power: opening a link is not supported here");
            Ok(())
        }
    }
    Box::new(NotHere)
}
