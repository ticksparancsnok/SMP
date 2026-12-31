// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The Windows service.
//!
//!   smp-agent install [--server https://...] [--building <id or name>]
//!       (as administrator) copy the exe to C:\Program Files\SMP, create the identity,
//!       send the join request, register and start the "SMPAgent" service. Running it
//!       again upgrades the exe.
//!   smp-agent uninstall                         remove everything: leave SMP's domain (if the
//!                                               agent joined the PC to it), reset DNS, remove the
//!                                               service, the identity and both folders
//!                                               (C:\ProgramData\SMP, C:\Program Files\SMP).
//!                                               --purge / --remove-files are accepted and do
//!                                               nothing more: that is always what happens.
//!   smp-agent (no arguments)                    the window (gui.rs); `install` makes its
//!                                               Start-menu entry (app_entry.rs)
//!
//! The service runs as SYSTEM and starts with Windows. If it crashes or exits with
//! an error, Windows restarts it after 5 seconds. Every start re-applies these service
//! settings (ensure_service_config), so an agent that updated itself (update.rs) brings
//! its own service configuration along without anyone running `install` again.

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::core::api::{ApiError, JoinOut};
use crate::core::runner::Agent;
use crate::core::state;
use crate::core::sysinfo::SysInfo;

pub const SERVICE_NAME: &str = "SMPAgent";
const DISPLAY_NAME: &str = "SMP Agent";
const DESCRIPTION: &str = "SMP school management: lets the school's SMP server manage this computer \
                           (screen monitoring while a teacher watches the room; the tray icon shows when).";

/// Set when Windows asks the service to stop.
static STOP: AtomicBool = AtomicBool::new(false);

// ------------------------------------------------------------------ install / uninstall

/// `ask`: the command line may ask on the console (missing server or building); the window
/// has no console and passes everything it needs.
pub fn install(server: Option<String>, building: Option<String>, ask: bool) -> Result<()> {
    let server = match (server, crate::core::api::built_for_server()) {
        (Some(s), _) => s, // an explicit address always wins
        (None, Some(built_in)) => {
            println!("Using the server this agent was built for: {built_in}");
            built_in.to_string()
        }
        (None, None) => ask_line("SMP server address (e.g. https://192.168.1.10): ")?,
    };
    let server = normalize_server(&server)?;
    if let Some(building) = &building {
        state::normalize_building(building)?; // too long: say so before changing anything
    }

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .context("the installer must run as administrator (right click -> Run as administrator)")?;

    // Upgrading: stop the running service first, so its exe can be replaced.
    let existing = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::START | ServiceAccess::CHANGE_CONFIG).ok();
    if let Some(service) = &existing {
        stop_and_wait(service)?;
    }

    let exe = install_exe()?;

    // The identity, and the join request (an admin approves it in SMP -> Devices).
    let state_path = state::default_path();
    let mut agent = Agent::open(&state_path, Some(&server))?;
    if let Some(building) = &building {
        agent.set_building(building)?; // given on the command line: wins over a stored one
    }
    let reply = send_first_join(&agent, &server);
    show_certificate(&mut agent, reply.is_some());
    let waiting = reply.as_ref().is_none_or(|r| !matches!(r.status.as_str(), "approved" | "rejected" | "retired"));
    if ask && building.is_none() && agent.state.building.is_none() && agent.state.device_id.is_none() && waiting {
        if let Some(answer) = ask_building()? {
            agent.set_building(&answer)?;
            // The first request is already with the server: send it again with the hint
            // (if it was never reached, the service sends the hint with its own retries).
            if reply.is_some() {
                match agent.client.join(&SysInfo::collect()) {
                    Ok(_) => println!("Building noted for the join request."),
                    Err(e) => println!("Couldn't reach {server} now ({e}); the service will keep trying."),
                }
            }
        }
    }

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.clone(),
        launch_arguments: vec![OsString::from("service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = match existing {
        Some(service) => {
            service.change_config(&info).context("updating the service")?;
            service
        }
        None => manager
            .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS)
            .context("creating the service")?,
    };
    apply_service_config(&service)?;
    service.start(&[] as &[&OsStr]).context("starting the service")?;

    if let Err(e) = super::app_entry::create(&exe) {
        println!("Couldn't make the Start-menu entry ({e:#}); the agent works without it.");
    }
    println!("Installed: {} (service \"{DISPLAY_NAME}\"), server {server}.", exe.display());
    println!("Logs: {}", super::state_dir().join("logs").display());
    Ok(())
}

/// The first join request, and what to tell the installer about the answer.
/// None: the server wasn't reached.
fn send_first_join(agent: &Agent, server: &str) -> Option<JoinOut> {
    match agent.client.join(&SysInfo::collect()) {
        Ok(reply) => {
            match reply.status.as_str() {
                "approved" => println!("This computer is already approved in SMP."),
                "rejected" => println!("{}", crate::REJECTED_NOTE),
                "retired" => println!("{}", crate::RETIRED_NOTE),
                _ => crate::show_fingerprint(&agent.client.identity().display_fingerprint()),
            }
            Some(reply)
        }
        Err(e @ ApiError::OtherKey { .. }) => {
            println!("Not joined: {e}. The service will keep asking, and refuses such answers too.");
            None
        }
        Err(e) => {
            println!("Couldn't reach {server} now ({e}); the service will keep trying.");
            None
        }
    }
}

/// The installer is the one moment an admin is at the PC: pin the certificate the server
/// just answered with (core/tls.rs, the service never trusts one on first use), and show
/// it so the admin can compare it with the server's. `reached`: the server answered.
fn show_certificate(agent: &mut Agent, reached: bool) {
    if reached {
        agent.remember_certificate();
    }
    match &agent.state.server_cert_sha256 {
        Some(pin) => println!("Server certificate (SHA-256): {}", crate::core::tls::display_fingerprint(pin)),
        None => println!(
            "No server certificate is pinned: the service accepts only a certificate this computer trusts. \
             If SMP uses a self-signed certificate, run the installer again while SMP is reachable."
        ),
    }
}

/// "Which building is this PC in?" Enter skips. Too long: say so and ask again.
fn ask_building() -> Result<Option<String>> {
    loop {
        let answer = ask_line("Building in SMP (id or name, Enter to skip): ")?;
        match state::normalize_building(&answer) {
            Ok(building) => return Ok(building),
            Err(e) => println!("{e}"),
        }
    }
}

/// A PC this agent joined to the school's domain leaves it with the uninstall (same as the
/// remote uninstall does); a PC in any other domain stays in it. Never restarts the PC.
fn leave_domain(agent: Option<&Agent>) {
    use crate::capabilities::domain::{api::ServerApi, leave_on_uninstall, UninstallLeave};
    let api = agent.map(|a| ServerApi(a.client.clone()));
    let backend = super::domain_backend();
    match leave_on_uninstall(backend.as_ref(), api.as_ref().map(|a| a as _), &super::state_dir()) {
        UninstallLeave::NotInDomain => {}
        UninstallLeave::Stays { domain, by_older_agent: false } => {
            println!("This PC stays in the domain {domain}: SMP didn't join it to that one.");
        }
        UninstallLeave::Stays { domain, by_older_agent: true } => println!(
            "This PC stays in the domain {domain}: the agent service never saw it as SMP's own domain (it has not run with SMP's domain settings since the upgrade). To leave it, use Devices -> Delete in SMP, or leave it by hand."
        ),
        UninstallLeave::JoinWaiting(domain) => println!(
            "A join to {domain} is waiting for this PC's restart: after the restart it will be in the domain without the agent; leave it by hand, or reinstall the agent and use Devices -> Delete."
        ),
        UninstallLeave::AlreadyLeaving(domain) => println!("This PC is already leaving the domain {domain}; restart it to finish."),
        UninstallLeave::Left { domain, report } => {
            println!("This PC left the domain {domain}; restart it to finish.");
            if let Err(e) = report {
                println!("SMP couldn't be told about it ({e}).");
            }
        }
        UninstallLeave::Failed(e) => println!("Couldn't leave the domain ({e}); the PC stays in it, leave it by hand."),
    }
}

/// The uninstall always removes everything: the domain (if SMP's), DNS, the service, the
/// Start-menu entry, the identity and logs, and the program folder. The program folder holds
/// the exe that is running, so from there it starts a copy of itself and waits for it (the
/// copy's output is this console's); the copy deletes the folder once it has ended.
pub fn uninstall() -> Result<()> {
    if in_program_dir() && !is_uninstall_copy() {
        let copy = copy_for_uninstall()?;
        let status = std::process::Command::new(&copy).arg("uninstall").status().context("starting the uninstall")?;
        if !status.success() {
            std::process::exit(status.code().unwrap_or(1));
        }
        return Ok(());
    }
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("run as administrator")?;
    match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) {
        Ok(service) => {
            stop_and_wait(&service)?;
            service.delete().context("removing the service")?;
            println!("The SMP Agent service was removed.");
        }
        Err(_) => println!("The SMP Agent service isn't installed."),
    }
    super::app_entry::remove();
    super::tray_visibility::remove_windows10_policy();
    super::cad_lock::release(); // a lock that was on when the service was stopped
    super::cad_lock::remove_keyboard_filter();
    // the DNS resolver's changes: the adapters' servers and the browser policy values
    match super::dns::restore_all(&super::state_dir()) {
        Ok(what) => println!("{what}."),
        Err(e) => println!("Couldn't undo all of the DNS changes ({e}); restart the computer; if it still has no DNS, set the network adapters' DNS servers by hand."),
    }
    crate::capabilities::registry_values::restore_all(super::registry_ops().as_ref(), &super::state_dir());
    // After the service is gone (it would join again as a new device) and its DNS resolver
    // is undone (the server's name resolves again), before the identity is deleted below
    // (it signs this). A failure never stops the uninstall.
    let agent = Agent::open(&state::default_path(), None).map_err(|e| format!("{e:#}"));
    leave_domain(agent.as_ref().ok());
    match agent.and_then(|a| a.client.uninstalled().map_err(|e| e.to_string())) {
        Ok(()) => println!("SMP was told that this computer no longer runs the agent."),
        Err(e) => println!("SMP couldn't be told that the agent was uninstalled ({e}); remove the device in SMP."),
    }
    // a session helper may still be closing its log file (it ends with the service)
    let dir = super::state_dir();
    remove_dir_retrying(&dir)?;
    println!("Deleted {} (identity and logs).", dir.display());
    if is_uninstall_copy() {
        delete_program_dir_later();
    } else if program_dir().exists() {
        remove_dir_retrying(&program_dir())?;
        println!("Deleted {}.", program_dir().display());
    }
    Ok(())
}

fn remove_dir_retrying(dir: &std::path::Path) -> Result<()> {
    let mut tries = 0;
    while dir.exists() {
        match std::fs::remove_dir_all(dir) {
            Err(_) if tries < 5 => {
                tries += 1;
                std::thread::sleep(Duration::from_secs(2));
            }
            result => result.with_context(|| format!("deleting {}", dir.display()))?,
        }
    }
    Ok(())
}

/// The name the uninstall's copy of the exe has (in the program folder).
const UNINSTALL_COPY: &str = "smp-agent.uninstall.exe";

fn is_uninstall_copy() -> bool {
    crate::platform::exe_path().file_name().is_some_and(|n| n.eq_ignore_ascii_case(UNINSTALL_COPY))
}

/// Does the running exe sit in C:\Program Files\SMP (where it can't delete its folder)?
fn in_program_dir() -> bool {
    let canonical = |p: &std::path::Path| std::fs::canonicalize(p).ok();
    crate::platform::exe_path().parent().and_then(canonical).is_some_and(|dir| Some(dir) == canonical(&program_dir()))
}

/// This exe, copied to C:\Program Files\SMP\smp-agent.uninstall.exe (only administrators
/// write there). Fails while an earlier copy still runs: one uninstall at a time.
fn copy_for_uninstall() -> Result<PathBuf> {
    let copy = program_dir().join(UNINSTALL_COPY);
    std::fs::copy(crate::platform::exe_path(), &copy).with_context(|| format!("copying to {}", copy.display()))?;
    Ok(copy)
}

const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

/// The detached way to `smp-agent uninstall`: SMP's "uninstall" flag (capabilities/uninstall.rs,
/// from the service) and the window's Uninstall button. The running exe can't be deleted and
/// the service can't stop itself synchronously, so: copy the exe to C:\Program Files\SMP
/// (only administrators write there) and start `uninstall` from the copy, detached. That
/// process leaves the domain (if SMP's), undoes DNS and policies, stops and removes the
/// service, tells the server, deletes the state folder and, after it ended itself, the
/// program folder (the copy with it). The session helpers end with the service (their pipe
/// closes).
///
/// Its output goes to C:\Program Files\SMP\uninstall.log (only administrators write there): it has
/// no console, and handing it ours fails with "not supported" (os error 50) when the window freed
/// its console. The log stays when the uninstall fails and goes with the folder when it succeeds.
pub fn start_remote_uninstall() -> Result<()> {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    let copy = copy_for_uninstall()?;
    let spawn = |flags: u32| -> std::io::Result<std::process::Child> {
        let log = std::fs::File::create(program_dir().join("uninstall.log"))?;
        std::process::Command::new(&copy)
            .arg("uninstall")
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .creation_flags(flags)
            .spawn()
    };
    spawn(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB)
        .or_else(|_| spawn(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP))
        .context("starting the uninstall")?;
    Ok(())
}

/// The program folder holds the exe running right now: let a detached `cmd` delete it
/// after we ended (ping is the usual 3 s pause), then say so. cmd and ping by their full
/// paths in System32, which is also the working folder (cmd looks for programs in the
/// working folder first: a temporary folder could hold someone's ping.bat); /D: no AutoRun.
fn delete_program_dir_later() {
    use std::os::windows::process::CommandExt;
    let dir = program_dir();
    let system32 = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows")).join("System32");
    // /C "<command>": cmd drops the outer quotes and runs what's between them as typed.
    let started = std::process::Command::new(system32.join("cmd.exe"))
        .raw_arg(format!(
            "/D /C \"\"{}\" -n 4 127.0.0.1 >nul & rmdir /s /q \"{}\"\"",
            system32.join("PING.EXE").display(),
            dir.display()
        ))
        .current_dir(&system32)
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        .spawn();
    match started {
        Ok(_) => println!("{} is deleted in a few seconds.", dir.display()),
        Err(e) => println!("Couldn't schedule the deletion of {} ({e}); delete it by hand.", dir.display()),
    }
}

/// Copy this exe to C:\Program Files\SMP (only administrators can change files
/// there, which matters: the service runs it as SYSTEM).
fn install_exe() -> Result<PathBuf> {
    let current = std::env::current_exe()?;
    let dir = program_dir();
    let target = dir.join("smp-agent.exe");
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let same = std::fs::canonicalize(&current).ok() == std::fs::canonicalize(&target).ok();
    if !same {
        std::fs::copy(&current, &target).with_context(|| format!("copying to {}", target.display()))?;
    }
    Ok(target)
}

/// Description and recovery: restart 5 s after a crash or an error exit (also what the
/// watchdog and a stuck update rely on).
fn apply_service_config(service: &windows_service::service::Service) -> Result<()> {
    service.set_description(DESCRIPTION)?;
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) }; 3]),
    })?;
    service.set_failure_actions_on_non_crash_failures(true)?;
    Ok(())
}

/// At every service start: this version's service settings (see the top of this file).
fn ensure_service_config() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS)?;
    apply_service_config(&service)
}

fn program_dir() -> PathBuf {
    let base = std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    base.join("SMP")
}

/// The service's state for the window: None = not installed.
pub fn service_state_text() -> Option<&'static str> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS).ok()?;
    Some(match service.query_status().ok()?.current_state {
        ServiceState::Running => "running",
        ServiceState::Stopped => "stopped",
        ServiceState::StartPending => "starting",
        ServiceState::StopPending => "stopping",
        _ => "installed",
    })
}

pub fn stop_and_wait(service: &windows_service::service::Service) -> Result<()> {
    let status = service.query_status()?;
    if status.current_state == ServiceState::Stopped {
        return Ok(());
    }
    let _ = service.stop();
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if service.query_status()?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    bail!("the service didn't stop within 30 seconds")
}

fn ask_line(question: &str) -> Result<String> {
    print!("{question}");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(answer.trim().to_string())
}

/// "192.168.1.10" -> "https://192.168.1.10"; only https is allowed.
fn normalize_server(input: &str) -> Result<String> {
    let s = input.trim().trim_end_matches('/');
    if s.is_empty() {
        bail!("no server address given");
    }
    if s.starts_with("http://") {
        bail!("SMP is only reachable over https");
    }
    Ok(if s.starts_with("https://") { s.to_string() } else { format!("https://{s}") })
}

// ------------------------------------------------------------------ running as a service

/// `smp-agent service`: called by Windows (never by hand).
pub fn run() -> Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).context("this command is for Windows' service manager only")
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        log::error!("service: {e:#}");
    }
}

fn run_service() -> Result<()> {
    let (stop_requested, stop_received) = mpsc::channel();
    let status = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            STOP.store(true, Ordering::SeqCst);
            let _ = stop_requested.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    report(&status, ServiceState::Running, 0)?;
    log::info!("service started");
    if let Err(e) = ensure_service_config() {
        log::warn!("couldn't refresh the service settings: {e:#}");
    }
    super::tray_visibility::ensure_windows10_policy(); // the tray icon must stay visible
    super::cad_lock::release(); // fail-open: nothing of a lock from before a crash stays
    super::cad_lock::ensure_keyboard_filter(); // Ctrl+Alt+Del can be blocked while locked (after a restart)

    let agent = std::thread::spawn(|| crate::run_agent(&state::default_path(), &STOP));
    // Until Windows asks us to stop, or the agent ends by itself (an error).
    while !agent.is_finished() && stop_received.recv_timeout(Duration::from_millis(500)).is_err() {}
    STOP.store(true, Ordering::SeqCst);
    report(&status, ServiceState::StopPending, 0)?;

    // The agent may be inside a long-poll; give it a few seconds, then just exit
    // (the process ending closes the pipe, so the helper and its icon go too).
    let deadline = Instant::now() + Duration::from_secs(5);
    while !agent.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    // Whatever the agent did on its way out (or didn't, when it was stuck in a long poll):
    // the adapters must never keep pointing at a resolver that is gone. From the file alone.
    super::dns::restore_adapters_from_file(&super::state_dir());
    let exit_code = match agent.is_finished().then(|| agent.join()) {
        Some(Ok(Err(e))) => {
            log::error!("agent: {e:#}");
            1
        }
        _ => 0,
    };
    super::cad_lock::release(); // the lock goes with the agent
    log::info!("service stopped");
    report(&status, ServiceState::Stopped, exit_code)?;
    Ok(())
}

fn report(handle: &ServiceStatusHandle, state: ServiceState, exit_code: u32) -> Result<()> {
    handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(exit_code),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    })?;
    Ok(())
}
