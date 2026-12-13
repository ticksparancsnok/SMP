// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! smp-agent: the SMP device agent.
//!
//!   smp-agent join --server https://192.168.1.10   ask to be managed, wait for approval
//!       [--building <id or name>]                  (a hint: which building this PC is in)
//!   smp-agent run                                  run in the foreground (development)
//!   smp-agent status                               show identity and server
//!
//! Windows (as administrator):
//!   smp-agent                                      (no arguments) the window: install, logs, uninstall
//!   smp-agent install [--server https://...] [--building <id or name>] [--silent]
//!                                                  install the service, send the join request
//!                                                  (--silent: no window; every command line is silent anyway)
//!   smp-agent uninstall                            remove everything: the domain (if SMP's), DNS, the
//!                                                  service, C:\ProgramData\SMP and C:\Program Files\SMP
//! and, started by Windows / the service only: `service`, `session-helper`.

mod capabilities;
mod core;
mod platform;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::core::capability::Registry;
use crate::core::runner::Agent;

/// Shown under `--help`: the attribution and notices the license asks for (NOTICE).
const LEGAL: &str = "\
 SMP - School Management Project: https://github.com/ticksparancsnok/SMP
Free software under the GNU Affero General Public License v3 or later; source code at
the address above. This software is based in part on the work of the Independent JPEG Group.";

#[derive(Parser)]
#[command(name = "smp-agent", version = crate::core::api::AGENT_VERSION, about = "SMP device agent", after_help = LEGAL)]
struct Cli {
    /// Where the agent keeps its identity (default: the system location)
    #[arg(long, global = true)]
    state: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Ask the SMP server to manage this computer, and wait until an admin approves it
    Join {
        /// The SMP address, e.g. https://192.168.1.10 or https://smp.school.example
        #[arg(long)]
        server: String,
        /// Send the request and exit instead of waiting for the approval
        #[arg(long)]
        no_wait: bool,
        /// The building this PC is in: its id or name as SMP shows it. Only a hint, so
        /// that building's manager sees the request; an admin still approves the PC.
        #[arg(long)]
        building: Option<String>,
    },
    /// Run the agent in the foreground (Ctrl+C stops it)
    Run,
    /// Show this computer's identity and server
    Status,
    /// Install (or upgrade) the agent as a Windows service and ask to join SMP
    #[cfg(windows)]
    Install {
        /// The SMP address (left out: the server this agent was built for, see `status`; an
        /// agent built without one asks)
        #[arg(long)]
        server: Option<String>,
        /// The building this PC is in: its id or name as SMP shows it (asked for when
        /// left out and the PC isn't approved yet). Only a hint for SMP's managers.
        #[arg(long)]
        building: Option<String>,
        /// No window and no questions to the window: a no-op, since any command line is
        /// silent (started without arguments, smp-agent opens a window instead)
        #[arg(long)]
        silent: bool,
    },
    /// Remove everything: leave SMP's domain (if the agent joined the PC to it), reset DNS,
    /// remove the service, the identity and C:\ProgramData\SMP, C:\Program Files\SMP
    #[cfg(windows)]
    Uninstall {
        /// (always done; accepted because older docs and servers pass it)
        #[arg(long, hide = true)]
        purge: bool,
        /// (always done; accepted because older docs and servers pass it)
        #[arg(long, hide = true)]
        remove_files: bool,
    },
    /// Put the PC's DNS settings back as they were before SMP's DNS resolver changed them, and
    /// remove the browser policy values SMP set (a repair; run as administrator)
    #[cfg(windows)]
    DnsRestore,
    /// (Windows' service manager starts the agent with this)
    #[cfg(windows)]
    #[command(hide = true)]
    Service,
    /// (the service starts this in the user's session: screen capture + tray icon)
    #[cfg(windows)]
    #[command(hide = true)]
    SessionHelper {
        #[arg(long)]
        pipe: String,
        /// remote control's input (one way, service -> helper)
        #[arg(long)]
        input_pipe: String,
        #[arg(long)]
        server_pid: u32,
    },
    /// (an update starts this from the old exe: restart the service with the new one,
    /// go back if it doesn't reach the server; platform/win/update.rs)
    #[cfg(windows)]
    #[command(hide = true)]
    UpdateWatch {
        #[arg(long)]
        to: String,
    },
}

fn main() -> ExitCode {
    platform::exe_path(); // remember where we were started from (an update renames the file)
    #[cfg(windows)]
    if platform::gui_core::starts_gui(&std::env::args_os().collect::<Vec<_>>()) {
        return match platform::gui::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                platform::gui::show_error(&format!("{e:#}"));
                ExitCode::FAILURE
            }
        };
    }
    let cli = Cli::parse();
    init_logging(&cli.command);
    match real_main(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Logs go to the console, except for the Windows service and helper, which have
/// none: they write to C:\ProgramData\SMP\logs. RUST_LOG=debug shows more.
fn init_logging(command: &Command) {
    let mut builder = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
    #[cfg(windows)]
    {
        let file = match command {
            Command::Service => platform::log_file("agent.log"),
            Command::SessionHelper { .. } => platform::log_file("helper.log"),
            Command::UpdateWatch { .. } => platform::log_file("update.log"),
            _ => None,
        };
        if let Some(file) = file {
            builder.target(env_logger::Target::Pipe(Box::new(file)));
        }
    }
    let _ = command;
    builder.init();
    for note in platform::startup_notes() {
        log::warn!("{note}");  // e.g. a C:\ProgramData\SMP someone else made
    }
}

/// The agent itself: capabilities + the join/heartbeat loop, until `stop` is set.
/// Used by `run` (foreground) and by the Windows service.
pub fn run_agent(state_path: &std::path::Path, stop: &AtomicBool) -> Result<()> {
    let mut agent = Agent::open(state_path, None)?;
    core::watchdog::start(agent.contact.clone(), core::watchdog::limit());
    let mut registry = Registry::new(capabilities::all(agent.client.clone(), agent.state_dir()));
    agent.run(&mut registry, stop)
}

fn real_main(cli: Cli) -> Result<()> {
    let state_path = cli.state.unwrap_or_else(core::state::default_path);
    let stop = AtomicBool::new(false);
    match cli.command {
        Command::Join { server, no_wait, building } => {
            if let Some(building) = &building {
                core::state::normalize_building(building)?; // too long: stop before creating anything
            }
            let mut agent = Agent::open(&state_path, Some(&server))?;
            if let Some(building) = &building {
                agent.set_building(building)?;
            }
            if no_wait {
                let r = agent.client.join(&core::sysinfo::SysInfo::collect())?;
                agent.remember_certificate(); // an admin is here: pin it now (core/tls.rs)
                if r.status == "rejected" {
                    println!("{REJECTED_NOTE}");
                } else if r.status == "retired" {
                    println!("{RETIRED_NOTE}");
                } else {
                    show_fingerprint(&agent.client.identity().display_fingerprint());
                }
                return Ok(());
            }
            let mut shown = false;
            agent.wait_until_approved(&stop, |fp| {
                if !shown {
                    show_fingerprint(fp);
                    shown = true;
                }
            })?;
            println!("Approved. Start the agent with: smp-agent run");
        }
        Command::Run => run_agent(&state_path, &stop)?,
        Command::Status => {
            let agent = Agent::open(&state_path, None)?;
            println!("server:       {}", agent.state.server);
            println!("fingerprint:  {}", agent.client.identity().display_fingerprint());
            println!("device id:    {}", agent.state.device_id.as_deref().unwrap_or("(not approved yet)"));
            match &agent.state.server_cert_sha256 {
                Some(pin) => println!("server cert:  {} (SHA-256, pinned)", core::tls::display_fingerprint(pin)),
                None => println!("server cert:  (none pinned: only a certificate this computer trusts is accepted)"),
            }
            if let Some(building) = &agent.state.building {
                println!("building:     {building}");
            }
            println!("state file:   {}", state_path.display());
            println!("built for server: {}", core::api::built_for_server().unwrap_or("(none)"));
        }
        #[cfg(windows)]
        Command::Install { server, building, silent: _ } => platform::service::install(server, building, true)?,
        #[cfg(windows)]
        Command::Uninstall { .. } => platform::service::uninstall()?,
        #[cfg(windows)]
        Command::DnsRestore => {
            let dir = state_path.parent().map(std::path::Path::to_path_buf).unwrap_or_default();
            println!("{}.", platform::dns::restore_all(&dir).map_err(anyhow::Error::msg)?);
        }
        #[cfg(windows)]
        Command::Service => platform::service::run()?,
        #[cfg(windows)]
        Command::SessionHelper { pipe, input_pipe, server_pid } => platform::helper::run(&pipe, &input_pipe, server_pid)?,
        #[cfg(windows)]
        Command::UpdateWatch { to } => platform::update::watch(&to, &state_path)?,
    }
    Ok(())
}

/// What to tell an admin installing on a machine SMP was told to reject.
pub const REJECTED_NOTE: &str = "SMP rejected this computer earlier, so no new request appears. \
An admin can allow it again in SMP: Devices -> Rejected computers -> Allow again.";

/// What to tell an admin installing on a machine whose device SMP retired.
pub const RETIRED_NOTE: &str = "SMP retired this computer's device, so no new request appears. \
To manage it again, reactivate the device in SMP (Devices).";

pub fn show_fingerprint(fp: &str) {
    println!();
    println!("  Waiting for approval in SMP (Devices -> Waiting for approval).");
    println!("  Approve only if SMP shows this same fingerprint:");
    println!();
    println!("      {fp}");
    println!();
}
