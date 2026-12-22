// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Everything the agent can do, each in its own module (see core/capability.rs).

pub mod dns;
pub mod domain;
pub mod files;
pub mod guest;
pub mod lock;
pub mod power;
#[cfg_attr(not(windows), allow(dead_code))] // elsewhere the ops are no-ops and nothing restores
pub mod registry_values;
pub mod remote;
pub mod screen;
pub mod software;
pub mod tunnel;
pub mod uninstall;
pub mod update;

use std::path::PathBuf;
use std::sync::Arc;

use crate::core::api::Client;
use crate::core::capability::Capability;

/// The capabilities this build runs. Add new ones here. `state_dir`: where agent.json is.
pub fn all(client: Arc<Client>, state_dir: PathBuf) -> Vec<Box<dyn Capability>> {
    vec![
        Box::new(screen::Screen::new(client.clone(), crate::platform::screen_source())),
        Box::new(lock::Lock::new(client.clone(), crate::platform::lock_target())),
        Box::new(remote::Remote::new(client.clone(), crate::platform::remote_screen(), crate::platform::input_sink())),
        Box::new(software::Software::new(client.clone(), state_dir.clone(), crate::platform::software_installer())),
        Box::new(tunnel::Tunnel::new(client.clone(), &state_dir, crate::platform::tun_backend())),
        Box::new(dns::Dns::new(client.clone(), &state_dir, crate::platform::dns_backend(state_dir.clone()))),
        Box::new(domain::Domain::new(client.clone(), &state_dir, domain_backend())),
        Box::new(power::Power::new(client.clone(), crate::platform::power_backend())),
        Box::new(registry_values::RegistryValues::new(state_dir.clone(), crate::platform::registry_ops())),
        Box::new(guest::Guest::new(state_dir.clone())),
        Box::new(files::Files::new(client.clone(), state_dir.clone(), crate::platform::user_files())),
        Box::new(uninstall::Uninstall::new(uninstall::launch)),
        Box::new(update::Updater::new(client, state_dir)),
    ]
}

/// Windows: the real thing (platform/win/domain.rs). Elsewhere there are no domains to join:
/// the capability stays idle.
#[cfg(windows)]
fn domain_backend() -> Box<dyn domain::backend::DomainBackend> {
    crate::platform::domain_backend()
}

#[cfg(not(windows))]
fn domain_backend() -> Box<dyn domain::backend::DomainBackend> {
    Box::new(domain::backend::Unsupported)
}
