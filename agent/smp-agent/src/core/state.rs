// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! What the agent remembers between restarts (one small JSON file).
//!
//! Windows: C:\ProgramData\SMP\agent.json, readable only by SYSTEM and administrators,
//! the key encrypted with DPAPI for this Windows installation (platform/win/security.rs).
//! Elsewhere (development): a 0600 file.
//!
//! `write_file` and `read_file` are how every state file of the agent is written and read
//! back: flushed to the disk before it replaces the old one, with a copy (`.bak`) to fall
//! back to if a power cut damages the file anyway. Losing agent.json would mean a new
//! identity: the PC would have to be approved again.

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::core::identity::Identity;
use crate::core::route;
use crate::platform;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    /// e.g. "https://192.168.1.10" (what the installer was given)
    pub server: String,
    /// The secret key, wrapped by `platform::protect` (see `protection`).
    pub key: String,
    /// "dpapi-machine" (Windows) or "none" (development builds)
    pub protection: String,
    /// SHA-256 (hex) of the server's TLS certificate, pinned at first contact.
    pub server_cert_sha256: Option<String>,
    /// Set once an admin approved the machine.
    pub device_id: Option<String>,
    /// Which building of the school this PC is in, as the installer typed it (an id or
    /// a name as SMP shows it). Only a hint sent with the join request, so that
    /// building's manager sees the PC waiting; the admin still chooses the room.
    /// Optional in the file: it is left out when no building was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub building: Option<String>,
    /// The server's LAN address (hybrid HTTPS, core/route.rs), as the server's config
    /// last named it: the agent tries it at startup, before the first config arrives.
    /// Cleared when the config stops naming one. Optional like `building`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_port: Option<u16>,
    /// The addresses the server's public hostname last resolved to (core/route.rs): used
    /// when the system can't resolve it, e.g. once the agent's own DNS resolver is the PC's
    /// DNS server and needs the server to answer. Optional like `lan_host`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_ips: Vec<String>,
}

/// The longest building hint accepted (an id is 36 characters; names are short).
const MAX_BUILDING_CHARS: usize = 200;

/// Clean up what the installer gave: trimmed, empty means "none".
pub fn normalize_building(input: &str) -> Result<Option<String>> {
    let building = input.trim();
    if building.chars().count() > MAX_BUILDING_CHARS {
        bail!("the building is too long (at most {MAX_BUILDING_CHARS} characters)");
    }
    Ok((!building.is_empty()).then(|| building.to_string()))
}

impl State {
    pub fn new(server: &str, identity: &Identity) -> Result<Self> {
        let (protection, wrapped) = platform::protect(&identity.secret_bytes())?;
        Ok(Self {
            server: server.trim_end_matches('/').to_string(),
            key: STANDARD.encode(wrapped),
            protection: protection.to_string(),
            server_cert_sha256: None,
            device_id: None,
            building: None,
            lan_host: None,
            lan_port: None,
            public_ips: Vec::new(),
        })
    }

    /// The remembered addresses of the public hostname (unusable entries skipped).
    pub fn public_addrs(&self) -> Vec<IpAddr> {
        self.public_ips.iter().filter_map(|ip| ip.parse().ok()).collect()
    }

    /// Remember the public hostname's addresses; true when that changed the state.
    pub fn set_public_addrs(&mut self, ips: &[IpAddr]) -> bool {
        let ips: Vec<String> = ips.iter().map(IpAddr::to_string).collect();
        std::mem::replace(&mut self.public_ips, ips.clone()) != ips
    }

    /// The remembered LAN address (None: none, or not valid).
    pub fn lan(&self) -> Option<SocketAddr> {
        route::lan_addr(self.lan_host.as_deref()?, self.lan_port?)
    }

    /// Remember (or forget) the LAN address; true when that changed the state.
    pub fn set_lan(&mut self, lan: Option<SocketAddr>) -> bool {
        let (host, port) = (lan.map(|a| a.ip().to_string()), lan.map(|a| a.port()));
        let changed = self.lan_host != host || self.lan_port != port;
        (self.lan_host, self.lan_port) = (host, port);
        changed
    }

    pub fn identity(&self) -> Result<Identity> {
        let wrapped = STANDARD.decode(&self.key).context("state file: key is not base64")?;
        let secret = platform::unprotect(&self.protection, &wrapped)?;
        Identity::from_secret(&secret)
    }

    /// None: there is no agent.json (not set up yet, or deleted to move the PC). A damaged
    /// one is replaced by its backup (`read_file`); without a usable backup it's an error.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        read_file(path, |bytes| Ok(serde_json::from_slice(bytes)?))
    }

    /// Written with `write_file`: a power cut leaves the old or the new state, and a backup.
    pub fn save(&self, path: &Path) -> Result<()> {
        write_file(path, &serde_json::to_vec_pretty(self)?)
    }
}

/// Write a state file: into a temporary file of its own (two writers never share one),
/// flushed to the disk, readable by SYSTEM/administrators only, then renamed over `path`.
/// The same content goes to `<path>.bak` first, so one of the two is always whole.
pub fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    replace(&backup_path(path), bytes)?;
    replace(path, bytes)
}

/// Read a state file written by `write_file`. None: it doesn't exist (the backup isn't
/// used then: deleting the file is how a state is thrown away). When `parse` refuses it
/// (damaged, e.g. zeroed by a power cut), the backup is used instead: the damaged file is
/// moved aside (`<path>.damaged`, never deleted) and the backup put in its place.
pub fn read_file<T>(path: &Path, parse: impl Fn(&[u8]) -> Result<T>) -> Result<Option<T>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let damage = match parse(&bytes) {
        Ok(value) => {
            if !backup_path(path).exists() {
                // a file from before backups were kept: start keeping one
                if let Err(e) = replace(&backup_path(path), &bytes) {
                    log::warn!("couldn't make a backup of {}: {e:#}", path.display());
                }
            }
            return Ok(Some(value));
        }
        Err(e) => e,
    };
    let backup = backup_path(path);
    let restored = std::fs::read(&backup).map_err(anyhow::Error::from).and_then(|b| parse(&b).map(|v| (v, b)));
    let Ok((value, good)) = restored else {
        return Err(damage).with_context(|| format!("reading {} (and it has no usable backup)", path.display()));
    };
    log::warn!("{} is damaged ({damage:#}); using its backup, the damaged file is kept as .damaged", path.display());
    let _ = set_aside(path);
    if let Err(e) = replace(path, &good) {
        log::warn!("couldn't put the backup of {} back: {e:#}", path.display());
    }
    Ok(Some(value))
}

/// Throw a state file away (its backup with it). The error of removing the file itself is
/// returned (NotFound included), the backup's is not.
pub fn remove_file(path: &Path) -> std::io::Result<()> {
    let removed = std::fs::remove_file(path);
    let _ = std::fs::remove_file(backup_path(path));
    removed
}

/// Move a file `read_file` couldn't use at all (not even its backup) out of the way, as
/// `<path>.damaged`: kept for someone to look at, never deleted.
pub fn set_aside(path: &Path) -> std::io::Result<PathBuf> {
    let damaged = with_suffix(path, ".damaged");
    std::fs::rename(path, &damaged)?;
    Ok(damaged)
}

fn backup_path(path: &Path) -> PathBuf {
    with_suffix(path, ".bak")
}

/// `agent.json` -> `agent.json<suffix>`
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// Temporary file (named after this process and a counter), flushed, renamed over `path`.
fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let tmp = with_suffix(path, &format!(".{}-{}.tmp", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let written = (|| -> Result<()> {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?; // on the disk before the rename makes it the file
        drop(file);
        platform::restrict_file(&tmp)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.with_context(|| format!("writing {}", path.display()))
}

pub fn default_path() -> PathBuf {
    platform::state_dir().join("agent.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_and_load_keep_the_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("agent.json");
        let id = Identity::generate();
        let mut state = State::new("https://smp.example/", &id).unwrap();
        state.device_id = Some("abc".into());
        state.save(&path).unwrap();

        let loaded = State::load(&path).unwrap().unwrap();
        assert_eq!(loaded.server, "https://smp.example");
        assert_eq!(loaded.device_id.as_deref(), Some("abc"));
        assert_eq!(loaded.identity().unwrap().fingerprint(), id.fingerprint());
        assert!(State::load(&dir.path().join("missing.json")).unwrap().is_none());
    }

    #[test]
    fn a_damaged_state_file_is_replaced_by_its_backup_and_kept_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.json");
        let id = Identity::generate();
        let mut state = State::new("https://smp.example", &id).unwrap();
        state.device_id = Some("abc".into());
        state.save(&path).unwrap();
        assert!(dir.path().join("agent.json.bak").exists());

        std::fs::write(&path, vec![0u8; 300]).unwrap(); // what a power cut can leave
        let loaded = State::load(&path).unwrap().unwrap();
        assert_eq!((loaded.device_id.as_deref(), loaded.identity().unwrap().fingerprint()), (Some("abc"), id.fingerprint()));
        assert_eq!(std::fs::read(dir.path().join("agent.json.damaged")).unwrap(), vec![0u8; 300], "kept, not deleted");
        assert_eq!(State::load(&path).unwrap().unwrap().device_id.as_deref(), Some("abc"), "the file itself is good again");

        // both damaged: an error, and nothing is thrown away
        std::fs::write(&path, b"{").unwrap();
        std::fs::write(dir.path().join("agent.json.bak"), b"").unwrap();
        assert!(State::load(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{");

        // deleted on purpose (to move the PC to another server): the backup isn't brought back
        state.save(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(State::load(&path).unwrap().is_none());
        // no temporary files are left behind
        let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp")).collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn a_state_file_from_before_backups_gets_one_when_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.json");
        State::new("https://smp.example", &Identity::generate()).unwrap().save(&path).unwrap();
        std::fs::remove_file(dir.path().join("agent.json.bak")).unwrap();
        State::load(&path).unwrap().unwrap();
        assert_eq!(std::fs::read(dir.path().join("agent.json.bak")).unwrap(), std::fs::read(&path).unwrap());
    }

    #[test]
    fn building_round_trips_and_is_left_out_when_unset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.json");
        let mut state = State::new("https://smp.example", &Identity::generate()).unwrap();
        state.save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("building"), "an unset building must not be written: {text}");
        assert_eq!(State::load(&path).unwrap().unwrap().building, None);

        state.building = Some("Main building".into());
        state.save(&path).unwrap();
        assert_eq!(State::load(&path).unwrap().unwrap().building.as_deref(), Some("Main building"));
    }

    #[test]
    fn a_state_file_from_an_older_agent_loads_without_building() {
        let old = r#"{"server":"https://smp.example","key":"AAAA","protection":"none",
            "server_cert_sha256":null,"device_id":"abc"}"#;
        let state: State = serde_json::from_str(old).unwrap();
        assert_eq!(state.building, None);
        assert_eq!(state.device_id.as_deref(), Some("abc"));
    }

    #[test]
    fn the_lan_address_round_trips_and_is_left_out_when_unset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.json");
        let mut state = State::new("https://smp.example", &Identity::generate()).unwrap();
        state.save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("lan_"), "no LAN address: nothing written: {text}");
        assert_eq!(State::load(&path).unwrap().unwrap().lan(), None);

        let lan: SocketAddr = "192.168.1.10:443".parse().unwrap();
        assert!(state.set_lan(Some(lan)));
        assert!(!state.set_lan(Some(lan)), "the same address: no change");
        state.save(&path).unwrap();
        let loaded = State::load(&path).unwrap().unwrap();
        assert_eq!((loaded.lan_host.as_deref(), loaded.lan_port), (Some("192.168.1.10"), Some(443)));
        assert_eq!(loaded.lan(), Some(lan));

        // cleared when the config stops naming one: gone from the file too
        assert!(state.set_lan(None));
        state.save(&path).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("lan_"));
        assert_eq!(State::load(&path).unwrap().unwrap().lan(), None);

        // a damaged or hand-edited copy is not used
        let mut bad = state.clone();
        bad.lan_host = Some("not-an-ip".into());
        bad.lan_port = Some(443);
        assert_eq!(bad.lan(), None);
    }

    #[test]
    fn the_public_addresses_round_trip_and_are_left_out_when_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.json");
        let mut state = State::new("https://smp.example", &Identity::generate()).unwrap();
        state.save(&path).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("public_ips"));
        assert!(State::load(&path).unwrap().unwrap().public_addrs().is_empty());

        let ips: Vec<IpAddr> = vec!["203.0.113.7".parse().unwrap(), "2001:db8::7".parse().unwrap()];
        assert!(state.set_public_addrs(&ips));
        assert!(!state.set_public_addrs(&ips), "no change");
        state.save(&path).unwrap();
        assert_eq!(State::load(&path).unwrap().unwrap().public_addrs(), ips);
        // damaged entries are skipped, not fatal
        state.public_ips.push("banana".into());
        assert_eq!(state.public_addrs(), ips);
    }

    #[test]
    fn building_is_trimmed_and_capped() {
        assert_eq!(normalize_building("  A wing \n").unwrap().as_deref(), Some("A wing"));
        assert_eq!(normalize_building("   ").unwrap(), None);
        assert!(normalize_building(&"x".repeat(200)).unwrap().is_some());
        assert!(normalize_building(&"x".repeat(201)).is_err());
        assert!(normalize_building(&"é".repeat(200)).unwrap().is_some()); // characters, not bytes
    }
}
