// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! This PC's WireGuard key (X25519), kept in `tunnel.json` in the state folder.
//!
//! It is a key of its own, never derived from the device's P-256 identity key. Like the
//! identity key it is wrapped by `platform::protect` (DPAPI on Windows) and the file is
//! restricted to SYSTEM and administrators. The file also says which device identity the
//! key belongs to: a state folder copied to another PC (or an identity that was reset)
//! gets a fresh key, so two PCs never share one (the server would refuse the second).
//!
//! `registered` is the public key the server last accepted from this PC: a key that
//! isn't registered yet (new, or rotated) is registered before the tunnel starts.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};

use crate::platform;

#[derive(Serialize, Deserialize)]
struct Stored {
    /// The secret, wrapped by `platform::protect`, base64.
    key: String,
    protection: String,
    /// The device identity (fingerprint) this key was made for.
    device: String,
    /// Base64 of the public key the server accepted last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registered: Option<String>,
}

pub struct WgKey {
    secret: StaticSecret,
}

impl WgKey {
    fn generate() -> Self {
        Self { secret: StaticSecret::random_from_rng(rand_core::OsRng) }
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: [u8; 32] = bytes.try_into().ok()?;
        Some(Self { secret: StaticSecret::from(bytes) })
    }

    pub fn secret(&self) -> StaticSecret {
        self.secret.clone()
    }

    pub fn public_b64(&self) -> String {
        STANDARD.encode(PublicKey::from(&self.secret).as_bytes())
    }
}

/// The key, and whether the server already knows its public half.
pub struct Loaded {
    pub key: WgKey,
    pub registered: bool,
}

pub struct KeyStore {
    path: PathBuf,
}

impl KeyStore {
    pub fn new(state_dir: &Path) -> Self {
        Self { path: state_dir.join("tunnel.json") }
    }

    /// The stored key for `device`, or a new one (first start, another device's key,
    /// or a file we can't read: the server accepts a replacement as a rotation).
    pub fn load_or_create(&self, device: &str) -> Result<Loaded> {
        match self.read(device) {
            Ok(Some(loaded)) => Ok(loaded),
            Ok(None) => self.create(device),
            Err(e) => {
                log::warn!("tunnel: the WireGuard key in {} is unusable ({e:#}); making a new one", self.path.display());
                self.create(device)
            }
        }
    }

    /// A new key replaces the stored one (the server answers a new key by rotating it).
    pub fn rotate(&self, device: &str) -> Result<Loaded> {
        self.create(device)
    }

    /// The server has accepted `public_b64`.
    pub fn mark_registered(&self, device: &str, public_b64: &str) -> Result<()> {
        let mut stored = self.read_stored()?.context("no key stored")?;
        if stored.device != device {
            return Ok(()); // replaced meanwhile
        }
        stored.registered = Some(public_b64.to_string());
        self.write(&stored)
    }

    fn read_stored(&self) -> Result<Option<Stored>> {
        match std::fs::read(&self.path) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).context("not valid JSON")?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn read(&self, device: &str) -> Result<Option<Loaded>> {
        let Some(stored) = self.read_stored()? else { return Ok(None) };
        if stored.device != device {
            log::info!("tunnel: the stored WireGuard key belongs to another device identity; making a new one");
            return Ok(None);
        }
        let wrapped = STANDARD.decode(&stored.key).context("the key is not base64")?;
        let secret = platform::unprotect(&stored.protection, &wrapped)?;
        let key = WgKey::from_bytes(&secret).context("the key is not 32 bytes")?;
        let registered = stored.registered.as_deref() == Some(key.public_b64().as_str());
        Ok(Some(Loaded { key, registered }))
    }

    fn create(&self, device: &str) -> Result<Loaded> {
        let key = WgKey::generate();
        let (protection, wrapped) = platform::protect(&key.secret.to_bytes())?;
        self.write(&Stored {
            key: STANDARD.encode(wrapped),
            protection: protection.to_string(),
            device: device.to_string(),
            registered: None,
        })?;
        log::info!("tunnel: made a new WireGuard key ({})", key.public_b64());
        Ok(Loaded { key, registered: false })
    }

    /// Atomically (temporary file, then rename), like agent.json.
    fn write(&self, stored: &Stored) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(stored)?)?;
        platform::restrict_file(&tmp)?;
        std::fs::rename(&tmp, &self.path).with_context(|| format!("writing {}", self.path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_is_made_once_and_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path());
        let first = store.load_or_create("device-a").unwrap();
        assert!(!first.registered);
        assert_eq!(STANDARD.decode(first.key.public_b64()).unwrap().len(), 32);

        let again = KeyStore::new(dir.path()).load_or_create("device-a").unwrap();
        assert_eq!(again.key.public_b64(), first.key.public_b64(), "same key after a restart");
        assert_eq!(again.key.secret.to_bytes(), first.key.secret.to_bytes());
    }

    #[test]
    fn registered_is_remembered_for_that_key_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path());
        let key = store.load_or_create("d").unwrap().key;
        store.mark_registered("d", &key.public_b64()).unwrap();
        assert!(store.load_or_create("d").unwrap().registered);

        // a rotated key is not registered until the server has it
        let rotated = store.rotate("d").unwrap();
        assert!(!rotated.registered);
        assert_ne!(rotated.key.public_b64(), key.public_b64());
        assert!(!store.load_or_create("d").unwrap().registered);
        store.mark_registered("d", &rotated.key.public_b64()).unwrap();
        assert!(store.load_or_create("d").unwrap().registered);
        // an acceptance of some other key proves nothing
        store.mark_registered("d", &key.public_b64()).unwrap();
        assert!(!store.load_or_create("d").unwrap().registered);
    }

    #[test]
    fn another_device_identity_gets_its_own_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path());
        let a = store.load_or_create("device-a").unwrap().key.public_b64();
        let b = store.load_or_create("device-b").unwrap().key.public_b64();
        assert_ne!(a, b);
    }

    #[test]
    fn a_damaged_file_is_replaced_not_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path());
        std::fs::write(dir.path().join("tunnel.json"), b"{ nonsense").unwrap();
        let loaded = store.load_or_create("d").unwrap();
        assert!(!loaded.registered);
        assert_eq!(store.load_or_create("d").unwrap().key.public_b64(), loaded.key.public_b64());
    }

    #[test]
    fn the_key_file_is_private_and_holds_no_public_key_yet() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path());
        let loaded = store.load_or_create("d").unwrap();
        let text = std::fs::read_to_string(dir.path().join("tunnel.json")).unwrap();
        assert!(!text.contains(&loaded.key.public_b64()), "only `registered` carries a public key, and not yet");
        assert!(text.contains("\"protection\""));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("tunnel.json")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
