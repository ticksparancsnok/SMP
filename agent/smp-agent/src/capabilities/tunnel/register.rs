// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Telling the server this PC's WireGuard public key, and getting its tunnel address.
//!
//! `POST /api/v1/tunnel/agent/register` (a signed agent request, like every other)
//! with `{"public_key": "<base64 of the 32-byte X25519 key>"}`, answered with
//! `{"address": "10.77.0.20"}`. It is idempotent: the same key again gives the same
//! address, a new key replaces the old one (rotation) and keeps the address.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::core::api::{ApiError, Client};

pub const REGISTER_PATH: &str = "/api/v1/tunnel/agent/register";

#[derive(Debug, Serialize)]
pub struct RegisterIn<'a> {
    pub public_key: &'a str,
}

#[derive(Debug, Deserialize)]
pub struct RegisterOut {
    pub address: String,
}

/// Why registering didn't give an address, by what the agent should do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterFailure {
    /// 403 tunnel.not_enabled: the server doesn't want this PC's tunnel (yet): wait for
    /// the config.
    NotEnabled,
    /// 409 tunnel.pool_exhausted: no address left; an admin has to act.
    PoolExhausted,
    /// 409 tunnel.key_in_use: another PC has this key (a copied disk image): make a new one.
    KeyInUse,
    /// 409 tunnel.busy: try again shortly.
    Busy,
    /// 422 tunnel.bad_key: the server doesn't accept our key (a bug on one side).
    BadKey,
    /// 401: the server doesn't accept this device (not approved, or its identity was reset).
    Unauthorized,
    /// Anything else (network down, server error, an answer we can't read): try again later.
    Other(String),
}

impl RegisterFailure {
    pub fn classify(error: &ApiError) -> Self {
        match (error, error.code()) {
            (ApiError::Unauthorized, _) => Self::Unauthorized,
            (ApiError::Http { status: 403, .. }, Some("tunnel.not_enabled")) => Self::NotEnabled,
            (ApiError::Http { status: 409, .. }, Some("tunnel.pool_exhausted")) => Self::PoolExhausted,
            (ApiError::Http { status: 409, .. }, Some("tunnel.key_in_use")) => Self::KeyInUse,
            (ApiError::Http { status: 409, .. }, Some("tunnel.busy")) => Self::Busy,
            (ApiError::Http { status: 422, .. }, Some("tunnel.bad_key")) => Self::BadKey,
            _ => Self::Other(error.to_string()),
        }
    }
}

impl std::fmt::Display for RegisterFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotEnabled => write!(f, "the server says the tunnel isn't enabled for this computer"),
            Self::PoolExhausted => write!(f, "the tunnel network has no free address left"),
            Self::KeyInUse => write!(f, "another computer already uses this WireGuard key"),
            Self::Busy => write!(f, "the server was busy allocating addresses"),
            Self::BadKey => write!(f, "the server doesn't accept this WireGuard key"),
            Self::Unauthorized => write!(f, "the server doesn't accept this device"),
            Self::Other(e) => write!(f, "{e}"),
        }
    }
}

/// The address out of the server's answer (IPv4 only).
pub fn parse_answer(out: &RegisterOut) -> Result<Ipv4Addr, RegisterFailure> {
    out.address
        .trim()
        .parse()
        .map_err(|_| RegisterFailure::Other(format!("the server sent an address we can't use: {:?}", out.address)))
}

/// Registering a key; behind a trait so the worker is testable without a server.
pub trait Registrar: Send + Sync {
    fn register(&self, public_key_b64: &str) -> Result<Ipv4Addr, RegisterFailure>;
}

/// The real thing: a signed request through the shared client (so the LAN/public route,
/// the clock correction and the pinned certificate work as for every other request).
pub struct ServerRegistrar(pub Arc<Client>);

impl Registrar for ServerRegistrar {
    fn register(&self, public_key_b64: &str) -> Result<Ipv4Addr, RegisterFailure> {
        let out: RegisterOut = self
            .0
            .post_json(REGISTER_PATH, &RegisterIn { public_key: public_key_b64 }, Duration::from_secs(30))
            .map_err(|e| RegisterFailure::classify(&e))?;
        parse_answer(&out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http(status: u16, code: &str) -> ApiError {
        ApiError::Http { status, code: Some(code.to_string()), message: "m".into(), retry_after: None }
    }

    #[test]
    fn the_request_body_is_what_the_server_expects() {
        let body = serde_json::to_value(RegisterIn { public_key: "AAAA" }).unwrap();
        assert_eq!(body, serde_json::json!({"public_key": "AAAA"}));
    }

    #[test]
    fn the_answer_is_read_and_checked() {
        let out: RegisterOut = serde_json::from_str(r#"{"address": "10.77.0.20", "more": 1}"#).unwrap();
        assert_eq!(parse_answer(&out), Ok("10.77.0.20".parse().unwrap()));
        let bad = RegisterOut { address: "fd00::1".into() };
        assert!(matches!(parse_answer(&bad), Err(RegisterFailure::Other(_))));
    }

    #[test]
    fn every_error_code_of_the_contract_has_its_own_handling() {
        use RegisterFailure::*;
        assert_eq!(RegisterFailure::classify(&http(403, "tunnel.not_enabled")), NotEnabled);
        assert_eq!(RegisterFailure::classify(&http(409, "tunnel.pool_exhausted")), PoolExhausted);
        assert_eq!(RegisterFailure::classify(&http(409, "tunnel.key_in_use")), KeyInUse);
        assert_eq!(RegisterFailure::classify(&http(409, "tunnel.busy")), Busy);
        assert_eq!(RegisterFailure::classify(&http(422, "tunnel.bad_key")), BadKey);
        assert_eq!(RegisterFailure::classify(&ApiError::Unauthorized), Unauthorized);
        assert!(matches!(RegisterFailure::classify(&http(500, "x.y")), Other(_)));
        assert!(matches!(RegisterFailure::classify(&http(403, "other.code")), Other(_)), "right status, wrong code");
        assert!(matches!(RegisterFailure::classify(&ApiError::Transport("down".into())), Other(_)));
        let no_code = ApiError::Http { status: 403, code: None, message: "m".into(), retry_after: None };
        assert!(matches!(RegisterFailure::classify(&no_code), Other(_)));
    }
}
