// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The two signed requests of this capability, behind a trait so the engine is testable
//! without a server:
//!
//! * `POST /api/v1/domainjoin/agent/blob` -> `{"machine_name": "...", "savefile_b64": "..."}`
//!   (or 404: no join data for this PC). The server hands the data out once.
//! * `POST /api/v1/domainjoin/agent/report` with `{"state", "domain", "edition", "error"}`.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::blob::{wipe, Secret};
use crate::core::api::{ApiError, Client};

pub const BLOB_PATH: &str = "/api/v1/domainjoin/agent/blob";
pub const REPORT_PATH: &str = "/api/v1/domainjoin/agent/report";

/// What this PC says about itself (the server's join states).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    UnsupportedEdition,
    InvalidName,
    JoinedOtherDomain,
    JoinedPendingReboot,
    Joined,
    TrustBroken,
    Failed,
    /// The unjoin is done; the PC leaves the domain at its next restart.
    LeftPendingReboot,
    /// A workgroup now (also: it already was one).
    Left,
    LeaveFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub state: State,
    pub domain: Option<String>,
    pub edition: Option<String>,
    pub error: Option<String>,
}

/// The join data the server handed out.
pub struct Fetched {
    pub machine_name: String,
    /// `savefile_b64` as sent (the text's bytes; blob::decode_savefile_b64 decodes it).
    pub savefile_b64: Secret,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiFailure {
    /// 404: the server has no join data for this PC.
    NotFound,
    /// 401: the server doesn't accept this device.
    Unauthorized,
    Other(String),
}

impl std::fmt::Display for ApiFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "the server has no join data for this computer"),
            Self::Unauthorized => write!(f, "the server doesn't accept this device"),
            Self::Other(e) => write!(f, "{e}"),
        }
    }
}

impl From<&ApiError> for ApiFailure {
    fn from(error: &ApiError) -> Self {
        match error {
            ApiError::Unauthorized => Self::Unauthorized,
            ApiError::Http { status: 404, .. } => Self::NotFound,
            other => Self::Other(other.to_string()),
        }
    }
}

pub trait JoinApi: Send + Sync {
    /// Ask for this PC's join data (no data: `Err(NotFound)`).
    fn fetch_blob(&self) -> Result<Fetched, ApiFailure>;
    fn report(&self, report: &Report) -> Result<(), ApiFailure>;
}

#[derive(Deserialize)]
struct BlobOut {
    machine_name: String,
    savefile_b64: String,
}

pub struct ServerApi(pub Arc<Client>);

impl JoinApi for ServerApi {
    fn fetch_blob(&self) -> Result<Fetched, ApiFailure> {
        // Raw bytes in and out (post_bytes), so the answer's buffer can be wiped; the
        // data never goes through a log line or a file. (post_bytes reads at most 64 KiB.)
        let mut answer = self
            .0
            .post_bytes(BLOB_PATH, b"{}", "application/json", Duration::from_secs(30))
            .map_err(|e| ApiFailure::from(&e))?;
        let parsed = serde_json::from_slice::<BlobOut>(&answer);
        wipe(&mut answer);
        let BlobOut { machine_name, savefile_b64 } =
            parsed.map_err(|_| ApiFailure::Other("the server's join answer can't be read".into()))?;
        Ok(Fetched { machine_name, savefile_b64: Secret::new(savefile_b64.into_bytes()) })
    }

    fn report(&self, report: &Report) -> Result<(), ApiFailure> {
        self.0.post_no_answer(REPORT_PATH, report).map_err(|e| ApiFailure::from(&e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_report_body_is_what_the_server_expects() {
        let body = serde_json::to_value(Report {
            state: State::JoinedPendingReboot,
            domain: Some("EXAMPLE".into()),
            edition: Some("Professional".into()),
            error: None,
        })
        .unwrap();
        assert_eq!(
            body,
            serde_json::json!({"state": "joined_pending_reboot", "domain": "EXAMPLE", "edition": "Professional", "error": null})
        );
        for (state, text) in [
            (State::UnsupportedEdition, "unsupported_edition"),
            (State::InvalidName, "invalid_name"),
            (State::JoinedOtherDomain, "joined_other_domain"),
            (State::Joined, "joined"),
            (State::TrustBroken, "trust_broken"),
            (State::Failed, "failed"),
            (State::LeftPendingReboot, "left_pending_reboot"),
            (State::Left, "left"),
            (State::LeaveFailed, "leave_failed"),
        ] {
            assert_eq!(serde_json::to_value(state).unwrap(), serde_json::json!(text));
        }
    }

    #[test]
    fn errors_are_classified() {
        let http = |status| ApiError::Http { status, code: None, message: "m".into(), retry_after: None };
        assert_eq!(ApiFailure::from(&http(404)), ApiFailure::NotFound);
        assert_eq!(ApiFailure::from(&ApiError::Unauthorized), ApiFailure::Unauthorized);
        assert!(matches!(ApiFailure::from(&http(500)), ApiFailure::Other(_)));
        assert!(matches!(ApiFailure::from(&ApiError::Transport("down".into())), ApiFailure::Other(_)));
    }
}
