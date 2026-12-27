// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Talking to the SMP server: signed requests over HTTPS.
//!
//! One `Client` is shared by the main loop and the capabilities' threads (it's
//! wrapped in an `Arc`): ureq's connection pool and our key are both thread-safe.

use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::core::identity::{display_fingerprint, hex, Identity};
use crate::core::presence::PresenceProbe;
use crate::core::route::{self, Route, RouteResolver, Routes, Why};
use crate::core::sysinfo::SysInfo;
use crate::core::tls::{client_config, PinningVerifier};
use crate::core::update::UpdateFailedReport;

/// [agent] version of Version.toml in the repository root, compiled in by build.rs.
pub const AGENT_VERSION: &str = env!("SMP_AGENT_VERSION");

/// The server this agent was built for (install.sh's address for the PCs: the LAN address, or the
/// public name on hybrid/online), compiled in by build.rs from SMP_AGENT_SERVER. None for a
/// build that wasn't given one (a development build, or a server image built by hand).
pub fn built_for_server() -> Option<&'static str> {
    non_empty(env!("SMP_DEFAULT_SERVER"))
}

fn non_empty(value: &str) -> Option<&str> {
    Some(value.trim()).filter(|v| !v.is_empty())
}

/// Only answers that came back within this tell us the server's time (see `clock_offset`).
const CLOCK_ANSWER_WITHIN: Duration = Duration::from_secs(3);

/// Which build of the agent this is; the server offers updates for it (heartbeat).
#[cfg(all(windows, target_arch = "x86_64"))]
pub const PLATFORM: &str = "windows-x86_64";
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub const PLATFORM: &str = "linux-x86_64";
#[cfg(not(any(all(windows, target_arch = "x86_64"), all(target_os = "linux", target_arch = "x86_64"))))]
pub const PLATFORM: &str = "other";

#[derive(Debug)]
pub enum ApiError {
    /// The server doesn't accept this device (not approved, reset, or a bad signature).
    Unauthorized,
    /// The server answered with an error; `code` is SMP's error code (e.g. "classroom.not_watched").
    /// `retry_after`: seconds, when the server said when to come back (e.g. "software.busy").
    Http { status: u16, code: Option<String>, message: String, retry_after: Option<u64> },
    /// Couldn't reach the server (network down, DNS, TLS, timeout, ...).
    Transport(String),
    /// A join answer is about another key than this computer's own (both as shown to people).
    OtherKey { mine: String, theirs: String },
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Unauthorized => write!(f, "the server doesn't accept this device"),
            ApiError::Http { status, message, .. } => write!(f, "server error {status}: {message}"),
            ApiError::Transport(e) => write!(f, "can't reach the server: {e}"),
            ApiError::OtherKey { mine, theirs } => write!(
                f,
                "the server's answer is about the key {theirs}, not this computer's own ({mine}); \
                 something between this computer and SMP changed the request: don't approve {theirs} in SMP"
            ),
        }
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    /// SMP's error code, if the server sent one.
    pub fn code(&self) -> Option<&str> {
        match self {
            ApiError::Http { code, .. } => code.as_deref(),
            _ => None,
        }
    }
}

/// A screen picture to upload (see capabilities/screen and capabilities/remote).
pub struct FrameUpload<'a> {
    /// "thumb", "detail" or "remote"
    pub kind: &'a str,
    /// Remote control: the session the picture belongs to (the server drops pictures
    /// of a session that has ended).
    pub session: Option<&'a str>,
    /// The JPEG, or None: "same picture as last time" (a few bytes instead of the JPEG).
    pub jpeg: Option<&'a [u8]>,
    pub width: u32,
    pub height: u32,
    pub screen_width: u32,
    pub screen_height: u32,
}

#[derive(Debug, Serialize)]
struct JoinIn<'a> {
    public_key: String,
    hostname: &'a str,
    mac: Option<&'a str>,
    os_name: &'a str,
    os_version: &'a str,
    agent_version: &'a str,
    /// This computer's own IP (see HeartbeatIn::address).
    address: Option<String>,
    /// The building the installer named (State::building): a hint for SMP, so that
    /// building's manager sees the request. Left out when not set (older servers
    /// ignore the field anyway).
    #[serde(skip_serializing_if = "Option::is_none")]
    building: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct JoinOut {
    /// "pending" | "approved" | "retired" | "unknown" (rejected/expired: join again). Older
    /// servers never say "retired".
    pub status: String,
    /// The fingerprint of the key the server saw (hex). The fingerprint shown to the admin is
    /// always this computer's own; an answer about another key is refused (`own_key`).
    #[serde(default)]
    fingerprint: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct HeartbeatIn {
    pub hostname: String,
    pub agent_version: String,
    pub os_name: String,
    pub os_version: String,
    /// Who is logged in at the console (None: nobody)
    pub user: Option<String>,
    /// The config version we already have; with `wait` the server holds the answer until it changes.
    pub config_version: Option<String>,
    pub wait: bool,
    /// [`PLATFORM`]: which build the server offers as an update.
    pub platform: &'static str,
    /// This computer's own IP: the one it uses to reach the server (core/presence.rs).
    /// The server shows it as the device's address and uses it for "by network" rooms;
    /// it can't see it itself when the computer is behind a NAT.
    pub address: Option<String>,
    /// What this agent can do (its capabilities' names): SMP offers features, such as
    /// remote control, only to computers whose agent has them.
    pub capabilities: Vec<&'static str>,
    /// The Windows SID of the logged-in user (core/presence.rs). Left out when unknown
    /// (and by an agent without it): older servers don't know the field and ignore it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    /// The logged-in user is a local account that is a member of the PC's Administrators group (the server's setting
    /// `local_admins_are_staff` decides whether that counts). Left out when unknown or for a domain account; older
    /// servers ignore it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_local_admin: Option<bool>,
    /// Which route this agent reaches the server over: "lan" or "public" ([`Route::label`]).
    /// Left out when there is no hybrid (the server named no LAN address): unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<&'static str>,
    /// The last update that didn't come up (core/update.rs, `failed`): the Devices page shows
    /// a PC that stopped trying a build. Left out when there is none, which also tells the
    /// server to forget an earlier report; older servers ignore it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_failed: Option<UpdateFailedReport>,
}

#[derive(Debug, Deserialize)]
pub struct HeartbeatOut {
    pub device_id: String,
    pub config: serde_json::Value,
    pub config_version: String,
}

/// An HTTP client (ureq agent, with its connection pool) built for one route: its
/// resolver and its certificate verifier both follow `route` (see core/route.rs).
#[derive(Clone)]
struct Pool {
    agent: ureq::Agent,
    route: Route,
}

pub struct Client {
    /// ureq keeps finished connections open for reuse. After a network change they're
    /// dead (bound to the old address), and after a route change they go to the wrong
    /// place, so `reset_connections` swaps in a fresh pool for the current route.
    http: RwLock<Pool>,
    server: String,
    /// Which route (LAN or public) requests take (core/route.rs).
    routes: Arc<Routes>,
    identity: Identity,
    /// The public route's verifier: pinning, as before (tls.rs).
    verifier: Arc<PinningVerifier>,
    /// The LAN route's verifier: only an OS-trusted certificate for the public name.
    strict: Arc<PinningVerifier>,
    /// server clock minus our clock, seconds (signatures must be within 5 minutes)
    clock_offset: AtomicI64,
    /// Counts requests made with `unique` (see there).
    request_counter: AtomicU64,
    /// Goes up whenever the network or the route to the server changed (`net_epoch`).
    net_epoch: AtomicU64,
    /// Sent with every join request (State::building); set once the state is loaded,
    /// or when the installer answers the question after the first request.
    building: RwLock<Option<String>>,
    /// The server said this computer's device is retired (see `set_retired`).
    retired: AtomicBool,
}

impl Client {
    pub fn new(server: &str, identity: Identity, pinned_cert: Option<String>) -> Self {
        Self::with_verifier(server, identity, PinningVerifier::new(pinned_cert))
    }

    fn with_verifier(server: &str, identity: Identity, verifier: Arc<PinningVerifier>) -> Self {
        let server = server.trim_end_matches('/').to_string();
        let routes = Routes::new(&server);
        let strict = verifier.strict_view();
        Self {
            http: RwLock::new(new_http(&routes, &verifier, &strict)),
            server,
            routes,
            identity,
            verifier,
            strict,
            clock_offset: AtomicI64::new(0),
            request_counter: AtomicU64::new(0),
            net_epoch: AtomicU64::new(0),
            building: RwLock::new(None),
            retired: AtomicBool::new(false),
        }
    }

    /// Set while the server answers "retired" to this computer's join questions (core/runner.rs):
    /// every signed request would be refused with 401 then, so `post_no_answer` (the periodic
    /// state reports) doesn't send one. Cleared by any other answer, so a reactivation resumes them.
    pub fn set_retired(&self, retired: bool) {
        self.retired.store(retired, Ordering::Relaxed);
    }

    pub fn set_building(&self, building: Option<String>) {
        *self.building.write().unwrap() = building;
    }

    /// Forget pooled connections (call after the network address changed). Requests
    /// already running on an old connection still finish or time out on their own.
    pub fn reset_connections(&self) {
        *self.http.write().unwrap() = new_http(&self.routes, &self.verifier, &self.strict);
    }

    /// A number that changes whenever this computer's network address changed or the route to
    /// the server did (LAN <-> public): what the DNS resolver (capabilities/dns) watches, to
    /// forget what it learned about its own routes.
    pub fn net_epoch(&self) -> u64 {
        self.net_epoch.load(Ordering::Relaxed)
    }

    /// The route decision, shared with the presence probe (core/presence.rs).
    pub fn routes(&self) -> Arc<Routes> {
        self.routes.clone()
    }

    /// What the heartbeat reports: the route in use, or None when there is no hybrid.
    pub fn route_label(&self) -> Option<&'static str> {
        self.routes.lan().map(|_| self.routes.current().label())
    }

    /// The server's LAN address, from the config or agent.json (None: no hybrid).
    /// Returns the address now in effect (None for a server given by IP address). A new
    /// address is probed right away (at most `PROBE_TIMEOUT` of waiting).
    pub fn set_lan_route(&self, lan: Option<SocketAddr>) -> Option<SocketAddr> {
        let (lan, changed) = self.routes.set_lan(lan);
        if changed {
            match lan {
                Some(addr) => log::info!("the server names a LAN address ({addr}); trying it"),
                None => log::info!("the server no longer names a LAN address; using the public route only"),
            }
            self.reset_connections(); // the old pool was built for the old route
            self.reevaluate_route(Why::LanKnown);
        }
        lan
    }

    /// The network address changed: the connections are dead, and the LAN may (not) be
    /// reachable from the new network.
    pub fn network_changed(&self) {
        self.net_epoch.fetch_add(1, Ordering::Relaxed);
        self.reset_connections();
        self.reevaluate_route(Why::NetworkChange);
    }

    /// A request didn't get through (and the caller drops the pooled connections).
    pub fn transport_failed(&self) {
        self.reset_connections();
        self.reevaluate_route(Why::TransportError);
    }

    /// The regular re-check of the LAN while on the public route; cheap when nothing
    /// is due. True when the route changed (the caller reports it with a new heartbeat).
    pub fn route_tick(&self) -> bool {
        self.reevaluate_route(Why::Periodic)
    }

    fn reevaluate_route(&self, why: Why) -> bool {
        let before = self.routes.current();
        let Some(now) = self.routes.evaluate(why, Instant::now(), &route::tcp_reachable) else {
            return false;
        };
        log::info!("route: {} -> {} ({why:?})", before.label(), now.label());
        self.net_epoch.fetch_add(1, Ordering::Relaxed);
        self.reset_connections();
        true
    }

    /// A request on the LAN route failed: use the public route (and leave the LAN alone
    /// for a while, see route.rs).
    fn lan_failed(&self, why: &str) {
        if self.routes.lan_failed(Instant::now()) {
            log::warn!("the LAN route failed ({why}); using the public route");
            self.net_epoch.fetch_add(1, Ordering::Relaxed);
            self.reset_connections();
        }
    }

    #[cfg(test)]
    pub(crate) fn test_with_verifier(server: &str, identity: Identity, verifier: Arc<PinningVerifier>) -> Self {
        Self::with_verifier(server, identity, verifier)
    }

    #[cfg(test)]
    pub(crate) fn test_set_route(&self, route: Route) {
        self.routes.force_current(route);
        self.reset_connections();
    }

    #[cfg(test)]
    pub(crate) fn test_set_last_seen(&self, fingerprint: &str) {
        self.verifier.set_last_seen(fingerprint);
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// SHA-256 of the certificate the server presented last (to pin it). None on the LAN
    /// route: nothing seen there may be pinned (the LAN route trusts only certificates
    /// the OS trusts; tls.rs).
    pub fn certificate_seen(&self) -> Option<String> {
        if self.routes.current() == Route::Lan {
            return None;
        }
        self.verifier.last_seen()
    }

    pub fn pin_certificate(&self, fingerprint: Option<String>) {
        self.verifier.pin(fingerprint);
    }

    /// May a certificate be trusted on first use while nothing is pinned (tls.rs, rule 3)?
    pub fn set_trust_on_first_use(&self, allowed: bool) {
        self.verifier.set_first_use(allowed);
    }

    /// This computer's address on the network the server is reached through (see `PresenceProbe::local_address`).
    pub fn local_address(&self) -> Option<IpAddr> {
        PresenceProbe::with_routes(&self.server, self.routes.clone()).local_address()
    }

    pub fn join(&self, info: &SysInfo) -> Result<JoinOut, ApiError> {
        let body = JoinIn {
            public_key: self.identity.public_key_b64(),
            hostname: &info.hostname,
            mac: info.mac.as_deref(),
            os_name: &info.os_name,
            os_version: &info.os_version,
            agent_version: AGENT_VERSION,
            address: self.local_address().map(|a| a.to_string()),
            building: self.building.read().unwrap().clone(),
        };
        self.own_key(self.post("/api/v1/agent/join", &body, Duration::from_secs(30))?)
    }

    pub fn join_status(&self) -> Result<JoinOut, ApiError> {
        self.own_key(self.post("/api/v1/agent/join/status", &serde_json::json!({}), Duration::from_secs(30))?)
    }

    /// A join answer must be about this computer's key: the admin approves the key the server
    /// saw, after comparing it with the fingerprint this computer shows (its own).
    fn own_key(&self, out: JoinOut) -> Result<JoinOut, ApiError> {
        match &out.fingerprint {
            Some(theirs) if !theirs.eq_ignore_ascii_case(&self.identity.fingerprint()) => {
                Err(ApiError::OtherKey { mine: self.identity.display_fingerprint(), theirs: display_fingerprint(theirs) })
            }
            _ => Ok(out),
        }
    }

    /// `smp-agent uninstall` telling the server this PC no longer runs the agent (signed like
    /// a heartbeat, answered 204). Best effort: the caller ignores a failure, so the wait is short.
    /// An older server answers 404 (the caller doesn't care).
    #[cfg_attr(not(windows), allow(dead_code))] // only `smp-agent uninstall` (Windows) calls it
    pub fn uninstalled(&self) -> Result<(), ApiError> {
        self.send("POST", "/api/v1/agent/uninstalled", "application/json", &[], b"{}", Duration::from_secs(8))?;
        Ok(())
    }

    /// With `wait`, the server may hold the answer up to its long-poll time (~25 s).
    /// The timeout is a little longer than that: a connection that died meanwhile
    /// (network change) is given up after 40 s, not hung on.
    pub fn heartbeat(&self, body: &HeartbeatIn) -> Result<HeartbeatOut, ApiError> {
        self.post("/api/v1/agent/heartbeat", body, Duration::from_secs(if body.wait { 40 } else { 30 }))
    }

    /// Upload a screen picture to `path` (the server tells us where, in the config).
    pub fn put_frame(&self, path: &str, frame: &FrameUpload) -> Result<(), ApiError> {
        let mut headers = vec![
            ("x-smp-frame-kind", frame.kind.to_string()),
            ("x-smp-frame-size", format!("{}x{}", frame.width, frame.height)),
            ("x-smp-screen-size", format!("{}x{}", frame.screen_width, frame.screen_height)),
        ];
        if frame.jpeg.is_none() {
            headers.push(("x-smp-frame-unchanged", "1".to_string()));
        }
        if let Some(session) = frame.session {
            headers.push(("x-smp-remote-session", session.to_string()));
        }
        let body = frame.jpeg.unwrap_or(&[]);
        self.send("PUT", path, "image/jpeg", &headers, body, Duration::from_secs(30))?;
        Ok(())
    }

    /// Download `path` (a file the server offers, e.g. an agent update) to `dest`, at most
    /// `max_bytes`. Returns its size and SHA-256 (hex); the caller compares them with
    /// what the server announced. Plain GET (the file is public), over the same pinned TLS.
    pub fn download(&self, path: &str, dest: &Path, max_bytes: u64) -> anyhow::Result<(u64, String)> {
        use anyhow::{bail, Context};
        let resp = loop {
            let pool = self.pool();
            let attempt = pool.agent.get(&format!("{}{}", self.server, path)).timeout(Duration::from_secs(600)).call();
            match attempt {
                Ok(resp) => break resp,
                Err(ureq::Error::Status(status, resp)) => bail!("the server answered {status} {} for {path}", resp.status_text()),
                Err(ureq::Error::Transport(t)) => {
                    // On the LAN route, a failed connection is tried once more on the public route.
                    if pool.route == Route::Lan {
                        let retry = self.lan_error_before_sending(&t);
                        self.lan_failed(&t.to_string());
                        if retry && self.routes.current() == Route::Public {
                            continue;
                        }
                    }
                    bail!("can't reach the server: {t}")
                }
            }
        };
        let mut file = std::fs::File::create(dest).with_context(|| format!("creating {}", dest.display()))?;
        let mut reader = resp.into_reader().take(max_bytes + 1);
        let (mut hasher, mut size, mut buf) = (Sha256::new(), 0u64, vec![0u8; 64 * 1024]);
        loop {
            let n = reader.read(&mut buf).context("the download was interrupted")?;
            if n == 0 {
                break;
            }
            size += n as u64;
            if size > max_bytes {
                bail!("the download is larger than the {max_bytes} bytes expected");
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n]).with_context(|| format!("writing {}", dest.display()))?;
        }
        file.sync_all().with_context(|| format!("writing {}", dest.display()))?;
        Ok((size, hex(&hasher.finalize())))
    }

    /// A small file only approved devices may fetch (e.g. the lock screen's logo): a
    /// signed GET, at most `max_bytes`. Unlike `download` it's held in memory.
    pub fn get_bytes(&self, path: &str, max_bytes: u64) -> Result<Vec<u8>, ApiError> {
        let resp = self.send("GET", path, "application/octet-stream", &[], &[], Duration::from_secs(60))?;
        let mut bytes = Vec::new();
        resp.into_reader()
            .take(max_bytes + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| ApiError::Transport(format!("reading {path}: {e}")))?;
        if bytes.len() as u64 > max_bytes {
            return Err(ApiError::Transport(format!("{path} is larger than {max_bytes} bytes")));
        }
        Ok(bytes)
    }

    /// Download a large file only approved devices may fetch (a software installer) to
    /// `dest`, a signed GET. If `dest` already holds the start of it (an earlier attempt
    /// was cut off), only the rest is asked for (Range) and appended. Returns the whole
    /// file's size and SHA-256 (hex); the caller compares them with what the server
    /// announced. At most `max_bytes`.
    ///
    /// No overall time limit that a slow network could hit: a stalled connection fails
    /// after `STALL` without data, and the next attempt continues where this one stopped.
    pub fn download_resumable(&self, path: &str, dest: &Path, max_bytes: u64) -> Result<(u64, String), ApiError> {
        const STALL: Duration = Duration::from_secs(60);
        let io = |what: &str, e: std::io::Error| ApiError::Transport(format!("{what} {}: {e}", dest.display()));
        // What we already have: hash it again (the hash can't be saved halfway).
        let (mut hasher, mut have) = (Sha256::new(), 0u64);
        if let Ok(mut f) = std::fs::File::open(dest) {
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = f.read(&mut buf).map_err(|e| io("reading", e))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                have += n as u64;
            }
        }
        if have >= max_bytes {
            // Complete already (the agent stopped between downloading and using it):
            // nothing to ask for; the caller checks the hash as always.
            return Ok((have, hex(&hasher.finalize())));
        }
        let range = (have > 0).then(|| ("range", format!("bytes={have}-")));
        let resp = self.send_with_stall_timeout("GET", path, range.as_slice(), STALL)?;
        let mut file = if resp.status() == 206 {
            std::fs::OpenOptions::new().append(true).open(dest).map_err(|e| io("opening", e))?
        } else {
            // A whole file (no range asked, or the server ignored it): start over.
            (hasher, have) = (Sha256::new(), 0);
            std::fs::File::create(dest).map_err(|e| io("creating", e))?
        };
        let mut reader = resp.into_reader().take(max_bytes.saturating_sub(have) + 1);
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = reader.read(&mut buf).map_err(|e| ApiError::Transport(format!("the download was interrupted: {e}")))?;
            if n == 0 {
                break;
            }
            have += n as u64;
            if have > max_bytes {
                return Err(ApiError::Transport(format!("{path} is larger than the {max_bytes} bytes expected")));
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n]).map_err(|e| io("writing", full_disk(dest, e)))?;
        }
        file.sync_all().map_err(|e| io("writing", full_disk(dest, e)))?;
        Ok((have, hex(&hasher.finalize())))
    }

    /// A signed request whose answer may take long to read (a big download): instead of
    /// one deadline for the whole request, each read may wait at most `stall`.
    fn send_with_stall_timeout(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        stall: Duration,
    ) -> Result<ureq::Response, ApiError> {
        // ureq's per-request timeout covers the whole body; a separate agent with a
        // read timeout (same route, TLS settings and pin) only limits the pauses.
        let stalling_pool = || {
            let (builder, route) = agent_builder(&self.routes, &self.verifier, &self.strict);
            Pool { agent: builder.timeout_read(stall).timeout_write(stall).build(), route }
        };
        self.send_on(&stalling_pool, method, path, "application/octet-stream", headers, &[], None)
    }

    /// The pool of the current route (a cheap handle).
    fn pool(&self) -> Pool {
        self.http.read().unwrap().clone()
    }

    /// A transport error on the LAN route: did it happen before anything was sent (the
    /// connection or the certificate was refused)? Then the request can safely go to
    /// the public route at once instead of failing.
    fn lan_error_before_sending(&self, error: &ureq::Transport) -> bool {
        let refused_certificate = self.strict.take_rejection();
        refused_certificate || matches!(error.kind(), ureq::ErrorKind::ConnectionFailed | ureq::ErrorKind::Dns)
    }

    /// `path` made unique with a request number (`?n=17` or `&n=17`), for requests that
    /// may repeat several times a second (remote control).
    ///
    /// Why: our signatures are deterministic (the same key signing the same message
    /// always gives the same signature, RFC 6979), and the message is method, path,
    /// time (in seconds) and body. Two identical requests within one second would carry
    /// identical signatures, and the server refuses the second as a replay. The number
    /// is part of the signed path, so every request is different.
    pub fn unique(&self, path: &str) -> String {
        let n = self.request_counter.fetch_add(1, Ordering::Relaxed);
        let separator = if path.contains('?') { '&' } else { '?' };
        format!("{path}{separator}n={n}")
    }

    /// A signed GET answered with JSON; `timeout` for the whole request (a long poll
    /// needs more than the server holds it).
    pub fn get_json<R: DeserializeOwned>(&self, path: &str, timeout: Duration) -> Result<R, ApiError> {
        let resp = self.send("GET", path, "application/json", &[], &[], timeout)?;
        resp.into_json::<R>().map_err(|e| ApiError::Transport(format!("bad response: {e}")))
    }

    /// A signed JSON POST the server answers without a body (204), e.g. status reports.
    pub fn post_no_answer<B: Serialize>(&self, path: &str, body: &B) -> Result<(), ApiError> {
        if self.retired.load(Ordering::Relaxed) {
            return Err(ApiError::Unauthorized); // what the server would answer; spares it (and the log) the request
        }
        let raw = serde_json::to_vec(body).map_err(|e| ApiError::Transport(e.to_string()))?;
        self.send("POST", path, "application/json", &[], &raw, Duration::from_secs(30))?;
        Ok(())
    }

    /// A signed POST of raw bytes answered with raw bytes (the DNS resolver's DNS-over-HTTPS
    /// query: `content_type` application/dns-message, the answer a DNS message of at most
    /// 64 KiB). The same signing (method, path, time, body), clock correction, route
    /// handling and error decoding as every request here. Nothing in the path makes it
    /// unique: the endpoint takes a fixed path and has no replay guard (identical queries
    /// within a second are identical requests, as DoH intends).
    pub fn post_bytes(&self, path: &str, body: &[u8], content_type: &str, timeout: Duration) -> Result<Vec<u8>, ApiError> {
        const MAX_ANSWER: u64 = 64 * 1024;
        let resp = self.send("POST", path, content_type, &[], body, timeout)?;
        let mut bytes = Vec::new();
        resp.into_reader()
            .take(MAX_ANSWER + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| ApiError::Transport(format!("reading the answer of {path}: {e}")))?;
        if bytes.len() as u64 > MAX_ANSWER {
            return Err(ApiError::Transport(format!("the answer of {path} is larger than {MAX_ANSWER} bytes")));
        }
        Ok(bytes)
    }

    /// A signed JSON POST answered with JSON (the tunnel's key registration): the same
    /// signing, clock correction, route handling and error decoding as every request here.
    pub fn post_json<B: Serialize, R: DeserializeOwned>(&self, path: &str, body: &B, timeout: Duration) -> Result<R, ApiError> {
        self.post(path, body, timeout)
    }

    /// A signed PUT of raw bytes (a synced file, capabilities/files; may be empty), answered with JSON.
    /// The whole body is signed, so it's held in memory: only for small files.
    pub fn put_bytes_json<R: DeserializeOwned>(&self, path: &str, body: &[u8], timeout: Duration) -> Result<R, ApiError> {
        let resp = self.send("PUT", path, "application/octet-stream", &[], body, timeout)?;
        resp.into_json::<R>().map_err(|e| ApiError::Transport(format!("bad response: {e}")))
    }

    /// A signed DELETE without a body; the answer's body (204: none) is ignored.
    pub fn delete(&self, path: &str, timeout: Duration) -> Result<(), ApiError> {
        self.send("DELETE", path, "application/octet-stream", &[], &[], timeout).map(|_| ())
    }

    fn post<B: Serialize, R: DeserializeOwned>(&self, path: &str, body: &B, timeout: Duration) -> Result<R, ApiError> {
        let raw = serde_json::to_vec(body).map_err(|e| ApiError::Transport(e.to_string()))?;
        let resp = self.send("POST", path, "application/json", &[], &raw, timeout)?;
        resp.into_json::<R>().map_err(|e| ApiError::Transport(format!("bad response: {e}")))
    }

    /// Send one signed request (see identity.rs for what is signed).
    fn send(
        &self,
        method: &str,
        path: &str,
        content_type: &str,
        headers: &[(&str, String)],
        body: &[u8],
        timeout: Duration,
    ) -> Result<ureq::Response, ApiError> {
        self.send_on(&|| self.pool(), method, path, content_type, headers, body, Some(timeout))
    }

    /// `send` with the ureq agent `pool_for_attempt` gives (asked again for every
    /// attempt: after a route change the pool is a new one); `timeout`: for the whole
    /// request (None: the agent's own read/write timeouts only).
    #[allow(clippy::too_many_arguments)]
    fn send_on(
        &self,
        pool_for_attempt: &dyn Fn() -> Pool,
        method: &str,
        path: &str,
        content_type: &str,
        headers: &[(&str, String)],
        body: &[u8],
        timeout: Option<Duration>,
    ) -> Result<ureq::Response, ApiError> {
        let mut clock_retried = false;
        let mut route_retried = false;
        loop {
            let pool = pool_for_attempt();
            let offset_used = self.clock_offset.load(Ordering::Relaxed);
            let ts = unix_now() + offset_used;
            let started = Instant::now();
            let mut request = pool
                .agent
                .request(method, &format!("{}{}", self.server, path))
                .set("content-type", content_type)
                .set("x-smp-key", &self.identity.fingerprint())
                .set("x-smp-time", &ts.to_string())
                .set("x-smp-signature", &self.identity.sign(method, path, ts, body));
            if let Some(timeout) = timeout {
                request = request.timeout(timeout);
            }
            for (name, value) in headers {
                request = request.set(name, value);
            }
            // A GET has no body (an empty one is still what's signed).
            let sent = if method == "GET" { request.call() } else { request.send_bytes(body) };
            match sent {
                Ok(resp) => {
                    self.learn_clock(resp.header("date"), started.elapsed());
                    return Ok(resp);
                }
                Err(ureq::Error::Status(401, resp)) => {
                    // Maybe only our clock is wrong: learn the server's time and retry once.
                    self.learn_clock(resp.header("date"), started.elapsed());
                    let corrected = (self.clock_offset.load(Ordering::Relaxed) - offset_used).abs() > 60;
                    if !clock_retried && corrected {
                        clock_retried = true;
                        log::warn!("this computer's clock is off by {} s; retrying with the server's time",
                                   self.clock_offset.load(Ordering::Relaxed));
                        continue;
                    }
                    return Err(ApiError::Unauthorized);
                }
                Err(ureq::Error::Status(status, resp)) => {
                    let retry_after = resp.header("retry-after").and_then(|v| v.trim().parse().ok());
                    // SMP errors look like {"detail": "...", "code": "...", "params": {...}}
                    let text = resp.into_string().unwrap_or_default();
                    let json: Option<serde_json::Value> = serde_json::from_str(&text).ok();
                    let field = |name: &str| json.as_ref().and_then(|j| j.get(name)?.as_str().map(str::to_string));
                    let message = field("detail").unwrap_or_else(|| text.chars().take(300).collect());
                    return Err(ApiError::Http { status, code: field("code"), message, retry_after });
                }
                Err(ureq::Error::Transport(t)) => {
                    // The LAN route is only a shortcut: when it fails, use the public
                    // route (and, if nothing was sent yet, for this request too).
                    if pool.route == Route::Lan {
                        let retry = self.lan_error_before_sending(&t);
                        self.lan_failed(&t.to_string());
                        if retry && !route_retried {
                            route_retried = true;
                            continue;
                        }
                    }
                    return Err(ApiError::Transport(t.to_string()));
                }
            }
        }
    }

    fn learn_clock(&self, date_header: Option<&str>, took: Duration) {
        if let Some(offset) = clock_offset(date_header, took, unix_now()) {
            self.clock_offset.store(offset, Ordering::Relaxed);
        }
    }
}

/// A ureq agent for the route that's chosen now (and that route): on the LAN route the
/// public name resolves to the LAN address and certificates are checked strictly;
/// otherwise as ever (the system's DNS, pinning). The route can't change under a built
/// agent, so its connections and its verifier always agree.
fn agent_builder(
    routes: &Arc<Routes>,
    verifier: &Arc<PinningVerifier>,
    strict: &Arc<PinningVerifier>,
) -> (ureq::AgentBuilder, Route) {
    let lan = if routes.current() == Route::Lan { routes.lan() } else { None };
    let route = if lan.is_some() { Route::Lan } else { Route::Public };
    let verifier = if lan.is_some() { strict } else { verifier };
    let connect_timeout = if lan.is_some() { route::LAN_CONNECT_TIMEOUT } else { Duration::from_secs(10) };
    let mut builder = ureq::AgentBuilder::new()
        .tls_config(client_config(verifier.clone()))
        .timeout_connect(connect_timeout)
        .user_agent(&format!("smp-agent/{AGENT_VERSION}"));
    if let Some(public_netloc) = routes.public_netloc() {
        builder = builder.resolver(RouteResolver::new(public_netloc, lan).with_memory(routes.clone()));
    }
    (builder, route)
}

fn new_http(routes: &Arc<Routes>, verifier: &Arc<PinningVerifier>, strict: &Arc<PinningVerifier>) -> Pool {
    let (builder, route) = agent_builder(routes, verifier, strict);
    // Kept-open connections to the server, for reuse. Several requests run at once
    // (the heartbeat's long poll, and during remote control an input poll and
    // several pictures a second); with ureq's default of one, each picture would
    // need a new TLS handshake.
    Pool { agent: builder.max_idle_connections_per_host(4).build(), route }
}

/// A download that filled the disk: its partial file goes (it would keep the disk full until the
/// next try, and break whatever else needs room meanwhile); the next try starts over.
fn full_disk(dest: &Path, error: std::io::Error) -> std::io::Error {
    if error.kind() == std::io::ErrorKind::StorageFull {
        let _ = std::fs::remove_file(dest);
    }
    error
}

/// The server's clock minus ours (seconds), from an answer's Date header, or None when
/// the answer can't tell. Only quick answers count: the server (uvicorn) dates an
/// answer when the request *arrived*, so a long-poll heartbeat held for 25 s says the
/// server is 25 s behind. Believing that, the next heartbeat (often the very same
/// request) was signed with the previous one's time: an identical signature, which the
/// server rightly refuses as a replay, and the agent re-joined every half minute.
/// (nginx in front replaces the Date header with its own, which hid this.)
fn clock_offset(date_header: Option<&str>, took: Duration, now: i64) -> Option<i64> {
    if took > CLOCK_ANSWER_WITHIN {
        return None;
    }
    let server = httpdate::parse_http_date(date_header?).ok()?;
    Some(server.duration_since(UNIX_EPOCH).ok()?.as_secs() as i64 - now)
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_paths() {
        let c = Client::new("https://smp.example", Identity::generate(), None);
        assert_eq!(c.unique("/api/x"), "/api/x?n=0");
        assert_eq!(c.unique("/api/x?session=ab"), "/api/x?session=ab&n=1");
    }

    #[test]
    fn join_body_carries_the_building_only_when_set() {
        let mut body = JoinIn {
            public_key: "key".into(),
            hostname: "pc-1",
            mac: None,
            os_name: "Windows",
            os_version: "11",
            agent_version: "1.0.0",
            address: None,
            building: None,
        };
        let json = serde_json::to_value(&body).unwrap();
        assert!(json.get("building").is_none(), "no building: the field is omitted");
        assert_eq!(json["hostname"], "pc-1");

        body.building = Some("Main building".into());
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["building"], "Main building");
    }

    #[test]
    fn a_join_answer_of_a_newer_server_is_read() {
        let out: JoinOut = serde_json::from_str(
            r#"{"status": "retired", "fingerprint": "ab", "fingerprint_display": "AB:CD", "server_time": "t", "more": 1}"#,
        )
        .unwrap();
        assert_eq!((out.status.as_str(), out.fingerprint.as_deref()), ("retired", Some("ab")));
    }

    #[test]
    fn a_join_answer_about_another_key_is_refused() {
        use crate::core::tls::{testpki, PinningVerifier};
        let server = testpki::serve(testpki::GOOD_CERT, testpki::GOOD_KEY, r#"{"status":"pending"}"#);
        let verifier = PinningVerifier::with_roots(None, testpki::roots());
        let identity = Identity::generate();
        let (mine, mine_shown) = (identity.fingerprint(), identity.display_fingerprint());
        let client = Client::test_with_verifier(&format!("https://localhost:{}", server.addr.port()), identity, verifier);
        let answer = |fingerprint: &str| {
            *server.body.lock().unwrap() =
                format!(r#"{{"status":"pending","fingerprint":"{fingerprint}","fingerprint_display":"{mine_shown}"}}"#);
        };
        let other = Identity::generate();
        answer(&other.fingerprint());
        for result in [client.join_status(), client.join(&SysInfo::collect())] {
            match result {
                Err(ApiError::OtherKey { mine: m, theirs }) => {
                    assert_eq!((m.as_str(), theirs), (mine_shown.as_str(), other.display_fingerprint()));
                }
                other => panic!("{other:?}"),
            }
        }
        answer(&mine.to_uppercase());
        assert_eq!(client.join_status().unwrap().status, "pending");
        // an answer that names no key (not from SMP's server) can't be compared: taken as it is
        *server.body.lock().unwrap() = r#"{"status":"pending"}"#.into();
        assert!(client.join(&SysInfo::collect()).is_ok());
    }

    #[test]
    fn a_retired_computer_sends_no_reports_until_the_flag_is_cleared() {
        // nothing listens on port 1: a request that is really sent fails as a transport error
        let client = Client::new("https://127.0.0.1:1", Identity::generate(), None);
        client.set_retired(true);
        assert!(matches!(client.post_no_answer("/api/v1/agent/x", &serde_json::json!({})), Err(ApiError::Unauthorized)));
        client.set_retired(false);
        assert!(matches!(client.post_no_answer("/api/v1/agent/x", &serde_json::json!({})), Err(ApiError::Transport(_))));
    }

    fn heartbeat(user_sid: Option<&str>) -> HeartbeatIn {
        HeartbeatIn {
            hostname: "pc-1".into(),
            agent_version: "1.0.0".into(),
            os_name: "Windows".into(),
            os_version: "11".into(),
            user: Some("anna".into()),
            config_version: None,
            wait: false,
            platform: PLATFORM,
            address: None,
            capabilities: vec!["screen"],
            user_sid: user_sid.map(str::to_string),
            user_local_admin: None,
            route: None,
            update_failed: None,
        }
    }

    #[test]
    fn the_heartbeat_carries_the_users_sid_only_when_known() {
        let json = serde_json::to_value(heartbeat(None)).unwrap();
        assert!(json.get("user_sid").is_none(), "unknown: the field is omitted, not null");
        assert_eq!(json["user"], "anna", "the rest is as before");
        assert!(json.get("address").is_some_and(|a| a.is_null()), "(address keeps being sent as null)");

        let json = serde_json::to_value(heartbeat(Some("S-1-5-21-1-2-3-1001"))).unwrap();
        assert_eq!(json["user_sid"], "S-1-5-21-1-2-3-1001");
    }

    #[test]
    fn the_heartbeat_carries_the_local_admin_flag_only_when_known() {
        let mut body = heartbeat(None);
        assert!(serde_json::to_value(&body).unwrap().get("user_local_admin").is_none(), "unknown: omitted, not null");
        body.user_local_admin = Some(true);
        assert_eq!(serde_json::to_value(&body).unwrap()["user_local_admin"], true);
        body.user_local_admin = Some(false);
        assert_eq!(serde_json::to_value(&body).unwrap()["user_local_admin"], false);
    }

    #[test]
    fn the_heartbeat_carries_the_route_only_when_known() {
        let json = serde_json::to_value(heartbeat(None)).unwrap();
        assert!(json.get("route").is_none(), "no hybrid: the field is omitted, not null");

        let mut body = heartbeat(None);
        body.route = Some(Route::Lan.label());
        assert_eq!(serde_json::to_value(&body).unwrap()["route"], "lan");
        body.route = Some(Route::Public.label());
        assert_eq!(serde_json::to_value(&body).unwrap()["route"], "public");
    }

    #[test]
    fn the_heartbeat_carries_a_failed_update_only_when_there_is_one() {
        let json = serde_json::to_value(heartbeat(None)).unwrap();
        assert!(json.get("update_failed").is_none(), "none: the field is omitted, not null");

        let mut body = heartbeat(None);
        body.update_failed = Some(UpdateFailedReport {
            version: "1.2.0".into(),
            sha256: Some("ab".into()),
            attempts: 5,
            gave_up: true,
            reason: "didn't reach the server".into(),
        });
        assert_eq!(
            serde_json::to_value(&body).unwrap()["update_failed"],
            serde_json::json!({"version": "1.2.0", "sha256": "ab", "attempts": 5, "gave_up": true, "reason": "didn't reach the server"})
        );
    }

    // ---- hybrid HTTPS, with real TLS on loopback (the public name is "localhost") ----

    use crate::core::tls::testpki::{self, serve, TestServer};

    /// A client for "https://localhost:<public port>" that trusts the tests' CA.
    fn hybrid_client(public: &TestServer) -> Client {
        let verifier = PinningVerifier::with_roots(None, testpki::roots());
        Client::with_verifier(&format!("https://localhost:{}", public.addr.port()), Identity::generate(), verifier)
    }

    fn who(client: &Client) -> String {
        let answer: serde_json::Value = client.get_json("/who", Duration::from_secs(10)).unwrap();
        answer["route"].as_str().unwrap().to_string()
    }

    fn fingerprint(cert_b64: &str) -> String {
        hex(&Sha256::digest(testpki::der(cert_b64)))
    }

    #[test]
    fn the_lan_route_presents_the_public_name_and_is_used_when_it_answers() {
        // the public server has the wrong name for "localhost" (pinning/first use applies to it)
        let public = serve(testpki::OTHER_CERT, testpki::OTHER_KEY, r#"{"route":"public"}"#);
        // the LAN server has a certificate the OS trusts for "localhost": the public name
        let lan = serve(testpki::GOOD_CERT, testpki::GOOD_KEY, r#"{"route":"lan"}"#);
        let client = hybrid_client(&public);

        assert_eq!(client.route_label(), None, "no LAN address: no route to report");
        assert_eq!(who(&client), "public");
        assert_eq!(client.certificate_seen(), Some(fingerprint(testpki::OTHER_CERT)));

        assert_eq!(client.set_lan_route(Some(lan.addr)), Some(lan.addr));
        assert_eq!(client.route_label(), Some("lan"), "the probe connected");
        assert_eq!(who(&client), "lan", "the LAN server answered, under the public name's certificate");
        assert_eq!(public.answered(), 1);
        assert_eq!(client.certificate_seen(), None, "nothing seen on the LAN route is offered for pinning");

        // the server stops naming the LAN address: public again, the stale "seen" is gone
        assert_eq!(client.set_lan_route(None), None);
        assert_eq!(client.route_label(), None);
        assert_eq!(who(&client), "public");
    }

    #[test]
    fn a_lan_certificate_that_isnt_trusted_means_the_public_route_and_is_never_pinned() {
        for (cert, key) in [
            (testpki::SELF_CERT, testpki::SELF_KEY),   // self-signed (an impostor, or the not-yet-certified server)
            (testpki::OTHER_CERT, testpki::OTHER_KEY), // trusted CA, but another name
        ] {
            let public = serve(testpki::OTHER_CERT, testpki::OTHER_KEY, r#"{"route":"public"}"#);
            let lan = serve(cert, key, r#"{"route":"lan"}"#);
            let client = hybrid_client(&public);
            assert_eq!(who(&client), "public");
            let pinned_before = client.certificate_seen();

            client.set_lan_route(Some(lan.addr));
            assert_eq!(client.route_label(), Some("lan"), "the port answers, so the probe passes");
            // the request is not an error for the caller: the strict check fails, and
            // the same request is made on the public route
            assert_eq!(who(&client), "public");
            assert_eq!(client.route_label(), Some("public"));
            assert_eq!(lan.answered(), 0, "the LAN server never got a request");
            assert_eq!(client.certificate_seen(), pinned_before, "the LAN certificate wasn't taken as seen");
            if cert == testpki::SELF_CERT {
                assert_ne!(client.certificate_seen(), Some(fingerprint(cert)));
            }

            // and the LAN isn't tried again at once
            assert_eq!(who(&client), "public");
            assert!(!client.route_tick(), "blocked for a while after a failure");
            assert_eq!(client.route_label(), Some("public"));
        }
    }

    #[test]
    fn a_lan_that_stops_answering_doesnt_strand_the_client() {
        let public = serve(testpki::OTHER_CERT, testpki::OTHER_KEY, r#"{"route":"public"}"#);
        let client = hybrid_client(&public);
        // the LAN address of a server that is gone: nothing listens there
        let gone = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        client.routes().set_lan(Some(gone));
        client.test_set_route(Route::Lan); // it was reachable when it was probed
        assert_eq!(who(&client), "public", "the connection is refused: the request goes to the public route");
        assert_eq!(client.route_label(), Some("public"));
        assert_eq!(who(&client), "public");
    }

    #[test]
    fn a_lan_address_is_not_used_when_the_server_is_given_by_ip() {
        let lan = serve(testpki::GOOD_CERT, testpki::GOOD_KEY, r#"{"route":"lan"}"#);
        let public = serve(testpki::SELF_CERT, testpki::SELF_KEY, r#"{"route":"public"}"#);
        let verifier = PinningVerifier::with_roots(None, testpki::roots());
        let url = format!("https://127.0.0.1:{}", public.addr.port());
        let client = Client::with_verifier(&url, Identity::generate(), verifier);
        assert_eq!(client.set_lan_route(Some(lan.addr)), None);
        assert_eq!(client.route_label(), None);
        assert_eq!(who(&client), "public");
    }

    #[test]
    fn post_json_signs_posts_and_reads_the_answer() {
        use crate::capabilities::tunnel::register::{Registrar, ServerRegistrar};
        let server = serve(testpki::GOOD_CERT, testpki::GOOD_KEY, r#"{"address":"10.77.0.20"}"#);
        let client = Arc::new(hybrid_client(&server));
        assert_eq!(ServerRegistrar(client.clone()).register("AAAA").unwrap(), "10.77.0.20".parse::<std::net::Ipv4Addr>().unwrap());
        assert_eq!(server.answered(), 1);
        let raw: serde_json::Value = client.post_json("/x", &serde_json::json!({}), Duration::from_secs(10)).unwrap();
        assert_eq!(raw["address"], "10.77.0.20");
    }

    #[test]
    fn an_empty_built_in_server_is_none() {
        assert_eq!(non_empty(""), None);
        assert_eq!(non_empty("  "), None);
        assert_eq!(non_empty("192.168.1.10"), Some("192.168.1.10"));
        assert_eq!(non_empty("smp.school.example:8443"), Some("smp.school.example:8443"));
    }

    #[test]
    fn uninstalled_posts_a_signed_empty_object() {
        let server = serve(testpki::GOOD_CERT, testpki::GOOD_KEY, "{}");
        let client = hybrid_client(&server);
        client.uninstalled().unwrap();
        assert_eq!(*server.paths.lock().unwrap(), ["/api/v1/agent/uninstalled"]);
    }

    #[test]
    fn the_client_sends_the_building_it_was_given() {
        let c = Client::new("https://smp.example", Identity::generate(), None);
        assert_eq!(*c.building.read().unwrap(), None);
        c.set_building(Some("B".into()));
        assert_eq!(c.building.read().unwrap().as_deref(), Some("B"));
    }

    #[test]
    fn only_quick_answers_set_the_clock() {
        let date = "Tue, 24 Nov 2026 07:19:23 GMT"; // 1795504763
        let quick = Duration::from_millis(80);
        assert_eq!(clock_offset(Some(date), quick, 1_795_504_763), Some(0));
        assert_eq!(clock_offset(Some(date), quick, 1_795_504_863), Some(-100), "our clock is 100 s fast");
        // a long poll held for 25 s: its Date is from when it arrived, not the time now
        assert_eq!(clock_offset(Some(date), Duration::from_secs(25), 1_795_504_788), None);
        assert_eq!(clock_offset(None, quick, 0), None);
        assert_eq!(clock_offset(Some("yesterday"), quick, 0), None);
    }
}
