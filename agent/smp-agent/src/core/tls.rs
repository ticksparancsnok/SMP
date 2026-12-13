// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Which server certificates the agent accepts.
//!
//! SMP's nginx starts with a self-signed certificate, so the usual "is it signed by
//! a trusted CA" check can't be the only rule. The agent accepts a certificate if:
//!   1. a trusted CA vouches for it for this name (a real certificate), or
//!   2. it is exactly the certificate pinned earlier (SHA-256 of its DER bytes), or
//!   3. nothing is pinned yet, this is the first contact, and the command that made it
//!      may trust on first use (`smp-agent install` or `join`, run by an admin at the
//!      PC: core/runner.rs). The service never does: an agent that was installed while
//!      SMP was unreachable accepts only rule 1 until the installer is run again.
//!
//! Trusted CAs: the ones in the operating system's store, and the Mozilla list built
//! into the agent (webpki-roots). Windows ships only part of its roots in the store and
//! fetches the rest when a browser asks for them; reading the store never does that, so
//! on a lab PC whose browsers bring their own roots, Let's Encrypt's root can be missing
//! for good. With the built-in list a renewed Let's Encrypt certificate is still rule 1.
//!
//! The certificate accepted on each connection is reported back (`last_seen`) so the
//! caller can pin it once the server answered, and update the pin when the school
//! later installs a real certificate (rule 1). Anything else is refused: an
//! impostor server can't take over an installed agent.
//!
//! TLS handshake signatures are always verified, also for pinned certificates.
//!
//! Hybrid routing (route.rs): a connection to the server's LAN address uses the
//! *strict* verifier (`PinningVerifier::strict_view`), which accepts only rule 1: a
//! certificate a trusted CA vouches for for the public hostname. No pin match and no
//! first-use trust: whatever answers at a LAN address (a rogue device, another school's
//! server behind the same private address) must prove it is the real server.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::core::identity::hex;

/// What the pin says about the certificate that was presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pin {
    /// Nothing pinned yet (first contact).
    None,
    /// It is the pinned certificate.
    Match,
    /// Something else is pinned.
    Mismatch,
}

/// The decision of the rules above, apart from the TLS machinery so it can be tested:
/// is a certificate accepted, given whether a trusted CA vouches for it for the name
/// (`os_trusted`), what the pin says, and whether trust on first use is allowed
/// (`first_use`)? `strict` (the LAN route): only the trusted CAs decide.
pub fn accepts(strict: bool, first_use: bool, os_trusted: bool, pin: Pin) -> bool {
    if os_trusted {
        return true; // rule 1
    }
    if strict {
        return false;
    }
    match pin {
        Pin::Match => true,        // rule 2
        Pin::None => first_use,    // rule 3
        Pin::Mismatch => false,
    }
}

/// A pinned fingerprint as browsers and `openssl x509 -fingerprint -sha256` show it
/// ("AB:CD:..."), so an admin can compare the two.
pub fn display_fingerprint(sha256_hex: &str) -> String {
    let upper = sha256_hex.to_ascii_uppercase();
    let pairs: Vec<&str> = upper.as_bytes().chunks(2).filter_map(|pair| std::str::from_utf8(pair).ok()).collect();
    pairs.join(":")
}

/// The trusted CAs (rule 1): `native` (the operating system's store) and the Mozilla
/// list built into the agent (see the module comment).
pub(crate) fn trusted_roots(native: impl IntoIterator<Item = CertificateDer<'static>>) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for cert in native {
        let _ = roots.add(cert); // skip certificates rustls can't parse
    }
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

#[derive(Debug)]
pub struct PinningVerifier {
    pinned: Mutex<Option<String>>,
    /// Shared with the strict view, which clears it (see `strict_view`).
    last_seen: Arc<Mutex<Option<String>>>,
    system: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
    /// Only rule 1 (see the module comment).
    strict: bool,
    /// Rule 3 allowed: nothing pinned yet may be trusted on first use (`set_first_use`).
    first_use: AtomicBool,
    /// Strict mode: a certificate was refused since `take_rejection` last asked.
    rejected: AtomicBool,
}

impl PinningVerifier {
    pub fn new(pinned: Option<String>) -> Arc<Self> {
        Self::with_roots(pinned, trusted_roots(rustls_native_certs::load_native_certs().certs))
    }

    /// Like `new`, with the trusted CAs given (tests use their own CA).
    pub(crate) fn with_roots(pinned: Option<String>, roots: RootCertStore) -> Arc<Self> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let system = if roots.is_empty() {
            None
        } else {
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().ok()
        };
        Arc::new(Self {
            pinned: Mutex::new(pinned),
            last_seen: Arc::new(Mutex::new(None)),
            system,
            provider,
            strict: false,
            first_use: AtomicBool::new(true),
            rejected: AtomicBool::new(false),
        })
    }

    /// The verifier for connections to the server's LAN address: same trusted CAs, but
    /// strict (rule 1 only), with no pin of its own. It never records a certificate as
    /// "seen" (nothing seen on the LAN may be pinned); when it accepts one it clears
    /// this verifier's last-seen value instead, which may be a refused public
    /// certificate that must not be pinned after a successful LAN request.
    pub fn strict_view(&self) -> Arc<Self> {
        Arc::new(Self {
            pinned: Mutex::new(None),
            last_seen: self.last_seen.clone(),
            system: self.system.clone(),
            provider: self.provider.clone(),
            strict: true,
            first_use: AtomicBool::new(false),
            rejected: AtomicBool::new(false),
        })
    }

    /// Strict mode: was a certificate refused since the last call? (A failed LAN
    /// request whose cause is this is a route failure, not a network error.)
    pub fn take_rejection(&self) -> bool {
        self.rejected.swap(false, Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn set_last_seen(&self, fingerprint: &str) {
        *self.last_seen.lock().unwrap() = Some(fingerprint.to_string());
    }

    /// SHA-256 (hex) of the certificate the last connection presented.
    pub fn last_seen(&self) -> Option<String> {
        self.last_seen.lock().unwrap().clone()
    }

    pub fn pin(&self, fingerprint: Option<String>) {
        *self.pinned.lock().unwrap() = fingerprint;
    }

    /// Whether a certificate may be trusted on first use while nothing is pinned (rule 3).
    /// On by default; `Agent::open` (core/runner.rs) keeps it only for `install` and `join`.
    pub fn set_first_use(&self, allowed: bool) {
        self.first_use.store(allowed, Ordering::Relaxed);
    }
}

impl ServerCertVerifier for PinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let os_trusted = self.system.as_ref().is_some_and(|system| {
            system.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now).is_ok()
        });
        if self.strict {
            if accepts(true, false, os_trusted, Pin::None) {
                *self.last_seen.lock().unwrap() = None;
                return Ok(ServerCertVerified::assertion());
            }
            self.rejected.store(true, Ordering::Relaxed);
            return Err(TlsError::General(
                "the server's LAN address doesn't present a certificate this computer trusts for the server's name".into(),
            ));
        }

        let seen = hex(&Sha256::digest(end_entity.as_ref()));
        let pin = match self.pinned.lock().unwrap().as_deref() {
            Some(pin) if pin == seen => Pin::Match,
            Some(_) => Pin::Mismatch,
            None => Pin::None,
        };
        if accepts(false, self.first_use.load(Ordering::Relaxed), os_trusted, pin) {
            // Only an accepted certificate is recorded. A refused one must never reach
            // `last_seen`: the next successful request may run on an older, pooled
            // connection to the real server, and the caller would then pin the refused one.
            *self.last_seen.lock().unwrap() = Some(seen);
            Ok(ServerCertVerified::assertion())
        } else if pin == Pin::None {
            Err(TlsError::General(
                "the server's certificate isn't trusted by this computer and none was pinned at install \
                 (run `smp-agent install` again while SMP is reachable)"
                    .into(),
            ))
        } else {
            Err(TlsError::General(
                "the server's certificate changed and isn't trusted by this computer (possible impostor server)".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// A rustls client config that uses `verifier`.
pub fn client_config(verifier: Arc<PinningVerifier>) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 and 1.3")
        .dangerous() // "dangerous" only because we bring our own verifier (above)
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Arc::new(config)
}

#[cfg(test)]
pub(crate) mod testpki {
    //! A test certificate authority and servers certified by it (ECDSA P-256, valid
    //! until 2126), so the verifier can be tested with real TLS handshakes on loopback.
    //! Generated once with `openssl`; the private keys protect nothing.
    //!   CA_CERT     the root: the tests' only trusted CA
    //!   GOOD_*      issued by it, valid for the name "localhost"
    //!   OTHER_*     issued by it, but for "other.example" (a wrong name)
    //!   SELF_*      self-signed for "localhost" (not issued by the CA)

    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use rustls::RootCertStore;

    pub const CA_CERT: &str =
        "MIIBcjCCARigAwIBAgIUcQPSNdIPUjdsgSnBhT70772IVukwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLU01QIHRlc3QgQ0EwIBcNMjYxMTI4MTMyOTU1WhgPMjEyNjExMDQxMzI5NTVaMBYxFDASBgNVBAMMC1NNUCB0ZXN0IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbix6SSEPri4QfFpTRwvw2cxJ19tgED7KU20gKTTeJWvyR9MfG/2q3bMgSWoKKHlwuAWC1sQCFnhthA8MInZTpaNCMEAwHQYDVR0OBBYEFN3Zxh/0Z38gFGxtkh1dpUNs/sPJMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIEjF3brZbtaS4yf8h/O5iFc52Wx5WpYmQ+laynD+bLnFAiEAx9e2MPogBzTRcdPwDpE2YuxODfYTZTl6kE0tV87mkfQ=";
    pub const GOOD_CERT: &str =
        "MIIBbjCCARSgAwIBAgIUYTWQHY7r2wvezWBhjeFqRhHmxSYwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLU01QIHRlc3QgQ0EwIBcNMjYxMTI4MTMyOTU1WhgPMjEyNjExMDQxMzI5NTVaMA8xDTALBgNVBAMMBGdvb2QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAT5ftlBpDUY4oX4U0e0FmpvWclp4d8zta/fPklD+U71ijHGErfxN50OnHfWCfrOIvcBAqppEER4PDMduNf0ThF3o0UwQzAJBgNVHRMEAjAAMAsGA1UdDwQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhvc3QwCgYIKoZIzj0EAwIDSAAwRQIgG7jLI7Mg66lITZpqIa2t0CAMdH2ikP7IRlf4Nt36vpwCIQDfsifq0lVgEFFU4pIqePZZZSDxxRB4QOHvCXE9XyU+gQ==";
    pub const OTHER_CERT: &str =
        "MIIBcjCCARmgAwIBAgIUYTWQHY7r2wvezWBhjeFqRhHmxScwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLU01QIHRlc3QgQ0EwIBcNMjYxMTI4MTMyOTU1WhgPMjEyNjExMDQxMzI5NTVaMBAxDjAMBgNVBAMMBW90aGVyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVsfn3HQH8QG2wgr6XxExtsT6U/xi8HG+3gNrvni4Y+pcBxdoRKOLx2WRu7W8rkIdXEqNvHM8nRR8Lup28tKviaNJMEcwCQYDVR0TBAIwADALBgNVHQ8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGAYDVR0RBBEwD4INb3RoZXIuZXhhbXBsZTAKBggqhkjOPQQDAgNHADBEAiB7UwQoqK93s11feLEznTIoZHS2c/tn4MM72E8aByAtXwIgYB3DPLmgG6sJj0Lv/NuO2gIoElXxlidMjs/Bcw62pK4=";
    pub const SELF_CERT: &str =
        "MIIBdTCCARqgAwIBAgIUbazzMK/xkqRm4ahPLL2MO1xMjtQwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTEyODEzMjk1NVoYDzIxMjYxMTA0MTMyOTU1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQNmyPpXGHsXmRptodebh2G+VFLzr4BxIkI7O9V/nRlniLxwjZP7nqdqSul72KJcy/OgCajL1GHxtq1wM42/fpFo0gwRjAdBgNVHQ4EFgQURrYTjmfbtY2T4OeP9yKacOXeMQEwDwYDVR0TAQH/BAUwAwEB/zAUBgNVHREEDTALgglsb2NhbGhvc3QwCgYIKoZIzj0EAwIDSQAwRgIhAIiqN08aFYk+CLnjoJHIdRdcFgpVlgr3/3dBQZs6Czs0AiEAw/FR06ZR3TKpDB6+60UPUwKUCixnM4cQBv9Yb4+1ojw=";
    pub const GOOD_KEY: &str =
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQglnwI20TSNAs8H8piaZO41fqh9KDELSyTZdebxk31PsGhRANCAAT5ftlBpDUY4oX4U0e0FmpvWclp4d8zta/fPklD+U71ijHGErfxN50OnHfWCfrOIvcBAqppEER4PDMduNf0ThF3";
    pub const OTHER_KEY: &str =
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgm0EKROoB+K+0gi7TTpHjdWS96aD0142UbVePXnT36MyhRANCAARWx+fcdAfxAbbCCvpfETG2xPpT/GLwcb7eA2u+eLhj6lwHF2hEo4vHZZG7tbyuQh1cSo28czydFHwu6nby0q+J";
    pub const SELF_KEY: &str =
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgkkmFN4BxAeIe7R/BEHo5HLSO6BGjCGiehWwTMJsBbqKhRANCAAQNmyPpXGHsXmRptodebh2G+VFLzr4BxIkI7O9V/nRlniLxwjZP7nqdqSul72KJcy/OgCajL1GHxtq1wM42/fpF";

    pub fn der(b64: &str) -> Vec<u8> {
        STANDARD.decode(b64).unwrap()
    }

    /// The tests' trusted CAs (what the OS store is in production).
    pub fn roots() -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(der(CA_CERT))).unwrap();
        roots
    }

    /// An HTTPS server on 127.0.0.1 that answers every request with `body` (JSON; `body` can be changed
    /// meanwhile) and counts the requests it answered (handshakes that failed don't count).
    pub struct TestServer {
        pub addr: SocketAddr,
        pub answered: Arc<AtomicUsize>,
        pub body: Arc<Mutex<String>>,
        /// The request path of every request read, in order.
        pub paths: Arc<Mutex<Vec<String>>>,
    }

    impl TestServer {
        pub fn answered(&self) -> usize {
            self.answered.load(Ordering::Relaxed)
        }
    }

    pub fn serve(cert_b64: &str, key_b64: &str, body: &'static str) -> TestServer {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(der(cert_b64))],
                PrivatePkcs8KeyDer::from(der(key_b64)).into(),
            )
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let answered = Arc::new(AtomicUsize::new(0));
        let count = answered.clone();
        let body = Arc::new(Mutex::new(body.to_string()));
        let paths = Arc::new(Mutex::new(Vec::new()));
        let (body_for_thread, paths_for_thread) = (body.clone(), paths.clone());
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let (config, count) = (config.clone(), count.clone());
                let (body, paths) = (body_for_thread.clone(), paths_for_thread.clone());
                std::thread::spawn(move || {
                    let Ok(conn) = rustls::ServerConnection::new(config) else { return };
                    let mut tls = rustls::StreamOwned::new(conn, tcp);
                    let mut request = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf) {
                            Ok(0) | Err(_) => return, // the client refused our certificate
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    let end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    let head = String::from_utf8_lossy(&request[..end]).into_owned();
                    // Read the whole request body before answering: closing with unread
                    // data makes the kernel reset the connection, and the client then sees
                    // an error instead of the answer.
                    let length = head
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    let mut have = request.len() - end;
                    while have < length {
                        match tls.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => have += n,
                        }
                    }
                    paths.lock().unwrap().push(head.split_whitespace().nth(1).unwrap_or("").to_string());
                    let body = body.lock().unwrap().clone();
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    // counted before the answer leaves: a client that has its answer may check at once
                    count.fetch_add(1, Ordering::Relaxed);
                    if tls.write_all(answer.as_bytes()).is_err() || tls.flush().is_err() {
                        count.fetch_sub(1, Ordering::Relaxed);
                    }
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });
        TestServer { addr, answered, body, paths }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_decision_table() {
        use Pin::*;
        // normal mode: rule 1, or the pin, or first contact; a different pin is refused
        assert!(accepts(false, true, true, Mismatch), "a trusted CA beats a stale pin (rule 1)");
        assert!(accepts(false, true, true, Match));
        assert!(accepts(false, true, true, Pin::None));
        assert!(accepts(false, true, false, Match), "rule 2");
        assert!(accepts(false, true, false, Pin::None), "rule 3: first contact");
        assert!(!accepts(false, true, false, Mismatch));
        // without trust on first use (the service): rules 1 and 2 only
        assert!(accepts(false, false, true, Pin::None), "rule 1 needs no pin");
        assert!(accepts(false, false, false, Match), "rule 2 still holds");
        assert!(!accepts(false, false, false, Pin::None), "no first-use trust");
        assert!(!accepts(false, false, false, Mismatch));
        // strict mode (the LAN route): the CAs alone decide; the pin and first contact never count
        for first_use in [true, false] {
            assert!(accepts(true, first_use, true, Mismatch));
            assert!(accepts(true, first_use, true, Match));
            assert!(accepts(true, first_use, true, Pin::None));
            assert!(!accepts(true, first_use, false, Match), "no pin match on the LAN");
            assert!(!accepts(true, first_use, false, Pin::None), "no trust on first use on the LAN");
            assert!(!accepts(true, first_use, false, Mismatch));
        }
    }

    #[test]
    fn fingerprints_are_shown_like_browsers_show_them() {
        assert_eq!(display_fingerprint("ab01ff"), "AB:01:FF");
        assert_eq!(display_fingerprint(""), "");
    }

    /// The Mozilla list is trusted even when the OS store holds nothing (a lab PC whose
    /// Windows never fetched Let's Encrypt's root): a renewed Let's Encrypt certificate
    /// is still trusted, so the pin follows it instead of refusing the server.
    #[test]
    fn the_built_in_roots_are_trusted_without_the_os_store() {
        let roots = trusted_roots(Vec::new());
        let has = |name: &[u8]| roots.roots.iter().any(|anchor| anchor.subject.as_ref().windows(name.len()).any(|w| w == name));
        assert!(has(b"ISRG Root X1"), "Let's Encrypt's RSA root");
        assert!(has(b"ISRG Root X2"), "Let's Encrypt's ECDSA root");
        // the OS store's CAs are kept as well (e.g. a school's own CA)
        let with_school_ca = trusted_roots(vec![CertificateDer::from(testpki::der(testpki::CA_CERT))]);
        assert_eq!(with_school_ca.len(), roots.len() + 1);
    }

    #[test]
    fn without_first_use_trust_only_a_trusted_or_pinned_certificate_is_accepted() {
        use testpki::*;
        let verifier = PinningVerifier::with_roots(None, roots());
        verifier.set_first_use(false);
        assert!(!handshake(verifier.clone(), SELF_CERT, SELF_KEY, "localhost"), "self-signed, nothing pinned: refused");
        assert_eq!(verifier.last_seen(), None, "and not offered for pinning");
        assert!(handshake(verifier.clone(), GOOD_CERT, GOOD_KEY, "localhost"), "a trusted CA's: accepted");
        // pinned by the installer earlier: accepted
        verifier.pin(Some(hex(&Sha256::digest(der(SELF_CERT)))));
        assert!(handshake(verifier, SELF_CERT, SELF_KEY, "localhost"));
    }

    /// A real handshake against a loopback server. `name`: what the client believes it
    /// connects to (the public hostname); returns whether the handshake was accepted.
    fn handshake(verifier: Arc<PinningVerifier>, cert: &str, key: &str, name: &'static str) -> bool {
        use std::io::{Read, Write};
        let server = testpki::serve(cert, key, "{}");
        let config = client_config(verifier);
        let conn = rustls::ClientConnection::new(config, ServerName::try_from(name).unwrap()).unwrap();
        let tcp = std::net::TcpStream::connect(server.addr).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let sent = tls.write_all(b"GET / HTTP/1.1\r\n\r\n").and_then(|_| tls.flush());
        let mut first = [0u8; 1];
        sent.is_ok() && tls.read(&mut first).is_ok()
    }

    #[test]
    fn strict_mode_end_to_end() {
        use testpki::*;
        let verifier = PinningVerifier::with_roots(None, roots());
        let strict = verifier.strict_view();

        // a certificate the OS trusts, for the right name: accepted in both modes
        assert!(handshake(strict.clone(), GOOD_CERT, GOOD_KEY, "localhost"));
        assert!(!strict.take_rejection());
        assert!(handshake(verifier.clone(), GOOD_CERT, GOOD_KEY, "localhost"));

        // trusted CA, wrong name: the name check is part of rule 1
        assert!(!handshake(strict.clone(), OTHER_CERT, OTHER_KEY, "localhost"));
        assert!(strict.take_rejection(), "a refusal is recorded (a LAN route failure)");
        assert!(!strict.take_rejection(), "...and read once");

        // untrusted self-signed: strict refuses; the normal verifier trusts it on first use...
        assert!(!handshake(strict.clone(), SELF_CERT, SELF_KEY, "localhost"));
        assert!(strict.take_rejection());
        assert!(handshake(verifier.clone(), SELF_CERT, SELF_KEY, "localhost"));
        // ...and then by pin (rule 2); strict still refuses the very same, pinned certificate
        let pinned = verifier.last_seen();
        assert!(pinned.is_some());
        verifier.pin(pinned.clone());
        assert!(handshake(verifier.clone(), SELF_CERT, SELF_KEY, "localhost"));
        assert!(!handshake(strict.clone(), SELF_CERT, SELF_KEY, "localhost"), "no pin match on the LAN");
        // a different untrusted certificate than the pinned one: refused in normal mode too
        assert!(!handshake(verifier.clone(), OTHER_CERT, OTHER_KEY, "localhost"), "another certificate than the pin");
    }

    #[test]
    fn strict_mode_never_records_a_certificate_and_clears_a_stale_one() {
        use testpki::*;
        let verifier = PinningVerifier::with_roots(None, roots());
        let strict = verifier.strict_view();
        assert!(!handshake(strict.clone(), SELF_CERT, SELF_KEY, "localhost"));
        assert_eq!(verifier.last_seen(), None, "a refused LAN certificate isn't \"seen\"");

        // the public route accepted a certificate; a good LAN handshake still clears it
        assert!(handshake(verifier.clone(), SELF_CERT, SELF_KEY, "localhost"), "first use");
        assert!(verifier.last_seen().is_some());
        assert!(handshake(strict, GOOD_CERT, GOOD_KEY, "localhost"));
        assert_eq!(verifier.last_seen(), None);
    }

    /// An impostor's certificate is refused, then a request succeeds on a connection
    /// opened earlier (no new handshake). Pinning `last_seen` at that point must not
    /// pick up the refused certificate.
    #[test]
    fn a_refused_certificate_is_never_recorded() {
        use testpki::*;
        let verifier = PinningVerifier::with_roots(None, roots());
        let fingerprint = |b64: &str| hex(&Sha256::digest(der(b64)));

        // pinned to the real (self-signed) server certificate, as after first contact
        verifier.pin(Some(fingerprint(SELF_CERT)));
        assert!(handshake(verifier.clone(), SELF_CERT, SELF_KEY, "localhost"));
        assert_eq!(verifier.last_seen(), Some(fingerprint(SELF_CERT)));

        // an impostor: trusted CA, wrong name, not the pin; refused and not recorded
        assert!(!handshake(verifier.clone(), OTHER_CERT, OTHER_KEY, "localhost"));
        assert_eq!(verifier.last_seen(), Some(fingerprint(SELF_CERT)), "still the accepted one");

        // with nothing accepted yet, a refusal leaves nothing behind either
        let fresh = PinningVerifier::with_roots(Some("0".repeat(64)), roots());
        assert!(!handshake(fresh.clone(), SELF_CERT, SELF_KEY, "localhost"));
        assert_eq!(fresh.last_seen(), None);

        // a certificate the OS trusts is still recorded, so the pin can follow it (rule 1)
        assert!(handshake(fresh.clone(), GOOD_CERT, GOOD_KEY, "localhost"));
        assert_eq!(fresh.last_seen(), Some(fingerprint(GOOD_CERT)));
    }

    #[test]
    fn without_trusted_roots_strict_mode_accepts_nothing() {
        use testpki::*;
        let verifier = PinningVerifier::with_roots(None, RootCertStore::empty());
        assert!(!handshake(verifier.strict_view(), GOOD_CERT, GOOD_KEY, "localhost"));
        assert!(handshake(verifier, GOOD_CERT, GOOD_KEY, "localhost"), "normal mode: first use");
    }
}
