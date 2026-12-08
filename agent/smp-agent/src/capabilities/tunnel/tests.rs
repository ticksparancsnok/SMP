// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The tunnel end to end, on loopback and without an adapter: the real capability and
//! worker code with a fake adapter, against a mock gateway that is a second `Tunn` on a
//! UDP socket. No test touches the network beyond 127.0.0.1.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde_json::{json, Value};

use super::keys::KeyStore;
use super::register::{RegisterFailure, Registrar};
use super::tun::fake::{FakeBackend, FakeOs};
use super::tun::{TunBackend, TunDevice, TunError, TunSpec};
use super::worker::Timing;
use super::{Capability, Kind, Tunnel};

const DEVICE: &str = "test-device";

fn fast() -> Timing {
    Timing {
        retry_min: Duration::from_millis(20),
        retry_max: Duration::from_millis(100),
        slow_retry: Duration::from_millis(50),
        healthy_run: Duration::from_secs(1),
        first_attempt: Duration::from_millis(300),
    }
}

fn eventually<T>(what: &str, within: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + within;
    loop {
        if let Some(found) = f() {
            return found;
        }
        assert!(Instant::now() < end, "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A minimal IPv4 packet (header only valid where Tunn looks: version, length, addresses).
fn ip_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let len = (20 + payload.len()) as u16;
    let mut p = vec![0x45, 0, (len >> 8) as u8, len as u8, 0, 0, 0, 0, 64, 17, 0, 0];
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(payload);
    p
}

// ---- the mock gateway: the other end of the tunnel -------------------------------------

struct Gateway {
    addr: SocketAddr,
    public_key: [u8; 32],
    /// IP packets the gateway decrypted (what the agent sent through the tunnel).
    received: Receiver<Vec<u8>>,
    /// IP packets for the gateway to send to the agent.
    send: Sender<Vec<u8>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Gateway {
    fn start(agent_public: [u8; 32]) -> Self {
        let secret = StaticSecret::random_from_rng(rand_core::OsRng);
        let public_key = *PublicKey::from(&secret).as_bytes();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        let addr = socket.local_addr().unwrap();
        let (received_tx, received) = channel();
        let (send, send_rx) = channel::<Vec<u8>>();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let handle = std::thread::spawn(move || {
            let mut tunn = Tunn::new(secret, PublicKey::from(agent_public), None, None, 7, None);
            let (mut datagram, mut out) = (vec![0u8; 70_000], vec![0u8; 70_000]);
            let mut peer: Option<SocketAddr> = None;
            while !stopped.load(Ordering::SeqCst) {
                while let Ok(packet) = send_rx.try_recv() {
                    if let (Some(to), TunnResult::WriteToNetwork(d)) = (peer, tunn.encapsulate(&packet, &mut out)) {
                        socket.send_to(d, to).unwrap();
                    }
                }
                let Ok((n, from)) = socket.recv_from(&mut datagram) else { continue };
                peer = Some(from);
                let mut result = tunn.decapsulate(Some(from.ip()), &datagram[..n], &mut out);
                loop {
                    match result {
                        TunnResult::WriteToNetwork(reply) => {
                            socket.send_to(reply, from).unwrap();
                            result = tunn.decapsulate(None, &[], &mut out);
                        }
                        TunnResult::WriteToTunnelV4(packet, _) => {
                            let _ = received_tx.send(packet.to_vec());
                            break;
                        }
                        _ => break,
                    }
                }
            }
        });
        Self { addr, public_key, received, send, stop, handle: Some(handle) }
    }

    fn expect(&self, what: &str) -> Vec<u8> {
        self.received.recv_timeout(Duration::from_secs(5)).unwrap_or_else(|_| panic!("the gateway got nothing: {what}"))
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ---- fakes -------------------------------------------------------------------------

#[derive(Clone)]
struct FakeRegistrar {
    keys_seen: Arc<Mutex<Vec<String>>>,
    answers: Arc<Mutex<Vec<Result<Ipv4Addr, RegisterFailure>>>>,
    /// Answers after this long (a server that doesn't).
    delay: Duration,
}

impl FakeRegistrar {
    fn new(answers: Vec<Result<Ipv4Addr, RegisterFailure>>) -> Self {
        Self { keys_seen: Arc::default(), answers: Arc::new(Mutex::new(answers)), delay: Duration::ZERO }
    }

    fn calls(&self) -> usize {
        self.keys_seen.lock().unwrap().len()
    }
}

impl Registrar for FakeRegistrar {
    fn register(&self, key: &str) -> Result<Ipv4Addr, RegisterFailure> {
        self.keys_seen.lock().unwrap().push(key.to_string());
        std::thread::sleep(self.delay);
        let mut answers = self.answers.lock().unwrap();
        // the last answer repeats
        if answers.len() > 1 { answers.remove(0) } else { answers[0].clone() }
    }
}

fn address() -> Ipv4Addr {
    "10.77.0.20".parse().unwrap()
}

fn tunnel(registrar: &FakeRegistrar, backend: Box<dyn TunBackend>, dir: &Path, route: Option<Kind>) -> Tunnel {
    Tunnel::with_parts(Arc::new(registrar.clone()), backend, dir, DEVICE.into(), Arc::new(move || route), fast())
}

fn section(gateway: &Gateway, address: Option<&str>) -> Value {
    let mut s = json!({
        "enabled": true,
        "gateway_public_key": STANDARD.encode(gateway.public_key),
        "endpoints": [{"kind": "public", "host": "127.0.0.1", "port": gateway.addr.port()}],
        "allowed_ips": ["10.77.0.1/32", "172.31.255.0/24"],
        "keepalive": 25,
        "an_unknown_key": [1, 2, 3],
    });
    if let Some(a) = address {
        s["address"] = json!(a);
    }
    s
}

/// A state folder whose key is already made and registered (so no registration is needed).
fn registered_state() -> (tempfile::TempDir, [u8; 32]) {
    let dir = tempfile::tempdir().unwrap();
    let store = KeyStore::new(dir.path());
    let key = store.load_or_create(DEVICE).unwrap().key;
    store.mark_registered(DEVICE, &key.public_b64()).unwrap();
    let public = STANDARD.decode(key.public_b64()).unwrap().try_into().unwrap();
    (dir, public)
}

fn open_adapter(backend: &FakeBackend) -> (TunSpec, FakeOs) {
    eventually("the adapter to be opened", Duration::from_secs(5), || backend.take_os())
}

// ---- tests -------------------------------------------------------------------------

#[test]
fn handshake_and_packets_round_trip_through_the_real_worker() {
    let (dir, agent_public) = registered_state();
    let gateway = Gateway::start(agent_public);
    let backend = FakeBackend::recording();
    let registrar = FakeRegistrar::new(vec![Err(RegisterFailure::Other("must not be asked".into()))]);
    let mut tunnel = tunnel(&registrar, Box::new(backend.clone()), dir.path(), None);
    tunnel.apply_config(Some(&section(&gateway, Some("10.77.0.20"))));

    let (spec, os) = open_adapter(&backend);
    assert_eq!(spec.address, address());
    assert_eq!(spec.routes.len(), 2, "one route per allowed_ips entry, no more");
    assert_eq!(spec.mtu, 1420);
    assert_eq!(registrar.calls(), 0, "the key was registered already, the address is in the config");

    // agent -> gateway (the handshake happens first; the packet waits for it)
    let to_gateway = ip_packet([10, 77, 0, 20], [10, 77, 0, 1], b"hello gateway");
    os.send.send(to_gateway.clone()).unwrap();
    assert_eq!(gateway.expect("the first packet"), to_gateway);

    // gateway -> agent
    let from_dc = ip_packet([172, 31, 255, 10], [10, 77, 0, 20], b"hello pc");
    gateway.send.send(from_dc.clone()).unwrap();
    assert_eq!(os.received.recv_timeout(Duration::from_secs(5)).unwrap(), from_dc);

    // a packet to somewhere that isn't in allowed_ips never leaves; the next one does
    os.send.send(ip_packet([10, 77, 0, 20], [8, 8, 8, 8], b"elsewhere")).unwrap();
    os.send.send(ip_packet([10, 77, 0, 20], [255, 255, 255, 255], b"broadcast")).unwrap();
    let marker = ip_packet([10, 77, 0, 20], [172, 31, 255, 10], b"marker");
    os.send.send(marker.clone()).unwrap();
    assert_eq!(gateway.expect("the marker"), marker, "nothing outside allowed_ips came first");

    // a packet from the gateway whose source isn't in allowed_ips is dropped
    gateway.send.send(ip_packet([8, 8, 8, 8], [10, 77, 0, 20], b"spoofed")).unwrap();
    let good = ip_packet([10, 77, 0, 1], [10, 77, 0, 20], b"good");
    gateway.send.send(good.clone()).unwrap();
    assert_eq!(os.received.recv_timeout(Duration::from_secs(5)).unwrap(), good);

    // stop: prompt, and the adapter is gone (its packet queue is closed)
    let started = Instant::now();
    tunnel.stop();
    assert!(started.elapsed() < Duration::from_secs(2), "stop took {:?}", started.elapsed());
    assert!(tunnel.worker.is_none());
    assert!(os.received.recv_timeout(Duration::from_secs(1)).is_err());
    assert!(matches!(os.received.try_recv(), Err(std::sync::mpsc::TryRecvError::Disconnected)), "the adapter was dropped");
    // and nothing is left running that could still talk to the gateway
    while gateway.received.try_recv().is_ok() {}
    std::thread::sleep(Duration::from_millis(600));
    assert!(gateway.received.try_recv().is_err());
}

#[test]
fn the_other_endpoint_is_tried_when_the_first_stays_silent() {
    let (dir, agent_public) = registered_state();
    let gateway = Gateway::start(agent_public);
    // nothing listens at the LAN endpoint (a port that was just closed)
    let dead = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let mut s = section(&gateway, Some("10.77.0.20"));
    s["endpoints"] = json!([
        {"kind": "lan", "host": "127.0.0.1", "port": dead.port()},
        {"kind": "public", "host": "127.0.0.1", "port": gateway.addr.port()},
    ]);
    let backend = FakeBackend::recording();
    let registrar = FakeRegistrar::new(vec![Ok(address())]);
    let mut tunnel = tunnel(&registrar, Box::new(backend.clone()), dir.path(), None); // no route info: LAN first
    tunnel.apply_config(Some(&s));
    let (_, os) = open_adapter(&backend);
    let packet = ip_packet([10, 77, 0, 20], [10, 77, 0, 1], b"x");
    os.send.send(packet.clone()).unwrap();
    assert_eq!(gateway.expect("after the switch to the public endpoint"), packet);
    tunnel.stop();
}

#[test]
fn a_name_that_does_not_resolve_passes_to_the_other_endpoint_at_once() {
    let (dir, agent_public) = registered_state();
    let gateway = Gateway::start(agent_public);
    let mut s = section(&gateway, Some("10.77.0.20"));
    s["endpoints"] = json!([
        {"kind": "lan", "host": "no-such-host.invalid", "port": 51820},
        {"kind": "public", "host": "localhost", "port": gateway.addr.port()},
    ]);
    let backend = FakeBackend::recording();
    let registrar = FakeRegistrar::new(vec![Ok(address())]);
    let mut tunnel = tunnel(&registrar, Box::new(backend.clone()), dir.path(), Some(Kind::Lan));
    tunnel.apply_config(Some(&s));
    let (_, os) = open_adapter(&backend);
    let packet = ip_packet([10, 77, 0, 20], [10, 77, 0, 1], b"x");
    os.send.send(packet.clone()).unwrap();
    assert_eq!(gateway.expect("through the name that resolves"), packet);
    tunnel.stop();
}

#[test]
fn registers_when_no_address_is_known_and_not_again_once_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Gateway::start([9u8; 32]); // the agent's key isn't known yet: no handshake needed here
    let backend = FakeBackend::recording();
    let registrar = FakeRegistrar::new(vec![Ok(address())]);
    let mut tunnel = tunnel(&registrar, Box::new(backend.clone()), dir.path(), None);
    tunnel.apply_config(Some(&section(&gateway, None)));
    let (spec, _os) = open_adapter(&backend);
    assert_eq!(spec.address, address(), "the registration's answer is used at once");
    assert_eq!(registrar.calls(), 1);
    let sent = registrar.keys_seen.lock().unwrap()[0].clone();
    assert_eq!(STANDARD.decode(&sent).unwrap().len(), 32);

    // the next config version carries the address: nothing restarts, nothing is asked again
    tunnel.apply_config(Some(&section(&gateway, Some("10.77.0.20"))));
    std::thread::sleep(Duration::from_millis(300));
    assert!(backend.take_os().is_none(), "no second adapter");
    assert_eq!(registrar.calls(), 1);
    tunnel.stop();

    // after a restart of the agent: same key, registered, address in the config -> no request
    let registrar2 = FakeRegistrar::new(vec![Err(RegisterFailure::Busy)]);
    let backend2 = FakeBackend::recording();
    let mut again = Tunnel::with_parts(Arc::new(registrar2.clone()), Box::new(backend2.clone()), dir.path(), DEVICE.into(), Arc::new(|| None), fast());
    again.apply_config(Some(&section(&gateway, Some("10.77.0.20"))));
    let _ = open_adapter(&backend2);
    assert_eq!(registrar2.calls(), 0);
    assert_eq!(KeyStore::new(dir.path()).load_or_create(DEVICE).unwrap().key.public_b64(), sent, "the same key");
    again.stop();
}

#[test]
fn a_peer_the_server_dropped_is_registered_again_while_running() {
    let (dir, agent_public) = registered_state();
    let gateway = Gateway::start(agent_public);
    let backend = FakeBackend::recording();
    let new_address: Ipv4Addr = "10.88.0.16".parse().unwrap();
    let registrar = FakeRegistrar::new(vec![Ok(new_address)]);
    let mut tunnel = tunnel(&registrar, Box::new(backend.clone()), dir.path(), None);
    tunnel.apply_config(Some(&section(&gateway, Some("10.77.0.20"))));
    let (spec, _os) = open_adapter(&backend);
    assert_eq!((spec.address, registrar.calls()), (address(), 0), "registered: no request");

    // a new subnet: the server's config has no address any more (the rest is the same)
    tunnel.apply_config(Some(&section(&gateway, None)));
    let (spec, _os) = open_adapter(&backend);
    assert_eq!((spec.address, registrar.calls()), (new_address, 1), "registered again, the new address is used");
    tunnel.stop();
}

#[test]
fn a_server_holding_another_key_for_this_pc_is_told_ours_again_and_the_right_one_is_left_alone() {
    let (dir, agent_public) = registered_state();
    let gateway = Gateway::start(agent_public);
    let backend = FakeBackend::recording();
    let registrar = FakeRegistrar::new(vec![Ok(address())]);
    let mut tunnel = tunnel(&registrar, Box::new(backend.clone()), dir.path(), None);
    // the server has an older key for us (a restored backup): register although we think we are
    let mut stale = section(&gateway, Some("10.77.0.20"));
    stale["peer_public_key"] = json!(STANDARD.encode([3u8; 32]));
    tunnel.apply_config(Some(&stale));
    let (spec, _os) = open_adapter(&backend);
    assert_eq!((spec.address, registrar.calls()), (address(), 1));
    assert_eq!(STANDARD.decode(&registrar.keys_seen.lock().unwrap()[0]).unwrap(), agent_public);

    // the next config carries the corrected key: nothing restarts, nothing is asked again
    let mut fixed = section(&gateway, Some("10.77.0.20"));
    fixed["peer_public_key"] = json!(STANDARD.encode(agent_public));
    tunnel.apply_config(Some(&fixed));
    std::thread::sleep(Duration::from_millis(300));
    assert!(backend.take_os().is_none(), "no second adapter");
    assert_eq!(registrar.calls(), 1);

    // a server restored from an older backup names another key while the tunnel runs: registered again
    tunnel.apply_config(Some(&stale));
    let (spec, _os2) = open_adapter(&backend);
    assert_eq!((spec.address, registrar.calls()), (address(), 2));
    tunnel.stop();

    // a server that names our key (or none, an older one) means no request after a restart
    for peer in [Some(agent_public), None] {
        let registrar = FakeRegistrar::new(vec![Err(RegisterFailure::Busy)]);
        let backend = FakeBackend::recording();
        let mut again = Tunnel::with_parts(Arc::new(registrar.clone()), Box::new(backend.clone()), dir.path(), DEVICE.into(), Arc::new(|| None), fast());
        let mut s = section(&gateway, Some("10.77.0.20"));
        if let Some(k) = peer {
            s["peer_public_key"] = json!(STANDARD.encode(k));
        }
        again.apply_config(Some(&s));
        let _ = open_adapter(&backend);
        assert_eq!(registrar.calls(), 0);
        again.stop();
    }
}

#[test]
fn a_key_another_pc_uses_is_replaced_and_registered_again() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Gateway::start([9u8; 32]);
    let backend = FakeBackend::recording();
    let registrar = FakeRegistrar::new(vec![Err(RegisterFailure::KeyInUse), Ok(address())]);
    let mut tunnel = tunnel(&registrar, Box::new(backend.clone()), dir.path(), None);
    tunnel.apply_config(Some(&section(&gateway, None)));
    let (spec, _os) = open_adapter(&backend);
    assert_eq!(spec.address, address());
    let keys = registrar.keys_seen.lock().unwrap().clone();
    assert_eq!(keys.len(), 2);
    assert_ne!(keys[0], keys[1], "the second attempt came with a new key");
    tunnel.stop();
}

#[test]
fn not_enabled_waits_without_an_adapter_and_stop_is_still_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Gateway::start([9u8; 32]);
    let backend = FakeBackend::recording();
    let registrar = FakeRegistrar::new(vec![Err(RegisterFailure::NotEnabled)]);
    let mut tunnel = tunnel(&registrar, Box::new(backend.clone()), dir.path(), None);
    tunnel.apply_config(Some(&section(&gateway, None)));
    eventually("a few attempts", Duration::from_secs(5), || (registrar.calls() >= 3).then_some(()));
    assert!(backend.take_os().is_none(), "no adapter without an address");
    let started = Instant::now();
    tunnel.stop();
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_server_that_never_answers_does_not_hold_up_stop() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Gateway::start([9u8; 32]);
    let backend = FakeBackend::recording();
    let mut registrar = FakeRegistrar::new(vec![Ok(address())]);
    registrar.delay = Duration::from_secs(5);
    let mut tunnel = tunnel(&registrar, Box::new(backend.clone()), dir.path(), None);
    tunnel.apply_config(Some(&section(&gateway, None)));
    eventually("the request to start", Duration::from_secs(5), || (registrar.calls() == 1).then_some(()));
    let started = Instant::now();
    tunnel.stop();
    assert!(started.elapsed() < Duration::from_secs(1), "stop waited {:?}", started.elapsed());
    assert!(backend.take_os().is_none());
}

#[test]
fn no_section_removes_the_adapter_and_a_later_section_brings_it_back() {
    let (dir, agent_public) = registered_state();
    let gateway = Gateway::start(agent_public);
    let backend = FakeBackend::recording();
    let registrar = FakeRegistrar::new(vec![Ok(address())]);
    let mut tunnel = tunnel(&registrar, Box::new(backend.clone()), dir.path(), None);
    tunnel.apply_config(Some(&section(&gateway, Some("10.77.0.20"))));
    let (_, os) = open_adapter(&backend);

    tunnel.apply_config(None);
    eventually("the adapter to be removed", Duration::from_secs(2), || {
        matches!(os.received.try_recv(), Err(std::sync::mpsc::TryRecvError::Disconnected)).then_some(())
    });

    tunnel.apply_config(Some(&section(&gateway, Some("10.77.0.20"))));
    let (_, os) = open_adapter(&backend);
    let packet = ip_packet([10, 77, 0, 20], [10, 77, 0, 1], b"again");
    os.send.send(packet.clone()).unwrap();
    assert_eq!(gateway.expect("after switching on again"), packet);

    // "enabled": false is the same as no section
    let mut off = section(&gateway, Some("10.77.0.20"));
    off["enabled"] = json!(false);
    tunnel.apply_config(Some(&off));
    eventually("the adapter to be removed again", Duration::from_secs(2), || {
        matches!(os.received.try_recv(), Err(std::sync::mpsc::TryRecvError::Disconnected)).then_some(())
    });
    tunnel.stop();
}

#[test]
fn a_changed_gateway_restarts_the_tunnel() {
    let (dir, agent_public) = registered_state();
    let first = Gateway::start(agent_public);
    let second = Gateway::start(agent_public);
    let backend = FakeBackend::recording();
    let registrar = FakeRegistrar::new(vec![Ok(address())]);
    let mut tunnel = tunnel(&registrar, Box::new(backend.clone()), dir.path(), None);
    tunnel.apply_config(Some(&section(&first, Some("10.77.0.20"))));
    let _ = open_adapter(&backend);
    tunnel.apply_config(Some(&section(&second, Some("10.77.0.20"))));
    let (_, os) = open_adapter(&backend);
    let packet = ip_packet([10, 77, 0, 20], [10, 77, 0, 1], b"moved");
    os.send.send(packet.clone()).unwrap();
    assert_eq!(second.expect("the new gateway"), packet);
    tunnel.stop();
}

#[test]
fn bad_settings_leave_the_tunnel_off() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Gateway::start([9u8; 32]);
    let backend = FakeBackend::recording();
    let registrar = FakeRegistrar::new(vec![Ok(address())]);
    let mut tunnel = tunnel(&registrar, Box::new(backend.clone()), dir.path(), None);
    let mut bad = section(&gateway, None);
    bad["gateway_public_key"] = json!("AAAA");
    tunnel.apply_config(Some(&bad));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(registrar.calls(), 0);
    assert!(backend.take_os().is_none());
    assert!(!dir.path().join("tunnel.json").exists(), "no key is made for a tunnel that stays off");
    tunnel.stop();
}

#[test]
fn an_adapter_that_cannot_be_made_is_retried_and_one_that_cannot_exist_is_not() {
    let (dir, agent_public) = registered_state();
    let gateway = Gateway::start(agent_public);
    let backend = FakeBackend::recording();
    backend.fail_next_opens_with(Some("driver busy"));
    let registrar = FakeRegistrar::new(vec![Ok(address())]);
    let mut tunnel = tunnel(&registrar, Box::new(backend.clone()), dir.path(), None);
    tunnel.apply_config(Some(&section(&gateway, Some("10.77.0.20"))));
    std::thread::sleep(Duration::from_millis(200));
    assert!(backend.take_os().is_none());
    backend.fail_next_opens_with(None);
    let _ = open_adapter(&backend); // the retry got through
    tunnel.stop();

    struct Unavailable(Arc<AtomicUsize>);
    impl TunBackend for Unavailable {
        fn open(&self, _: &TunSpec) -> Result<Box<dyn TunDevice>, TunError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(TunError::Unavailable("wintun not available".into()))
        }
    }
    let opens = Arc::new(AtomicUsize::new(0));
    let mut tunnel = Tunnel::with_parts(
        Arc::new(registrar.clone()),
        Box::new(Unavailable(opens.clone())),
        dir.path(),
        DEVICE.into(),
        Arc::new(|| None),
        fast(),
    );
    tunnel.apply_config(Some(&section(&gateway, Some("10.77.0.20"))));
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(opens.load(Ordering::SeqCst), 1, "no retries: it can't work here");
    let started = Instant::now();
    tunnel.stop();
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_tunnel_that_was_never_configured_stops_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let registrar = FakeRegistrar::new(vec![Ok(address())]);
    let mut tunnel = tunnel(&registrar, Box::new(FakeBackend::recording()), dir.path(), None);
    let started = Instant::now();
    tunnel.stop();
    assert!(started.elapsed() < Duration::from_millis(500));
    tunnel.stop(); // twice is fine
}
