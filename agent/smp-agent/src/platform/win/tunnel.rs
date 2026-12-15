// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The device tunnel's network adapter on Windows: Wintun (https://www.wintun.net).
//!
//! `wintun.dll` is a separate, prebuilt binary that this program only loads at run time
//! (LoadLibrary) and calls through the functions of Wintun's `wintun.h`; it is never
//! linked in, modified or described as ours (THIRD-PARTY.md has its licence). The
//! build embeds it when tools/fetch-wintun.sh has put it in `vendor/wintun/`
//! (build.rs sets the `smp_wintun` cfg); at the first use it is written, byte for byte,
//! to the state folder (capabilities/tunnel/wintun_file.rs) and loaded from there. A
//! build without it looks for a `wintun.dll` next to the exe, and without that the tunnel
//! reports "not available" and stays off: nothing else in the agent depends on it.
//!
//! What `open` does, from the SYSTEM service (the tunnel runs before anyone logs on):
//!   1. WintunCreateAdapter "SMP" (the driver is installed on first use);
//!   2. the adapter's IPv4 address (`<address>/32`) and one on-link route per allowed_ips
//!      entry, through this adapter only (IP Helper API: CreateUnicastIpAddressEntry,
//!      CreateIpForwardEntry2); the MTU; no default route, no DNS, no other adapter touched;
//!   3. a Wintun session (the packet rings).
//!
//! Dropping the device ends the session and closes the adapter, which removes it with
//! its address and routes.
//!
//! Compile-checked only so far: this needs a test on a real PC (see docs/agent.md, "Device tunnel").

use std::ffi::c_void;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use windows::core::{GUID, PCSTR, PCWSTR};
use windows::Win32::Foundation::{GetLastError, HANDLE, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, CreateUnicastIpAddressEntry, GetIpInterfaceEntry, InitializeIpForwardEntry,
    InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{RouterDiscoveryDisabled, AF_INET, MIB_IPPROTO_NETMGMT, SOCKADDR_INET};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows::Win32::System::Threading::WaitForSingleObject;

use crate::capabilities::tunnel::tun::{TunBackend, TunDevice, TunError, TunSpec};
use crate::capabilities::tunnel::wintun_file;

/// The adapter's name in Windows ("SMP"), and its tunnel type (Wintun's own grouping).
pub(super) const ADAPTER_NAME: &str = "SMP";
/// The adapter keeps this GUID, so Windows sees the same network every time (no new
/// "Unidentified network N" and firewall profile at each start).
pub(super) const ADAPTER_GUID: GUID = GUID::from_u128(0x5d3c_9b12_7e4a_4f1b_9c60_3a8e_2f71_d5b4);
/// Size of Wintun's packet rings (a power of two between 128 KiB and 64 MiB).
const RING_CAPACITY: u32 = 0x40_0000;

const ERROR_NOT_FOUND: u32 = 1168;
const ERROR_OBJECT_ALREADY_EXISTS: u32 = 5010;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_HANDLE_EOF: u32 = 38;
const ERROR_BUFFER_OVERFLOW: u32 = 111;

/// The wintun.dll bytes, when the build embedded them (vendor/wintun/wintun.dll).
#[cfg(smp_wintun)]
const EMBEDDED: Option<&[u8]> = Some(include_bytes!("../../../vendor/wintun/wintun.dll"));
#[cfg(not(smp_wintun))]
const EMBEDDED: Option<&[u8]> = None;

pub struct WintunBackend {
    state_dir: PathBuf,
}

impl WintunBackend {
    pub fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }
}

impl TunBackend for WintunBackend {
    fn open(&self, spec: &TunSpec) -> Result<Box<dyn TunDevice>, TunError> {
        let api = library(&self.state_dir).map_err(TunError::Unavailable)?;
        Ok(Box::new(WintunTun::create(api, spec)?))
    }
}

// ---- the library ----------------------------------------------------------------------

type CreateAdapter = unsafe extern "system" fn(name: PCWSTR, tunnel_type: PCWSTR, guid: *const GUID) -> *mut c_void;
type CloseAdapter = unsafe extern "system" fn(adapter: *mut c_void);
type GetAdapterLuid = unsafe extern "system" fn(adapter: *mut c_void, luid: *mut NET_LUID_LH);
type StartSession = unsafe extern "system" fn(adapter: *mut c_void, capacity: u32) -> *mut c_void;
type EndSession = unsafe extern "system" fn(session: *mut c_void);
type GetReadWaitEvent = unsafe extern "system" fn(session: *mut c_void) -> HANDLE;
type ReceivePacket = unsafe extern "system" fn(session: *mut c_void, size: *mut u32) -> *mut u8;
type ReleaseReceivePacket = unsafe extern "system" fn(session: *mut c_void, packet: *const u8);
type AllocateSendPacket = unsafe extern "system" fn(session: *mut c_void, size: u32) -> *mut u8;
type SendPacket = unsafe extern "system" fn(session: *mut c_void, packet: *const u8);
type LoggerCallback = unsafe extern "system" fn(level: i32, timestamp: u64, message: PCWSTR);
type SetLogger = unsafe extern "system" fn(logger: Option<LoggerCallback>);

/// The functions of wintun.h that we call (and nothing else of the DLL).
struct Api {
    create_adapter: CreateAdapter,
    close_adapter: CloseAdapter,
    adapter_luid: GetAdapterLuid,
    start_session: StartSession,
    end_session: EndSession,
    read_wait_event: GetReadWaitEvent,
    receive: ReceivePacket,
    release: ReleaseReceivePacket,
    allocate: AllocateSendPacket,
    send: SendPacket,
}

/// Loaded once per process (a DLL stays loaded; there is nothing to unload).
fn library(state_dir: &Path) -> Result<Arc<Api>, String> {
    static LOADED: OnceLock<Result<Arc<Api>, String>> = OnceLock::new();
    LOADED.get_or_init(|| load(state_dir).map(Arc::new)).clone()
}

fn dll_path(state_dir: &Path) -> Result<PathBuf, String> {
    if let Some(bytes) = EMBEDDED {
        // The state folder is private to SYSTEM and administrators (platform/win/security.rs).
        let path = wintun_file::ensure(state_dir, "wintun.dll", bytes)
            .map_err(|e| format!("can't write wintun.dll to {}: {e}", state_dir.display()))?;
        let _ = super::restrict_file(&path);
        return Ok(path);
    }
    let beside = crate::platform::exe_path().with_file_name("wintun.dll");
    if beside.is_file() {
        return Ok(beside);
    }
    Err(format!(
        "wintun.dll isn't part of this agent build (tools/fetch-wintun.sh was not run when it was built) \
         and isn't next to {}",
        crate::platform::exe_path().display()
    ))
}

fn load(state_dir: &Path) -> Result<Api, String> {
    let path = dll_path(state_dir)?;
    let wide: Vec<u16> = path.as_os_str().to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` is a NUL-terminated path we own. The full path and the "DLL load
    // dir" flag keep Windows from searching other folders for wintun.dll or its dependencies.
    let module = unsafe {
        LoadLibraryExW(PCWSTR(wide.as_ptr()), None, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
    }
    .map_err(|e| format!("can't load {}: {e}", path.display()))?;

    macro_rules! symbol {
        ($name:literal, $ty:ty) => {{
            // SAFETY: the name is NUL-terminated; wintun.h documents this function's
            // signature, which `$ty` repeats.
            let found = unsafe { GetProcAddress(module, PCSTR(concat!($name, "\0").as_ptr())) };
            let found = found.ok_or_else(|| format!("{} has no {}", path.display(), $name))?;
            // SAFETY: see above: the same function, with its real signature.
            unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(found) }
        }};
    }
    let api = Api {
        create_adapter: symbol!("WintunCreateAdapter", CreateAdapter),
        close_adapter: symbol!("WintunCloseAdapter", CloseAdapter),
        adapter_luid: symbol!("WintunGetAdapterLUID", GetAdapterLuid),
        start_session: symbol!("WintunStartSession", StartSession),
        end_session: symbol!("WintunEndSession", EndSession),
        read_wait_event: symbol!("WintunGetReadWaitEvent", GetReadWaitEvent),
        receive: symbol!("WintunReceivePacket", ReceivePacket),
        release: symbol!("WintunReleaseReceivePacket", ReleaseReceivePacket),
        allocate: symbol!("WintunAllocateSendPacket", AllocateSendPacket),
        send: symbol!("WintunSendPacket", SendPacket),
    };
    // Wintun's own diagnostics go to our log (it says why a driver install failed).
    let set_logger = symbol!("WintunSetLogger", SetLogger);
    // SAFETY: `log_message` has the callback's signature and lives for the whole process.
    unsafe { set_logger(Some(log_message)) };
    log::info!("tunnel: loaded {}", path.display());
    Ok(api)
}

unsafe extern "system" fn log_message(level: i32, _timestamp: u64, message: PCWSTR) {
    // SAFETY: Wintun passes a NUL-terminated wide string that is valid during the call.
    let text = unsafe { message.to_string() }.unwrap_or_default();
    match level {
        0 => log::debug!("wintun: {text}"),
        1 => log::warn!("wintun: {text}"),
        _ => log::error!("wintun: {text}"),
    }
}

// ---- the adapter ----------------------------------------------------------------------

struct WintunTun {
    api: Arc<Api>,
    adapter: *mut c_void,
    session: *mut c_void,
    /// Signalled when a packet can be read. Owned by the session: never closed by us.
    read_event: HANDLE,
}

// SAFETY: Wintun documents its session functions (receive, release, allocate, send) as
// thread-safe, and the handles are plain pointers owned by this value alone.
unsafe impl Send for WintunTun {}
// SAFETY: as above; one thread reads while another writes.
unsafe impl Sync for WintunTun {}

fn last_error() -> u32 {
    // SAFETY: reads the calling thread's last error.
    unsafe { GetLastError() }.0
}

impl WintunTun {
    fn create(api: Arc<Api>, spec: &TunSpec) -> Result<Self, TunError> {
        let name: Vec<u16> = ADAPTER_NAME.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: NUL-terminated names we own; the GUID outlives the call.
        let adapter = unsafe { (api.create_adapter)(PCWSTR(name.as_ptr()), PCWSTR(name.as_ptr()), &ADAPTER_GUID) };
        if adapter.is_null() {
            return Err(TunError::Failed(format!("WintunCreateAdapter failed (Windows error {})", last_error())));
        }
        // From here on, dropping `partial` closes (and so removes) the adapter again.
        let mut partial = Partial { api: api.clone(), adapter, session: std::ptr::null_mut() };

        let mut luid = NET_LUID_LH::default();
        // SAFETY: `adapter` is the handle just created; `luid` is ours to fill.
        unsafe { (api.adapter_luid)(adapter, &mut luid) };
        configure(luid, spec).map_err(TunError::Failed)?;

        // SAFETY: `adapter` is a valid handle; the capacity is a power of two within Wintun's limits.
        let session = unsafe { (api.start_session)(adapter, RING_CAPACITY) };
        if session.is_null() {
            return Err(TunError::Failed(format!("WintunStartSession failed (Windows error {})", last_error())));
        }
        partial.session = session;
        // SAFETY: `session` is valid.
        let read_event = unsafe { (api.read_wait_event)(session) };
        std::mem::forget(partial); // ownership moves to the WintunTun below
        Ok(Self { api, adapter, session, read_event })
    }
}

/// An adapter being set up: closed (removed) again if setting it up fails.
struct Partial {
    api: Arc<Api>,
    adapter: *mut c_void,
    session: *mut c_void,
}

impl Drop for Partial {
    fn drop(&mut self) {
        // SAFETY: the handles were created by this library and not released yet.
        unsafe {
            if !self.session.is_null() {
                (self.api.end_session)(self.session);
            }
            (self.api.close_adapter)(self.adapter);
        }
    }
}

impl Drop for WintunTun {
    fn drop(&mut self) {
        // SAFETY: the handles are valid and released exactly once, here; the tunnel's
        // threads that used them are joined before the device is dropped.
        unsafe {
            (self.api.end_session)(self.session);
            (self.api.close_adapter)(self.adapter); // created by us: this removes the adapter
        }
    }
}

impl TunDevice for WintunTun {
    fn read(&self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<usize>> {
        let deadline = Instant::now() + timeout;
        loop {
            let mut size = 0u32;
            // SAFETY: a valid session; `size` is ours.
            let packet = unsafe { (self.api.receive)(self.session, &mut size) };
            if !packet.is_null() {
                let n = (size as usize).min(buf.len());
                // SAFETY: Wintun says `packet` holds `size` bytes until it is released; `buf` has room for `n`.
                unsafe {
                    std::ptr::copy_nonoverlapping(packet, buf.as_mut_ptr(), n);
                    (self.api.release)(self.session, packet);
                }
                return Ok(Some(n));
            }
            match last_error() {
                ERROR_NO_MORE_ITEMS => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Ok(None);
                    }
                    // SAFETY: the event belongs to the session, which is alive.
                    unsafe { WaitForSingleObject(self.read_event, left.as_millis().min(u128::from(u32::MAX - 1)) as u32) };
                }
                ERROR_HANDLE_EOF => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the adapter is going away")),
                other => return Err(io::Error::from_raw_os_error(other as i32)),
            }
        }
    }

    fn write(&self, packet: &[u8]) -> io::Result<()> {
        if packet.is_empty() || packet.len() > 0xFFFF {
            return Ok(());
        }
        // SAFETY: a valid session; the size is within Wintun's limit.
        let out = unsafe { (self.api.allocate)(self.session, packet.len() as u32) };
        if out.is_null() {
            return match last_error() {
                ERROR_BUFFER_OVERFLOW => Ok(()), // the ring is full: dropped, like a congested network
                ERROR_HANDLE_EOF => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the adapter is going away")),
                other => Err(io::Error::from_raw_os_error(other as i32)),
            };
        }
        // SAFETY: `out` has room for `packet.len()` bytes until it is sent; sending releases it.
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), out, packet.len());
            (self.api.send)(self.session, out);
        }
        Ok(())
    }
}

// ---- address, routes, MTU -------------------------------------------------------------

fn ipv4(addr: Ipv4Addr) -> SOCKADDR_INET {
    let mut sa = SOCKADDR_INET::default();
    sa.Ipv4.sin_family = AF_INET;
    sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets()); // network byte order = the bytes as they are
    sa
}

fn ok(error: WIN32_ERROR) -> Result<(), u32> {
    match error.0 {
        0 | ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        other => Err(other),
    }
}

/// A fresh adapter's network interface may take a moment to show up in the IP stack.
fn retry(what: &str, mut call: impl FnMut() -> Result<(), u32>) -> Result<(), String> {
    for attempt in 0..30 {
        match call() {
            Ok(()) => return Ok(()),
            Err(ERROR_NOT_FOUND) if attempt < 29 => std::thread::sleep(Duration::from_millis(100)),
            Err(code) => return Err(format!("{what} failed (Windows error {code})")),
        }
    }
    Err(format!("{what} failed"))
}

/// The adapter's address, its routes and its MTU. Split tunnel: only the prefixes the
/// server named are routed through the adapter, each as an on-link route; the address is a
/// /32, so the adapter claims no network of its own. No DNS, no default route, no other
/// adapter is touched.
fn configure(luid: NET_LUID_LH, spec: &TunSpec) -> Result<(), String> {
    retry("setting the adapter's address", || {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: `row` is ours; the call only fills it with defaults.
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = luid;
        row.Address = ipv4(spec.address);
        row.OnLinkPrefixLength = 32;
        // SAFETY: a fully initialised row.
        ok(unsafe { CreateUnicastIpAddressEntry(&row) })
    })?;

    for route in &spec.routes {
        retry("adding a route", || {
            let mut row = MIB_IPFORWARD_ROW2::default();
            // SAFETY: as above.
            unsafe { InitializeIpForwardEntry(&mut row) };
            row.InterfaceLuid = luid;
            row.DestinationPrefix.Prefix = ipv4(route.net);
            row.DestinationPrefix.PrefixLength = route.prefix;
            row.NextHop = ipv4(Ipv4Addr::UNSPECIFIED); // on-link: the destination is reached through the adapter itself
            row.Metric = 0;
            row.Protocol = MIB_IPPROTO_NETMGMT;
            // SAFETY: a fully initialised row.
            ok(unsafe { CreateIpForwardEntry2(&row) })
        })?;
    }

    // Not fatal: without it the default MTU still works, fragmenting more.
    let mut row = MIB_IPINTERFACE_ROW::default();
    // SAFETY: `row` is ours.
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = AF_INET;
    row.InterfaceLuid = luid;
    // SAFETY: the row names the interface by its LUID.
    if unsafe { GetIpInterfaceEntry(&mut row) }.0 == 0 {
        row.SitePrefixLength = 0; // (SetIpInterfaceEntry insists on it for IPv4)
        row.NlMtu = u32::from(spec.mtu);
        row.DadTransmits = 0;
        row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        // SAFETY: the row as GetIpInterfaceEntry filled it, changed in a few fields.
        let result = unsafe { SetIpInterfaceEntry(&mut row) };
        if result.0 != 0 {
            log::warn!("tunnel: couldn't set the adapter's MTU (Windows error {})", result.0);
        }
    } else {
        log::warn!("tunnel: couldn't read the adapter's interface settings to set its MTU");
    }
    Ok(())
}
