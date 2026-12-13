// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The DNS resolver's Windows backend (capabilities/dns/backend.rs): the Win32 calls, kept
//! thin. Every decision (which adapters, what to write, what to restore, which browser
//! policy values are ours) is in capabilities/dns/adapters.rs and policies.rs, tested on
//! Linux; this file only reads and writes what they ask for.
//!
//!   sockets      created with SO_EXCLUSIVEADDRUSE before `bind`, so no other program can
//!                bind port 53 on the same address next to (or over) the resolver
//!   adapters     GetAdaptersAddresses (+ GetIfEntry2 for "hardware interface"), the static
//!                servers from HKLM\SYSTEM\CurrentControlSet\Services\Tcpip{,6}\Parameters\
//!                Interfaces\{GUID}\NameServer, SetInterfaceDnsSettings to change them
//!   policies     HKLM registry values (capabilities/dns/policies.rs)
//!   squatters    GetExtendedUdpTable / GetExtendedTcpTable name the process on our port when
//!                the bind fails (`port_holder`): named in the report, or stopped when the policy says so
//!
//! `SetInterfaceDnsSettings` (Windows 10 2004 and later) and `DnsFlushResolverCache` are
//! looked up when used, never linked: an older Windows must still start the agent; there
//! pointing the adapters just fails with a message and the resolver is simply not used.
//!
//! NOT TESTED ON A REAL PC: everything in this file is compile-checked only.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::os::windows::io::FromRawSocket;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use windows::core::{GUID, PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_BUFFER_OVERFLOW, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetExtendedTcpTable, GetExtendedUdpTable, GetIfEntry2, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
    DNS_SETTING_NAMESERVER, GET_ADAPTERS_ADDRESSES_FLAGS, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{
    bind, closesocket, listen, setsockopt, socket, WSAGetLastError, WSAStartup, AF_INET, AF_INET6, AF_UNSPEC,
    IPPROTO_TCP, IPPROTO_UDP, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET, SOCKET_ADDRESS, SOCK_DGRAM, SOCK_STREAM,
    SOL_SOCKET, SO_EXCLUSIVEADDRUSE, WINSOCK_SOCKET_TYPE, WSADATA,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};

use crate::capabilities::dns::adapters::{self, AdapterInfo, AdapterOps};
use crate::capabilities::dns::backend::{AdapterReport, DnsBackend, PortHolder};
use crate::capabilities::dns::config::{BrowserBlock, FailureMode};
use crate::capabilities::dns::policies::{self, Data, PolicyOps};

use super::registry;
use super::tunnel::{ADAPTER_GUID, ADAPTER_NAME};

pub struct WindowsDnsBackend {
    state_dir: PathBuf,
}

impl WindowsDnsBackend {
    pub fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }
}

impl DnsBackend for WindowsDnsBackend {
    fn bind_udp(&self, addr: SocketAddr) -> io::Result<UdpSocket> {
        let raw = exclusive_socket(addr, SOCK_DGRAM.0, IPPROTO_UDP.0, false)?;
        // SAFETY: `raw` is a socket we just made and own; the UdpSocket takes it over.
        Ok(unsafe { UdpSocket::from_raw_socket(raw as _) })
    }

    fn bind_tcp(&self, addr: SocketAddr) -> io::Result<TcpListener> {
        let raw = exclusive_socket(addr, SOCK_STREAM.0, IPPROTO_TCP.0, true)?;
        // SAFETY: as above: a listening socket we own.
        Ok(unsafe { TcpListener::from_raw_socket(raw as _) })
    }

    fn port_holder(&self, port: u16, stop: bool) -> Option<PortHolder> {
        port_holder(port, stop)
    }

    fn point_adapters(&mut self, listen: &[IpAddr], mode: FailureMode) -> Result<AdapterReport, String> {
        adapters::point(&WinOps, &self.state_dir, listen, mode)
    }

    fn adapters_ok(&self) -> bool {
        adapters::is_ok(&WinOps)
    }

    fn restore_adapters(&mut self) {
        restore_adapters_from_file(&self.state_dir);
    }

    fn flush_dns_cache(&self) {
        WinOps.flush_dns_cache();
    }

    fn browser_policies(&mut self, on: bool) -> Result<(), String> {
        let report = policies::apply(&WinRegistry, on)?;
        if on && !report.left_alone.is_empty() {
            log::info!("dns: browser DNS policies already set by someone else, left alone: {:?}", report.left_alone);
        }
        Ok(())
    }

    fn browser_blocklist(&mut self, blocks: &[BrowserBlock]) -> Result<(), String> {
        let report = policies::apply_blocklist(&WinRegistry, blocks)?;
        if !report.left_alone.is_empty() {
            log::info!("dns: browser block lists already set by someone else (group policy?), left alone: {:?}", report.left_alone);
        }
        Ok(())
    }

    fn restore_leftovers(&mut self) {
        if adapters::Snapshot::exists(&self.state_dir) {
            log::warn!("dns: a resolver that is no longer configured left the adapters changed; restoring them");
            restore_adapters_from_file(&self.state_dir);
        }
        // and the browser policy values (and block lists) it wrote: nothing records them but the marker key
        let left = policies::off(&WinRegistry);
        if !left.ours.is_empty() {
            log::warn!("dns: removed {} browser policy value(s) a resolver that is no longer configured had written", left.ours.len());
        }
    }
}

/// Put the adapters back from `dns-restore.json` (nothing to do without it). Works from any
/// process: it needs only the file.
pub fn restore_adapters_from_file(state_dir: &Path) {
    match adapters::restore(&WinOps, state_dir) {
        Ok(0) => {}
        Ok(n) => log::info!("dns: the DNS settings of {n} adapter(s) are back as they were"),
        Err(e) => log::warn!("dns: couldn't restore all DNS settings: {e} (they stay in dns-restore.json; `smp-agent dns-restore` tries again)"),
    }
}

/// `smp-agent dns-restore`, uninstall: the adapters back from the file, and our browser
/// policy values removed. Says what it did.
pub fn restore_all(state_dir: &Path) -> Result<String, String> {
    let had_snapshot = adapters::Snapshot::exists(state_dir);
    let restored = adapters::restore(&WinOps, state_dir);
    // the browser policies go even when the adapters can't be restored
    let policies = policies::off(&WinRegistry);
    let restored = restored.map_err(|e| format!("{e} ({} browser policy value(s) removed anyway)", policies.ours.len()))?;
    Ok(format!(
        "DNS settings of {restored} adapter(s) restored{}; {} browser policy value(s) removed{}",
        if had_snapshot { "" } else { " (no dns-restore.json: nothing to restore)" },
        policies.ours.len(),
        if policies.left_alone.is_empty() { String::new() } else { format!(", {} left alone (not ours any more)", policies.left_alone.len()) },
    ))
}

// ------------------------------------------------------------------------------ sockets

/// A socket bound to `addr` with SO_EXCLUSIVEADDRUSE set before the bind (std can't take an
/// option before bind), as a raw handle for std's `from_raw_socket`.
fn exclusive_socket(addr: SocketAddr, kind: i32, protocol: i32, listening: bool) -> io::Result<usize> {
    fn failure() -> io::Error {
        // SAFETY: plain query of the calling thread's last WinSock error.
        io::Error::from_raw_os_error(unsafe { WSAGetLastError() }.0)
    }
    let mut data = WSADATA::default();
    // SAFETY: `data` is ours. WSAStartup is counted: std's own start-up and ours coexist.
    let started = unsafe { WSAStartup(0x0202, &mut data) };
    if started != 0 {
        return Err(io::Error::from_raw_os_error(started));
    }
    let family = if addr.is_ipv4() { AF_INET } else { AF_INET6 };
    // SAFETY: plain socket creation.
    let handle: SOCKET = unsafe { socket(i32::from(family.0), WINSOCK_SOCKET_TYPE(kind), protocol) }.map_err(|_| failure())?;
    let close_with = |error: io::Error| {
        // SAFETY: the socket is ours and not used again.
        unsafe { closesocket(handle) };
        error
    };
    let on = 1u32.to_ne_bytes();
    // SAFETY: the option value is a 4-byte integer, as SO_EXCLUSIVEADDRUSE wants.
    if unsafe { setsockopt(handle, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, Some(&on)) } != 0 {
        return Err(close_with(failure()));
    }
    let bound = match addr {
        SocketAddr::V4(v4) => {
            let mut sa = SOCKADDR_IN { sin_family: AF_INET, sin_port: v4.port().to_be(), ..Default::default() };
            sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.ip().octets());
            // SAFETY: `sa` is a valid SOCKADDR_IN of the given size.
            unsafe { bind(handle, (&sa as *const SOCKADDR_IN).cast::<SOCKADDR>(), std::mem::size_of::<SOCKADDR_IN>() as i32) }
        }
        SocketAddr::V6(v6) => {
            let mut sa = SOCKADDR_IN6 { sin6_family: AF_INET6, sin6_port: v6.port().to_be(), ..Default::default() };
            sa.sin6_addr.u.Byte = v6.ip().octets();
            // SAFETY: `sa` is a valid SOCKADDR_IN6 of the given size.
            unsafe { bind(handle, (&sa as *const SOCKADDR_IN6).cast::<SOCKADDR>(), std::mem::size_of::<SOCKADDR_IN6>() as i32) }
        }
    };
    if bound != 0 {
        return Err(close_with(failure()));
    }
    // SAFETY: a bound stream socket.
    if listening && unsafe { listen(handle, 128) } != 0 {
        return Err(close_with(failure()));
    }
    Ok(handle.0)
}

// ------------------------------------------------------------------------------ squatters

/// An IPv4 table row's address takes 127.0.0.1 from us: loopback or any (0.0.0.0).
fn blocks_loopback(local: u32) -> bool {
    let ip = Ipv4Addr::from(local.to_ne_bytes());
    ip.is_loopback() || ip.is_unspecified()
}

/// An IPv6 table row's address may: `[::]` (dual-stack sockets take 127.0.0.1 too) or `[::1]`.
fn blocks_loopback6(local: [u8; 16]) -> bool {
    let ip = Ipv6Addr::from(local);
    ip.is_unspecified() || ip.is_loopback()
}

/// The port of an IP Helper table row (network byte order in the low 16 bits).
fn row_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xffff) as u16)
}

/// One IP Helper table: `get` is GetExtended{Udp,Tcp}Table with its family and class. Read twice:
/// once for the size, once into a buffer of that size (the u64 buffer keeps the rows aligned). A
/// table that grew in between just fails: None.
fn ip_table(get: impl Fn(Option<*mut core::ffi::c_void>, &mut u32) -> u32) -> Option<Vec<u64>> {
    let mut size = 0u32;
    get(None, &mut size);
    let mut buf = vec![0u64; (size as usize).div_ceil(8) + 1];
    let mut size = (buf.len() * 8) as u32;
    (get(Some(buf.as_mut_ptr().cast()), &mut size) == NO_ERROR.0).then_some(buf)
}

/// The rows of a table `ip_table` read, as `$table` (a MIB_*TABLE_OWNER_PID).
macro_rules! table_rows {
    ($buf:expr, $table:ty) => {
        // SAFETY: `ip_table` succeeded, so the aligned buffer holds a `$table` with dwNumEntries rows.
        unsafe {
            let table = &*($buf.as_ptr().cast::<$table>());
            std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
        }
    };
}

/// The ids of the processes holding UDP or listening TCP `port` where it takes 127.0.0.1 from us:
/// on 127.0.0.1 or 0.0.0.0, else (only when no IPv4 holder is found) on [::] or [::1], as a
/// dual-stack socket on [::] holds 127.0.0.1 too but is listed in the IPv6 tables only.
fn port_owners(port: u16) -> Vec<u32> {
    let (v4, v6) = (u32::from(AF_INET.0), u32::from(AF_INET6.0));
    let mut pids = Vec::new();
    // SAFETY (each call): `buf`/`size` come from `ip_table`, which sizes the buffer for them.
    if let Some(buf) = ip_table(|buf, size| unsafe { GetExtendedUdpTable(buf, size, false, v4, UDP_TABLE_OWNER_PID, 0) }) {
        let rows = table_rows!(buf, MIB_UDPTABLE_OWNER_PID);
        pids.extend(rows.iter().filter(|r| row_port(r.dwLocalPort) == port && blocks_loopback(r.dwLocalAddr)).map(|r| r.dwOwningPid));
    }
    if let Some(buf) = ip_table(|buf, size| unsafe { GetExtendedTcpTable(buf, size, false, v4, TCP_TABLE_OWNER_PID_LISTENER, 0) }) {
        let rows = table_rows!(buf, MIB_TCPTABLE_OWNER_PID);
        pids.extend(rows.iter().filter(|r| row_port(r.dwLocalPort) == port && blocks_loopback(r.dwLocalAddr)).map(|r| r.dwOwningPid));
    }
    if pids.is_empty() {
        if let Some(buf) = ip_table(|buf, size| unsafe { GetExtendedUdpTable(buf, size, false, v6, UDP_TABLE_OWNER_PID, 0) }) {
            let rows = table_rows!(buf, MIB_UDP6TABLE_OWNER_PID);
            pids.extend(rows.iter().filter(|r| row_port(r.dwLocalPort) == port && blocks_loopback6(r.ucLocalAddr)).map(|r| r.dwOwningPid));
        }
        if let Some(buf) = ip_table(|buf, size| unsafe { GetExtendedTcpTable(buf, size, false, v6, TCP_TABLE_OWNER_PID_LISTENER, 0) }) {
            let rows = table_rows!(buf, MIB_TCP6TABLE_OWNER_PID);
            pids.extend(rows.iter().filter(|r| row_port(r.dwLocalPort) == port && blocks_loopback6(r.ucLocalAddr)).map(|r| r.dwOwningPid));
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// The programs of signed-in users (session 1 and up) that hold `port`, and with `stop` they are
/// stopped: a student's program taking 127.0.0.1:53 while the agent restarts would otherwise keep
/// the filter off for good. Services (session 0) are left alone, and so is this process. None when
/// no such program holds the port.
fn port_holder(port: u16, stop: bool) -> Option<PortHolder> {
    let mut found = Vec::new();
    let mut stopped = 0usize;
    for pid in port_owners(port) {
        if pid == std::process::id() {
            continue;
        }
        let mut session = 0u32;
        // SAFETY: plain out-parameter.
        if unsafe { ProcessIdToSessionId(pid, &mut session) }.is_err() || session == 0 {
            log::info!("dns: port {port} is held by process {pid}, a service; left alone");
            continue;
        }
        let access = if stop { PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION } else { PROCESS_QUERY_LIMITED_INFORMATION };
        // SAFETY: a handle we close below.
        let Ok(process) = (unsafe { OpenProcess(access, false, pid) }) else {
            found.push(format!("process {pid} (session {session})"));
            continue;
        };
        let mut name = [0u16; 512];
        let mut len = name.len() as u32;
        // SAFETY: `name` holds `len` UTF-16 units.
        let exe = match unsafe { QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(name.as_mut_ptr()), &mut len) } {
            Ok(()) => String::from_utf16_lossy(&name[..len as usize]),
            Err(_) => "?".into(),
        };
        // SAFETY: our handle, opened with PROCESS_TERMINATE when `stop`.
        let killed = stop && unsafe { TerminateProcess(process, 1) }.is_ok();
        if killed {
            // The port is freed when the process is gone: wait for that (briefly).
            // SAFETY: our handle.
            unsafe { WaitForSingleObject(process, 2000) };
            stopped += 1;
        } else if stop {
            log::warn!("dns: port {port} is held by {exe} (pid {pid}, session {session}), which couldn't be stopped");
        }
        // SAFETY: our handle, not used again.
        let _ = unsafe { CloseHandle(process) };
        found.push(format!("{exe} (pid {pid}, session {session})"));
    }
    (!found.is_empty()).then(|| PortHolder { what: found.join(", "), stopped: stopped > 0 && stopped == found.len() })
}

// ------------------------------------------------------------------------------ adapters

struct WinOps;

const TCPIP4: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
const TCPIP6: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces";

impl AdapterOps for WinOps {
    fn adapters(&self) -> Result<Vec<AdapterInfo>, String> {
        // every adapter (also those that are down), without addresses we don't need
        let flags = GET_ADAPTERS_ADDRESSES_FLAGS(256 | 1 | 2 | 4);
        let mut size: u32 = 16 * 1024;
        for _ in 0..4 {
            let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
            let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            // SAFETY: `buffer` is ours, 8-byte aligned, and `size` is its size in bytes.
            let error = unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC.0), flags, None, Some(first), &mut size) };
            if error == ERROR_BUFFER_OVERFLOW.0 {
                continue; // `size` now says how much it needs
            }
            if error != 0 {
                return Err(format!("GetAdaptersAddresses failed (Windows error {error})"));
            }
            // SAFETY: Windows filled `buffer` with a linked list that lives as long as it does.
            return Ok(unsafe { read_adapters(first) });
        }
        Err("GetAdaptersAddresses: the adapter list kept changing".into())
    }

    fn static_servers(&self, guid: &str) -> (String, String) {
        let read = |base: &str| registry::get_string(HKEY_LOCAL_MACHINE, &format!(r"{base}\{guid}"), "NameServer").unwrap_or_default();
        (read(TCPIP4), read(TCPIP6))
    }

    fn set_servers(&self, guid: &str, v4: Option<&str>, v6: Option<&str>) -> Result<(), String> {
        for (servers, ipv6) in [(v4, false), (v6, true)] {
            if let Some(servers) = servers {
                set_interface_dns(guid, servers, ipv6)?;
            }
        }
        Ok(())
    }

    fn flush_dns_cache(&self) {
        type FlushResolverCache = unsafe extern "system" fn() -> i32;
        if let Some(address) = system_function("dnsapi.dll", "DnsFlushResolverCache") {
            // SAFETY: DnsFlushResolverCache takes no arguments and returns a BOOL.
            let flush = unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, FlushResolverCache>(address) };
            // SAFETY: see above.
            if unsafe { flush() } != 0 {
                return;
            }
        }
        // not exported here: the same through ipconfig, without a window
        let _ = std::process::Command::new("ipconfig").arg("/flushdns").creation_flags(0x0800_0000).output();
    }
}

/// A function of a system DLL, looked up now (never linked).
fn system_function(dll: &str, name: &str) -> Option<unsafe extern "system" fn() -> isize> {
    let wide: Vec<u16> = dll.encode_utf16().chain(std::iter::once(0)).collect();
    let name = format!("{name}\0");
    // SAFETY: a NUL-terminated name; only the system folder is searched.
    unsafe {
        let module = LoadLibraryExW(PCWSTR(wide.as_ptr()), None, LOAD_LIBRARY_SEARCH_SYSTEM32).ok()?;
        GetProcAddress(module, PCSTR(name.as_ptr()))
    }
}

type SetInterfaceDnsSettings = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;

fn set_interface_dns(guid_text: &str, servers: &str, ipv6: bool) -> Result<(), String> {
    static FUNCTION: OnceLock<Option<SetInterfaceDnsSettings>> = OnceLock::new();
    let function = (*FUNCTION.get_or_init(|| {
        let address = system_function("iphlpapi.dll", "SetInterfaceDnsSettings")?;
        // SAFETY: the documented signature of SetInterfaceDnsSettings (netioapi.h / iphlpapi.h).
        Some(unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, SetInterfaceDnsSettings>(address) })
    }))
    .ok_or("this Windows version can't set DNS servers from a program (SetInterfaceDnsSettings needs Windows 10 2004 or later)")?;
    let guid = parse_guid(guid_text).ok_or_else(|| format!("{guid_text:?} is not an adapter GUID"))?;
    let mut wide: Vec<u16> = servers.encode_utf16().collect();
    wide.push(0);
    // SAFETY: a plain struct of integers and pointers; the unused ones stay null/0.
    let mut settings: DNS_INTERFACE_SETTINGS = unsafe { std::mem::zeroed() };
    settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    settings.Flags = u64::from(DNS_SETTING_NAMESERVER | if ipv6 { DNS_SETTING_IPV6 } else { 0 });
    settings.NameServer = PWSTR(wide.as_mut_ptr());
    // SAFETY: `settings` and the string it points to live through the call; an empty string
    // sets "no static servers" (back to DHCP).
    let error = unsafe { function(guid, &settings) };
    if error == 0 { Ok(()) } else { Err(format!("SetInterfaceDnsSettings failed (Windows error {error})")) }
}

fn parse_guid(text: &str) -> Option<GUID> {
    GUID::try_from(text.trim().trim_start_matches('{').trim_end_matches('}')).ok()
}

/// The adapters of a GetAdaptersAddresses list.
///
/// # Safety
/// `first` heads a list Windows filled in, valid for the duration of the call.
unsafe fn read_adapters(first: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<AdapterInfo> {
    let mut out = Vec::new();
    let mut next = first;
    while !next.is_null() {
        // SAFETY: by the contract of this function.
        let a = unsafe { &*next };
        next = a.Next;
        let guid = unsafe { a.AdapterName.to_string() }.unwrap_or_default().to_uppercase();
        let name = unsafe { a.FriendlyName.to_string() }.unwrap_or_default();
        let if_index = unsafe { a.Anonymous1.Anonymous.IfIndex };
        let ours = parse_guid(&guid) == Some(ADAPTER_GUID) || name == ADAPTER_NAME;
        let mut dns = Vec::new();
        let mut server = a.FirstDnsServerAddress;
        while !server.is_null() {
            // SAFETY: a node of the same list.
            let node = unsafe { &*server };
            if let Some(ip) = unsafe { ip_of(&node.Address) } {
                dns.push(ip);
            }
            server = node.Next;
        }
        out.push(AdapterInfo {
            guid,
            name,
            oper_up: a.OperStatus == IfOperStatusUp,
            if_type: a.IfType,
            hardware: is_hardware_interface(if_index),
            ours,
            dns,
        });
    }
    out
}

/// MIB_IF_ROW2.InterfaceAndOperStatusFlags.HardwareInterface: the first bit of the flags byte.
fn is_hardware_interface(if_index: u32) -> bool {
    let mut row = MIB_IF_ROW2 { InterfaceIndex: if_index, ..Default::default() };
    // SAFETY: `row` is ours; InterfaceIndex selects the interface.
    let error = unsafe { GetIfEntry2(&mut row) };
    error.0 == 0 && row.InterfaceAndOperStatusFlags._bitfield & 1 != 0
}

/// # Safety
/// `address` comes from a GetAdaptersAddresses list that is still valid.
unsafe fn ip_of(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let sa = address.lpSockaddr;
    if sa.is_null() {
        return None;
    }
    let len = usize::try_from(address.iSockaddrLength).ok()?;
    // SAFETY: the family says which struct it is; the length is checked first.
    unsafe {
        match (*sa).sa_family {
            f if f == AF_INET && len >= std::mem::size_of::<SOCKADDR_IN>() => {
                let v4 = &*sa.cast::<SOCKADDR_IN>();
                Some(IpAddr::V4(Ipv4Addr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes())))
            }
            f if f == AF_INET6 && len >= std::mem::size_of::<SOCKADDR_IN6>() => {
                let v6 = &*sa.cast::<SOCKADDR_IN6>();
                Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

// ------------------------------------------------------------------------------ policies

struct WinRegistry;

impl PolicyOps for WinRegistry {
    fn get(&self, key: &str, name: &str) -> Option<Data> {
        // a string we know the value of is compared as text; the registry's own text is returned
        if let Some(d) = registry::get_dword(HKEY_LOCAL_MACHINE, key, name) {
            return Some(Data::Dword(d));
        }
        registry::get_string(HKEY_LOCAL_MACHINE, key, name).map(|text| Data::Str(text.into()))
    }

    fn set(&self, key: &str, name: &str, data: &Data) -> Result<(), String> {
        match data {
            Data::Str(s) => registry::set_string(HKEY_LOCAL_MACHINE, key, name, s),
            Data::Dword(d) => registry::set_dword(HKEY_LOCAL_MACHINE, key, name, *d),
            Data::Other => Err(format!("{key}\\{name}: can't write a value of an unknown type")),
        }
    }

    fn list(&self, key: &str) -> Option<Vec<(String, Data)>> {
        let values = registry::list_values(HKEY_LOCAL_MACHINE, key)?;
        Some(values.into_iter().map(|(name, value)| (name, match value {
            registry::Value::String(text) => Data::Str(text.into()),
            registry::Value::Dword(d) => Data::Dword(d),
            registry::Value::Other => Data::Other,
        })).collect())
    }

    fn delete_key(&self, key: &str) {
        registry::delete_key(HKEY_LOCAL_MACHINE, key);
    }

    fn delete(&self, key: &str, name: &str) {
        registry::delete_value(HKEY_LOCAL_MACHINE, key, name);
    }

    fn get_mark(&self, mark: &str) -> Option<String> {
        registry::get_string(HKEY_LOCAL_MACHINE, policies::MARKER_KEY, mark)
    }

    fn set_mark(&self, mark: &str, text: &str) -> Result<(), String> {
        registry::set_string(HKEY_LOCAL_MACHINE, policies::MARKER_KEY, mark, text)
    }

    fn delete_mark(&self, mark: &str) {
        registry::delete_value(HKEY_LOCAL_MACHINE, policies::MARKER_KEY, mark);
    }
}
