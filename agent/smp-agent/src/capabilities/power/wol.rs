// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Wake-on-LAN: the "wake" action carries the MACs of PCs that are off; this PC (awake, in
//! the same network) broadcasts one magic packet for each. Plain std, the same on every platform.

use std::net::{Ipv4Addr, UdpSocket};

use anyhow::{anyhow, Result};

/// The discard port, where magic packets conventionally go.
const WOL_ADDR: &str = "255.255.255.255:9";

/// "aa:bb:cc:dd:ee:ff" or "aa-bb-cc-dd-ee-ff" (any case): the six bytes, or None.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = text.trim().split([':', '-']);
    for byte in &mut mac {
        let part = parts.next()?;
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

/// 6 x 0xFF, then the MAC 16 times (102 bytes).
pub fn magic_packet(mac: &[u8; 6]) -> [u8; 102] {
    let mut packet = [0xFFu8; 102];
    for i in 1..=16 {
        packet[i * 6..i * 6 + 6].copy_from_slice(mac);
    }
    packet
}

/// Where the packets leave from. Windows sends a broadcast out of one adapter only, the "best" one, which can be a
/// virtual one; a socket bound to `address` (this PC's, on the network the server knows it by) uses that adapter.
fn sockets(address: Option<Ipv4Addr>) -> Vec<UdpSocket> {
    let from = address.filter(|a| !a.is_loopback() && !a.is_unspecified());
    from.into_iter()
        .chain([Ipv4Addr::UNSPECIFIED])
        .filter_map(|a| {
            let open = || {
                let socket = UdpSocket::bind((a, 0))?;
                socket.set_broadcast(true)?;
                Ok::<_, std::io::Error>(socket)
            };
            open().map_err(|e| log::warn!("power: wake: can't send from {a}: {e}")).ok()
        })
        .collect()
}

/// Broadcasts a packet for every valid MAC (invalid ones are skipped and logged), from `address` and from the
/// system's own choice. Err only when neither socket can be set up.
pub fn wake(macs: &[String], address: Option<Ipv4Addr>) -> Result<()> {
    let sockets = sockets(address);
    if sockets.is_empty() {
        return Err(anyhow!("can't open a UDP socket"));
    }
    for text in macs {
        let Some(mac) = parse_mac(text) else {
            log::warn!("power: wake: {text:?} is not a MAC address, skipped");
            continue;
        };
        for socket in &sockets {
            let from = socket.local_addr().map(|a| a.ip().to_string()).unwrap_or_default();
            match socket.send_to(&magic_packet(&mac), WOL_ADDR) {
                Ok(_) => log::info!("power: wake packet sent for {text} (from {from})"),
                Err(e) => log::warn!("power: wake packet for {text} (from {from}) failed: {e}"),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_separators_and_any_case() {
        let want = Some([0x00, 0x1a, 0x2B, 0x3c, 0x4D, 0xff]);
        assert_eq!(parse_mac("00:1a:2b:3c:4d:ff"), want);
        assert_eq!(parse_mac("00-1A-2B-3C-4D-FF"), want);
        assert_eq!(parse_mac(" 00:1a:2b:3c:4d:ff "), want);
    }

    #[test]
    fn rejects_broken_macs() {
        for bad in ["", "junk", "00:1a:2b:3c:4d", "00:1a:2b:3c:4d:ff:00", "001a2b3c4dff", "00:1a:2b:3c:4d:fg", "0:1a:2b:3c:4d:ff", "+0:1a:2b:3c:4d:ff"] {
            assert_eq!(parse_mac(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_magic_packet_is_ff_then_the_mac_sixteen_times() {
        let mac = [1, 2, 3, 4, 5, 6];
        let packet = magic_packet(&mac);
        assert_eq!(packet.len(), 102);
        assert_eq!(packet[..6], [0xFF; 6]);
        for i in 0..16 {
            assert_eq!(packet[6 + i * 6..12 + i * 6], mac);
        }
    }

    #[test]
    fn sends_from_the_pcs_own_address_and_from_the_systems_choice() {
        let from = |a: Option<Ipv4Addr>| sockets(a).iter().map(|s| s.local_addr().unwrap().ip().to_string()).collect::<Vec<_>>();
        assert_eq!(from(None), ["0.0.0.0"]);
        assert_eq!(from(Some(Ipv4Addr::LOCALHOST)), ["0.0.0.0"]);
        assert_eq!(from(Some(Ipv4Addr::new(192, 0, 2, 1))), ["0.0.0.0"], "an address that is gone doesn't stop the other");
    }

    #[test]
    fn only_invalid_macs_send_nothing_and_still_succeed() {
        assert!(wake(&["junk".to_string(), String::new()], None).is_ok());
    }
}
