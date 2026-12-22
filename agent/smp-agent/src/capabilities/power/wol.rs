// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Wake-on-LAN: the "wake" action carries the MACs of PCs that are off; this PC (awake, in
//! the same network) broadcasts one magic packet for each. Plain std, the same on every platform.

use std::net::UdpSocket;

use anyhow::{Context, Result};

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

/// Broadcasts a packet for every valid MAC (invalid ones are skipped and logged).
/// Err only when the socket can't be set up.
pub fn wake(macs: &[String]) -> Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:0").context("can't open a UDP socket")?;
    socket.set_broadcast(true).context("can't allow broadcasts")?;
    for text in macs {
        let Some(mac) = parse_mac(text) else {
            log::warn!("power: wake: {text:?} is not a MAC address, skipped");
            continue;
        };
        match socket.send_to(&magic_packet(&mac), WOL_ADDR) {
            Ok(_) => log::info!("power: wake packet sent for {text}"),
            Err(e) => log::warn!("power: wake packet for {text} failed: {e}"),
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
    fn only_invalid_macs_send_nothing_and_still_succeed() {
        assert!(wake(&["junk".to_string(), String::new()]).is_ok());
    }
}
