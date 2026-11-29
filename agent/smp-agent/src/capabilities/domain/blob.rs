// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The join blob and how it's handled: in memory only, wiped after use.
//!
//! What the server sends is the offline-join *savefile*, the file `net offlinejoin
//! provision savefile=...` (Samba) or `djoin /provision /savefile` (Windows) writes and
//! `djoin /requestodj /loadfile` reads: text (UTF-16LE, normally with a BOM and a
//! trailing NUL) holding ONE base64 string; decoded, that is the opaque binary blob
//! `NetRequestOfflineDomainJoin` takes (Microsoft documents the blob only as "opaque").
//! `savefile_b64` in the server's answer is those file bytes, base64-encoded once more.
//!
//! The blob holds the machine account's password (Microsoft: "just as sensitive as a
//! plaintext password"): it is never logged, never written to disk, and every buffer
//! this module makes is overwritten when it is dropped. Error messages never contain any
//! of it (not even the offending character the base64 decoder would name).

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;

/// A buffer holding secret bytes, overwritten when dropped.
pub struct Secret(Vec<u8>);

impl Secret {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}

/// Overwrite with zeros in a way the compiler may not optimise away.
pub fn wipe(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusive reference.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Smallest and largest binary blob we accept (a real one is a few KB).
const MIN_BLOB: usize = 32;
const MAX_BLOB: usize = 256 * 1024;

/// Standard base64 (padded; unpadded tolerated) -> bytes.
fn b64(text: &[u8]) -> Result<Secret, &'static str> {
    let bytes = STANDARD.decode(text).or_else(|_| STANDARD_NO_PAD.decode(text)).map_err(|_| "not valid base64")?;
    Ok(Secret(bytes))
}

/// `savefile_b64` (base64 of the savefile's bytes) -> the binary blob for
/// NetRequestOfflineDomainJoin.
pub fn decode_savefile_b64(savefile_b64: &[u8]) -> Result<Secret, &'static str> {
    let file = b64(savefile_b64.trim_ascii())?;
    decode_savefile(file.as_slice())
}

/// The savefile's bytes -> the binary blob.
pub fn decode_savefile(file: &[u8]) -> Result<Secret, &'static str> {
    let text = base64_characters(file)?;
    if text.is_empty() {
        return Err("the join file is empty");
    }
    let blob = b64(text.as_slice()).map_err(|_| "the join file does not hold base64 text")?;
    if blob.len() < MIN_BLOB || blob.len() > MAX_BLOB {
        return Err("the join data has an implausible size");
    }
    Ok(blob)
}

/// The text of the file as ASCII base64 characters: encoding detected (UTF-16LE/BE with
/// a BOM, UTF-16LE or BE without one, UTF-8 with or without a BOM, plain ASCII), then
/// whitespace, NULs and the BOM dropped; anything that isn't base64 is an error.
fn base64_characters(file: &[u8]) -> Result<Secret, &'static str> {
    #[derive(Clone, Copy)]
    enum Enc {
        Le,
        Be,
        Eight,
    }
    let (enc, body) = match file {
        [0xFF, 0xFE, rest @ ..] => (Enc::Le, rest),
        [0xFE, 0xFF, rest @ ..] => (Enc::Be, rest),
        [0xEF, 0xBB, 0xBF, rest @ ..] => (Enc::Eight, rest),
        [a, 0, ..] if file.len().is_multiple_of(2) && *a != 0 => (Enc::Le, file),
        [0, b, ..] if file.len().is_multiple_of(2) && *b != 0 => (Enc::Be, file),
        _ => (Enc::Eight, file),
    };
    // An iterator, not a Vec: no second copy of the text to wipe.
    let units: Box<dyn Iterator<Item = u16> + '_> = match enc {
        Enc::Eight => Box::new(body.iter().map(|&b| u16::from(b))),
        Enc::Le | Enc::Be => {
            if !body.len().is_multiple_of(2) {
                return Err("the join file is cut off");
            }
            Box::new(body.as_chunks::<2>().0.iter().map(move |c| {
                if matches!(enc, Enc::Le) {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            }))
        }
    };
    let mut out = Vec::with_capacity(body.len());
    for unit in units {
        match unit {
            0 | 0xFEFF | 0x09 | 0x0A | 0x0D | 0x20 => {} // NUL, BOM, whitespace
            0x41..=0x5A | 0x61..=0x7A | 0x30..=0x39 | 0x2B | 0x2F | 0x3D => out.push(unit as u8),
            _ => {
                wipe(&mut out);
                return Err("the join file holds something that is not base64 text");
            }
        }
    }
    Ok(Secret(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob() -> Vec<u8> {
        (0..200u8).collect()
    }

    /// What Samba / djoin write: BOM, UTF-16LE base64, a trailing NUL.
    fn savefile(blob: &[u8]) -> Vec<u8> {
        let text = STANDARD.encode(blob);
        let mut file = vec![0xFF, 0xFE];
        for unit in text.encode_utf16().chain([0]) {
            file.extend_from_slice(&unit.to_le_bytes());
        }
        file
    }

    #[test]
    fn a_real_style_savefile_gives_the_blob() {
        assert_eq!(decode_savefile(&savefile(&blob())).unwrap().as_slice(), &blob()[..]);
    }

    #[test]
    fn the_servers_extra_base64_layer_is_removed() {
        let wire = STANDARD.encode(savefile(&blob()));
        assert_eq!(decode_savefile_b64(wire.as_bytes()).unwrap().as_slice(), &blob()[..]);
    }

    #[test]
    fn other_encodings_of_the_same_text_work_too() {
        let text = STANDARD.encode(blob());
        // UTF-16LE without a BOM
        let no_bom: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(decode_savefile(&no_bom).unwrap().as_slice(), &blob()[..]);
        // UTF-16BE with a BOM
        let mut be = vec![0xFE, 0xFF];
        be.extend(text.encode_utf16().flat_map(|u| u.to_be_bytes()));
        assert_eq!(decode_savefile(&be).unwrap().as_slice(), &blob()[..]);
        // UTF-8 with a BOM and a line break, and plain ASCII
        let mut utf8 = vec![0xEF, 0xBB, 0xBF];
        utf8.extend_from_slice(text.as_bytes());
        utf8.extend_from_slice(b"\r\n");
        assert_eq!(decode_savefile(&utf8).unwrap().as_slice(), &blob()[..]);
        assert_eq!(decode_savefile(text.as_bytes()).unwrap().as_slice(), &blob()[..]);
        // wrapped lines, and unpadded
        let wrapped = text.as_bytes().chunks(64).map(|c| String::from_utf8_lossy(c).to_string()).collect::<Vec<_>>().join("\n");
        assert_eq!(decode_savefile(wrapped.as_bytes()).unwrap().as_slice(), &blob()[..]);
        assert_eq!(decode_savefile(text.trim_end_matches('=').as_bytes()).unwrap().as_slice(), &blob()[..]);
    }

    #[test]
    fn garbage_is_refused_without_quoting_it() {
        for bad in [&b""[..], b"\xFF\xFE", b"hello world!", &[0xFF, 0xFE, 0x41], b"QUJD", &[0xFF, 0xFE, 0x00, 0x30]] {
            assert!(decode_savefile(bad).is_err(), "{bad:?}");
        }
        let secretish = b"SECRETSECRETSECRETSECRETSECRETSECRET!";
        let error = decode_savefile(secretish).unwrap_err();
        assert!(!error.contains("SECRET") && !error.contains('!'));
        assert!(decode_savefile_b64(b"not base64 !!").is_err());
    }

    #[test]
    fn secrets_wipe_and_never_print() {
        let mut v = vec![1u8, 2, 3];
        wipe(&mut v);
        assert_eq!(v, [0, 0, 0]);
        assert_eq!(format!("{:?}", Secret::new(vec![9; 5])), "Secret(5 bytes)");
    }
}
