// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! A minimal DNS wire-format reader and writer (RFC 1035, EDNS0 per RFC 6891): just what
//! a forwarding resolver needs. Everything here reads *untrusted* bytes (anything on the
//! PC can send to 127.0.0.1:53, and upstream answers cross the network) and the release
//! build aborts on a panic, so no function indexes a slice directly or does unchecked
//! arithmetic on a length taken from the message: every read goes through `get`.
//!
//! What is understood: the header, the question (names with compression pointers, which
//! must point strictly backwards and never into the header; at most 64 hops; names of at
//! most 255 bytes, labels of at most 63), a walk over the resource records (to find their
//! TTLs, the OPT record and the SOA's MINIMUM), and the few edits the resolver makes in
//! place: the ID, TTLs, and the address of a blocked A/AAAA answer. All of those keep the
//! message's length, so compression pointers stay valid; the only change of length is
//! cutting a trailing OPT record off.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const FLAG_QR: u16 = 0x8000;
pub const FLAG_AA: u16 = 0x0400;
pub const FLAG_TC: u16 = 0x0200;
pub const FLAG_RD: u16 = 0x0100;
pub const FLAG_RA: u16 = 0x0080;
pub const FLAG_CD: u16 = 0x0010;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

pub const TYPE_A: u16 = 1;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_IXFR: u16 = 251;
pub const TYPE_AXFR: u16 = 252;
pub const CLASS_IN: u16 = 1;

/// The UDP payload size we announce to upstream servers (the "DNS flag day" value:
/// no fragmentation on a 1280-byte-MTU path).
pub const EDNS_UDP_SIZE: u16 = 1232;

const HEADER_LEN: usize = 12;
const MAX_NAME_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
const MAX_HOPS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError(pub &'static str);

type Result<T> = std::result::Result<T, ParseError>;

const TRUNCATED: ParseError = ParseError("the message is cut short");

/// A domain name: lowercase, uncompressed wire format including the final zero byte.
/// Equality and hashing are therefore case-insensitive and label-aware.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Name(Vec<u8>);

impl Name {
    /// "Example.ORG." or "example.org". None for an empty text, an empty label, a label
    /// over 63 bytes or a name over 255 bytes. "." is the root.
    pub fn from_text(text: &str) -> Option<Name> {
        if text == "." {
            return Some(Name(vec![0]));
        }
        let text = text.strip_suffix('.').unwrap_or(text);
        if text.is_empty() {
            return None;
        }
        let mut wire = Vec::with_capacity(text.len() + 2);
        for label in text.split('.') {
            let bytes = label.as_bytes();
            if bytes.is_empty() || bytes.len() > MAX_LABEL_LEN {
                return None;
            }
            wire.push(bytes.len() as u8);
            wire.extend(bytes.iter().map(u8::to_ascii_lowercase));
        }
        wire.push(0);
        (wire.len() <= MAX_NAME_LEN).then_some(Name(wire))
    }

    pub fn is_root(&self) -> bool {
        self.0.len() == 1
    }

    pub fn wire(&self) -> &[u8] {
        &self.0
    }

    /// The labels, left to right (none for the root).
    pub fn labels(&self) -> Vec<&[u8]> {
        let mut out = Vec::new();
        let mut pos = 0;
        while let Some(&len) = self.0.get(pos) {
            if len == 0 {
                break;
            }
            let end = pos + 1 + len as usize;
            match self.0.get(pos + 1..end) {
                Some(label) => out.push(label),
                None => break,
            }
            pos = end;
        }
        out
    }

    /// Is this name `zone` or below it? Whole labels only: "dc1.ad.example" is in
    /// "ad.example", "bad.example" is not.
    pub fn is_subdomain_of(&self, zone: &Name) -> bool {
        let (mine, theirs) = (self.labels(), zone.labels());
        mine.len() >= theirs.len() && mine[mine.len() - theirs.len()..] == theirs[..]
    }

    /// For logs: "example.org" (the root is "."; odd bytes are shown as \DDD).
    pub fn to_text(&self) -> String {
        let labels = self.labels();
        if labels.is_empty() {
            return ".".into();
        }
        let mut out = String::new();
        for (i, label) in labels.iter().enumerate() {
            if i > 0 {
                out.push('.');
            }
            for &b in *label {
                if b.is_ascii_graphic() && b != b'.' && b != b'\\' {
                    out.push(b as char);
                } else {
                    out.push_str(&format!("\\{b:03}"));
                }
            }
        }
        out
    }
}

fn be16(msg: &[u8], pos: usize) -> Result<u16> {
    match msg.get(pos..pos.saturating_add(2)) {
        Some([a, b]) => Ok(u16::from_be_bytes([*a, *b])),
        _ => Err(TRUNCATED),
    }
}

fn be32(msg: &[u8], pos: usize) -> Result<u32> {
    match msg.get(pos..pos.saturating_add(4)) {
        Some([a, b, c, d]) => Ok(u32::from_be_bytes([*a, *b, *c, *d])),
        _ => Err(TRUNCATED),
    }
}

/// The name at `start`, with compression resolved, and the position right after the name
/// *where it started* (after the first pointer, if there is one).
pub fn read_name(msg: &[u8], start: usize) -> Result<(Name, usize)> {
    let mut wire: Vec<u8> = Vec::new();
    let mut pos = start;
    let mut end: Option<usize> = None;
    let mut hops = 0;
    loop {
        let len = *msg.get(pos).ok_or(TRUNCATED)?;
        match len & 0xC0 {
            0x00 if len == 0 => {
                wire.push(0);
                return Ok((Name(wire), end.unwrap_or(pos + 1)));
            }
            0x00 => {
                let len = len as usize;
                let label = msg.get(pos + 1..pos + 1 + len).ok_or(TRUNCATED)?;
                // this label, its length byte and the final zero must fit in 255 bytes
                if wire.len() + 1 + len + 1 > MAX_NAME_LEN {
                    return Err(ParseError("a name is longer than 255 bytes"));
                }
                wire.push(len as u8);
                wire.extend(label.iter().map(u8::to_ascii_lowercase));
                pos += 1 + len;
            }
            0xC0 => {
                let low = *msg.get(pos + 1).ok_or(TRUNCATED)? as usize;
                let target = ((len as usize & 0x3F) << 8) | low;
                end.get_or_insert(pos + 2);
                // strictly backwards, and never into the header: no loops, no forward jumps
                if target < HEADER_LEN || target >= pos {
                    return Err(ParseError("a compression pointer points somewhere invalid"));
                }
                hops += 1;
                if hops > MAX_HOPS {
                    return Err(ParseError("too many compression pointers"));
                }
                pos = target;
            }
            _ => return Err(ParseError("a label of a reserved type")),
        }
    }
}

/// The position after the name at `start` without resolving it (the validity checks of
/// `read_name` that matter for walking: sizes, and pointers that point backwards).
fn skip_name(msg: &[u8], start: usize) -> Result<usize> {
    let mut pos = start;
    let mut used = 0usize;
    loop {
        let len = *msg.get(pos).ok_or(TRUNCATED)?;
        match len & 0xC0 {
            0x00 if len == 0 => return Ok(pos + 1),
            0x00 => {
                used += 1 + len as usize;
                if used + 1 > MAX_NAME_LEN {
                    return Err(ParseError("a name is longer than 255 bytes"));
                }
                if msg.len() < pos + 1 + len as usize {
                    return Err(TRUNCATED);
                }
                pos += 1 + len as usize;
            }
            0xC0 => {
                let low = *msg.get(pos + 1).ok_or(TRUNCATED)? as usize;
                let target = ((len as usize & 0x3F) << 8) | low;
                if target < HEADER_LEN || target >= pos {
                    return Err(ParseError("a compression pointer points somewhere invalid"));
                }
                return Ok(pos + 2);
            }
            _ => return Err(ParseError("a label of a reserved type")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub flags: u16,
    pub qd: u16,
    pub an: u16,
    pub ns: u16,
    pub ar: u16,
}

impl Header {
    pub fn rcode(&self) -> u8 {
        (self.flags & 0x000F) as u8
    }

    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x000F) as u8
    }
}

pub fn parse_header(msg: &[u8]) -> Result<Header> {
    Ok(Header {
        id: be16(msg, 0)?,
        flags: be16(msg, 2)?,
        qd: be16(msg, 4)?,
        an: be16(msg, 6)?,
        ns: be16(msg, 8)?,
        ar: be16(msg, 10)?,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Answer,
    Authority,
    Additional,
}

/// Where one resource record sits in the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rr {
    pub section: Section,
    /// Offset of the record's name.
    pub start: usize,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub ttl_off: usize,
    pub rd_off: usize,
    pub rd_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub header: Header,
    pub questions: Vec<Question>,
    /// Offset right after the last question.
    pub qend: usize,
    pub rrs: Vec<Rr>,
}

/// Walk a whole message. Fails on anything that doesn't add up (counts larger than the
/// message can hold, a record running past the end, a bad name).
pub fn parse_message(msg: &[u8]) -> Result<Parsed> {
    let header = parse_header(msg)?;
    // Every question takes at least 5 bytes and every record 11: counts the message
    // can't hold are refused before anything is allocated or looped over.
    let rr_total = header.an as usize + header.ns as usize + header.ar as usize;
    if header.qd as usize * 5 + rr_total * 11 > msg.len() - HEADER_LEN {
        return Err(ParseError("the counts are larger than the message"));
    }
    let mut pos = HEADER_LEN;
    let mut questions = Vec::with_capacity(header.qd as usize);
    for _ in 0..header.qd {
        let (name, next) = read_name(msg, pos)?;
        let qtype = be16(msg, next)?;
        let qclass = be16(msg, next + 2)?;
        questions.push(Question { name, qtype, qclass });
        pos = next + 4;
    }
    let qend = pos;
    let mut rrs = Vec::with_capacity(rr_total);
    for (section, count) in [(Section::Answer, header.an), (Section::Authority, header.ns), (Section::Additional, header.ar)] {
        for _ in 0..count {
            let start = pos;
            let after_name = skip_name(msg, pos)?;
            let rtype = be16(msg, after_name)?;
            let class = be16(msg, after_name + 2)?;
            let ttl = be32(msg, after_name + 4)?;
            let rd_len = be16(msg, after_name + 8)? as usize;
            let rd_off = after_name + 10;
            if msg.len() < rd_off + rd_len {
                return Err(TRUNCATED);
            }
            rrs.push(Rr { section, start, rtype, class, ttl, ttl_off: after_name + 4, rd_off, rd_len });
            pos = rd_off + rd_len;
        }
    }
    Ok(Parsed { header, questions, qend, rrs })
}

// ---- queries from clients -------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns {
    /// The largest UDP answer the client takes.
    pub udp_size: u16,
    /// DNSSEC OK.
    pub do_bit: bool,
}

/// A query from a client, as far as the resolver needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub flags: u16,
    pub question: Question,
    /// The question section exactly as received (name case and all).
    pub qraw: Vec<u8>,
    pub edns: Option<Edns>,
}

impl Query {
    pub fn do_bit(&self) -> bool {
        self.edns.is_some_and(|e| e.do_bit)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryError {
    /// Not worth an answer (too short to have an ID, or an answer rather than a query).
    Drop,
    /// Answer with just this header: the id and flags to echo, and the rcode.
    Reply { id: u16, flags: u16, rcode: u8 },
}

/// Read a client's query. One question, a standard query, no answer or authority
/// records, at most one OPT record (version 0). Anything else is answered with an error
/// (FORMERR/NOTIMP) or, for a message that isn't a query, dropped.
pub fn parse_query(msg: &[u8]) -> std::result::Result<Query, QueryError> {
    let header = parse_header(msg).map_err(|_| QueryError::Drop)?;
    if header.flags & FLAG_QR != 0 {
        return Err(QueryError::Drop);
    }
    let reply = |rcode| QueryError::Reply { id: header.id, flags: header.flags, rcode };
    if header.opcode() != 0 {
        return Err(reply(RCODE_NOTIMP));
    }
    if header.qd != 1 || header.an != 0 || header.ns != 0 {
        return Err(reply(RCODE_FORMERR));
    }
    let parsed = parse_message(msg).map_err(|_| reply(RCODE_FORMERR))?;
    let question = parsed.questions.into_iter().next().ok_or_else(|| reply(RCODE_FORMERR))?;
    let mut edns = None;
    for rr in parsed.rrs.iter().filter(|rr| rr.rtype == TYPE_OPT) {
        // one OPT only, with version 0 (the version is the second byte of the "TTL")
        if edns.is_some() || (rr.ttl >> 16) & 0xFF != 0 {
            return Err(reply(RCODE_FORMERR));
        }
        edns = Some(Edns { udp_size: rr.class, do_bit: rr.ttl & 0x8000 != 0 });
    }
    let qraw = msg.get(HEADER_LEN..parsed.qend).ok_or_else(|| reply(RCODE_FORMERR))?.to_vec();
    Ok(Query { id: header.id, flags: header.flags, question, qraw, edns })
}

fn opt_rr(udp_size: u16, do_bit: bool) -> [u8; 11] {
    let size = udp_size.to_be_bytes();
    [0, 0, TYPE_OPT as u8, size[0], size[1], 0, 0, if do_bit { 0x80 } else { 0 }, 0, 0, 0]
}

fn header_bytes(out: &mut Vec<u8>, id: u16, flags: u16, counts: [u16; 4]) {
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    for count in counts {
        out.extend_from_slice(&count.to_be_bytes());
    }
}

/// A reply that is only a header (FORMERR, NOTIMP for a message we can't read).
pub fn error_reply(id: u16, query_flags: u16, rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN);
    header_bytes(&mut out, id, FLAG_QR | (query_flags & FLAG_RD) | FLAG_RA | u16::from(rcode), [0; 4]);
    out
}

/// An answer to `q` made here: the question, `answers` (type, TTL, rdata; owner = the
/// question's name, class IN) and an OPT record if the client sent one.
pub fn reply_for(q: &Query, rcode: u8, answers: &[(u16, u32, Vec<u8>)]) -> Vec<u8> {
    build_reply(q, rcode, 0, answers)
}

/// The answer that says "too big for UDP, ask again over TCP".
pub fn truncated_reply(q: &Query) -> Vec<u8> {
    build_reply(q, RCODE_NOERROR, FLAG_TC, &[])
}

fn build_reply(q: &Query, rcode: u8, extra_flags: u16, answers: &[(u16, u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + q.qraw.len() + 32);
    let flags = FLAG_QR | (q.flags & FLAG_RD) | FLAG_RA | extra_flags | u16::from(rcode);
    header_bytes(&mut out, q.id, flags, [1, answers.len() as u16, 0, u16::from(q.edns.is_some())]);
    out.extend_from_slice(&q.qraw);
    for (rtype, ttl, rdata) in answers {
        out.extend_from_slice(&[0xC0, 0x0C]); // the name, as the question's
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    if let Some(edns) = q.edns {
        out.extend_from_slice(&opt_rr(EDNS_UDP_SIZE, edns.do_bit));
    }
    out
}

/// What is sent upstream for `q`: a fresh header (RD, plus the client's CD), the question
/// as received, and (`with_opt`) a new OPT record announcing 1232 bytes with the
/// client's DO bit. The client's own OPT record, with whatever options it carries
/// (client subnet, cookies, padding), is never forwarded.
pub fn upstream_query(q: &Query, id: u16, with_opt: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + q.qraw.len() + 11);
    header_bytes(&mut out, id, FLAG_RD | (q.flags & FLAG_CD), [1, 0, 0, u16::from(with_opt)]);
    out.extend_from_slice(&q.qraw);
    if with_opt {
        out.extend_from_slice(&opt_rr(EDNS_UDP_SIZE, q.do_bit()));
    }
    out
}

/// A plain recursive query for `name` (for the route probe and for tests).
pub fn simple_query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let name = Name::from_text(name)?;
    let mut out = Vec::new();
    header_bytes(&mut out, id, FLAG_RD, [1, 0, 0, 0]);
    out.extend_from_slice(name.wire());
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(out)
}

// ---- edits of answers -----------------------------------------------------------------

pub fn set_id(msg: &mut [u8], id: u16) {
    if let Some(slot) = msg.get_mut(0..2) {
        slot.copy_from_slice(&id.to_be_bytes());
    }
}

pub fn set_flags(msg: &mut [u8], flags: u16) {
    if let Some(slot) = msg.get_mut(2..4) {
        slot.copy_from_slice(&flags.to_be_bytes());
    }
}

fn set_ttl(msg: &mut [u8], rr: &Rr, ttl: u32) {
    if let Some(slot) = msg.get_mut(rr.ttl_off..rr.ttl_off + 4) {
        slot.copy_from_slice(&ttl.to_be_bytes());
    }
}

/// Replace every record's TTL (the OPT record's "TTL" field is flags: left alone) by
/// `f(ttl)`.
pub fn rewrite_ttls(msg: &mut [u8], parsed: &Parsed, f: impl Fn(u32) -> u32) {
    for rr in parsed.rrs.iter().filter(|rr| rr.rtype != TYPE_OPT) {
        set_ttl(msg, rr, f(rr.ttl));
    }
}

/// Cut a trailing OPT record off (a client that didn't send one must not get one).
/// An OPT in the middle of the message is left alone: removing it would shift what later
/// compression pointers point at.
pub fn strip_trailing_opt(msg: &mut Vec<u8>, parsed: &Parsed) -> bool {
    let Some(last) = parsed.rrs.last() else { return false };
    if last.rtype != TYPE_OPT || last.section != Section::Additional || last.start < HEADER_LEN || last.start > msg.len() {
        return false;
    }
    msg.truncate(last.start);
    if let Ok(ar) = be16(msg, 10) {
        if let Some(slot) = msg.get_mut(10..12) {
            slot.copy_from_slice(&ar.saturating_sub(1).to_be_bytes());
        }
    }
    true
}

/// The sinkhole's blocked answers, made unusable instead of pointing at the block page
/// (which isn't reachable away from the school): an A answer equal to `block_ip` becomes
/// 0.0.0.0, an AAAA answer equal to ::1 (when the answer is authoritative, and the
/// question was for A or AAAA) becomes ::. TTLs are capped at `ttl_cap`. True when
/// something changed.
pub fn rewrite_blocked(msg: &mut [u8], parsed: &Parsed, block_ip: Ipv4Addr, qtype: u16, ttl_cap: u32) -> bool {
    let authoritative = parsed.header.flags & FLAG_AA != 0;
    let mut changed = false;
    for rr in parsed.rrs.iter().filter(|rr| rr.section == Section::Answer && rr.class == CLASS_IN) {
        let Some(rdata) = msg.get(rr.rd_off..rr.rd_off + rr.rd_len) else { continue };
        let zeros = match rr.rtype {
            TYPE_A if rdata == block_ip.octets() => 4,
            TYPE_AAAA if authoritative && matches!(qtype, TYPE_A | TYPE_AAAA) && rdata == Ipv6Addr::LOCALHOST.octets() => 16,
            _ => continue,
        };
        if let Some(slot) = msg.get_mut(rr.rd_off..rr.rd_off + zeros) {
            slot.fill(0);
        }
        set_ttl(msg, rr, rr.ttl.min(ttl_cap));
        changed = true;
    }
    changed
}

/// The SOA record's MINIMUM field: the last 4 bytes of its rdata (RFC 1035 3.3.13).
pub fn soa_minimum(msg: &[u8], rr: &Rr) -> Option<u32> {
    if rr.rtype != TYPE_SOA || rr.rd_len < 22 {
        return None;
    }
    be32(msg, rr.rd_off + rr.rd_len - 4).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A header with the given counts, then `rest`.
    fn msg(flags: u16, counts: [u16; 4], rest: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        header_bytes(&mut m, 0x1234, flags, counts);
        m.extend_from_slice(rest);
        m
    }

    fn name_bytes(labels: &[&str]) -> Vec<u8> {
        let mut v = Vec::new();
        for l in labels {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }

    fn question(labels: &[&str], qtype: u16) -> Vec<u8> {
        let mut v = name_bytes(labels);
        v.extend_from_slice(&qtype.to_be_bytes());
        v.extend_from_slice(&1u16.to_be_bytes());
        v
    }

    fn rr(name: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut v = name.to_vec();
        v.extend_from_slice(&rtype.to_be_bytes());
        v.extend_from_slice(&1u16.to_be_bytes());
        v.extend_from_slice(&ttl.to_be_bytes());
        v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        v.extend_from_slice(rdata);
        v
    }

    #[test]
    fn names_are_lowercased_and_label_aware() {
        let a = Name::from_text("Dc1.AD.Example.org.").unwrap();
        assert_eq!(a, Name::from_text("dc1.ad.example.org").unwrap());
        assert_eq!(a.to_text(), "dc1.ad.example.org");
        let zone = Name::from_text("ad.example.org").unwrap();
        assert!(a.is_subdomain_of(&zone));
        assert!(zone.is_subdomain_of(&zone));
        assert!(!Name::from_text("bad.example.org").unwrap().is_subdomain_of(&zone));
        assert!(!Name::from_text("example.org").unwrap().is_subdomain_of(&zone));
        assert!(a.is_subdomain_of(&Name::from_text(".").unwrap()));
        assert!(Name::from_text(".").unwrap().is_root());
        for bad in ["", "a..b", ".a", &"x".repeat(64), &format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(63))] {
            assert_eq!(Name::from_text(bad), None, "{bad:?}");
        }
        assert!(Name::from_text(&"x".repeat(63)).is_some());
    }

    #[test]
    fn read_name_follows_pointers_backwards_only() {
        // question "a.example", then a record whose name is a pointer to offset 12
        let mut m = msg(0, [1, 1, 0, 0], &question(&["a", "example"], 1));
        let q_name_at = 12;
        m.extend_from_slice(&rr(&[0xC0, q_name_at as u8], 1, 60, &[1, 2, 3, 4]));
        let parsed = parse_message(&m).unwrap();
        assert_eq!(parsed.questions[0].name.to_text(), "a.example");
        assert_eq!(parsed.rrs.len(), 1);
        assert_eq!(parsed.rrs[0].ttl, 60);
        let (name, end) = read_name(&m, parsed.rrs[0].start).unwrap();
        assert_eq!(name.to_text(), "a.example");
        assert_eq!(end, parsed.rrs[0].start + 2, "the position after the pointer");
        // a suffix pointer: "b" + pointer to "example" inside the question name (offset 14)
        let mut m2 = msg(0, [1, 0, 0, 0], &question(&["a", "example"], 1));
        let at = m2.len();
        m2.extend_from_slice(&[1, b'b', 0xC0, 14]);
        let (n, e) = read_name(&m2, at).unwrap();
        assert_eq!(n.to_text(), "b.example");
        assert_eq!(e, at + 4);
    }

    #[test]
    fn bad_names_are_errors_not_panics() {
        let at = |m: &[u8], pos: usize| read_name(m, pos).is_err();
        // pointer to itself, to its own start, forward, into the header, past the end
        let base = msg(0, [1, 0, 0, 0], &question(&["a"], 1));
        let mut m = base.clone();
        let p = m.len();
        m.extend_from_slice(&[0xC0, p as u8]); // to itself
        assert!(at(&m, p));
        let mut m = base.clone();
        m.extend_from_slice(&[0xC0, (m.len() + 5) as u8]); // forward
        assert!(at(&m, base.len()));
        for target in [0u8, 3, 11] {
            let mut m = base.clone();
            m.extend_from_slice(&[0xC0, target]); // into the header
            assert!(at(&m, base.len()), "target {target}");
        }
        let mut m = base.clone();
        m.extend_from_slice(&[0xFF, 0xFF]); // far past the end
        assert!(at(&m, base.len()));
        // a loop between two pointers: the second points back at the first, which points forward
        let mut m = msg(0, [0, 0, 0, 0], &[0xC0, 14, 0xC0, 12]);
        assert!(at(&m, 12) && at(&m, 14));
        m.truncate(13); // cut in the middle of a pointer
        assert!(at(&m, 12));
        // reserved label types (01 and 10)
        assert!(at(&msg(0, [0; 4], &[0x40, 0]), 12));
        assert!(at(&msg(0, [0; 4], &[0x80, 0]), 12));
        // a label running past the end
        assert!(at(&msg(0, [0; 4], &[5, b'a', b'b']), 12));
        // no terminating zero
        assert!(at(&msg(0, [0; 4], &[1, b'a']), 12));
        // a start past the end
        assert!(at(&base, 9999));
    }

    #[test]
    fn name_and_label_limits() {
        // 63-byte labels are fine, 64 is a pointer-type byte (reserved or compressed)
        let l63 = "a".repeat(63);
        let good = msg(0, [0; 4], &name_bytes(&[&l63]));
        assert!(read_name(&good, 12).is_ok());
        let mut over = vec![64u8];
        over.extend(std::iter::repeat_n(b'a', 64));
        over.push(0);
        assert!(read_name(&msg(0, [0; 4], &over), 12).is_err());
        // 255 bytes exactly: 3 labels of 63 (64 each = 192) + 1 of 61 (62) + root = 255
        let l61 = "c".repeat(61);
        let exactly = name_bytes(&[&l63, &l63, &l63, &l61]);
        assert_eq!(exactly.len(), 255);
        assert!(read_name(&msg(0, [0; 4], &exactly), 12).is_ok());
        assert!(skip_name(&msg(0, [0; 4], &exactly), 12).is_ok());
        // 256 bytes: one more byte in the last label
        let l62 = "c".repeat(62);
        let too_long = name_bytes(&[&l63, &l63, &l63, &l62]);
        assert_eq!(too_long.len(), 256);
        assert!(read_name(&msg(0, [0; 4], &too_long), 12).is_err());
        assert!(skip_name(&msg(0, [0; 4], &too_long), 12).is_err());
        // a long chain of backwards pointers is bounded by the hop limit
        let mut chain = msg(0, [0; 4], &[0]);
        for i in 0..200usize {
            let target = if i == 0 { 12 } else { 13 + 2 * (i - 1) };
            chain.extend_from_slice(&[0xC0 | (target >> 8) as u8, target as u8]);
        }
        let last = 13 + 2 * 199;
        assert!(read_name(&chain, last).is_err(), "more than 64 hops");
        assert!(read_name(&chain, 13 + 2 * 10).is_ok(), "a few hops are fine");
    }

    #[test]
    fn messages_that_dont_add_up_are_refused() {
        assert!(parse_message(&[]).is_err());
        assert!(parse_message(&[0u8; 11]).is_err());
        // zero counts: a header alone is a valid (empty) message
        assert!(parse_message(&msg(0, [0; 4], &[])).is_ok());
        // counts larger than the bytes
        assert!(parse_message(&msg(0, [1, 0, 0, 0], &[])).is_err());
        assert!(parse_message(&msg(0, [0, 65535, 65535, 65535], &[0; 40])).is_err());
        assert!(parse_message(&msg(0, [65535, 0, 0, 0], &question(&["a"], 1))).is_err());
        // a record whose rdata runs past the end
        let mut m = msg(0, [1, 1, 0, 0], &question(&["a"], 1));
        let mut record = rr(&[0xC0, 12], 1, 10, &[1, 2, 3, 4]);
        record.truncate(record.len() - 2);
        m.extend_from_slice(&record);
        assert!(parse_message(&m).is_err());
        // an rdlength larger than what is left
        let mut m = msg(0, [1, 1, 0, 0], &question(&["a"], 1));
        let mut record = rr(&[0xC0, 12], 1, 10, &[1, 2, 3, 4]);
        let n = record.len();
        record[n - 5] = 0xFF;
        m.extend_from_slice(&record);
        assert!(parse_message(&m).is_err());
        // a question cut after its name
        assert!(parse_message(&msg(0, [1, 0, 0, 0], &name_bytes(&["a"]))).is_err());
        // every prefix of a good message is an error or fine, never a panic
        let mut full = msg(FLAG_QR, [1, 1, 0, 1], &question(&["www", "example", "org"], 1));
        full.extend_from_slice(&rr(&[0xC0, 12], 1, 300, &[9, 9, 9, 9]));
        full.extend_from_slice(&opt_rr(1232, true));
        assert!(parse_message(&full).is_ok());
        for cut in 0..full.len() {
            let _ = parse_message(&full[..cut]);
        }
        // and every single-byte corruption
        for i in 0..full.len() {
            let mut bad = full.clone();
            bad[i] = bad[i].wrapping_add(0x55);
            let _ = parse_message(&bad);
            bad[i] = 0xFF;
            let _ = parse_message(&bad);
        }
    }

    #[test]
    fn records_are_walked_with_their_ttls() {
        let mut m = msg(FLAG_QR | FLAG_AA, [1, 2, 1, 1], &question(&["x", "org"], 1));
        m.extend_from_slice(&rr(&[0xC0, 12], 1, 100, &[1, 1, 1, 1]));
        m.extend_from_slice(&rr(&[0xC0, 12], 1, 50, &[2, 2, 2, 2]));
        let mut soa = name_bytes(&["ns", "x", "org"]);
        soa.extend_from_slice(&name_bytes(&["h", "x", "org"]));
        for v in [1u32, 2, 3, 4, 77] {
            soa.extend_from_slice(&v.to_be_bytes());
        }
        m.extend_from_slice(&rr(&[0xC0, 12], TYPE_SOA, 900, &soa));
        m.extend_from_slice(&opt_rr(1232, false));
        let p = parse_message(&m).unwrap();
        assert_eq!(p.rrs.iter().map(|r| (r.section, r.rtype, r.ttl)).collect::<Vec<_>>(), vec![
            (Section::Answer, 1, 100),
            (Section::Answer, 1, 50),
            (Section::Authority, TYPE_SOA, 900),
            (Section::Additional, TYPE_OPT, 0),
        ]);
        assert_eq!(soa_minimum(&m, &p.rrs[2]), Some(77));
        assert_eq!(soa_minimum(&m, &p.rrs[0]), None);
        assert_eq!(p.header.rcode(), 0);
        assert_eq!(p.qend, 12 + 7 + 4);
    }

    #[test]
    fn queries_are_checked() {
        let good = msg(FLAG_RD, [1, 0, 0, 0], &question(&["Example", "org"], 28));
        let q = parse_query(&good).unwrap();
        assert_eq!((q.id, q.question.qtype, q.question.qclass), (0x1234, 28, 1));
        assert_eq!(q.question.name.to_text(), "example.org");
        assert_eq!(q.qraw, &good[12..], "the question is kept as received (case too)");
        assert_eq!(q.edns, None);

        // too short or an answer: dropped
        assert_eq!(parse_query(&[1, 2, 3]), Err(QueryError::Drop));
        assert_eq!(parse_query(&msg(FLAG_QR, [1, 0, 0, 0], &question(&["a"], 1))), Err(QueryError::Drop));
        let formerr = |m: Vec<u8>| matches!(parse_query(&m), Err(QueryError::Reply { rcode: RCODE_FORMERR, id: 0x1234, .. }));
        assert!(formerr(msg(0, [0, 0, 0, 0], &[])), "no question");
        assert!(formerr(msg(0, [2, 0, 0, 0], &[question(&["a"], 1), question(&["b"], 1)].concat())), "two questions");
        assert!(formerr(msg(0, [1, 1, 0, 0], &[question(&["a"], 1), rr(&[0xC0, 12], 1, 1, &[1, 2, 3, 4])].concat())), "an answer in a query");
        assert!(formerr(msg(0, [1, 0, 0, 0], &question(&["a"], 1)[..3])), "truncated");
        assert!(matches!(
            parse_query(&msg(2 << 11, [1, 0, 0, 0], &question(&["a"], 1))),
            Err(QueryError::Reply { rcode: RCODE_NOTIMP, .. })
        ));

        // EDNS: sizes and the DO bit; two OPT records or a version other than 0 are errors
        let with_opt = |opts: &[Vec<u8>]| {
            let mut m = msg(FLAG_RD, [1, 0, 0, opts.len() as u16], &question(&["a"], 1));
            for o in opts {
                m.extend_from_slice(o);
            }
            m
        };
        let q = parse_query(&with_opt(&[opt_rr(4096, true).to_vec()])).unwrap();
        assert_eq!(q.edns, Some(Edns { udp_size: 4096, do_bit: true }));
        assert!(q.do_bit());
        let q = parse_query(&with_opt(&[opt_rr(512, false).to_vec()])).unwrap();
        assert_eq!(q.edns, Some(Edns { udp_size: 512, do_bit: false }));
        assert!(formerr(with_opt(&[opt_rr(1232, false).to_vec(), opt_rr(1232, false).to_vec()])));
        let mut v1 = opt_rr(1232, false);
        v1[6] = 1;
        assert!(formerr(with_opt(&[v1.to_vec()])));
    }

    #[test]
    fn upstream_queries_carry_no_client_options() {
        // a client query with an OPT that holds an EDNS client-subnet option
        let mut m = msg(FLAG_RD | FLAG_CD, [1, 0, 0, 1], &question(&["a", "org"], 1));
        let mut opt = vec![0, 0, 41, 0x10, 0x00, 0, 0, 0x80, 0, 0, 8, 0, 8, 0, 4, 0, 1, 24, 0];
        let rdlen = (opt.len() - 11) as u16;
        opt[9..11].copy_from_slice(&rdlen.to_be_bytes());
        m.extend_from_slice(&opt);
        let q = parse_query(&m).unwrap();
        let up = upstream_query(&q, 0xBEEF, true);
        let p = parse_message(&up).unwrap();
        assert_eq!((p.header.id, p.header.flags), (0xBEEF, FLAG_RD | FLAG_CD));
        assert_eq!(p.rrs.len(), 1);
        assert_eq!((p.rrs[0].rtype, p.rrs[0].class, p.rrs[0].rd_len), (TYPE_OPT, EDNS_UDP_SIZE, 0), "no options");
        assert_eq!(p.rrs[0].ttl & 0x8000, 0x8000, "DO is the client's");
        assert_eq!(&up[12..p.qend], q.qraw.as_slice());
        let plain = upstream_query(&q, 1, false);
        assert_eq!(parse_message(&plain).unwrap().rrs.len(), 0);
        assert_eq!(plain.len(), 12 + q.qraw.len());
    }

    #[test]
    fn replies_made_here_parse_back() {
        let m = msg(FLAG_RD, [1, 0, 0, 0], &question(&["a", "org"], 1));
        let q = parse_query(&m).unwrap();
        let r = reply_for(&q, RCODE_NOERROR, &[(TYPE_A, 60, vec![1, 2, 3, 4])]);
        let p = parse_message(&r).unwrap();
        assert_eq!((p.header.id, p.header.flags & FLAG_QR, p.header.flags & FLAG_RD, p.header.rcode()), (0x1234, FLAG_QR, FLAG_RD, 0));
        assert_eq!(p.rrs.len(), 1);
        assert_eq!(read_name(&r, p.rrs[0].start).unwrap().0.to_text(), "a.org");
        let nx = parse_message(&reply_for(&q, RCODE_NXDOMAIN, &[])).unwrap();
        assert_eq!(nx.header.rcode(), 3);
        let tc = parse_message(&truncated_reply(&q)).unwrap();
        assert_eq!((tc.header.flags & FLAG_TC, tc.header.an, tc.questions.len()), (FLAG_TC, 0, 1));
        let e = error_reply(7, FLAG_RD, RCODE_FORMERR);
        assert_eq!((e.len(), parse_header(&e).unwrap().rcode(), parse_header(&e).unwrap().id), (12, 1, 7));
        // an OPT is added only for clients that had one
        let mut with = m.clone();
        with[11] = 1;
        with.extend_from_slice(&opt_rr(4096, true));
        let q2 = parse_query(&with).unwrap();
        let p = parse_message(&reply_for(&q2, 0, &[])).unwrap();
        assert_eq!(p.rrs.len(), 1);
        assert_eq!(p.rrs[0].rtype, TYPE_OPT);
    }

    #[test]
    fn answers_are_edited_in_place() {
        let mut m = msg(FLAG_QR | FLAG_AA, [1, 2, 0, 1], &question(&["blocked", "org"], 1));
        m.extend_from_slice(&rr(&[0xC0, 12], TYPE_A, 60, &[10, 0, 0, 5]));
        m.extend_from_slice(&rr(&[0xC0, 12], TYPE_A, 60, &[93, 184, 216, 34]));
        m.extend_from_slice(&opt_rr(1232, false));
        let p = parse_message(&m).unwrap();
        let before = m.len();

        let mut edited = m.clone();
        rewrite_ttls(&mut edited, &p, |t| t.min(7));
        let p2 = parse_message(&edited).unwrap();
        assert_eq!(p2.rrs.iter().map(|r| r.ttl).collect::<Vec<_>>(), vec![7, 7, 0], "the OPT's flags are not a TTL");

        assert!(rewrite_blocked(&mut edited, &p, Ipv4Addr::new(10, 0, 0, 5), TYPE_A, 30));
        let p3 = parse_message(&edited).unwrap();
        assert_eq!(&edited[p3.rrs[0].rd_off..p3.rrs[0].rd_off + 4], &[0, 0, 0, 0]);
        assert_eq!(p3.rrs[0].ttl, 30, "capped (from the original 60)");
        assert_eq!(&edited[p3.rrs[1].rd_off..p3.rrs[1].rd_off + 4], &[93, 184, 216, 34], "another address is untouched");

        set_id(&mut edited, 9);
        assert_eq!(parse_header(&edited).unwrap().id, 9);
        assert!(strip_trailing_opt(&mut edited, &p));
        assert_eq!(edited.len(), before - 11);
        let p4 = parse_message(&edited).unwrap();
        assert_eq!((p4.header.ar, p4.rrs.len()), (0, 2));
        assert!(!strip_trailing_opt(&mut edited, &p4), "nothing left to strip");
    }

    #[test]
    fn blocked_aaaa_needs_the_authoritative_flag_and_an_address_question() {
        let build = |flags: u16, qtype: u16| {
            let mut m = msg(flags, [1, 1, 0, 0], &question(&["blocked", "org"], qtype));
            m.extend_from_slice(&rr(&[0xC0, 12], TYPE_AAAA, 60, &Ipv6Addr::LOCALHOST.octets()));
            m
        };
        let ip = Ipv4Addr::new(10, 0, 0, 5);
        let run = |m: &mut Vec<u8>, qtype| {
            let p = parse_message(m).unwrap();
            let changed = rewrite_blocked(m, &p, ip, qtype, 60);
            (changed, parse_message(m).map(|p| m[p.rrs[0].rd_off..p.rrs[0].rd_off + 16].to_vec()).unwrap())
        };
        let mut m = build(FLAG_QR | FLAG_AA, TYPE_AAAA);
        assert_eq!(run(&mut m, TYPE_AAAA), (true, vec![0; 16]));
        let mut m = build(FLAG_QR, TYPE_AAAA);
        let (changed, data) = run(&mut m, TYPE_AAAA);
        assert!(!changed && data == Ipv6Addr::LOCALHOST.octets(), "not authoritative: a real ::1");
        let mut m = build(FLAG_QR | FLAG_AA, 16);
        assert!(!run(&mut m, 16).0, "a TXT question");
    }
}
