// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The resolver's answer cache.
//!
//! * Key: (lowercased name, type, class, DO bit).
//! * Lifetime (`lifetime`): a positive answer lives as long as its shortest record TTL,
//!   at least 5 s (`POSITIVE_FLOOR`) and at most 30 s (`MAX_TTL_S`); a negative answer
//!   (NXDOMAIN, NODATA) as long as `min(SOA TTL, SOA MINIMUM)` (RFC 2308), at most 30 s, or 5 s
//!   when the answer has no SOA; SERVFAIL, REFUSED and the like 5 s; a truncated (TC)
//!   answer never. Answers of a rule zone (`rule = true`) have no floor and no failure
//!   caching: they are as fresh as their server says.
//! * Hits count the TTLs down (`Resolver` does that: it rewrites every record's TTL to
//!   what is left), and an entry is gone when its lifetime is over.
//! * At most `MAX_ENTRIES`; when full the oldest entry goes. The whole cache is cleared
//!   when the network or the route class changes (see resolver.rs).
//! * The clock is injected (`Clock`) so tests can move time.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use super::packet::{self, Name, Parsed, Query, Section, FLAG_TC, RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_OPT, TYPE_SOA};

pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

pub const MAX_ENTRIES: usize = 4096;
pub const POSITIVE_FLOOR: u32 = 5;
/// The longest any TTL the agent keeps or hands out (to Windows' own DNS cache too) may be.
/// Blocking changes must reach the PCs within seconds, and a school's PCs asking again every
/// 30 s costs next to nothing.
pub const MAX_TTL_S: u32 = 30;
/// A negative answer without a SOA, and any failure answer.
pub const SHORT_TTL: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
    pub do_bit: bool,
}

impl Key {
    pub fn of(q: &Query) -> Key {
        Key { name: q.question.name.clone(), qtype: q.question.qtype, qclass: q.question.qclass, do_bit: q.do_bit() }
    }
}

/// How long `msg` (parsed as `parsed`) may be kept, in seconds; 0 = not at all.
pub fn lifetime(parsed: &Parsed, msg: &[u8], rule: bool) -> u32 {
    if parsed.header.flags & FLAG_TC != 0 {
        return 0;
    }
    match parsed.header.rcode() {
        RCODE_NOERROR | RCODE_NXDOMAIN => {
            let answers = || parsed.rrs.iter().filter(|rr| rr.section == Section::Answer && rr.rtype != TYPE_OPT);
            if parsed.header.rcode() == RCODE_NOERROR && answers().next().is_some() {
                let shortest = answers().map(|rr| rr.ttl).min().unwrap_or(0);
                return if rule { shortest.min(MAX_TTL_S) } else { shortest.clamp(POSITIVE_FLOOR, MAX_TTL_S) };
            }
            let soa = parsed.rrs.iter().find(|rr| rr.section == Section::Authority && rr.rtype == TYPE_SOA);
            let ttl = match soa {
                Some(soa) => packet::soa_minimum(msg, soa).map_or(soa.ttl, |min| min.min(soa.ttl)),
                None if rule => 0,
                None => SHORT_TTL,
            };
            ttl.min(MAX_TTL_S)
        }
        _ if rule => 0,
        _ => SHORT_TTL,
    }
}

struct Entry {
    bytes: Vec<u8>,
    stored: Instant,
    lifetime: u32,
    /// Learned on the LAN route (Some(true)), on another route (Some(false)), or from a
    /// rule zone's server (None: independent of the route). Only served to the same kind.
    lan: Option<bool>,
    seq: u64,
}

/// A cache hit: the stored message and how much of its life is left.
pub struct Hit {
    pub bytes: Vec<u8>,
    /// Whole seconds left (at least 1).
    pub remaining: u32,
}

pub struct Cache {
    entries: HashMap<Key, Entry>,
    order: VecDeque<(Key, u64)>,
    next_seq: u64,
    max: usize,
}

impl Cache {
    pub fn new(max: usize) -> Self {
        Self { entries: HashMap::new(), order: VecDeque::new(), next_seq: 0, max: max.max(1) }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    /// `lan`: which kind of route is in use now (an entry of the other kind is a miss).
    pub fn get(&mut self, key: &Key, now: Instant, lan: bool) -> Option<Hit> {
        let entry = self.entries.get(key)?;
        let elapsed = now.saturating_duration_since(entry.stored).as_secs();
        if elapsed >= u64::from(entry.lifetime) {
            self.entries.remove(key);
            return None;
        }
        if entry.lan.is_some_and(|l| l != lan) {
            return None;
        }
        Some(Hit { bytes: entry.bytes.clone(), remaining: (u64::from(entry.lifetime) - elapsed) as u32 })
    }

    /// Keep `bytes` for `lifetime` seconds (0: don't).
    pub fn put(&mut self, key: Key, bytes: Vec<u8>, lifetime: u32, now: Instant, lan: Option<bool>) {
        if lifetime == 0 {
            self.entries.remove(&key);
            return;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.entries.insert(key.clone(), Entry { bytes, stored: now, lifetime, lan, seq });
        self.order.push_back((key, seq));
        while self.entries.len() > self.max {
            let Some((old, old_seq)) = self.order.pop_front() else { break };
            if self.entries.get(&old).is_some_and(|e| e.seq == old_seq) {
                self.entries.remove(&old);
            }
        }
        // the order list also holds replaced and expired entries: keep it from growing forever
        if self.order.len() > self.max * 4 {
            let entries = &self.entries;
            self.order.retain(|(k, s)| entries.get(k).is_some_and(|e| e.seq == *s));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::dns::packet::{parse_message, FLAG_QR};
    use std::time::Duration;

    fn key(name: &str, qtype: u16, do_bit: bool) -> Key {
        Key { name: Name::from_text(name).unwrap(), qtype, qclass: 1, do_bit }
    }

    fn answer(flags: u16, answers: &[u32], soa: Option<(u32, u32)>) -> Vec<u8> {
        let q = packet::simple_query(1, "x.org", 1).unwrap();
        let mut m = q.clone();
        m[2..4].copy_from_slice(&(FLAG_QR | flags).to_be_bytes());
        m[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
        m[8..10].copy_from_slice(&u16::from(soa.is_some()).to_be_bytes());
        for ttl in answers {
            m.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
            m.extend_from_slice(&ttl.to_be_bytes());
            m.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
        }
        if let Some((ttl, minimum)) = soa {
            let mut rdata = vec![0, 0]; // two empty names
            for v in [1u32, 2, 3, 4, minimum] {
                rdata.extend_from_slice(&v.to_be_bytes());
            }
            m.extend_from_slice(&[0xC0, 12, 0, 6, 0, 1]);
            m.extend_from_slice(&ttl.to_be_bytes());
            m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            m.extend_from_slice(&rdata);
        }
        m
    }

    fn life(msg: &[u8], rule: bool) -> u32 {
        lifetime(&parse_message(msg).unwrap(), msg, rule)
    }

    #[test]
    fn positive_lifetimes_have_a_floor_and_a_cap() {
        assert_eq!(life(&answer(0, &[300, 20], None), false), 20, "the shortest record");
        assert_eq!(life(&answer(0, &[1], None), false), POSITIVE_FLOOR, "floor");
        assert_eq!(life(&answer(0, &[0], None), false), POSITIVE_FLOOR, "TTL 0 is floored too");
        assert_eq!(life(&answer(0, &[86_400], None), false), MAX_TTL_S, "cap");
        // a rule zone's answers: no floor
        assert_eq!(life(&answer(0, &[1], None), true), 1);
        assert_eq!(life(&answer(0, &[0], None), true), 0);
        assert_eq!(life(&answer(0, &[86_400], None), true), MAX_TTL_S);
    }

    #[test]
    fn negative_lifetimes_come_from_the_soa() {
        // NXDOMAIN (rcode 3) and NODATA (rcode 0, no answers): min(SOA TTL, MINIMUM), at most 30
        assert_eq!(life(&answer(3, &[], Some((900, 20))), false), 20);
        assert_eq!(life(&answer(3, &[], Some((30, 600))), false), 30);
        assert_eq!(life(&answer(3, &[], Some((300, 300))), false), MAX_TTL_S, "capped at 30 s");
        assert_eq!(life(&answer(3, &[], Some((9000, 9000))), false), MAX_TTL_S);
        assert_eq!(life(&answer(0, &[], Some((120, 25))), false), 25, "NODATA");
        assert_eq!(life(&answer(3, &[], None), false), SHORT_TTL, "no SOA");
        assert_eq!(life(&answer(3, &[], Some((0, 100))), false), 0);
        assert_eq!(life(&answer(3, &[], None), true), 0, "a rule zone's: no SOA, no cache");
    }

    #[test]
    fn failures_are_short_and_truncated_answers_never_kept() {
        assert_eq!(life(&answer(2, &[], None), false), SHORT_TTL, "SERVFAIL");
        assert_eq!(life(&answer(5, &[], None), false), SHORT_TTL, "REFUSED");
        assert_eq!(life(&answer(2, &[], None), true), 0, "a rule zone's failure isn't kept");
        assert_eq!(life(&answer(FLAG_TC, &[60], None), false), 0, "TC");
    }

    #[test]
    fn entries_count_down_and_expire_with_the_injected_clock() {
        let t0 = Instant::now();
        let mut cache = Cache::new(10);
        let k = key("x.org", 1, false);
        cache.put(k.clone(), vec![1, 2, 3], 60, t0, Some(true));
        assert_eq!(cache.get(&k, t0, true).unwrap().remaining, 60);
        assert_eq!(cache.get(&k, t0 + Duration::from_secs(10), true).unwrap().remaining, 50);
        assert_eq!(cache.get(&k, t0 + Duration::from_millis(59_900), true).unwrap().remaining, 1, "never 0 while served");
        assert!(cache.get(&k, t0 + Duration::from_secs(60), true).is_none(), "expired");
        assert_eq!(cache.len(), 0, "and gone");
        // lifetime 0 is not stored
        cache.put(k.clone(), vec![1], 0, t0, None);
        assert!(cache.get(&k, t0, true).is_none());
    }

    #[test]
    fn keys_tell_names_types_classes_and_do_apart() {
        let t0 = Instant::now();
        let mut cache = Cache::new(10);
        cache.put(key("x.org", 1, false), vec![1], 60, t0, None);
        assert!(cache.get(&key("X.ORG", 1, false), t0, false).is_some(), "names are lowercased: case-insensitive");
        assert!(cache.get(&key("x.org", 28, false), t0, false).is_none(), "another type");
        assert!(cache.get(&key("x.org", 1, true), t0, false).is_none(), "another DO bit");
        assert!(cache.get(&Key { qclass: 3, ..key("x.org", 1, false) }, t0, false).is_none(), "another class");
        assert!(cache.get(&key("y.org", 1, false), t0, false).is_none());
        assert!(cache.get(&key("x.org", 1, false), t0, false).is_some());
    }

    #[test]
    fn entries_of_the_other_route_kind_are_not_served() {
        let t0 = Instant::now();
        let mut cache = Cache::new(10);
        let k = key("x.org", 1, false);
        cache.put(k.clone(), vec![1], 60, t0, Some(true));
        assert!(cache.get(&k, t0, false).is_none(), "learned on the LAN, not served elsewhere");
        assert!(cache.get(&k, t0, true).is_some());
        cache.put(k.clone(), vec![2], 60, t0, None);
        assert!(cache.get(&k, t0, false).is_some() && cache.get(&k, t0, true).is_some(), "None: any route");
    }

    #[test]
    fn the_oldest_entry_goes_first_when_full() {
        let t0 = Instant::now();
        let mut cache = Cache::new(3);
        for i in 0..3 {
            cache.put(key(&format!("n{i}.org"), 1, false), vec![i], 60, t0, None);
        }
        // replacing n0 makes it the newest
        cache.put(key("n0.org", 1, false), vec![9], 60, t0, None);
        cache.put(key("n3.org", 1, false), vec![3], 60, t0, None);
        assert_eq!(cache.len(), 3);
        assert!(cache.get(&key("n1.org", 1, false), t0, false).is_none(), "the oldest one went");
        for n in ["n0.org", "n2.org", "n3.org"] {
            assert!(cache.get(&key(n, 1, false), t0, false).is_some(), "{n}");
        }
        cache.clear();
        assert_eq!(cache.len(), 0);
        // many replacements don't grow the bookkeeping without bound
        for _ in 0..1000 {
            cache.put(key("same.org", 1, false), vec![1], 60, t0, None);
        }
        assert!(cache.order.len() <= 3 * 4 + 1);
    }

    #[test]
    fn it_is_bounded_by_default_size() {
        let t0 = Instant::now();
        let mut cache = Cache::new(MAX_ENTRIES);
        for i in 0..(MAX_ENTRIES + 100) {
            cache.put(key(&format!("n{i}.org"), 1, false), vec![], 60, t0, None);
        }
        assert_eq!(cache.len(), MAX_ENTRIES);
    }
}
