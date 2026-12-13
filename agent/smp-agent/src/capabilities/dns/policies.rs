// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The browsers' own secure DNS (DNS over HTTPS) bypasses the PC's DNS settings, so the
//! resolver switches it off by machine policy (HKLM, the places the browsers read their
//! enterprise policies from):
//!
//! | browser | key | value | data |
//! |---|---|---|---|
//! | Chrome  | `SOFTWARE\Policies\Google\Chrome` | `DnsOverHttpsMode` | REG_SZ `off` |
//! | Edge    | `SOFTWARE\Policies\Microsoft\Edge` | `DnsOverHttpsMode` | REG_SZ `off` |
//! | Firefox | `SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS` | `Enabled` | REG_DWORD 0 |
//! | Firefox | the same | `Locked` | REG_DWORD 1 |
//! | Brave   | `SOFTWARE\Policies\BraveSoftware\Brave` | `DnsOverHttpsMode` | REG_SZ `off` |
//! | Brave   | the same | `TorDisabled` | REG_DWORD 1 (Tor windows resolve names at the exit node) |
//! | Vivaldi | `SOFTWARE\Policies\Vivaldi` | `DnsOverHttpsMode` | REG_SZ `off` |
//!
//! Opera reads no machine policy (no key to write): nothing is added for it.
//!
//! The school's block list for the browsers (`apply_blocklist`): a site that is blocked by DNS
//! alone and speaks HTTPS with HSTS shows the browser's certificate error, not SMP's block
//! page. With the same domains in the browsers' own block lists, they show their "blocked by
//! your organization" page whatever the DNS says. Each list is a registry key with the values
//! `1`, `2`, ... (REG_SZ); the format of an entry differs:
//!
//! | browser | key | entry for `example.com` and its subdomains | that name only |
//! |---|---|---|---|
//! | Chrome  | `SOFTWARE\Policies\Google\Chrome\URLBlocklist` | `example.com` | `.example.com` |
//! | Edge    | `SOFTWARE\Policies\Microsoft\Edge\URLBlocklist` | `example.com` | `.example.com` |
//! | Firefox | `SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter\Block` | `*://*.example.com/*` | `*://example.com/*` |
//! | Brave   | `SOFTWARE\Policies\BraveSoftware\Brave\URLBlocklist` | `example.com` | `.example.com` |
//! | Vivaldi | `SOFTWARE\Policies\Vivaldi\URLBlocklist` | `example.com` | `.example.com` |
//!
//! **Allow only** (`allow_only` in the config, config.rs): the lists get a block-everything entry
//! and the allowed names as exceptions, and with the same marked-values mechanism, so they go away
//! with the mode (a list with no entries is taken away, `apply_blocklist`):
//!
//! | browser | key | block everything | exception for `example.com` and its subdomains |
//! |---|---|---|---|
//! | Chrome  | `SOFTWARE\Policies\Google\Chrome\URLAllowlist` | `*` in `URLBlocklist` | `example.com` |
//! | Edge    | `SOFTWARE\Policies\Microsoft\Edge\URLAllowlist` | `*` in `URLBlocklist` | `example.com` |
//! | Firefox | `SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter\Exceptions` | `<all_urls>` in `Block` | `*://*.example.com/*` |
//! | Brave   | `SOFTWARE\Policies\BraveSoftware\Brave\URLAllowlist` | `*` in `URLBlocklist` | `example.com` |
//! | Vivaldi | `SOFTWARE\Policies\Vivaldi\URLAllowlist` | `*` in `URLBlocklist` | `example.com` |
//!
//! The school's own block list stays in the block lists beside the `*` (a more specific entry
//! wins in the Chromium browsers, so a blocked subdomain of an allowed domain stays blocked).
//! At most 1000 entries per list: the block-all entry comes first and so survives a cut.
//!
//! **Bookmarks** (`allow_only.bookmarks`, config.rs, `apply_bookmarks`): while the mode has bookmarks, the browsers
//! get a managed bookmarks folder "SMP" and a bookmarks bar that is always shown (the students can't search for the
//! allowed sites). The list is JSON text, `[{"toplevel_name":"SMP"},{"name":"example.com","url":"https://example.com/"}]`,
//! built with serde_json (Firefox takes the same shape). They go away with the mode, like the lists:
//!
//! | browser | key | list (REG_SZ JSON) | bar |
//! |---|---|---|---|
//! | Chrome  | `SOFTWARE\Policies\Google\Chrome` | `ManagedBookmarks` | `BookmarkBarEnabled` REG_DWORD 1 |
//! | Edge    | `SOFTWARE\Policies\Microsoft\Edge` | `ManagedFavorites` | `FavoritesBarEnabled` REG_DWORD 1 |
//! | Brave   | `SOFTWARE\Policies\BraveSoftware\Brave` | `ManagedBookmarks` | `BookmarkBarEnabled` REG_DWORD 1 |
//! | Vivaldi | `SOFTWARE\Policies\Vivaldi` | `ManagedBookmarks` | `BookmarkBarEnabled` REG_DWORD 1 |
//! | Firefox | `SOFTWARE\Policies\Mozilla\Firefox` | `ManagedBookmarks` | `DisplayBookmarksToolbar` REG_SZ `always` |
//!
//! The JSON value's marker holds a fingerprint of the JSON; the bar value's marker holds its data, as in the table
//! at the top. A value that exists and isn't ours (the school's) is left alone and reported; the bar is only
//! written when the list is ours.
//!
//! (Chrome, Edge, Brave and Vivaldi: a host without a leading dot also covers its subdomains, with the dot it is
//! that exact host only; at most 1000 entries. Firefox: a match pattern `*.host` is the host and
//! its subdomains; at most 1000 entries.) A list key belongs to us only while it holds exactly
//! what we wrote: `HKLM\SOFTWARE\SMP\AgentDnsPolicies` has one value per browser, `ok:<count>:
//! <fingerprint of the values>`, or `writing` while we are changing the list (a crash in the
//! middle must not make the half-written list look foreign). A key that exists and isn't ours
//! (the school's group policy, a value set by hand) is never touched, only reported. A change
//! of the list rewrites the values that differ and deletes the others (the ones beyond the new
//! count); taking it away deletes the values and the key.
//!
//! Rules (`apply`, plain functions over `PolicyOps`, tested on Linux):
//!   * on: a value is written only when it does not exist. An existing value belongs to
//!     the school's group policy (or the user's): it is left alone and reported.
//!   * what we wrote is recorded in `HKLM\SOFTWARE\SMP\AgentDnsPolicies` (one value per
//!     policy value, holding the data we wrote);
//!   * off: a value we recorded is deleted only when it still holds exactly what we wrote
//!     (someone changed it since: it isn't ours any more); the record goes either way.

use std::borrow::Cow;

use sha2::{Digest, Sha256};

use super::config::{BrowserBlock, ALL_URLS, MAX_BROWSER_ENTRIES};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    Str(Cow<'static, str>),
    Dword(u32),
    /// A value of some other type (binary, expandable string...): never equal to what we write.
    #[cfg_attr(not(windows), allow(dead_code))] // only the registry reads such values
    Other,
}

impl Data {
    /// A string value (const: the table below).
    pub const fn s(text: &'static str) -> Data {
        Data::Str(Cow::Borrowed(text))
    }

    /// The text recorded in the marker key.
    pub fn marker(&self) -> String {
        match self {
            Data::Str(s) => s.to_string(),
            Data::Dword(d) => d.to_string(),
            Data::Other => String::new(),
        }
    }
}

pub struct Policy {
    /// The name of the value in the marker key.
    pub mark: &'static str,
    pub key: &'static str,
    pub name: &'static str,
    pub data: Data,
}

#[cfg_attr(not(windows), allow(dead_code))] // the registry key of the Windows backend
pub const MARKER_KEY: &str = r"SOFTWARE\SMP\AgentDnsPolicies";

pub const POLICIES: [Policy; 7] = [
    Policy { mark: "chrome_doh_mode", key: r"SOFTWARE\Policies\Google\Chrome", name: "DnsOverHttpsMode", data: Data::s("off") },
    Policy { mark: "edge_doh_mode", key: r"SOFTWARE\Policies\Microsoft\Edge", name: "DnsOverHttpsMode", data: Data::s("off") },
    Policy { mark: "firefox_doh_enabled", key: r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", name: "Enabled", data: Data::Dword(0) },
    Policy { mark: "firefox_doh_locked", key: r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", name: "Locked", data: Data::Dword(1) },
    // new browsers go at the end: a PC upgrading has no marker for them yet and gets them written
    Policy { mark: "brave_doh_mode", key: r"SOFTWARE\Policies\BraveSoftware\Brave", name: "DnsOverHttpsMode", data: Data::s("off") },
    Policy { mark: "brave_tor_disabled", key: r"SOFTWARE\Policies\BraveSoftware\Brave", name: "TorDisabled", data: Data::Dword(1) },
    Policy { mark: "vivaldi_doh_mode", key: r"SOFTWARE\Policies\Vivaldi", name: "DnsOverHttpsMode", data: Data::s("off") },
];

/// One browser's block list.
pub struct ListPolicy {
    /// The name of the value in the marker key.
    pub mark: &'static str,
    pub key: &'static str,
    /// An allow list (exceptions, for the entries with `allow`), not a block list.
    pub allow: bool,
    /// An entry's text for a domain.
    pub entry: fn(&BrowserBlock) -> String,
}

/// The Chromium browsers: "example.com" (with subdomains), ".example.com" (that host only).
fn url_filter(b: &BrowserBlock) -> String {
    if b.exact { format!(".{}", b.host) } else { b.host.clone() }
}

/// Firefox's match pattern: "*.example.com" is the host and its subdomains.
fn match_pattern(b: &BrowserBlock) -> String {
    if b.host == ALL_URLS {
        "<all_urls>".into()
    } else if b.exact { format!("*://{}/*", b.host) } else { format!("*://*.{}/*", b.host) }
}

pub const LISTS: [ListPolicy; 10] = [
    ListPolicy { mark: "chrome_url_blocklist", key: r"SOFTWARE\Policies\Google\Chrome\URLBlocklist", allow: false, entry: url_filter },
    ListPolicy { mark: "edge_url_blocklist", key: r"SOFTWARE\Policies\Microsoft\Edge\URLBlocklist", allow: false, entry: url_filter },
    ListPolicy { mark: "firefox_website_filter", key: r"SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter\Block", allow: false, entry: match_pattern },
    ListPolicy { mark: "brave_url_blocklist", key: r"SOFTWARE\Policies\BraveSoftware\Brave\URLBlocklist", allow: false, entry: url_filter },
    ListPolicy { mark: "vivaldi_url_blocklist", key: r"SOFTWARE\Policies\Vivaldi\URLBlocklist", allow: false, entry: url_filter },
    ListPolicy { mark: "chrome_url_allowlist", key: r"SOFTWARE\Policies\Google\Chrome\URLAllowlist", allow: true, entry: url_filter },
    ListPolicy { mark: "edge_url_allowlist", key: r"SOFTWARE\Policies\Microsoft\Edge\URLAllowlist", allow: true, entry: url_filter },
    ListPolicy { mark: "firefox_website_exceptions", key: r"SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter\Exceptions", allow: true, entry: match_pattern },
    ListPolicy { mark: "brave_url_allowlist", key: r"SOFTWARE\Policies\BraveSoftware\Brave\URLAllowlist", allow: true, entry: url_filter },
    ListPolicy { mark: "vivaldi_url_allowlist", key: r"SOFTWARE\Policies\Vivaldi\URLAllowlist", allow: true, entry: url_filter },
];

/// One browser's managed bookmarks: a JSON list and the value that shows the bar (`bar.data`).
pub struct BookmarkPolicy {
    /// The name of the list's value in the marker key (`bar.mark` is the bar's).
    pub mark: &'static str,
    /// The list's value name in `bar.key`.
    pub name: &'static str,
    pub bar: Policy,
}

const fn bookmark_policy(mark: &'static str, bar_mark: &'static str, key: &'static str, name: &'static str, bar_name: &'static str, bar: Data) -> BookmarkPolicy {
    BookmarkPolicy { mark, name, bar: Policy { mark: bar_mark, key, name: bar_name, data: bar } }
}

pub const BOOKMARKS: [BookmarkPolicy; 5] = [
    bookmark_policy("chrome_managed_bookmarks", "chrome_bookmark_bar", r"SOFTWARE\Policies\Google\Chrome", "ManagedBookmarks", "BookmarkBarEnabled", Data::Dword(1)),
    bookmark_policy("edge_managed_favorites", "edge_favorites_bar", r"SOFTWARE\Policies\Microsoft\Edge", "ManagedFavorites", "FavoritesBarEnabled", Data::Dword(1)),
    bookmark_policy("brave_managed_bookmarks", "brave_bookmark_bar", r"SOFTWARE\Policies\BraveSoftware\Brave", "ManagedBookmarks", "BookmarkBarEnabled", Data::Dword(1)),
    bookmark_policy("vivaldi_managed_bookmarks", "vivaldi_bookmark_bar", r"SOFTWARE\Policies\Vivaldi", "ManagedBookmarks", "BookmarkBarEnabled", Data::Dword(1)),
    bookmark_policy("firefox_managed_bookmarks", "firefox_bookmarks_toolbar", r"SOFTWARE\Policies\Mozilla\Firefox", "ManagedBookmarks", "DisplayBookmarksToolbar", Data::s("always")),
];

/// The registry (HKLM), as thin as it can be.
pub trait PolicyOps {
    /// The value's data, if it exists (a string or a DWORD).
    fn get(&self, key: &str, name: &str) -> Option<Data>;
    fn set(&self, key: &str, name: &str, data: &Data) -> Result<(), String>;
    fn delete(&self, key: &str, name: &str);
    /// All the values of a key (sorted by name), or None if the key doesn't exist.
    fn list(&self, key: &str) -> Option<Vec<(String, Data)>>;
    /// Remove a key that has no values left (and no subkeys: otherwise nothing happens).
    fn delete_key(&self, key: &str);
    fn get_mark(&self, mark: &str) -> Option<String>;
    fn set_mark(&self, mark: &str, text: &str) -> Result<(), String>;
    fn delete_mark(&self, mark: &str);
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Values we wrote (or had written before and still hold).
    pub ours: Vec<String>,
    /// Values that already exist and were left alone.
    pub left_alone: Vec<String>,
}

fn label(p: &Policy) -> String {
    format!(r"HKLM\{}\{}", p.key, p.name)
}

/// Same data? (a string value read back from the registry may differ in case only)
fn same(a: &Data, b: &Data) -> bool {
    match (a, b) {
        (Data::Str(x), Data::Str(y)) => x.eq_ignore_ascii_case(y),
        _ => a == b,
    }
}

/// Write one value if it doesn't exist; an existing one is ours only with a mark and the data we wrote.
fn put_marked(ops: &dyn PolicyOps, p: &Policy, report: &mut Report) -> Result<(), String> {
    match ops.get(p.key, p.name) {
        None => {
            // marker first: a crash between the two leaves a marker for a value that
            // doesn't exist (harmless), never a value of ours that nothing records
            ops.set_mark(p.mark, &p.data.marker())?;
            if let Err(e) = ops.set(p.key, p.name, &p.data) {
                ops.delete_mark(p.mark);
                return Err(format!("writing {}: {e}", label(p)));
            }
            report.ours.push(label(p));
        }
        Some(existing) if ops.get_mark(p.mark).is_some() && same(&existing, &p.data) => report.ours.push(label(p)),
        Some(_) => report.left_alone.push(label(p)),
    }
    Ok(())
}

/// Delete a value we recorded when it still holds what we wrote; the record goes either way.
fn take_back(ops: &dyn PolicyOps, p: &Policy, report: &mut Report) {
    if ops.get_mark(p.mark).is_none() {
        return;
    }
    if ops.get(p.key, p.name).is_some_and(|now| same(&now, &p.data)) {
        ops.delete(p.key, p.name);
        report.ours.push(label(p));
    } else {
        report.left_alone.push(label(p)); // changed (or gone) since: not ours any more
    }
    ops.delete_mark(p.mark);
}

/// Write the values that don't exist yet.
pub fn on(ops: &dyn PolicyOps) -> Result<Report, String> {
    let mut report = Report::default();
    for p in &POLICIES {
        put_marked(ops, p, &mut report)?;
    }
    Ok(report)
}

/// Take back what we wrote and that still holds what we wrote: the secure-DNS values, the
/// browsers' block lists and the bookmarks.
pub fn off(ops: &dyn PolicyOps) -> Report {
    let mut report = Report::default();
    for p in &POLICIES {
        take_back(ops, p, &mut report);
    }
    for b in &BOOKMARKS {
        bookmarks_off(ops, b, &mut report);
    }
    let lists = lists_off(ops);
    report.ours.extend(lists.ours);
    report.left_alone.extend(lists.left_alone);
    report
}

fn list_label(l: &ListPolicy) -> String {
    format!(r"HKLM\{}", l.key)
}

/// What a list key holds, as text, ordered by name: the same for the same values, whatever
/// order the registry enumerates them in. None if any value isn't a string.
fn strings_of(values: &[(String, Data)]) -> Option<Vec<(&str, &str)>> {
    let mut out: Vec<(&str, &str)> = values
        .iter()
        .map(|(name, data)| match data {
            Data::Str(text) => Some((name.as_str(), text.as_ref())),
            Data::Dword(_) | Data::Other => None,
        })
        .collect::<Option<_>>()?;
    out.sort();
    Some(out)
}

/// The marker's text for a list that holds exactly `values`.
fn fingerprint(values: &[(&str, &str)]) -> String {
    let mut hash = Sha256::new();
    for (name, data) in values {
        hash.update(name.len().to_le_bytes());
        hash.update(name.as_bytes());
        hash.update(data.len().to_le_bytes());
        hash.update(data.as_bytes());
    }
    let digest: String = hash.finalize().iter().take(12).map(|b| format!("{b:02x}")).collect();
    format!("ok:{}:{digest}", values.len())
}

const WRITING: &str = "writing";

#[derive(PartialEq, Eq)]
enum ListState {
    /// No such key (or no values in it): ours to write.
    Free,
    /// We wrote it (or were writing it) and it is as we left it.
    Ours,
    /// Someone else's.
    Foreign,
}

fn list_state(ops: &dyn PolicyOps, l: &ListPolicy, current: &[(String, Data)]) -> ListState {
    match ops.get_mark(l.mark) {
        None if current.is_empty() => ListState::Free,
        None => ListState::Foreign,
        Some(mark) if mark == WRITING => ListState::Ours,
        Some(_) if current.is_empty() => ListState::Free, // deleted by someone: nothing of ours left
        Some(mark) => match strings_of(current) {
            Some(values) if fingerprint(&values) == mark => ListState::Ours,
            _ => ListState::Foreign, // changed since (the school's policy now owns the key)
        },
    }
}

/// Put `blocks` into the browsers' lists: the block lists get the entries without `allow`, the
/// allow lists those with it. A list with no entries (so an empty slice: all of them) is taken
/// away. A list key that already exists and isn't ours is left alone and reported in `left_alone`.
/// LISTS holds the five block lists, then the same browsers' allow lists in the same order.
const ALLOW_OFFSET: usize = 5;

fn allow_list_is_foreign(ops: &dyn PolicyOps, l: &ListPolicy) -> bool {
    let current = ops.list(l.key).unwrap_or_default();
    !current.is_empty() && list_state(ops, l, &current) == ListState::Foreign
}

pub fn apply_blocklist(ops: &dyn PolicyOps, entries: &[BrowserBlock]) -> Result<Report, String> {
    let mut report = Report::default();
    // the bookmarks travel in the same list (config.rs) but are no block or allow entries
    let blocks: Vec<BrowserBlock> = entries.iter().filter(|b| !b.bookmark).cloned().collect();
    let blocks = blocks.as_slice();
    for (i, l) in LISTS.iter().enumerate() {
        // a browser whose allow list is the school's gets no block-all: it would block our allowed names
        let no_block_all = !l.allow && LISTS.get(i + ALLOW_OFFSET).is_some_and(|a| allow_list_is_foreign(ops, a));
        // the browsers take 1000 per list; the block-all entry is first, so it is never the one cut
        let blocks: Vec<&BrowserBlock> = blocks
            .iter()
            .filter(|b| b.allow == l.allow && !(no_block_all && b.host == ALL_URLS))
            .take(MAX_BROWSER_ENTRIES)
            .collect();
        if blocks.is_empty() {
            list_off(ops, l, &mut report);
            continue;
        }
        let current = ops.list(l.key).unwrap_or_default();
        let state = list_state(ops, l, &current);
        if state == ListState::Foreign {
            ops.delete_mark(l.mark); // a record of a list that isn't ours any more
            report.left_alone.push(list_label(l));
            continue;
        }
        let want: Vec<(String, String)> = blocks.iter().enumerate().map(|(i, b)| ((i + 1).to_string(), (l.entry)(b))).collect();
        let want_view: Vec<(&str, &str)> = want.iter().map(|(n, d)| (n.as_str(), d.as_str())).collect();
        let mark = fingerprint(&want_view);
        if state == ListState::Ours && ops.get_mark(l.mark).as_deref() == Some(mark.as_str()) {
            report.ours.push(list_label(l)); // already as wanted
            continue;
        }
        // "writing" first: a crash from here on leaves a key we still own, never a half-written
        // list that looks like someone else's
        ops.set_mark(l.mark, WRITING)?;
        let result = (|| {
            for (name, data) in &want {
                let same = current.iter().any(|(n, d)| n == name && matches!(d, Data::Str(t) if t == data));
                if !same {
                    ops.set(l.key, name, &Data::Str(data.clone().into())).map_err(|e| format!("writing {}\\{name}: {e}", list_label(l)))?;
                }
            }
            for (name, _) in &current {
                if !want.iter().any(|(n, _)| n == name) {
                    ops.delete(l.key, name);
                }
            }
            ops.set_mark(l.mark, &mark)
        })();
        if let Err(e) = result {
            if ops.list(l.key).is_none_or(|v| v.is_empty()) {
                ops.delete_mark(l.mark); // nothing of ours is there
            }
            return Err(e);
        }
        report.ours.push(list_label(l));
    }
    let sites: Vec<&str> = entries.iter().filter(|b| b.bookmark).map(|b| b.host.as_str()).collect();
    let marks = apply_bookmarks(ops, &sites)?;
    report.ours.extend(marks.ours);
    report.left_alone.extend(marks.left_alone);
    Ok(report)
}

/// The managed bookmarks JSON for `sites`: a folder "SMP" (the first entry names it), one link per site.
fn bookmarks_json(sites: &[&str]) -> String {
    let mut items = vec![serde_json::json!({"toplevel_name": "SMP"})];
    items.extend(sites.iter().map(|s| serde_json::json!({"name": s, "url": format!("https://{s}/")})));
    serde_json::Value::Array(items).to_string()
}

fn bookmarks_fingerprint(json: &str) -> String {
    fingerprint(&[("", json)])
}

/// Is the list value ours? (we wrote it, or were writing it, and it is as we left it)
fn bookmarks_are_ours(mark: Option<&str>, current: &Data) -> bool {
    match (mark, current) {
        (Some(WRITING), _) => true,
        (Some(mark), Data::Str(text)) => bookmarks_fingerprint(text) == mark,
        _ => false,
    }
}

/// Put `sites` on the browsers' bookmarks bar (a managed list and the value that shows the bar); no sites take
/// ours away. A list value that exists and isn't ours is left alone (and then the bar value too).
fn apply_bookmarks(ops: &dyn PolicyOps, sites: &[&str]) -> Result<Report, String> {
    let mut report = Report::default();
    for b in &BOOKMARKS {
        if sites.is_empty() {
            bookmarks_off(ops, b, &mut report);
            continue;
        }
        let name = format!(r"HKLM\{}\{}", b.bar.key, b.name);
        let current = ops.get(b.bar.key, b.name);
        let mark = ops.get_mark(b.mark);
        if current.as_ref().is_some_and(|c| !bookmarks_are_ours(mark.as_deref(), c)) {
            if mark.is_some() {
                ops.delete_mark(b.mark); // a record of a value that isn't ours any more
            }
            report.left_alone.push(name);
            continue;
        }
        let json = bookmarks_json(sites);
        let want = bookmarks_fingerprint(&json);
        if current.is_none() || mark.as_deref() != Some(want.as_str()) {
            // "writing" first: a crash from here on leaves a value we still own, never one that looks foreign
            ops.set_mark(b.mark, WRITING)?;
            if let Err(e) = ops.set(b.bar.key, b.name, &Data::Str(json.into())) {
                if current.is_none() {
                    ops.delete_mark(b.mark); // nothing of ours is there
                }
                return Err(format!("writing {name}: {e}"));
            }
            ops.set_mark(b.mark, &want)?;
        }
        report.ours.push(name);
        put_marked(ops, &b.bar, &mut report)?;
    }
    Ok(report)
}

/// Delete the bookmarks list and bar value we wrote, when they still hold what we wrote.
fn bookmarks_off(ops: &dyn PolicyOps, b: &BookmarkPolicy, report: &mut Report) {
    if let Some(mark) = ops.get_mark(b.mark) {
        let name = format!(r"HKLM\{}\{}", b.bar.key, b.name);
        if ops.get(b.bar.key, b.name).is_some_and(|now| bookmarks_are_ours(Some(&mark), &now)) {
            ops.delete(b.bar.key, b.name);
            report.ours.push(name);
        } else {
            report.left_alone.push(name);
        }
        ops.delete_mark(b.mark);
    }
    take_back(ops, &b.bar, report);
}

/// Delete the lists we wrote (the values and the key); a list someone changed since is left alone.
fn lists_off(ops: &dyn PolicyOps) -> Report {
    let mut report = Report::default();
    for l in &LISTS {
        list_off(ops, l, &mut report);
    }
    report
}

fn list_off(ops: &dyn PolicyOps, l: &ListPolicy, report: &mut Report) {
    if ops.get_mark(l.mark).is_none() {
        return;
    }
    let current = ops.list(l.key).unwrap_or_default();
    match list_state(ops, l, &current) {
        ListState::Foreign => report.left_alone.push(list_label(l)),
        ListState::Ours | ListState::Free => {
            for (name, _) in &current {
                ops.delete(l.key, name);
            }
            if !current.is_empty() {
                ops.delete_key(l.key);
                report.ours.push(list_label(l));
            }
        }
    }
    ops.delete_mark(l.mark);
}

pub fn apply(ops: &dyn PolicyOps, turn_on: bool) -> Result<Report, String> {
    if turn_on {
        on(ops)
    } else {
        Ok(off(ops))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeRegistry {
        values: RefCell<HashMap<(String, String), Data>>,
        marks: RefCell<HashMap<String, String>>,
        /// Keys that exist without values (a deleted last value leaves its key behind, as in the registry).
        keys: RefCell<std::collections::HashSet<String>>,
        fail_set: RefCell<bool>,
        /// `set` fails after this many more successful writes.
        fail_after: RefCell<Option<usize>>,
    }

    impl PolicyOps for FakeRegistry {
        fn get(&self, key: &str, name: &str) -> Option<Data> {
            self.values.borrow().get(&(key.into(), name.into())).cloned()
        }

        fn set(&self, key: &str, name: &str, data: &Data) -> Result<(), String> {
            if *self.fail_set.borrow() {
                return Err("access denied".into());
            }
            if let Some(left) = self.fail_after.borrow_mut().as_mut() {
                if *left == 0 {
                    return Err("disk full".into());
                }
                *left -= 1;
            }
            self.keys.borrow_mut().insert(key.into());
            self.values.borrow_mut().insert((key.into(), name.into()), data.clone());
            Ok(())
        }

        fn delete(&self, key: &str, name: &str) {
            self.values.borrow_mut().remove(&(key.into(), name.into()));
        }

        fn list(&self, key: &str) -> Option<Vec<(String, Data)>> {
            let values = self.values.borrow();
            let mut found: Vec<(String, Data)> = values.iter().filter(|((k, _), _)| k == key).map(|((_, n), d)| (n.clone(), d.clone())).collect();
            if found.is_empty() && !self.keys.borrow().contains(key) {
                return None;
            }
            found.sort_by(|a, b| a.0.cmp(&b.0));
            Some(found)
        }

        fn delete_key(&self, key: &str) {
            if !self.values.borrow().keys().any(|(k, _)| k == key) {
                self.keys.borrow_mut().remove(key);
            }
        }

        fn get_mark(&self, mark: &str) -> Option<String> {
            self.marks.borrow().get(mark).cloned()
        }

        fn set_mark(&self, mark: &str, text: &str) -> Result<(), String> {
            self.marks.borrow_mut().insert(mark.into(), text.into());
            Ok(())
        }

        fn delete_mark(&self, mark: &str) {
            self.marks.borrow_mut().remove(mark);
        }
    }

    fn put(reg: &FakeRegistry, p: &Policy, data: Data) {
        reg.values.borrow_mut().insert((p.key.into(), p.name.into()), data);
    }

    #[test]
    fn nothing_there_all_values_are_written_and_recorded() {
        let reg = FakeRegistry::default();
        let report = on(&reg).unwrap();
        assert_eq!(report.ours.len(), 7);
        assert!(report.left_alone.is_empty());
        assert_eq!(reg.get(r"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode"), Some(Data::s("off")));
        assert_eq!(reg.get(r"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode"), Some(Data::s("off")));
        assert_eq!(reg.get(r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Enabled"), Some(Data::Dword(0)));
        assert_eq!(reg.get(r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Locked"), Some(Data::Dword(1)));
        assert_eq!(reg.get(r"SOFTWARE\Policies\BraveSoftware\Brave", "DnsOverHttpsMode"), Some(Data::s("off")));
        assert_eq!(reg.get(r"SOFTWARE\Policies\BraveSoftware\Brave", "TorDisabled"), Some(Data::Dword(1)));
        assert_eq!(reg.get(r"SOFTWARE\Policies\Vivaldi", "DnsOverHttpsMode"), Some(Data::s("off")));
        assert_eq!(reg.marks.borrow().len(), 7);
        assert_eq!(reg.get_mark("brave_tor_disabled").as_deref(), Some("1"));
        assert_eq!(reg.get_mark("firefox_doh_locked").as_deref(), Some("1"));
        // again: the same, nothing new
        let again = on(&reg).unwrap();
        assert_eq!((again.ours.len(), again.left_alone.len()), (7, 0));
    }

    #[test]
    fn a_value_that_exists_is_the_schools_and_is_never_touched() {
        let reg = FakeRegistry::default();
        put(&reg, &POLICIES[0], Data::s("secure")); // the school's GPO wants secure DNS for Chrome
        put(&reg, &POLICIES[2], Data::Dword(0)); // and Firefox's Enabled is already 0 (not by us)
        let report = on(&reg).unwrap();
        assert_eq!(report.left_alone.len(), 2, "{report:?}");
        assert_eq!(reg.get(POLICIES[0].key, POLICIES[0].name), Some(Data::s("secure")), "not overwritten");
        assert_eq!(reg.get_mark("chrome_doh_mode"), None, "and not recorded as ours");
        assert_eq!(reg.get_mark("firefox_doh_enabled"), None);
        assert_eq!(reg.marks.borrow().len(), 5);
        // off: only what we wrote goes
        let report = off(&reg);
        assert_eq!(report.ours.len(), 5);
        assert_eq!(reg.get(POLICIES[0].key, POLICIES[0].name), Some(Data::s("secure")));
        assert_eq!(reg.get(POLICIES[2].key, POLICIES[2].name), Some(Data::Dword(0)), "still the school's");
        assert_eq!(reg.get(POLICIES[1].key, POLICIES[1].name), None, "Edge's was ours: gone");
        assert_eq!(reg.get(POLICIES[3].key, POLICIES[3].name), None);
        assert!(reg.marks.borrow().is_empty());
    }

    #[test]
    fn off_deletes_only_values_that_still_hold_what_we_wrote() {
        let reg = FakeRegistry::default();
        on(&reg).unwrap();
        // the school's GPO later changes Edge's value (it now owns it)
        put(&reg, &POLICIES[1], Data::s("automatic"));
        // and Chrome's value is gone already
        reg.delete(POLICIES[0].key, POLICIES[0].name);
        let report = off(&reg);
        assert_eq!(reg.get(POLICIES[1].key, POLICIES[1].name), Some(Data::s("automatic")), "left alone");
        assert_eq!(report.left_alone.len(), 2);
        assert_eq!(report.ours.len(), 5);
        assert!(reg.marks.borrow().is_empty(), "the records go either way");
        // off again: nothing recorded, nothing touched
        assert_eq!(off(&reg), Report::default());
        assert_eq!(reg.get(POLICIES[1].key, POLICIES[1].name), Some(Data::s("automatic")));
    }

    #[test]
    fn a_failed_write_leaves_no_record_behind() {
        let reg = FakeRegistry::default();
        *reg.fail_set.borrow_mut() = true;
        assert!(on(&reg).is_err());
        assert!(reg.marks.borrow().is_empty());
        assert!(reg.values.borrow().is_empty());
        assert!(apply(&reg, false).is_ok());
    }

    #[test]
    fn string_data_is_compared_ignoring_case() {
        let reg = FakeRegistry::default();
        on(&reg).unwrap();
        put(&reg, &POLICIES[0], Data::s("OFF"));
        assert_eq!(off(&reg).ours.len(), 7);
    }

    // ---- the browsers' block lists --------------------------------------------------------

    fn blocks(hosts: &[&str]) -> Vec<BrowserBlock> {
        hosts
            .iter()
            .map(|h| match h.strip_prefix('.') {
                Some(rest) => BrowserBlock { host: rest.into(), exact: true, allow: false, bookmark: false },
                None => BrowserBlock { host: (*h).into(), exact: false, allow: false, bookmark: false },
            })
            .collect()
    }

    fn values_of(reg: &FakeRegistry, key: &str) -> Vec<(String, String)> {
        reg.list(key)
            .unwrap_or_default()
            .into_iter()
            .map(|(n, d)| (n, match d { Data::Str(s) => s.to_string(), other => format!("{other:?}") }))
            .collect()
    }

    const CHROME: &str = r"SOFTWARE\Policies\Google\Chrome\URLBlocklist";
    const EDGE: &str = r"SOFTWARE\Policies\Microsoft\Edge\URLBlocklist";
    const FIREFOX: &str = r"SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter\Block";
    const BRAVE: &str = r"SOFTWARE\Policies\BraveSoftware\Brave\URLBlocklist";
    const VIVALDI: &str = r"SOFTWARE\Policies\Vivaldi\URLBlocklist";

    fn pair(n: &str, d: &str) -> (String, String) {
        (n.to_string(), d.to_string())
    }

    #[test]
    fn a_block_list_is_written_as_numbered_values_in_each_browsers_format() {
        let reg = FakeRegistry::default();
        let report = apply_blocklist(&reg, &blocks(&["friv.com", ".exact.example.org", "poki.com"])).unwrap();
        assert_eq!((report.ours.len(), report.left_alone.len()), (5, 0));
        assert_eq!(values_of(&reg, CHROME), vec![pair("1", "friv.com"), pair("2", ".exact.example.org"), pair("3", "poki.com")]);
        assert_eq!(values_of(&reg, EDGE), values_of(&reg, CHROME));
        assert_eq!(
            values_of(&reg, FIREFOX),
            vec![pair("1", "*://*.friv.com/*"), pair("2", "*://exact.example.org/*"), pair("3", "*://*.poki.com/*")]
        );
        assert_eq!(values_of(&reg, BRAVE), values_of(&reg, CHROME));
        assert_eq!(values_of(&reg, VIVALDI), values_of(&reg, CHROME));
        assert_eq!(reg.marks.borrow().len(), 5);
        assert!(reg.get_mark("chrome_url_blocklist").unwrap().starts_with("ok:3:"));
        // the secure-DNS values are another matter: nothing of them was written
        assert_eq!(reg.get(POLICIES[0].key, POLICIES[0].name), None);
        // again with the same list: nothing is written (fail_set would show it)
        *reg.fail_set.borrow_mut() = true;
        assert_eq!(apply_blocklist(&reg, &blocks(&["friv.com", ".exact.example.org", "poki.com"])).unwrap().ours.len(), 5);
    }

    #[test]
    fn a_shorter_list_removes_the_values_beyond_it_and_a_changed_one_replaces_them() {
        let reg = FakeRegistry::default();
        apply_blocklist(&reg, &blocks(&["a.com", "b.com", "c.com", "d.com"])).unwrap();
        apply_blocklist(&reg, &blocks(&["a.com", "x.com"])).unwrap();
        assert_eq!(values_of(&reg, CHROME), vec![pair("1", "a.com"), pair("2", "x.com")]);
        assert_eq!(values_of(&reg, FIREFOX), vec![pair("1", "*://*.a.com/*"), pair("2", "*://*.x.com/*")]);
        assert!(reg.get_mark("edge_url_blocklist").unwrap().starts_with("ok:2:"));
        apply_blocklist(&reg, &blocks(&["a.com", "x.com", "y.com"])).unwrap();
        assert_eq!(values_of(&reg, CHROME).len(), 3);
        // and it is still ours afterwards: off takes it all
        let off = off(&reg);
        assert_eq!((off.ours.len(), off.left_alone.len()), (5, 0));
        for key in [CHROME, EDGE, FIREFOX, BRAVE, VIVALDI] {
            assert!(reg.list(key).is_none(), "the keys are gone too");
        }
        assert!(reg.marks.borrow().is_empty());
    }

    #[test]
    fn an_empty_list_takes_ours_away() {
        let reg = FakeRegistry::default();
        apply_blocklist(&reg, &blocks(&["a.com"])).unwrap();
        let report = apply_blocklist(&reg, &[]).unwrap();
        assert_eq!(report.ours.len(), 5);
        assert!(reg.values.borrow().is_empty() && reg.marks.borrow().is_empty());
        assert_eq!(apply_blocklist(&reg, &[]).unwrap(), Report::default(), "nothing there: nothing happens");
    }

    #[test]
    fn a_list_key_that_isnt_ours_is_left_alone_and_the_others_are_written() {
        let reg = FakeRegistry::default();
        // the school's group policy blocks something in Chrome already
        reg.values.borrow_mut().insert((CHROME.into(), "1".into()), Data::s("school-blocked.example"));
        let report = apply_blocklist(&reg, &blocks(&["a.com", "b.com"])).unwrap();
        assert_eq!(report.left_alone, vec![format!(r"HKLM\{CHROME}")]);
        assert_eq!(report.ours.len(), 4);
        assert_eq!(values_of(&reg, CHROME), vec![pair("1", "school-blocked.example")], "not even appended to");
        assert_eq!(reg.get_mark("chrome_url_blocklist"), None, "and not recorded as ours");
        // changing the list later does not touch it either, and off leaves it
        apply_blocklist(&reg, &blocks(&["a.com"])).unwrap();
        assert_eq!(values_of(&reg, CHROME), vec![pair("1", "school-blocked.example")]);
        let off = off(&reg);
        assert_eq!(off.ours.len(), 4);
        assert_eq!(values_of(&reg, CHROME), vec![pair("1", "school-blocked.example")]);
        assert!(reg.list(EDGE).is_none());
    }

    #[test]
    fn a_list_someone_changed_after_us_is_theirs_from_then_on() {
        let reg = FakeRegistry::default();
        apply_blocklist(&reg, &blocks(&["a.com", "b.com"])).unwrap();
        // group policy refreshed the Edge key with its own list; a value was added to Firefox's
        reg.values.borrow_mut().insert((EDGE.into(), "1".into()), Data::s("gpo.example"));
        reg.values.borrow_mut().remove(&(EDGE.into(), "2".into()));
        reg.values.borrow_mut().insert((FIREFOX.into(), "3".into()), Data::s("*://*.extra.example/*"));
        let report = apply_blocklist(&reg, &blocks(&["a.com", "c.com"])).unwrap();
        assert_eq!(report.left_alone.len(), 2, "{report:?}");
        assert_eq!(values_of(&reg, EDGE), vec![pair("1", "gpo.example")]);
        assert_eq!(values_of(&reg, FIREFOX).len(), 3);
        assert_eq!(values_of(&reg, CHROME), vec![pair("1", "a.com"), pair("2", "c.com")], "Chrome's was still ours");
        assert_eq!(reg.get_mark("edge_url_blocklist"), None);
        assert_eq!(reg.get_mark("firefox_website_filter"), None);
        let off = off(&reg);
        assert_eq!(off.ours.len(), 3, "Chrome, Brave, Vivaldi");
        assert_eq!(values_of(&reg, EDGE), vec![pair("1", "gpo.example")]);
        assert_eq!(values_of(&reg, FIREFOX).len(), 3);
    }

    #[test]
    fn a_key_someone_emptied_is_free_again() {
        let reg = FakeRegistry::default();
        apply_blocklist(&reg, &blocks(&["a.com"])).unwrap();
        for key in [CHROME, EDGE, FIREFOX] {
            reg.values.borrow_mut().remove(&(key.into(), "1".into()));
        }
        let report = apply_blocklist(&reg, &blocks(&["a.com"])).unwrap();
        assert_eq!((report.ours.len(), report.left_alone.len()), (5, 0));
        assert_eq!(values_of(&reg, CHROME), vec![pair("1", "a.com")]);
    }

    #[test]
    fn a_write_interrupted_midway_is_still_ours_and_is_finished_or_removed() {
        let reg = FakeRegistry::default();
        apply_blocklist(&reg, &blocks(&["a.com", "b.com", "c.com"])).unwrap();
        // the next change dies after two writes: a mix of the old and the new list stays behind
        *reg.fail_after.borrow_mut() = Some(2);
        assert!(apply_blocklist(&reg, &blocks(&["x.com", "y.com", "z.com"])).is_err());
        *reg.fail_after.borrow_mut() = None;
        assert_eq!(reg.get_mark("chrome_url_blocklist").as_deref(), Some("writing"));
        assert_eq!(values_of(&reg, CHROME), vec![pair("1", "x.com"), pair("2", "y.com"), pair("3", "c.com")]);
        // trying again finishes it (the half-written list isn't taken for someone else's)
        let report = apply_blocklist(&reg, &blocks(&["x.com", "y.com", "z.com"])).unwrap();
        assert_eq!((report.ours.len(), report.left_alone.len()), (5, 0));
        assert_eq!(values_of(&reg, CHROME), vec![pair("1", "x.com"), pair("2", "y.com"), pair("3", "z.com")]);
        // and so would taking it away, from the half-written state
        *reg.fail_after.borrow_mut() = Some(1);
        assert!(apply_blocklist(&reg, &blocks(&["q.com", "r.com", "s.com"])).is_err());
        *reg.fail_after.borrow_mut() = None;
        assert_eq!(off(&reg).left_alone.len(), 0);
        assert!(reg.list(CHROME).is_none() && reg.marks.borrow().is_empty());
    }

    #[test]
    fn a_failed_first_write_leaves_no_record_behind() {
        let reg = FakeRegistry::default();
        *reg.fail_set.borrow_mut() = true;
        assert!(apply_blocklist(&reg, &blocks(&["a.com"])).is_err());
        assert!(reg.marks.borrow().is_empty());
        assert!(reg.values.borrow().is_empty());
    }

    #[test]
    fn the_secure_dns_values_and_the_lists_are_independent() {
        let reg = FakeRegistry::default();
        on(&reg).unwrap();
        apply_blocklist(&reg, &blocks(&["a.com"])).unwrap();
        assert_eq!(reg.marks.borrow().len(), 12);
        let report = off(&reg);
        assert_eq!((report.ours.len(), report.left_alone.len()), (12, 0));
        assert!(reg.values.borrow().is_empty() && reg.marks.borrow().is_empty());
    }

    #[test]
    fn an_upgrade_from_chrome_edge_firefox_markers_adds_the_new_browsers_and_keeps_the_old() {
        let reg = FakeRegistry::default();
        // the state an earlier agent left: Chrome/Edge/Firefox values, markers and lists, nothing else
        for p in &POLICIES[..4] {
            put(&reg, p, p.data.clone());
            reg.set_mark(p.mark, &p.data.marker()).unwrap();
        }
        // the old agent's lists are written by the current code, then the new browsers' are taken away
        apply_blocklist(&reg, &blocks(&["a.com", ".b.com"])).unwrap();
        for (mark, key) in [("brave_url_blocklist", BRAVE), ("vivaldi_url_blocklist", VIVALDI)] {
            let names: Vec<String> = values_of(&reg, key).into_iter().map(|(n, _)| n).collect();
            for n in names {
                reg.delete(key, &n);
            }
            reg.delete_key(key);
            reg.delete_mark(mark);
        }
        let chrome_list = values_of(&reg, CHROME);
        let marks_before = reg.marks.borrow().clone();

        let report = on(&reg).unwrap();
        assert_eq!((report.ours.len(), report.left_alone.len()), (7, 0), "{report:?}");
        assert_eq!(reg.get_mark("brave_doh_mode").as_deref(), Some("off"));
        assert_eq!(reg.get_mark("vivaldi_doh_mode").as_deref(), Some("off"));
        assert_eq!(reg.get(r"SOFTWARE\Policies\Vivaldi", "DnsOverHttpsMode"), Some(Data::s("off")));

        let report = apply_blocklist(&reg, &blocks(&["a.com", ".b.com"])).unwrap();
        assert_eq!((report.ours.len(), report.left_alone.len()), (5, 0), "{report:?}");
        assert_eq!(values_of(&reg, CHROME), chrome_list, "Chrome's list is as it was");
        assert_eq!(values_of(&reg, BRAVE), vec![pair("1", "a.com"), pair("2", ".b.com")]);
        assert_eq!(values_of(&reg, VIVALDI), values_of(&reg, BRAVE));
        for (mark, text) in &marks_before {
            assert_eq!(reg.get_mark(mark).as_ref(), Some(text), "{mark} unchanged");
        }
        assert_eq!(reg.marks.borrow().len(), 12);
    }

    #[test]
    fn a_brave_or_vivaldi_value_that_exists_is_the_schools_and_off_leaves_it() {
        let reg = FakeRegistry::default();
        let tor = &POLICIES[5];
        assert_eq!(tor.mark, "brave_tor_disabled");
        put(&reg, tor, Data::Dword(0)); // the school lets Brave's Tor windows be
        reg.values.borrow_mut().insert((VIVALDI.into(), "1".into()), Data::s("school.example"));
        let report = on(&reg).unwrap();
        assert_eq!(report.left_alone.len(), 1, "{report:?}");
        assert_eq!(reg.get_mark("brave_tor_disabled"), None);
        let report = apply_blocklist(&reg, &blocks(&["a.com"])).unwrap();
        assert_eq!(report.left_alone, vec![format!(r"HKLM\{VIVALDI}")]);
        off(&reg);
        assert_eq!(reg.get(tor.key, tor.name), Some(Data::Dword(0)));
        assert_eq!(values_of(&reg, VIVALDI), vec![pair("1", "school.example")]);
        assert_eq!(reg.get(r"SOFTWARE\Policies\BraveSoftware\Brave", "DnsOverHttpsMode"), None, "ours: gone");
        assert!(reg.list(BRAVE).is_none());
    }

    // ---- allow only: block everything, allow the names ---------------------------------------

    fn mixed(school: &[&str], allowed: &[&str]) -> Vec<BrowserBlock> {
        let mut list = vec![BrowserBlock { host: ALL_URLS.into(), exact: false, allow: false, bookmark: false }];
        list.extend(blocks(school));
        list.extend(allowed.iter().map(|h| BrowserBlock { host: (*h).into(), exact: false, allow: true, bookmark: false }));
        list
    }

    #[test]
    fn allow_only_writes_block_all_and_the_exceptions_for_every_browser_and_takes_them_away() {
        let reg = FakeRegistry::default();
        apply_blocklist(&reg, &mixed(&["friv.com"], &["school.example.org"])).unwrap();
        let allow = |key: &str| values_of(&reg, key);
        assert_eq!(allow(CHROME), vec![pair("1", "*"), pair("2", "friv.com")]);
        assert_eq!(allow(r"SOFTWARE\Policies\Google\Chrome\URLAllowlist"), vec![pair("1", "school.example.org")]);
        assert_eq!(allow(r"SOFTWARE\Policies\Microsoft\Edge\URLAllowlist"), vec![pair("1", "school.example.org")]);
        assert_eq!(allow(r"SOFTWARE\Policies\BraveSoftware\Brave\URLAllowlist"), vec![pair("1", "school.example.org")]);
        assert_eq!(allow(r"SOFTWARE\Policies\Vivaldi\URLAllowlist"), vec![pair("1", "school.example.org")]);
        assert_eq!(allow(FIREFOX), vec![pair("1", "<all_urls>"), pair("2", "*://*.friv.com/*")]);
        assert_eq!(allow(r"SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter\Exceptions"), vec![pair("1", "*://*.school.example.org/*")]);
        // the mode ends: the allow lists go, the school's block list stays
        let report = apply_blocklist(&reg, &blocks(&["friv.com"])).unwrap();
        assert!(reg.list(r"SOFTWARE\Policies\Google\Chrome\URLAllowlist").is_none());
        assert!(reg.list(r"SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter\Exceptions").is_none());
        assert_eq!(allow(CHROME), vec![pair("1", "friv.com")]);
        assert_eq!(report.ours.len(), 10, "the five block lists rewritten, the five allow lists removed");
        assert_eq!(reg.marks.borrow().len(), 5);
        // on again, then `off` (the resolver stops, `restore_all`): everything of ours is gone
        apply_blocklist(&reg, &mixed(&[], &["a.example.com"])).unwrap();
        assert_eq!(reg.marks.borrow().len(), 10);
        let report = off(&reg);
        assert_eq!(report.ours.len(), 10);
        assert!(reg.values.borrow().is_empty() && reg.marks.borrow().is_empty());
        assert!(reg.list(CHROME).is_none());
    }

    #[test]
    fn allow_only_never_touches_an_allow_list_that_is_not_ours() {
        let reg = FakeRegistry::default();
        let theirs = r"SOFTWARE\Policies\Google\Chrome\URLAllowlist";
        reg.values.borrow_mut().insert((theirs.into(), "1".into()), Data::s("intranet.school"));
        let report = apply_blocklist(&reg, &mixed(&[], &["example.com"])).unwrap();
        assert_eq!(values_of(&reg, theirs), vec![pair("1", "intranet.school")]);
        assert!(report.left_alone.contains(&format!(r"HKLM\{theirs}")));
        // so Chrome gets no block-all (it would block example.com there); Edge does
        assert!(values_of(&reg, CHROME).iter().all(|(_, d)| d != "*"));
        assert_eq!(values_of(&reg, r"SOFTWARE\Policies\Microsoft\Edge\URLBlocklist"), vec![pair("1", "*")]);
        off(&reg);
        assert_eq!(values_of(&reg, theirs), vec![pair("1", "intranet.school")], "and not on the way out either");
    }

    #[test]
    fn a_list_beyond_the_browsers_limit_is_cut_but_block_all_stays() {
        let reg = FakeRegistry::default();
        let school: Vec<String> = (0..MAX_BROWSER_ENTRIES).map(|i| format!("d{i}.example.com")).collect();
        let school: Vec<&str> = school.iter().map(String::as_str).collect();
        apply_blocklist(&reg, &mixed(&school, &["ok.example.org"])).unwrap();
        let chrome = values_of(&reg, CHROME);
        assert_eq!((chrome.len(), chrome.iter().any(|(_, d)| d == "*")), (MAX_BROWSER_ENTRIES, true));
    }

    // ---- the bookmarks ----------------------------------------------------------------------

    fn sites(hosts: &[&str]) -> Vec<BrowserBlock> {
        hosts.iter().map(|h| BrowserBlock { host: (*h).into(), exact: false, allow: false, bookmark: true }).collect()
    }

    const CHROME_KEY: &str = r"SOFTWARE\Policies\Google\Chrome";
    const FIREFOX_KEY: &str = r"SOFTWARE\Policies\Mozilla\Firefox";

    fn json_of(reg: &FakeRegistry, key: &str, name: &str) -> serde_json::Value {
        match reg.get(key, name) {
            Some(Data::Str(text)) => serde_json::from_str(&text).unwrap(),
            other => panic!("{key}\\{name}: {other:?}"),
        }
    }

    #[test]
    fn bookmarks_are_written_for_every_browser_with_the_bar_and_updated_on_a_change() {
        let reg = FakeRegistry::default();
        let report = apply_blocklist(&reg, &sites(&["wikipedia.org", "khanacademy.org"])).unwrap();
        assert_eq!(report.ours.len(), 10, "{report:?}");
        let want = serde_json::json!([{"toplevel_name": "SMP"}, {"name": "wikipedia.org", "url": "https://wikipedia.org/"}, {"name": "khanacademy.org", "url": "https://khanacademy.org/"}]);
        for (key, name, bar, bar_data) in [
            (CHROME_KEY, "ManagedBookmarks", "BookmarkBarEnabled", Data::Dword(1)),
            (r"SOFTWARE\Policies\Microsoft\Edge", "ManagedFavorites", "FavoritesBarEnabled", Data::Dword(1)),
            (r"SOFTWARE\Policies\BraveSoftware\Brave", "ManagedBookmarks", "BookmarkBarEnabled", Data::Dword(1)),
            (r"SOFTWARE\Policies\Vivaldi", "ManagedBookmarks", "BookmarkBarEnabled", Data::Dword(1)),
            (FIREFOX_KEY, "ManagedBookmarks", "DisplayBookmarksToolbar", Data::s("always")),
        ] {
            assert_eq!(json_of(&reg, key, name), want, "{key}");
            assert_eq!(reg.get(key, bar), Some(bar_data), "{key}");
        }
        assert_eq!(reg.marks.borrow().len(), 10);
        // the bookmarks are no block or allow entries
        assert!(reg.list(CHROME).is_none() && reg.list(r"SOFTWARE\Policies\Google\Chrome\URLAllowlist").is_none());
        // again: nothing changes; another list: the value and its record follow
        let again = apply_blocklist(&reg, &sites(&["wikipedia.org", "khanacademy.org"])).unwrap();
        assert_eq!(again.ours.len(), 10);
        apply_blocklist(&reg, &sites(&["wikipedia.org"])).unwrap();
        assert_eq!(json_of(&reg, CHROME_KEY, "ManagedBookmarks").as_array().unwrap().len(), 2);
        assert_eq!(json_of(&reg, FIREFOX_KEY, "ManagedBookmarks").as_array().unwrap().len(), 2);
        assert_eq!(reg.marks.borrow().len(), 10);
        // and with the lists of the same call
        apply_blocklist(&reg, &[blocks(&["friv.com"]), sites(&["a.example.com"])].concat()).unwrap();
        assert_eq!(values_of(&reg, CHROME), vec![pair("1", "friv.com")]);
        assert_eq!(json_of(&reg, CHROME_KEY, "ManagedBookmarks")[1]["name"], "a.example.com");
    }

    #[test]
    fn bookmarks_go_when_the_mode_ends_and_with_off() {
        let reg = FakeRegistry::default();
        apply_blocklist(&reg, &sites(&["wikipedia.org"])).unwrap();
        // the mode ends: no bookmarks in the list
        let report = apply_blocklist(&reg, &blocks(&["friv.com"])).unwrap();
        assert!(reg.get(CHROME_KEY, "ManagedBookmarks").is_none() && reg.get(CHROME_KEY, "BookmarkBarEnabled").is_none());
        assert!(reg.get(FIREFOX_KEY, "DisplayBookmarksToolbar").is_none());
        assert_eq!(report.ours.len(), 10 + 5, "five block lists, five values and five bars taken away: {report:?}");
        assert_eq!(reg.marks.borrow().len(), 5, "only the block lists' records stay");
        // on again, then `off` (the resolver stops, the capability goes)
        apply_blocklist(&reg, &sites(&["wikipedia.org"])).unwrap();
        off(&reg);
        assert!(reg.values.borrow().is_empty() && reg.marks.borrow().is_empty());
        // an empty slice (the worker's stop) takes them away too
        apply_blocklist(&reg, &sites(&["wikipedia.org"])).unwrap();
        apply_blocklist(&reg, &[]).unwrap();
        assert!(reg.values.borrow().is_empty() && reg.marks.borrow().is_empty());
    }

    #[test]
    fn a_bookmarks_value_that_is_the_schools_is_left_alone() {
        let reg = FakeRegistry::default();
        let theirs = Data::s(r#"[{"name":"intranet","url":"https://intranet.school/"}]"#);
        reg.values.borrow_mut().insert((CHROME_KEY.into(), "ManagedBookmarks".into()), theirs.clone());
        reg.values.borrow_mut().insert((FIREFOX_KEY.into(), "DisplayBookmarksToolbar".into()), Data::s("never"));
        let report = apply_blocklist(&reg, &sites(&["wikipedia.org"])).unwrap();
        assert!(report.left_alone.contains(&format!(r"HKLM\{CHROME_KEY}\ManagedBookmarks")), "{report:?}");
        assert_eq!(reg.get(CHROME_KEY, "ManagedBookmarks"), Some(theirs.clone()));
        assert_eq!(reg.get_mark("chrome_managed_bookmarks"), None);
        assert_eq!(reg.get(CHROME_KEY, "BookmarkBarEnabled"), None, "the bar isn't ours to force when the list isn't");
        // the school's bar value stays; Edge, with nothing there, gets its own
        assert_eq!(reg.get(FIREFOX_KEY, "DisplayBookmarksToolbar"), Some(Data::s("never")));
        assert!(reg.get(r"SOFTWARE\Policies\Microsoft\Edge", "ManagedFavorites").is_some());
        off(&reg);
        assert_eq!(reg.get(CHROME_KEY, "ManagedBookmarks"), Some(theirs));
        assert_eq!(reg.get(FIREFOX_KEY, "DisplayBookmarksToolbar"), Some(Data::s("never")));
        assert!(reg.get(r"SOFTWARE\Policies\Microsoft\Edge", "ManagedFavorites").is_none());
    }

    #[test]
    fn a_bookmarks_value_someone_changed_since_is_not_deleted() {
        let reg = FakeRegistry::default();
        apply_blocklist(&reg, &sites(&["wikipedia.org"])).unwrap();
        let changed = Data::s("[]");
        put_value(&reg, CHROME_KEY, "ManagedBookmarks", changed.clone());
        put_value(&reg, CHROME_KEY, "BookmarkBarEnabled", Data::Dword(0));
        // the next sync leaves it (and drops our record), the bar too
        let report = apply_blocklist(&reg, &sites(&["wikipedia.org", "khanacademy.org"])).unwrap();
        assert_eq!(reg.get(CHROME_KEY, "ManagedBookmarks"), Some(changed.clone()));
        assert_eq!(reg.get(CHROME_KEY, "BookmarkBarEnabled"), Some(Data::Dword(0)));
        assert!(report.left_alone.iter().any(|l| l.contains("Chrome") && l.ends_with("ManagedBookmarks")), "{report:?}");
        // and off, for Edge whose value is changed after our write
        put_value(&reg, r"SOFTWARE\Policies\Microsoft\Edge", "ManagedFavorites", Data::s("[1]"));
        off(&reg);
        assert_eq!(reg.get(r"SOFTWARE\Policies\Microsoft\Edge", "ManagedFavorites"), Some(Data::s("[1]")));
        assert_eq!(reg.get(CHROME_KEY, "ManagedBookmarks"), Some(changed));
        assert!(reg.get(FIREFOX_KEY, "ManagedBookmarks").is_none() && reg.marks.borrow().is_empty());
    }

    fn put_value(reg: &FakeRegistry, key: &str, name: &str, data: Data) {
        reg.values.borrow_mut().insert((key.into(), name.into()), data);
    }

    #[test]
    fn a_failed_bookmarks_write_leaves_no_record_and_an_interrupted_one_is_still_ours() {
        let reg = FakeRegistry::default();
        *reg.fail_set.borrow_mut() = true;
        assert!(apply_blocklist(&reg, &sites(&["wikipedia.org"])).is_err());
        assert!(reg.marks.borrow().is_empty() && reg.values.borrow().is_empty());
        *reg.fail_set.borrow_mut() = false;
        apply_blocklist(&reg, &sites(&["wikipedia.org"])).unwrap();
        // a rewrite that dies midway ("writing" is recorded): the value stays ours and goes with `off`
        *reg.fail_set.borrow_mut() = true;
        assert!(apply_blocklist(&reg, &sites(&["khanacademy.org"])).is_err());
        assert_eq!(reg.get_mark("chrome_managed_bookmarks").as_deref(), Some(WRITING));
        *reg.fail_set.borrow_mut() = false;
        off(&reg);
        assert!(reg.values.borrow().is_empty() && reg.marks.borrow().is_empty());
    }
}
