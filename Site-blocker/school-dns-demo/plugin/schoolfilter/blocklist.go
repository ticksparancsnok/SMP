// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

package schoolfilter

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Entry struct {
	Domain            string   `json:"domain"`
	IncludeSubdomains bool     `json:"includeSubdomains"`
	Reason            string   `json:"reason,omitempty"`
	AddedBy           string   `json:"addedBy"`
	Confidence        *float64 `json:"confidence,omitempty"`
	AddedAt           string   `json:"addedAt"`
}

// blocklistFile is both the persisted blocklist.json and the sync payload.
type blocklistFile struct {
	Entries   []Entry `json:"entries"`
	Allowlist []Entry `json:"allowlist,omitempty"`
	// The block page's language unless the visitor picks one ("hu" or "en"; the school
	// chooses it on SMP's Site blocker page). Empty: DefaultLanguage.
	BlockPageLanguage string `json:"blockPageLanguage,omitempty"`
	// The internet DNS servers, "ip:port", tried in this order (the school's own domain
	// controller, say). Empty: the Corefile's forward (1.1.1.1).
	Upstreams []string `json:"upstreams,omitempty"`
}

// The block page languages (blockpage.html, blockpage.en.html).
const DefaultLanguage = "hu"

func validLanguage(lang string) bool { return lang == "hu" || lang == "en" }

// Blocklist holds the blocked domains and the allowlist, which is checked first
// (see Match). Public suffixes (com, co.uk, ...) are kept off both lists by the
// control plane (server/smp/modules/dns/domains.py).
type Blocklist struct {
	mu        sync.RWMutex
	saveMu    sync.Mutex // one Save at a time (see Save)
	entries   map[string]Entry
	allow     map[string]Entry
	language  string // the block page's default language
	upstreams []string
}

// Public DNS-over-HTTPS servers and iCloud Private Relay: blocked by default, because
// a device using them resolves names without this server. SMP's control plane has the
// same list (BUILTIN_BLOCKLIST in server/smp/modules/dns/domains.py; a server test keeps
// them equal) and shows it on the Site blocker page.
var defaultPrivateDNSDomains = func() map[string]Entry {
	domains := []string{
		"cloudflare-dns.com",
		"dns.adguard-dns.com",
		"dns.adguard.com",
		"dns.alidns.com",
		"dns.controld.com",
		"dns.google",
		"dns.google.com",
		"dns.mullvad.net",
		"dns.nextdns.io",
		"dns.pub",
		"dns.quad9.net",
		"dns.switch.ch",
		"dns0.eu",
		"dns10.quad9.net",
		"dns11.quad9.net",
		"dns9.quad9.net",
		"doh.cleanbrowsing.org",
		"doh.dns.sb",
		"doh.familyshield.opendns.com",
		"doh.libredns.gr",
		"doh.mullvad.net",
		"doh.opendns.com",
		"doh.pub",
		"doh.xfinity.com",
		"family.adguard-dns.com",
		"family.canadianshield.cira.ca",
		"freedns.controld.com",
		"mask-h2.icloud.com",
		"mask.icloud.com",
		"mozilla.cloudflare-dns.com",
		"one.one.one.one",
		"private.canadianshield.cira.ca",
		"protected.canadianshield.cira.ca",
		"unfiltered.adguard-dns.com",
	}
	entries := make(map[string]Entry, len(domains))
	for _, domain := range domains {
		entries[domain] = Entry{Domain: domain, IncludeSubdomains: true, Reason: "Private DNS endpoint blocked by default", AddedBy: "built-in"}
	}
	return entries
}()

// SetLanguage sets the block page's default language; "" means DefaultLanguage.
func (b *Blocklist) SetLanguage(lang string) error {
	if lang == "" {
		lang = DefaultLanguage
	}
	if !validLanguage(lang) {
		return fmt.Errorf("blockPageLanguage must be \"hu\" or \"en\", not %q", lang)
	}
	b.mu.Lock()
	b.language = lang
	b.mu.Unlock()
	return nil
}

// Language is the block page's default language.
func (b *Blocklist) Language() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.language == "" {
		return DefaultLanguage
	}
	return b.language
}

// validUpstreams: at most 2 "ip:port" (IPv4 or IPv6 literal, port 1-65535). A name would need a lookup
// this server cannot make before it can resolve anything.
func validUpstreams(upstreams []string) error {
	if len(upstreams) > 2 {
		return errors.New("upstreams: at most 2")
	}
	for _, u := range upstreams {
		host, port, err := net.SplitHostPort(u)
		if err != nil || net.ParseIP(host) == nil {
			return fmt.Errorf("upstreams: %q is not ip:port", u)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("upstreams: bad port in %q", u)
		}
	}
	return nil
}

// SetUpstreams sets the internet DNS servers; none = the Corefile's forward.
func (b *Blocklist) SetUpstreams(upstreams []string) error {
	if err := validUpstreams(upstreams); err != nil {
		return err
	}
	b.mu.Lock()
	b.upstreams = append([]string(nil), upstreams...)
	b.mu.Unlock()
	return nil
}

// Upstreams is what SetUpstreams set (the slice is never changed afterwards).
func (b *Blocklist) Upstreams() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.upstreams
}

func (b *Blocklist) Add(entry Entry) error {
	normalized, err := normalizeDomain(entry.Domain)
	if err != nil {
		return err
	}
	entry.Domain = normalized
	b.mu.Lock()
	b.entries[normalized] = entry
	b.mu.Unlock()
	return nil
}

func toMap(entries []Entry, list string) (map[string]Entry, error) {
	out := make(map[string]Entry, len(entries))
	for i, entry := range entries {
		normalized, err := normalizeDomain(entry.Domain)
		if err != nil {
			return nil, fmt.Errorf("%s entry %d: %w", list, i, err)
		}
		entry.Domain = normalized
		out[normalized] = entry
	}
	return out, nil
}

// Replace swaps in both lists at once (a sync from the control plane).
func (b *Blocklist) Replace(entries, allowlist []Entry) error {
	blocked, err := toMap(entries, "blocklist")
	if err != nil {
		return err
	}
	allowed, err := toMap(allowlist, "allowlist")
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.entries, b.allow = blocked, allowed
	b.mu.Unlock()
	return nil
}

func sortedEntries(m map[string]Entry) []Entry {
	out := make([]Entry, 0, len(m))
	for _, entry := range m {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

func (b *Blocklist) Snapshot() blocklistFile {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return blocklistFile{Entries: sortedEntries(b.entries), Allowlist: sortedEntries(b.allow), BlockPageLanguage: b.language, Upstreams: b.upstreams}
}

func (b *Blocklist) Count() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.entries)
}

func (b *Blocklist) AllowCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.allow)
}

// Save writes the lists to path. Saves (a sync, a teacher's entry, an import) run one at a time and
// each takes its snapshot when its turn comes, so the last file written holds the newest state. The
// file is replaced atomically (a temporary file in the same directory, synced, renamed over it): a
// crash or a full disk leaves the previous file whole, never half of one. A file that LoadBlocklist
// would refuse is never written (validateFile), so what is saved always loads at the next start.
func (b *Blocklist) Save(path string) error {
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	file := b.Snapshot()
	if err := validateFile(file); err != nil {
		return fmt.Errorf("not saving a blocklist that would not load: %w", err)
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal blocklist: %w", err)
	}
	data = append(data, '\n')
	if err := writeFileAtomic(path, data, 0644); err != nil {
		return fmt.Errorf("write blocklist: %w", err)
	}
	return nil
}

// writeFileAtomic replaces path with data: written to a temporary file next to it, synced, renamed
// over path, then the directory synced, so after a crash path is the old file or the new one. The new
// file keeps the old one's permissions; a new one gets perm (the owner is this process's user, as with
// os.WriteFile on a new file).
func writeFileAtomic(path string, data []byte, perm fs.FileMode) (err error) {
	if info, statErr := os.Stat(path); statErr == nil {
		perm = info.Mode().Perm()
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close() // a second Close only returns an error
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Chmod(perm); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// The rename itself is only durable once the directory is. (A file system that can't sync a
	// directory has the new file in place all the same.)
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Sync(); errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EINVAL) {
		err = nil
	}
	return err
}

// validateEntry: what every list entry must be for LoadBlocklist to load it.
func validateEntry(entry Entry) error {
	if _, err := normalizeDomain(entry.Domain); err != nil {
		return err
	}
	if entry.AddedBy == "" {
		return errors.New("addedBy is required")
	}
	if _, err := time.Parse(time.RFC3339, entry.AddedAt); err != nil {
		return fmt.Errorf("addedAt must be RFC3339: %w", err)
	}
	return nil
}

// validateFile is the one set of rules for the lists: LoadBlocklist checks a file with it, a sync is
// checked with it before anything changes, and Save checks with it before writing. So nothing is
// saved that the next start would refuse to load.
func validateFile(file blocklistFile) error {
	for _, list := range []struct {
		name    string
		entries []Entry
	}{{"blocklist", file.Entries}, {"allowlist", file.Allowlist}} {
		for i, entry := range list.entries {
			if err := validateEntry(entry); err != nil {
				return fmt.Errorf("%s entry %d: %w", list.name, i, err)
			}
		}
	}
	if file.BlockPageLanguage != "" && !validLanguage(file.BlockPageLanguage) {
		return fmt.Errorf("blockPageLanguage must be \"hu\" or \"en\", not %q", file.BlockPageLanguage)
	}
	return validUpstreams(file.Upstreams)
}

// apply validates file (validateFile) and, only if all of it is valid, puts it in place at once:
// both lists, the block page language and the upstreams.
func (b *Blocklist) apply(file blocklistFile) error {
	if err := validateFile(file); err != nil {
		return err
	}
	blocked, err := toMap(file.Entries, "blocklist")
	if err != nil {
		return err
	}
	allowed, err := toMap(file.Allowlist, "allowlist")
	if err != nil {
		return err
	}
	lang := file.BlockPageLanguage
	if lang == "" {
		lang = DefaultLanguage
	}
	b.mu.Lock()
	b.entries, b.allow = blocked, allowed
	b.language = lang
	b.upstreams = append([]string(nil), file.Upstreams...)
	b.mu.Unlock()
	return nil
}

// NewBlocklist: empty lists (only the built-in private DNS blocks apply).
func NewBlocklist() *Blocklist {
	return &Blocklist{entries: map[string]Entry{}, allow: map[string]Entry{}}
}

// LoadBlocklist reads the persisted lists. A missing file means "nothing synced
// yet" (a fresh data volume): start with empty lists, the first sync from the
// control plane fills and saves them.
func LoadBlocklist(path string) (*Blocklist, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return NewBlocklist(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read blocklist: %w", err)
	}

	var file blocklistFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("parse blocklist: %w", err)
	}
	blocklist := NewBlocklist()
	if err := blocklist.apply(file); err != nil {
		return nil, err
	}
	return blocklist, nil
}

// Match reports the blocklist entry that blocks domain. Decision order:
//
//  1. allowlist  -> allowed (exact, or a parent with includeSubdomains)
//  2. blocklist  -> blocked (same matching)
//  3. otherwise  -> allowed
//
// Total allowlist ("allow only", issue #3) is not done here: this plugin has no per-client
// state. It is implemented on the agent (its resolver, capabilities/dns) and in the server's
// DoH relay, driven by the server's dns policy mode; PCs without an agent are not covered.
func (b *Blocklist) Match(domain string) (Entry, bool) {
	normalized, err := normalizeDomain(domain)
	if err != nil {
		return Entry{}, false
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	if _, allowed := lookup(b.allow, normalized); allowed {
		return Entry{}, false
	}
	if entry, blocked := lookup(defaultPrivateDNSDomains, normalized); blocked {
		return entry, true
	}
	return lookup(b.entries, normalized)
}

// Allowed: does the allowlist cover domain (itself, or a parent with includeSubdomains)?
func (b *Blocklist) Allowed(domain string) bool {
	normalized, err := normalizeDomain(domain)
	if err != nil {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	_, allowed := lookup(b.allow, normalized)
	return allowed
}

// lookup finds the entry for domain itself, or for its nearest parent that has
// includeSubdomains set.
func lookup(entries map[string]Entry, domain string) (Entry, bool) {
	if entry, ok := entries[domain]; ok {
		return entry, true
	}
	for start := strings.IndexByte(domain, '.'); start >= 0; {
		parent := domain[start+1:]
		if entry, ok := entries[parent]; ok && entry.IncludeSubdomains {
			return entry, true
		}
		next := strings.IndexByte(domain[start+1:], '.')
		if next < 0 {
			break
		}
		start += next + 1
	}
	return Entry{}, false
}

func normalizeDomain(domain string) (string, error) {
	normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if normalized == "" {
		return "", fmt.Errorf("domain is required")
	}
	if strings.ContainsAny(normalized, " /\\") {
		return "", fmt.Errorf("invalid domain %q", domain)
	}
	return normalized, nil
}
