// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

package schoolfilter

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
)

func TestMatchExactAndSubdomain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist.json")
	content := `{"entries":[
		{"domain":"Example.COM.","includeSubdomains":true,"addedBy":"admin","addedAt":"2026-11-21T20:00:00Z"},
		{"domain":"exact.test","includeSubdomains":false,"addedBy":"teacher","addedAt":"2026-11-21T20:00:00Z"}
	]}`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	list, err := LoadBlocklist(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		domain string
		want   bool
	}{
		{"example.com.", true},
		{"www.example.com", true},
		{"notexample.com", false},
		{"sub.exact.test", false},
		{"exact.test", true},
	} {
		if _, ok := list.Match(test.domain); ok != test.want {
			t.Errorf("Match(%q) = %v, want %v", test.domain, ok, test.want)
		}
	}
}

func TestLoadBlocklistPreservesConfidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist.json")
	if err := os.WriteFile(path, []byte(`{"entries":[{"domain":"ai.test","includeSubdomains":true,"addedBy":"ai","confidence":0.94,"addedAt":"2026-11-21T20:00:00Z"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	list, err := LoadBlocklist(path)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := list.Match("ai.test")
	if !ok || entry.Confidence == nil || *entry.Confidence != 0.94 {
		t.Fatalf("unexpected entry: %#v", entry)
	}
}

func TestParseHosts(t *testing.T) {
	hosts := `# comment
0.0.0.0 Example.COM. example.net
127.0.0.1 localhost
::1 localhost
255.255.255.255 broadcasthost
fe80::1 ignored.example
10.0.0.1 one.test two.test
10.0.0.2 one.test
`
	domains, err := ParseHosts(strings.NewReader(hosts))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com", "example.net", "one.test", "two.test"}
	if !reflect.DeepEqual(domains, want) {
		t.Fatalf("ParseHosts() = %#v, want %#v", domains, want)
	}
}

func TestParseCommonBlocklistFormats(t *testing.T) {
	content := "\uFEFFplain.example\n" + `# hosts format
0.0.0.0 hosts.example
! domain-list comment
||adblock.example^$third-party
@@||allowed.example^
||withdrawn.example^$badfilter
||onepath.example^*/impression.php
||embedded.example^$third-party,domain=somesite.example
||whole.example^|
*.wildcard.example
google.com##.ad-banner
youtube.com###masthead-ad
reddit.com,example.org#@#.promoted
example.net#?#div:has(> .ad)
example.info#$#body { overflow: auto !important; }
example.biz#%#//scriptlet('abort-on-property-read', 'ads')
0.0.0.0 commented.example ## a trailing comment
glued.example#not-a-comment
`
	domains, err := ParseHosts(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"plain.example", "hosts.example", "adblock.example", "whole.example", "wildcard.example", "commented.example"}
	if !reflect.DeepEqual(domains, want) {
		t.Fatalf("ParseHosts() = %#v, want %#v", domains, want)
	}
}

func TestPrivateDNSDefaultsAreBlockedAndAllowlistCanOverride(t *testing.T) {
	list := &Blocklist{}
	if err := list.Replace(nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"dns.google", "mozilla.cloudflare-dns.com", "mask.icloud.com", "sub.mask-h2.icloud.com", "dns.mullvad.net", "adblock.dns.mullvad.net", "doh.dns.sb", "dns.alidns.com"} {
		if _, blocked := list.Match(domain); !blocked {
			t.Errorf("%s should be blocked by default", domain)
		}
	}
	if err := list.Replace(nil, []Entry{{Domain: "mask.icloud.com", IncludeSubdomains: true}}); err != nil {
		t.Fatal(err)
	}
	if _, blocked := list.Match("mask.icloud.com"); blocked {
		t.Error("an explicit allowlist entry should override the default")
	}
}

func BenchmarkBlocklistMatch(b *testing.B) {
	for _, size := range []int{1_000, 100_000} {
		b.Run(fmt.Sprintf("%d_entries", size), func(b *testing.B) {
			entries := make([]Entry, size)
			for i := range entries {
				entries[i] = Entry{Domain: fmt.Sprintf("site%d.example", i)}
			}
			list := &Blocklist{}
			if err := list.Replace(entries, nil); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				list.Match("not-listed.example")
			}
		})
	}
}

func TestAllowlistIsCheckedBeforeBlocklist(t *testing.T) {
	list := &Blocklist{}
	if err := list.Replace(
		[]Entry{{Domain: "example.com", IncludeSubdomains: true}, {Domain: "exact.test"}},
		[]Entry{{Domain: "edu.example.com", IncludeSubdomains: true}, {Domain: "exact.test"}},
	); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		domain string
		want   bool
	}{
		{"www.example.com", true},     // blocklist (parent with includeSubdomains)
		{"edu.example.com", false},    // allowlist wins over the blocklist
		{"x.edu.example.com.", false}, // ...for its subdomains too
		{"exact.test", false},         // on both lists: allowed
		{"other.org", false},          // on neither: allowed
	} {
		if _, ok := list.Match(test.domain); ok != test.want {
			t.Errorf("Match(%q) = %v, want %v", test.domain, ok, test.want)
		}
	}
}

func TestSyncedAllowlistIsPersisted(t *testing.T) {
	s, h := newTestFilter(t, testToken)
	body := `{"entries":[{"domain":"example.com","includeSubdomains":true,"addedBy":"admin","addedAt":"2026-11-22T00:00:00Z"}],
	          "allowlist":[{"domain":"ok.example.com","includeSubdomains":false,"addedBy":"teacher","addedAt":"2026-11-22T00:00:00Z"}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/blocklist/sync", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync: %d %s", rec.Code, rec.Body.String())
	}
	reloaded, err := LoadBlocklist(s.blocklistPath) // what a restart would read
	if err != nil {
		t.Fatal(err)
	}
	if _, blocked := reloaded.Match("ok.example.com"); blocked {
		t.Error("allowlisted domain blocked after reload")
	}
	if _, blocked := reloaded.Match("www.example.com"); !blocked {
		t.Error("blocked domain allowed after reload")
	}
	if reloaded.AllowCount() != 1 || reloaded.Count() != 1 {
		t.Errorf("reloaded counts: %d blocked, %d allowed", reloaded.Count(), reloaded.AllowCount())
	}
}

func TestMissingBlocklistFileStartsEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "blocklist.json") // fresh volume: nothing synced yet
	list, err := LoadBlocklist(path)
	if err != nil {
		t.Fatalf("missing file should mean empty lists, got %v", err)
	}
	if list.Count() != 0 || list.AllowCount() != 0 {
		t.Fatalf("want empty lists, got %d blocked / %d allowed", list.Count(), list.AllowCount())
	}
	if err := list.Replace([]Entry{{Domain: "example.com", AddedBy: "admin", AddedAt: "2026-11-22T00:00:00Z"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := list.Save(path); err != nil {
		t.Fatal(err)
	}
	if reloaded, err := LoadBlocklist(path); err != nil || reloaded.Count() != 1 {
		t.Fatalf("after the first sync the file must load: %v", err)
	}
}

// entries: n valid entries (what a sync carries), named after tag.
func entries(tag string, n int) []Entry {
	out := make([]Entry, n)
	for i := range out {
		out[i] = Entry{Domain: fmt.Sprintf("%s-%d.example", tag, i), IncludeSubdomains: true, Reason: strings.Repeat("r", 40),
			AddedBy: "imported by: admin", AddedAt: "2026-11-22T00:00:00Z"}
	}
	return out
}

func TestSaveReplacesTheFileAtomically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.json")
	list := NewBlocklist()
	if err := list.Replace(entries("old", 50), nil); err != nil {
		t.Fatal(err)
	}
	if err := list.Save(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Someone (a crash, in effect) still sees the file as it was while the new one is written:
	// the new file must be a new inode put in place by a rename, never the old one rewritten.
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	if err := list.Replace(entries("new", 3), nil); err != nil {
		t.Fatal(err)
	}
	if err := list.Save(path); err != nil {
		t.Fatal(err)
	}
	seen, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(seen, old) {
		t.Errorf("the old file was rewritten in place (%d bytes seen, %d before): a crash mid-write would leave half a file", len(seen), len(old))
	}
	if reloaded, err := LoadBlocklist(path); err != nil || reloaded.Count() != 3 {
		t.Fatalf("after the save: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("the file's mode is not kept: %v %v", info.Mode(), err)
	}
	if names, _ := os.ReadDir(dir); len(names) != 1 {
		t.Errorf("temporary files left behind: %v", names)
	}
}

func TestSaveOfANewFileIsWorldReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist.json")
	if err := NewBlocklist().Save(path); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o644 != 0o644 || info.Mode().Perm()&0o133 != 0 {
		t.Errorf("a new blocklist.json: mode %v (%v), want 0644 as os.WriteFile made it", info.Mode(), err)
	}
}

func TestConcurrentSavesLeaveTheNewestWholeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist.json")
	list := NewBlocklist()
	big, small := entries("big", 10000), entries("small", 1)
	for round := 0; round < 5; round++ {
		// A big sync is being saved (it takes a while to encode) when a teacher's entry changes the
		// lists and is saved too (quickly). Whatever the timing, the file must end up whole and
		// holding the lists as they are now.
		if err := list.Replace(big, nil); err != nil {
			t.Fatal(err)
		}
		done := make(chan error)
		go func() { done <- list.Save(path) }()
		time.Sleep(time.Millisecond) // let the big save take its snapshot
		if err := list.Replace(small, nil); err != nil {
			t.Fatal(err)
		}
		if err := list.Save(path); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		reloaded, err := LoadBlocklist(path)
		if err != nil {
			t.Fatalf("round %d: concurrent saves left a file that doesn't load: %v", round, err)
		}
		if reloaded.Count() != list.Count() {
			t.Fatalf("round %d: the file has %d entries, the lists %d: an older save landed last", round, reloaded.Count(), list.Count())
		}
	}
}

func TestSaveRefusesListsThatWouldNotLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist.json")
	list := NewBlocklist()
	if err := list.Replace(entries("good", 2), nil); err != nil {
		t.Fatal(err)
	}
	if err := list.Save(path); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Entry{
		{Domain: "no-author.example", AddedAt: "2026-11-22T00:00:00Z"},
		{Domain: "no-date.example", AddedBy: "admin"},
		{Domain: "bad-date.example", AddedBy: "admin", AddedAt: "2026-11-22 00:00"},
	} {
		if err := list.Replace(append(entries("good", 2), bad), nil); err != nil {
			t.Fatal(err)
		}
		if err := list.Save(path); err == nil {
			t.Errorf("%s: saved, but the next start would refuse the file", bad.Domain)
		}
		if reloaded, err := LoadBlocklist(path); err != nil || reloaded.Count() != 2 {
			t.Fatalf("%s: the last good file is gone: %v", bad.Domain, err)
		}
	}
}

func TestSyncRefusesWhatTheLoaderWouldRefuse(t *testing.T) {
	s, h := newTestFilter(t, testToken)
	if rec := syncLists(t, h, ""); rec.Code != http.StatusOK {
		t.Fatalf("sync: %d %s", rec.Code, rec.Body.String())
	}
	for name, entry := range map[string]string{
		"no addedBy":    `{"domain":"x.example","addedAt":"2026-11-22T00:00:00Z"}`,
		"empty addedBy": `{"domain":"x.example","addedBy":"","addedAt":"2026-11-22T00:00:00Z"}`,
		"no addedAt":    `{"domain":"x.example","addedBy":"admin"}`,
		"bad addedAt":   `{"domain":"x.example","addedBy":"admin","addedAt":"22/11/2026"}`,
	} {
		for _, list := range []string{"entries", "allowlist"} {
			body := `{"entries":[` + entry + `]}`
			if list == "allowlist" {
				body = `{"entries":[],"allowlist":[` + entry + `]}`
			}
			req := httptest.NewRequest(http.MethodPost, "/api/blocklist/sync", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+testToken)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s in %s: status %d, want 400", name, list, rec.Code)
			}
			if _, blocked := s.blocklist.Match("blocked.example"); !blocked || s.blocklist.AllowCount() != 0 {
				t.Errorf("%s in %s: a refused sync changed the lists", name, list)
			}
			if _, err := LoadBlocklist(s.blocklistPath); err != nil {
				t.Fatalf("%s in %s: the next start would refuse the saved file: %v", name, list, err)
			}
		}
	}
}

func TestUnloadableBlocklistKeepsDNSUp(t *testing.T) {
	t.Setenv("BLOCKLIST_PATH", "")
	t.Setenv("SINKHOLE_IP", "")
	path := filepath.Join(t.TempDir(), "blocklist.json")
	if err := os.WriteFile(path, []byte(`{"entries":[{"domain":"half.exa`), 0o644); err != nil {
		t.Fatal(err)
	}
	c := caddy.NewTestController("dns", "schoolfilter "+path+" 10.0.0.9 127.0.0.1:0 "+testToken)
	if err := setup(c); err != nil {
		t.Fatalf("a blocklist.json that can't be loaded stopped the server (no DNS for the school): %v", err)
	}
	s, ok := dnsserver.GetConfig(c).Plugin[0](nil).(*SchoolFilter)
	if !ok {
		t.Fatal("schoolfilter not set up")
	}
	if s.blocklist.Count() != 0 {
		t.Errorf("want empty lists, got %d entries", s.blocklist.Count())
	}
	if _, blocked := s.blocklist.Match("dns.google"); !blocked {
		t.Error("the built-in private DNS blocks must still apply")
	}
	status := func() string {
		req := httptest.NewRequest(http.MethodGet, "/api/blocklist/status", nil)
		req.Header.Set("Authorization", "Bearer "+testToken)
		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, req)
		return rec.Body.String()
	}
	if got := status(); !strings.Contains(got, `"loadError":"parse blocklist`) {
		t.Errorf("status doesn't tell the lists could not be loaded: %s", got)
	}
	if rec := syncLists(t, s.routes(), ""); rec.Code != http.StatusOK {
		t.Fatalf("sync: %d %s", rec.Code, rec.Body.String())
	}
	if got := status(); strings.Contains(got, "loadError") {
		t.Errorf("a sync replaced the lists, but status still reports the load error: %s", got)
	}
	if reloaded, err := LoadBlocklist(path); err != nil || reloaded.Count() != 1 {
		t.Errorf("after the sync the file must load: %v", err)
	}
}

func TestSetupReadsTheHTTPAddressNextToASyncToken(t *testing.T) {
	t.Setenv("BLOCKLIST_PATH", filepath.Join(t.TempDir(), "blocklist.json"))
	t.Setenv("SINKHOLE_IP", "")
	c := caddy.NewTestController("dns", "schoolfilter blocklist.json 127.0.0.1 127.0.0.1:18080 secret-token")
	if err := setup(c); err != nil {
		t.Fatal(err)
	}
	plugins := dnsserver.GetConfig(c).Plugin
	filter, ok := plugins[len(plugins)-1](nil).(*SchoolFilter)
	if !ok {
		t.Fatal("setup added no schoolfilter")
	}
	if filter.httpAddr != "127.0.0.1:18080" || filter.syncToken != "secret-token" {
		t.Errorf("httpAddr %q, token %q: want the Corefile's", filter.httpAddr, filter.syncToken)
	}
}

func TestSetupReadsTheSyncTokenFromAFile(t *testing.T) {
	t.Setenv("BLOCKLIST_PATH", filepath.Join(t.TempDir(), "blocklist.json"))
	t.Setenv("SINKHOLE_IP", "")
	token := filepath.Join(t.TempDir(), "dns_sync_token")
	if err := os.WriteFile(token, []byte("from-the-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setupToken := func() string {
		c := caddy.NewTestController("dns", "schoolfilter blocklist.json 127.0.0.1 127.0.0.1:18080")
		if err := setup(c); err != nil {
			t.Fatal(err)
		}
		plugins := dnsserver.GetConfig(c).Plugin
		filter, ok := plugins[len(plugins)-1](nil).(*SchoolFilter)
		if !ok {
			t.Fatal("setup added no schoolfilter")
		}
		return filter.syncToken
	}
	t.Setenv("DNS_SYNC_TOKEN", "")
	t.Setenv("DNS_SYNC_TOKEN_FILE", token)
	if got := setupToken(); got != "from-the-file" {
		t.Errorf("token %q: want the file's, without the line break", got)
	}
	t.Setenv("DNS_SYNC_TOKEN", "from-the-variable")
	if got := setupToken(); got != "from-the-variable" {
		t.Errorf("token %q: the variable wins over the file", got)
	}
	t.Setenv("DNS_SYNC_TOKEN", "")
	t.Setenv("DNS_SYNC_TOKEN_FILE", filepath.Join(t.TempDir(), "missing"))
	if got := setupToken(); got != "" {
		t.Errorf("token %q: a missing file is no token (the API stays disabled)", got)
	}
}

func TestHostsFilesInIPv6AndLoopbackFormImport(t *testing.T) {
	hosts := `:: ads.example
::1 v6.example
127.0.0.2 lo.example
::1 localhost ip6-localhost ip6-loopback
ff02::1 ip6-allnodes
0.0.0.0 0.0.0.0
`
	domains, err := ParseHosts(strings.NewReader(hosts))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ads.example", "v6.example", "lo.example"}
	if !reflect.DeepEqual(domains, want) {
		t.Fatalf("ParseHosts() = %#v, want %#v", domains, want)
	}
}

func TestImportedNamesAreNamesTheListsAccept(t *testing.T) {
	content := "||..^\n|.\n||.^\n..\n||a..b.example^\n0.0.0.0 .lead.example\nok.example\n"
	domains, err := ParseHosts(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"ok.example"}; !reflect.DeepEqual(domains, want) {
		t.Fatalf("ParseHosts() = %#v, want %#v", domains, want)
	}
	for _, d := range domains {
		if _, err := normalizeDomain(d); err != nil {
			t.Errorf("%q: %v", d, err)
		}
	}
}

func FuzzImportedNamesAreAccepted(f *testing.F) {
	for _, seed := range []string{"||..^", "0.0.0.0 a.example", ":: x.y", "|.", "a..b"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) {
		domains, err := ParseHosts(strings.NewReader(line))
		if err != nil {
			return
		}
		for _, d := range domains {
			if normalized, err := normalizeDomain(d); err != nil || normalized != d {
				t.Errorf("ParseHosts(%q) gave %q, which the lists refuse", line, d)
			}
		}
	})
}
