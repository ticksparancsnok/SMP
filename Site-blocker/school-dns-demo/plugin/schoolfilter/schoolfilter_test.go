// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

package schoolfilter

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/miekg/dns"
)

const testToken = "test-sync-token-0123456789"

func newTestFilter(t *testing.T, token string) (*SchoolFilter, http.Handler) {
	t.Helper()
	s := &SchoolFilter{
		blocklist:     &Blocklist{entries: map[string]Entry{}},
		blocklistPath: filepath.Join(t.TempDir(), "blocklist.json"),
		syncToken:     token,
	}
	return s, s.routes()
}

type apiCall struct {
	name        string
	method      string
	path        string
	contentType string
	body        func() []byte
}

func apiCalls(t *testing.T) []apiCall {
	return []apiCall{
		{"sync", http.MethodPost, "/api/blocklist/sync", "application/json", func() []byte {
			return []byte(`{"entries":[{"domain":"synced.example","includeSubdomains":true,"addedBy":"admin","addedAt":"2026-11-22T00:00:00Z"}]}`)
		}},
		{"entries", http.MethodPost, "/api/blocklist/entries", "application/json", func() []byte {
			return []byte(`{"username":"kovacs.janos","domain":"manual.example"}`)
		}},
		{"import", http.MethodPost, "/api/blocklist/import", "", nil},
		{"status", http.MethodGet, "/api/blocklist/status", "", nil},
	}
}

func (c apiCall) request(t *testing.T, auth string) *http.Request {
	t.Helper()
	var body []byte
	contentType := c.contentType
	if c.name == "import" {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("username", "kovacs.janos")
		fw, err := mw.CreateFormFile("hosts", "hosts.txt")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write([]byte("0.0.0.0 imported.example\n"))
		_ = mw.Close()
		body, contentType = buf.Bytes(), mw.FormDataContentType()
	} else if c.body != nil {
		body = c.body()
	}
	req := httptest.NewRequest(c.method, c.path, bytes.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	return req
}

func TestAPIRejectsMissingOrWrongToken(t *testing.T) {
	for _, call := range apiCalls(t) {
		for _, auth := range []string{"", "Bearer wrong", "Bearer " + testToken + "x", testToken, "Basic " + testToken} {
			s, h := newTestFilter(t, testToken)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, call.request(t, auth))
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s with Authorization %q: status %d, want 401", call.name, auth, rec.Code)
			}
			if n := s.blocklist.Count(); n != 0 {
				t.Errorf("%s with Authorization %q changed the blocklist (%d entries)", call.name, auth, n)
			}
		}
	}
}

func TestAPIDisabledWithoutConfiguredToken(t *testing.T) {
	for _, call := range apiCalls(t) {
		for _, auth := range []string{"", "Bearer ", "Bearer anything"} {
			s, h := newTestFilter(t, "")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, call.request(t, auth))
			if rec.Code != http.StatusServiceUnavailable {
				t.Errorf("%s with no token configured, Authorization %q: status %d, want 503", call.name, auth, rec.Code)
			}
			if n := s.blocklist.Count(); n != 0 {
				t.Errorf("%s with no token configured changed the blocklist (%d entries)", call.name, n)
			}
		}
	}
}

func TestAPIAcceptsValidToken(t *testing.T) {
	want := map[string]int{"sync": http.StatusOK, "entries": http.StatusCreated, "import": http.StatusCreated, "status": http.StatusOK}
	for _, call := range apiCalls(t) {
		s, h := newTestFilter(t, testToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, call.request(t, "Bearer "+testToken))
		if rec.Code != want[call.name] {
			t.Errorf("%s with valid token: status %d, want %d (%s)", call.name, rec.Code, want[call.name], strings.TrimSpace(rec.Body.String()))
		}
		if call.method == http.MethodPost && s.blocklist.Count() != 1 {
			t.Errorf("%s with valid token: blocklist has %d entries, want 1", call.name, s.blocklist.Count())
		}
	}
}

func TestBlockPageStaysPublic(t *testing.T) {
	s, h := newTestFilter(t, testToken)
	if err := s.blocklist.Add(Entry{Domain: "blocked.example", IncludeSubdomains: true, Reason: "test reason", AddedBy: "admin"}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/some/page", "/api/v1/anything"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "www.blocked.example"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "test reason") {
			t.Errorf("block page %s: status %d, want 200 with the reason", path, rec.Code)
		}
	}
}

type testDNSResponseWriter struct {
	msg *dns.Msg
}

func (w *testDNSResponseWriter) LocalAddr() net.Addr            { return &net.UDPAddr{} }
func (w *testDNSResponseWriter) RemoteAddr() net.Addr           { return &net.UDPAddr{} }
func (w *testDNSResponseWriter) WriteMsg(msg *dns.Msg) error    { w.msg = msg; return nil }
func (w *testDNSResponseWriter) Write(data []byte) (int, error) { return len(data), nil }
func (w *testDNSResponseWriter) Close() error                   { return nil }
func (w *testDNSResponseWriter) TsigStatus() error              { return nil }
func (w *testDNSResponseWriter) TsigTimersOnly(bool)            {}
func (w *testDNSResponseWriter) Hijack()                        {}

func TestBlockedHTTPSAndSVCBQueriesReturnEmptyAnswers(t *testing.T) {
	s := &SchoolFilter{
		blocklist: &Blocklist{entries: map[string]Entry{}, allow: map[string]Entry{}},
	}
	if err := s.blocklist.Add(Entry{Domain: "blocked.example", IncludeSubdomains: true}); err != nil {
		t.Fatal(err)
	}
	for _, qtype := range []uint16{dns.TypeHTTPS, dns.TypeSVCB} {
		request := new(dns.Msg)
		request.SetQuestion("blocked.example.", qtype)
		writer := &testDNSResponseWriter{}
		code, err := s.ServeDNS(context.Background(), writer, request)
		if err != nil || code != dns.RcodeSuccess {
			t.Fatalf("ServeDNS(%d) = (%d, %v), want success", qtype, code, err)
		}
		if writer.msg == nil || writer.msg.Rcode != dns.RcodeSuccess || len(writer.msg.Answer) != 0 {
			t.Errorf("ServeDNS(%d) reply = %#v, want an empty NOERROR answer", qtype, writer.msg)
		}
	}
}

func TestBlockedAnswersHaveAShortTTL(t *testing.T) {
	s := &SchoolFilter{
		blocklist: &Blocklist{entries: map[string]Entry{}, allow: map[string]Entry{}},
		sinkhole:  net.ParseIP("10.0.0.9"),
	}
	if err := s.blocklist.Add(Entry{Domain: "blocked.example", IncludeSubdomains: true}); err != nil {
		t.Fatal(err)
	}
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		request := new(dns.Msg)
		request.SetQuestion("blocked.example.", qtype)
		writer := &testDNSResponseWriter{}
		if _, err := s.ServeDNS(context.Background(), writer, request); err != nil {
			t.Fatal(err)
		}
		if writer.msg == nil || len(writer.msg.Answer) != 1 || writer.msg.Answer[0].Header().Ttl != 10 {
			t.Errorf("ServeDNS(%d) reply = %#v, want one answer with TTL 10", qtype, writer.msg)
		}
	}
}

// blockPageFor renders the block page of www.blocked.example at path (e.g. "/?lang=en").
func blockPageFor(t *testing.T, h http.Handler, path string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = "www.blocked.example"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("block page %s: status %d", path, rec.Code)
	}
	return rec.Body.String()
}

func syncLists(t *testing.T, h http.Handler, extra string) *httptest.ResponseRecorder {
	t.Helper()
	body := `{"entries":[{"domain":"blocked.example","includeSubdomains":true,"addedBy":"admin","addedAt":"2026-11-22T00:00:00Z"}]` + extra + `}`
	req := httptest.NewRequest(http.MethodPost, "/api/blocklist/sync", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestBlockPageLanguage(t *testing.T) {
	s, h := newTestFilter(t, testToken)
	if rec := syncLists(t, h, ""); rec.Code != http.StatusOK {
		t.Fatalf("sync: %d %s", rec.Code, rec.Body.String())
	}
	const hu, en = "Ez a webhely blokkolva van", "This website is blocked"

	// Nothing chosen: Hungarian. The visitor's switch (?lang=) wins; nonsense is ignored.
	for path, want := range map[string]string{"/": hu, "/?lang=en": en, "/page?lang=hu": hu, "/?lang=de": hu} {
		if page := blockPageFor(t, h, path); !strings.Contains(page, want) {
			t.Errorf("%s: want %q", path, want)
		}
	}
	if page := blockPageFor(t, h, "/?lang=en"); !strings.Contains(page, "The school's content filter policy") ||
		!strings.Contains(page, `href="?lang=hu"`) {
		t.Error("English page: default reason or the switch back to Hungarian missing")
	}

	// The school's default comes with the sync, and survives a restart.
	if rec := syncLists(t, h, `,"blockPageLanguage":"en"`); rec.Code != http.StatusOK {
		t.Fatalf("sync: %d %s", rec.Code, rec.Body.String())
	}
	if page := blockPageFor(t, h, "/"); !strings.Contains(page, en) {
		t.Error("school default English: page not in English")
	}
	if page := blockPageFor(t, h, "/?lang=hu"); !strings.Contains(page, hu) {
		t.Error("the visitor's choice must win over the school default")
	}
	reloaded, err := LoadBlocklist(s.blocklistPath)
	if err != nil || reloaded.Language() != "en" {
		t.Errorf("after a restart: language %q, err %v", reloaded.Language(), err)
	}

	// A bad value is refused and changes nothing.
	if rec := syncLists(t, h, `,"blockPageLanguage":"de"`); rec.Code != http.StatusBadRequest {
		t.Errorf("bad language: status %d, want 400", rec.Code)
	}
	if s.blocklist.Language() != "en" {
		t.Error("a refused sync changed the language")
	}
}

// fakeUpstream answers every A query with ip (rcode as given) on a local UDP port and counts the queries.
func fakeUpstream(t *testing.T, ip string, rcode int) (addr string, queries *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	queries = new(atomic.Int32)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		queries.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Rcode = rcode
		if rcode == dns.RcodeSuccess {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)}}
		}
		_ = w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String(), queries
}

type nextHandler struct{ called bool }

func (n *nextHandler) Name() string { return "next" }
func (n *nextHandler) ServeDNS(context.Context, dns.ResponseWriter, *dns.Msg) (int, error) {
	n.called = true
	return dns.RcodeSuccess, nil
}

func ask(t *testing.T, s *SchoolFilter, name string) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	w := &testDNSResponseWriter{}
	if _, err := s.ServeDNS(context.Background(), w, q); err != nil {
		t.Fatalf("ServeDNS: %v", err)
	}
	return w.msg
}

func TestForwardsToTheSyncedUpstreamsInOrder(t *testing.T) {
	s := &SchoolFilter{blocklist: &Blocklist{entries: map[string]Entry{}, allow: map[string]Entry{}}}
	if err := s.blocklist.Add(Entry{Domain: "blocked.example", IncludeSubdomains: true}); err != nil {
		t.Fatal(err)
	}
	next := &nextHandler{}
	s.Next = next

	// Nothing set: the Corefile's forward (the next plugin), as before the feature.
	ask(t, s, "ok.example.")
	if !next.called {
		t.Fatal("no upstreams set: the next plugin (forward 1.1.1.1) must be used")
	}

	primary, primaryHits := fakeUpstream(t, "10.0.0.1", dns.RcodeSuccess)
	secondary, secondaryHits := fakeUpstream(t, "10.0.0.2", dns.RcodeSuccess)
	next.called = false
	if err := s.blocklist.SetUpstreams([]string{primary, secondary}); err != nil {
		t.Fatal(err)
	}
	if m := ask(t, s, "ok.example."); next.called || len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "10.0.0.1" {
		t.Errorf("primary up: %v (next called %v), want the primary's 10.0.0.1", m, next.called)
	}
	if secondaryHits.Load() != 0 {
		t.Error("the secondary was asked although the primary answered")
	}

	// Blocked names never leave the sinkhole.
	before := primaryHits.Load()
	if m := ask(t, s, "www.blocked.example."); len(m.Answer) != 1 || primaryHits.Load() != before {
		t.Errorf("blocked name: %v, upstream asked %d times", m, primaryHits.Load()-before)
	}

	// A primary that fails (SERVFAIL here; a dead port behaves the same, after the timeout) falls back.
	failing, _ := fakeUpstream(t, "", dns.RcodeServerFailure)
	if err := s.blocklist.SetUpstreams([]string{failing, secondary}); err != nil {
		t.Fatal(err)
	}
	if m := ask(t, s, "ok.example."); len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "10.0.0.2" {
		t.Errorf("primary SERVFAIL: %v, want the secondary's 10.0.0.2", m)
	}
}

func TestDeadPrimaryFallsBackToTheSecondary(t *testing.T) {
	dead, err := net.ListenPacket("udp", "127.0.0.1:0") // bound, never answers
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	secondary, _ := fakeUpstream(t, "10.0.0.2", dns.RcodeSuccess)
	s := &SchoolFilter{blocklist: &Blocklist{entries: map[string]Entry{}, allow: map[string]Entry{}}}
	if err := s.blocklist.SetUpstreams([]string{dead.LocalAddr().String(), secondary}); err != nil {
		t.Fatal(err)
	}
	if m := ask(t, s, "ok.example."); len(m.Answer) != 1 {
		t.Errorf("dead primary: %v, want the secondary's answer", m)
	}
}

func TestUpstreamsSyncStatusPersistAndValidation(t *testing.T) {
	s, h := newTestFilter(t, testToken)
	if rec := syncLists(t, h, `,"upstreams":["10.1.2.3:53","10.1.2.4:5353"]`); rec.Code != http.StatusOK {
		t.Fatalf("sync: %d %s", rec.Code, rec.Body.String())
	}
	if got := s.blocklist.Upstreams(); len(got) != 2 || got[0] != "10.1.2.3:53" {
		t.Errorf("upstreams after sync: %v", got)
	}
	reloaded, err := LoadBlocklist(s.blocklistPath)
	if err != nil || len(reloaded.Upstreams()) != 2 {
		t.Errorf("after a restart: %v, err %v", reloaded.Upstreams(), err)
	}

	// Bad values are refused and change nothing.
	for _, bad := range []string{`["dns.school.example:53"]`, `["10.0.0.1"]`, `["10.0.0.1:0"]`, `["1.1.1.1:53","1.0.0.1:53","8.8.8.8:53"]`} {
		if rec := syncLists(t, h, `,"upstreams":`+bad); rec.Code != http.StatusBadRequest {
			t.Errorf("upstreams %s: status %d, want 400", bad, rec.Code)
		}
	}
	if len(s.blocklist.Upstreams()) != 2 {
		t.Error("a refused sync changed the upstreams")
	}

	// A sync without the key (an old control plane, or the setting cleared) is back to the default.
	if rec := syncLists(t, h, ""); rec.Code != http.StatusOK {
		t.Fatalf("sync: %d", rec.Code)
	}
	if len(s.blocklist.Upstreams()) != 0 {
		t.Errorf("upstreams after a sync without them: %v", s.blocklist.Upstreams())
	}
}

func TestUpstreamsAcceptBracketedIPv6(t *testing.T) {
	for _, ok := range [][]string{{"[2001:db8::1]:53"}, {"[2001:db8::1]:5353", "10.0.0.1:53"}} {
		if err := validUpstreams(ok); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	// A bare v6 literal has no port the plugin could tell apart: the control plane always sends [v6]:port.
	for _, bad := range []string{"2001:db8::1", "[2001:db8::1]", "[2001:db8::1]:0", "[dns.example]:53"} {
		if err := validUpstreams([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHealthyFirstMovesARecentlyDeadServerLast(t *testing.T) {
	now := time.Now()
	for i := 0; i < upstreamDownAfter; i++ {
		noReply("10.0.0.1:53", now)
		noReply("10.0.0.3:53", now.Add(-upstreamDownFor-time.Second)) // long ago: expired
	}
	defer replied("10.0.0.1:53")
	defer replied("10.0.0.3:53")
	got := healthyFirst([]string{"10.0.0.1:53", "10.0.0.2:53", "10.0.0.3:53"}, now)
	want := []string{"10.0.0.2:53", "10.0.0.3:53", "10.0.0.1:53"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestOneMissedReplyDoesNotMarkAServerDown(t *testing.T) {
	now := time.Now()
	defer replied("10.0.0.9:53")
	for i := 1; i < upstreamDownAfter; i++ {
		noReply("10.0.0.9:53", now)
		if got := healthyFirst([]string{"10.0.0.9:53", "10.0.0.8:53"}, now); got[0] != "10.0.0.9:53" {
			t.Fatalf("after %d missed replies the server is asked last already: %v", i, got)
		}
	}
	noReply("10.0.0.9:53", now)
	if got := healthyFirst([]string{"10.0.0.9:53", "10.0.0.8:53"}, now); got[0] != "10.0.0.8:53" {
		t.Fatalf("after %d missed replies in a row: %v, want it last", upstreamDownAfter, got)
	}
	replied("10.0.0.9:53") // one answer: healthy again
	if got := healthyFirst([]string{"10.0.0.9:53", "10.0.0.8:53"}, now); got[0] != "10.0.0.9:53" {
		t.Fatalf("a server that answered again is still last: %v", got)
	}
}

// serve: ServeDNS's rcode and what it wrote (nil: nothing, CoreDNS then answers with the rcode).
func serve(s *SchoolFilter, name string) (int, *dns.Msg) {
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	w := &testDNSResponseWriter{}
	rcode, _ := s.ServeDNS(context.Background(), w, q)
	return rcode, w.msg
}

func TestNXDOMAINFromTheSecondaryIsNotTrustedWhileThePrimaryGivesNoReply(t *testing.T) {
	old := upstreamTimeout
	upstreamTimeout = 200 * time.Millisecond
	defer func() { upstreamTimeout = old }()
	dead, err := net.ListenPacket("udp", "127.0.0.1:0") // the domain controller, too slow to answer
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	defer replied(dead.LocalAddr().String())
	public, publicHits := fakeUpstream(t, "", dns.RcodeNameError) // knows nothing of the AD zone
	s := &SchoolFilter{blocklist: &Blocklist{entries: map[string]Entry{}, allow: map[string]Entry{}}}
	if err := s.blocklist.SetUpstreams([]string{dead.LocalAddr().String(), public}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if rcode, m := serve(s, "dc.school.lan."); rcode != dns.RcodeServerFailure || m != nil {
			t.Fatalf("query %d: rcode %d, reply %v; want SERVFAIL (the name may exist on the primary)", i, rcode, m)
		}
	}
	if publicHits.Load() != 2 {
		t.Errorf("the untrusted NXDOMAIN was cached: the secondary was asked %d times, want 2", publicHits.Load())
	}

	// The primary answered (SERVFAIL here): the secondary's NXDOMAIN is the answer.
	failing, _ := fakeUpstream(t, "", dns.RcodeServerFailure)
	if err := s.blocklist.SetUpstreams([]string{failing, public}); err != nil {
		t.Fatal(err)
	}
	if rcode, m := serve(s, "nothing.example."); rcode != dns.RcodeSuccess || m == nil || m.Rcode != dns.RcodeNameError {
		t.Errorf("primary SERVFAIL, secondary NXDOMAIN: rcode %d, reply %v; want the NXDOMAIN", rcode, m)
	}
}

// withBodyLimits lowers the API's body limits for one test.
func withBodyLimits(t *testing.T, sync, imports, entry int64) {
	t.Helper()
	oldSync, oldImport, oldEntry := maxSyncBody, maxImportBody, maxEntryBody
	maxSyncBody, maxImportBody, maxEntryBody = sync, imports, entry
	t.Cleanup(func() { maxSyncBody, maxImportBody, maxEntryBody = oldSync, oldImport, oldEntry })
}

func TestAPIBodiesHaveALimit(t *testing.T) {
	withBodyLimits(t, 4096, 4096, 512)
	s, h := newTestFilter(t, testToken)
	post := func(path, contentType string, body []byte) int {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+testToken)
		req.Header.Set("Content-Type", contentType)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	entry := `{"domain":"d%d.example","includeSubdomains":true,"addedBy":"admin","addedAt":"2026-11-22T00:00:00Z"}`
	var many []string
	for i := 0; i < 100; i++ {
		many = append(many, fmt.Sprintf(entry, i))
	}
	if code := post("/api/blocklist/sync", "application/json", []byte(`{"entries":[`+strings.Join(many, ",")+`]}`)); code != http.StatusRequestEntityTooLarge {
		t.Errorf("sync over the limit: status %d, want 413", code)
	}
	if code := post("/api/blocklist/entries", "application/json",
		[]byte(`{"username":"kovacs.janos","domain":"x.example","reason":"`+strings.Repeat("r", 1000)+`"}`)); code != http.StatusRequestEntityTooLarge {
		t.Errorf("entry over the limit: status %d, want 413", code)
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("username", "kovacs.janos")
	fw, _ := mw.CreateFormFile("hosts", "hosts.txt")
	for i := 0; i < 500; i++ {
		fmt.Fprintf(fw, "0.0.0.0 h%d.example\n", i)
	}
	_ = mw.Close()
	if code := post("/api/blocklist/import", mw.FormDataContentType(), buf.Bytes()); code != http.StatusRequestEntityTooLarge {
		t.Errorf("import over the limit: status %d, want 413", code)
	}
	if n := s.blocklist.Count(); n != 0 {
		t.Errorf("a refused body changed the lists (%d entries)", n)
	}
	// Under the limits all is as before.
	if code := post("/api/blocklist/sync", "application/json", []byte(`{"entries":[`+strings.Join(many[:3], ",")+`]}`)); code != http.StatusOK {
		t.Errorf("sync under the limit: status %d", code)
	}
}

func TestImportUploadNeedsNoTemporaryFiles(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp) // where multipart parts that don't fit in memory would go
	_, h := newTestFilter(t, testToken)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("username", "kovacs.janos")
	fw, _ := mw.CreateFormFile("hosts", "hosts.txt")
	line := "# " + strings.Repeat("comment ", 12) + "\n"
	for written := 0; written < 12<<20; written += len(line) { // a 12 MB hosts file (comments only)
		_, _ = fw.Write([]byte(line))
	}
	_, _ = fw.Write([]byte("0.0.0.0 big-upload.example\n"))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/blocklist/import", &buf)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("12 MB import: status %d %s", rec.Code, rec.Body.String())
	}
	if names, _ := os.ReadDir(tmp); len(names) != 0 {
		t.Errorf("the upload was spilled to temporary files: %v", names)
	}
}

func TestHTTPServerTimeouts(t *testing.T) {
	srv := newHTTPServer(http.NotFoundHandler())
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Errorf("timeouts: header %v, read %v, write %v, idle %v; want all set", srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}
	if srv.WriteTimeout < srv.ReadTimeout {
		t.Errorf("write timeout %v < read timeout %v: a big sync's answer would be cut off", srv.WriteTimeout, srv.ReadTimeout)
	}
}

func TestForwardedAnswersAreCached(t *testing.T) {
	upstream, hits := fakeUpstream(t, "10.0.0.1", dns.RcodeSuccess)
	s := &SchoolFilter{blocklist: NewBlocklist(), sinkhole: net.ParseIP("10.0.0.9")}
	if err := s.blocklist.SetUpstreams([]string{upstream}); err != nil {
		t.Fatal(err)
	}
	first := ask(t, s, "ok.example.")
	q := new(dns.Msg)
	q.SetQuestion("OK.example.", dns.TypeA)
	w := &testDNSResponseWriter{}
	if _, err := s.ServeDNS(context.Background(), w, q); err != nil {
		t.Fatal(err)
	}
	second := w.msg
	if hits.Load() != 1 {
		t.Errorf("the upstream was asked %d times for the same name, want once", hits.Load())
	}
	if len(second.Answer) != 1 || second.Answer[0].(*dns.A).A.String() != "10.0.0.1" || second.Id != q.Id ||
		second.Question[0].Name != "OK.example." || second.Answer[0].Header().Ttl > first.Answer[0].Header().Ttl {
		t.Errorf("cached reply %v, want the upstream's answer as a reply to this question", second)
	}

	// Blocking it now takes effect at once: the cache comes after the blocklist.
	if err := s.blocklist.Add(Entry{Domain: "ok.example", AddedBy: "admin", AddedAt: "2026-11-22T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if m := ask(t, s, "ok.example."); len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "10.0.0.9" || m.Answer[0].Header().Ttl != blockTTL {
		t.Errorf("newly blocked name: %v, want the sinkhole", m)
	}
}

func TestAnswerCache(t *testing.T) {
	var c answerCache
	now := time.Now()
	query := func(name string, qtype uint16) (*dns.Msg, cacheKey) {
		q := new(dns.Msg)
		q.SetQuestion(name, qtype)
		key, ok := cacheKeyOf(q)
		if !ok {
			t.Fatal("a plain query must be cacheable")
		}
		return q, key
	}
	answer := func(q *dns.Msg, rcode int, ttl uint32) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(q, rcode)
		if rcode == dns.RcodeSuccess {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP("10.0.0.1")}}
		} else {
			m.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl}, Ns: "ns.example.", Mbox: "h.example.", Minttl: 5}}
		}
		return m
	}

	q, key := query("a.example.", dns.TypeA)
	c.put(key, "up", answer(q, dns.RcodeSuccess, 30), now)
	if m := c.get(key, "up", q, now.Add(10*time.Second)); m == nil || m.Answer[0].Header().Ttl != 20 {
		t.Errorf("after 10 s: %v, want the answer with TTL 20", m)
	}
	if m := c.get(key, "up", q, now.Add(30*time.Second)); m != nil {
		t.Error("kept past its TTL")
	}
	if m := c.get(key, "other", q, now); m != nil {
		t.Error("an answer of other upstreams was used")
	}

	q, key = query("long.example.", dns.TypeA)
	c.put(key, "up", answer(q, dns.RcodeSuccess, 86400), now)
	if m := c.get(key, "up", q, now.Add(cacheMaxTTL)); m != nil {
		t.Errorf("kept longer than %v", cacheMaxTTL)
	}

	q, key = query("missing.example.", dns.TypeA)
	c.put(key, "up", answer(q, dns.RcodeNameError, 3600), now)
	if c.get(key, "up", q, now.Add(4*time.Second)) == nil || c.get(key, "up", q, now.Add(5*time.Second)) != nil {
		t.Error("NXDOMAIN: want it kept for the SOA minimum (5 s)")
	}

	huge := answer(q, dns.RcodeSuccess, 60)
	for i := 0; i < 100; i++ {
		huge.Answer = append(huge.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: "huge.example.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{strings.Repeat("x", 200)}})
	}
	for name, m := range map[string]*dns.Msg{"SERVFAIL": answer(q, dns.RcodeServerFailure, 60), "TTL 0": answer(q, dns.RcodeSuccess, 0), "a 20 kB answer": huge} {
		q, key := query("not-kept.example.", dns.TypeA)
		c.put(key, "up", m, now)
		if c.get(key, "up", q, now) != nil {
			t.Errorf("%s was cached", name)
		}
	}

	// EDNS and DNSSEC questions are answered differently: their own entries; EDNS options aren't kept.
	q, key = query("e.example.", dns.TypeA)
	qEDNS := q.Copy()
	qEDNS.SetEdns0(1232, true)
	keyEDNS, _ := cacheKeyOf(qEDNS)
	if keyEDNS == key {
		t.Fatal("a question with EDNS/DO shares the key of one without")
	}
	m := answer(qEDNS, dns.RcodeSuccess, 30)
	m.SetEdns0(1232, true)
	m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"}}
	c.put(keyEDNS, "up", m, now)
	if got := c.get(keyEDNS, "up", qEDNS, now); got == nil || got.IsEdns0() == nil || len(got.IsEdns0().Option) != 0 {
		t.Errorf("EDNS answer: %v, want it without the asking client's cookie", got)
	}
	if c.get(key, "up", q, now) != nil {
		t.Error("an EDNS answer was given to a question without EDNS")
	}
}

func TestBlockedNamesGetNoRealAnswerForAnyQueryType(t *testing.T) {
	s := &SchoolFilter{blocklist: NewBlocklist(), sinkhole: net.ParseIP("10.0.0.9")}
	if err := s.blocklist.Add(Entry{Domain: "blocked.example", IncludeSubdomains: true}); err != nil {
		t.Fatal(err)
	}
	upstream, hits := fakeUpstream(t, "10.0.0.1", dns.RcodeSuccess)
	if err := s.blocklist.SetUpstreams([]string{upstream}); err != nil {
		t.Fatal(err)
	}
	for _, qtype := range []uint16{dns.TypeCNAME, dns.TypeMX, dns.TypeTXT, dns.TypeANY, dns.TypeNS, dns.TypeSOA, dns.TypeSRV} {
		q := new(dns.Msg)
		q.SetQuestion("www.blocked.example.", qtype)
		w := &testDNSResponseWriter{}
		if _, err := s.ServeDNS(context.Background(), w, q); err != nil {
			t.Fatal(err)
		}
		if w.msg == nil || w.msg.Rcode != dns.RcodeSuccess || len(w.msg.Answer) != 0 {
			t.Errorf("%s: %v, want an empty NOERROR answer", dns.TypeToString[qtype], w.msg)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("a blocked name went upstream %d times", hits.Load())
	}
	// AAAA is the unspecified address, not the client's own loopback.
	q := new(dns.Msg)
	q.SetQuestion("blocked.example.", dns.TypeAAAA)
	w := &testDNSResponseWriter{}
	if _, err := s.ServeDNS(context.Background(), w, q); err != nil {
		t.Fatal(err)
	}
	if len(w.msg.Answer) != 1 || !w.msg.Answer[0].(*dns.AAAA).AAAA.Equal(net.IPv6unspecified) {
		t.Errorf("AAAA: %v, want ::", w.msg)
	}
}

// aliasUpstream answers every query with a CNAME of the name to target, and target's address.
func aliasUpstream(t *testing.T, target string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		name := r.Question[0].Name
		m.Answer = []dns.RR{
			&dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: target},
			&dns.A{Hdr: dns.RR_Header{Name: target, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("10.0.0.7")},
		}
		_ = w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestAnAliasOfABlockedNameIsBlocked(t *testing.T) {
	s := &SchoolFilter{blocklist: NewBlocklist(), sinkhole: net.ParseIP("10.0.0.9")}
	if err := s.blocklist.apply(blocklistFile{
		Entries:   []Entry{{Domain: "blocked.example", IncludeSubdomains: true, AddedBy: "admin", AddedAt: "2026-11-22T00:00:00Z"}},
		Allowlist: []Entry{{Domain: "allowed.example", IncludeSubdomains: true, AddedBy: "admin", AddedAt: "2026-11-22T00:00:00Z"}},
		Upstreams: []string{aliasUpstream(t, "cdn.blocked.example.")},
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second answer comes from the cache: checked all the same
		if m := ask(t, s, "mirror.example."); len(m.Answer) != 1 || !m.Answer[0].(*dns.A).A.Equal(net.ParseIP("10.0.0.9")) {
			t.Errorf("an alias of a blocked name: %v, want the sinkhole", m)
		}
	}
	// A name the school allowed itself keeps its real answer.
	if m := ask(t, s, "www.allowed.example."); len(m.Answer) != 2 {
		t.Errorf("an allowlisted alias: %v, want the upstream's answer", m)
	}
}

// The default installation: no upstreams set, the Corefile's forward answers.
func TestAnAliasFromTheNextPluginIsBlocked(t *testing.T) {
	s := &SchoolFilter{blocklist: NewBlocklist(), sinkhole: net.ParseIP("10.0.0.9")}
	if err := s.blocklist.apply(blocklistFile{
		Entries:   []Entry{{Domain: "blocked.example", IncludeSubdomains: true, AddedBy: "admin", AddedAt: "2026-11-22T00:00:00Z"}},
		Allowlist: []Entry{{Domain: "allowed.example", IncludeSubdomains: true, AddedBy: "admin", AddedAt: "2026-11-22T00:00:00Z"}},
	}); err != nil {
		t.Fatal(err)
	}
	next := func(target string) plugin.Handler {
		return plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Answer = []dns.RR{
				&dns.CNAME{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: target},
				&dns.A{Hdr: dns.RR_Header{Name: target, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("10.0.0.7")},
			}
			return dns.RcodeSuccess, w.WriteMsg(m)
		})
	}
	s.Next = next("cdn.blocked.example.")
	if m := ask(t, s, "mirror.example."); len(m.Answer) != 1 || !m.Answer[0].(*dns.A).A.Equal(net.ParseIP("10.0.0.9")) {
		t.Errorf("an alias of a blocked name: %v, want the sinkhole", m)
	}
	if m := ask(t, s, "www.allowed.example."); len(m.Answer) != 2 {
		t.Errorf("an allowlisted alias: %v, want the real answer", m)
	}
	s.Next = next("cdn.fine.example.")
	if m := ask(t, s, "mirror.example."); len(m.Answer) != 2 {
		t.Errorf("an alias of a name that isn't blocked: %v, want the real answer", m)
	}
}

func TestUpstreamQueriesGetARandomID(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ids := make(chan uint16, 16)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		ids <- r.Id
		m := new(dns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })

	seen := map[uint16]bool{}
	for i := range 8 {
		q := new(dns.Msg)
		q.SetQuestion(fmt.Sprintf("name%d.example.", i), dns.TypeA)
		q.Id = 0 // as every query that came over DNS over HTTPS
		reply, err := exchange(context.Background(), "udp", pc.LocalAddr().String(), q)
		if err != nil {
			t.Fatal(err)
		}
		if reply.Id != 0 {
			t.Errorf("reply ID %d, want the client's 0", reply.Id)
		}
		seen[<-ids] = true
	}
	if len(seen) < 2 {
		t.Errorf("the upstream saw the IDs %v, want random ones", seen)
	}
}

func TestBlockPageDoesNotNameWhoAddedTheSite(t *testing.T) {
	s, h := newTestFilter(t, testToken)
	if err := s.blocklist.Add(Entry{Domain: "blocked.example", IncludeSubdomains: true, AddedBy: "kovacs.janos"}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/?lang=hu", "/?lang=en"} {
		if page := blockPageFor(t, h, path); strings.Contains(page, "kovacs.janos") {
			t.Errorf("block page %s names who added the site", path)
		}
	}
}
