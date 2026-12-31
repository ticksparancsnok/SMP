// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

package schoolfilter

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"
)

// The block page, in Hungarian and English (same wording and layout; keep them in step).
//
//go:embed blockpage.html blockpage.en.html
var blockPage embed.FS

// blockPageFiles: the template for each language (see Blocklist.Language).
var blockPageFiles = map[string]string{"hu": "blockpage.html", "en": "blockpage.en.html"}

// Version is [Site-blocker] of Version.toml in the SMP repository root (the only place
// SMP's versions are written), stamped in at build time by the Dockerfile:
//
//	go build -ldflags "-X 'school-dns-demo/plugin/schoolfilter.Version=1.0.0 A'"
//
// A plain `go build` leaves "dev".
var Version = "dev"

var blockPageTemplate = template.Must(template.ParseFS(blockPage, "blockpage.html", "blockpage.en.html"))

type SchoolFilter struct {
	Next          plugin.Handler
	blocklist     *Blocklist
	sinkhole      net.IP
	httpAddr      string
	blocklistPath string
	syncToken     string
	server        *http.Server
	cache         answerCache // the upstreams' answers (forwardTo)
	// Why the lists on disk could not be loaded at the start (empty: they could, or a sync has
	// replaced them since). Shown by /api/blocklist/status.
	loadError atomic.Pointer[string]
}

func init() {
	plugin.Register("schoolfilter", setup)
}

func (s *SchoolFilter) Name() string { return "schoolfilter" }

func (s *SchoolFilter) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	state := request.Request{W: w, Req: r}
	if _, blocked := s.blocklist.Match(state.Name()); blocked {
		return writeReply(state, w, s.blockedReply(r))
	}
	// Upstreams set by the control plane: ask them here. None: the Corefile's forward, as before.
	if upstreams := s.blocklist.Upstreams(); len(upstreams) > 0 {
		return s.forwardTo(ctx, upstreams, w, r)
	}
	return plugin.NextOrFailure(s.Name(), s.Next, ctx, &aliasWriter{ResponseWriter: w, s: s, req: r}, r)
}

// aliasWriter checks the next plugin's answer the way answer() checks a synced upstream's: an alias of a
// blocked name is blocked too.
type aliasWriter struct {
	dns.ResponseWriter
	s   *SchoolFilter
	req *dns.Msg
}

func (w *aliasWriter) WriteMsg(reply *dns.Msg) error {
	state := request.Request{W: w.ResponseWriter, Req: w.req}
	if w.s.blockedTarget(state.Name(), reply) {
		_, err := writeReply(state, w.ResponseWriter, w.s.blockedReply(w.req))
		return err
	}
	return w.ResponseWriter.WriteMsg(reply)
}

// blockedReply is the answer for a blocked name, whatever the query type: A is the sinkhole (the block
// page), AAAA is :: (no IPv6 address: the client falls back to IPv4 and the block page instead of
// connecting to itself), and every other type (HTTPS, SVCB, CNAME, MX, TXT, ANY, ...) gets an empty
// NOERROR answer, so nothing about the real name leaks through another query type.
func (s *SchoolFilter) blockedReply(r *dns.Msg) *dns.Msg {
	reply := new(dns.Msg)
	reply.SetReply(r)
	reply.Authoritative = true
	reply.RecursionAvailable = true
	if len(r.Question) == 0 {
		return reply
	}
	q := r.Question[0]
	header := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: blockTTL}
	switch q.Qtype {
	case dns.TypeA:
		header.Rrtype = dns.TypeA
		reply.Answer = []dns.RR{&dns.A{Hdr: header, A: s.sinkhole.To4()}}
	case dns.TypeAAAA:
		header.Rrtype = dns.TypeAAAA
		reply.Answer = []dns.RR{&dns.AAAA{Hdr: header, AAAA: net.IPv6unspecified}}
	}
	return reply
}

// blockedTarget: does one of the answer's CNAME (or DNAME) records lead to a blocked name? A
// name that is not on the lists but is an alias of a blocked one is blocked too; a name the allowlist
// covers itself is left alone (the school allowed it explicitly).
func (s *SchoolFilter) blockedTarget(qname string, reply *dns.Msg) bool {
	if s.blocklist.Allowed(qname) {
		return false
	}
	for _, rr := range reply.Answer {
		var target string
		switch rr := rr.(type) {
		case *dns.CNAME:
			target = rr.Target
		case *dns.DNAME:
			target = rr.Target
		default:
			continue
		}
		if _, blocked := s.blocklist.Match(target); blocked {
			return true
		}
	}
	return false
}

// upstreamTimeout: per server, so a dead primary costs this much before the secondary is asked.
// blockTTL (seconds) is the TTL of a blocked name's answer: short, so that unblocking takes effect on the
// PCs within seconds. Keep it equal to BLOCK_TTL in server/smp/modules/agentdns/__init__.py.
const blockTTL = 10

var upstreamTimeout = 2 * time.Second // a var for the tests

// forwardTo asks the servers in order and answers with the first usable reply: no reply (timeout,
// refused connection) or SERVFAIL/REFUSED moves on to the next, and the last reply is the answer if
// none is usable. A server that gave no reply upstreamDownAfter times in a row is asked last for
// upstreamDownFor, so a dead primary doesn't cost its timeout on every query (one slow answer does
// not count as dead). Answers are cached for a short while (answerCache); only names the blocklist
// let through get here, so the cache never delays a block.
//
// An NXDOMAIN from a later server while the first one (the primary: in the usual setup the school's
// domain controller) gave no reply is not trusted: the name may well exist there (the AD zone, which a
// public secondary does not know). The next servers are still asked, and if none of them is the primary
// answering, the client gets SERVFAIL, not cached, so it asks again instead of remembering "no such name".
func (s *SchoolFilter) forwardTo(ctx context.Context, upstreams []string, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	state := request.Request{W: w, Req: r}
	key, cacheable := cacheKeyOf(r)
	from := strings.Join(upstreams, ",")
	if cacheable {
		if reply := s.cache.get(key, from, r, time.Now()); reply != nil {
			return s.answer(state, w, r, reply)
		}
	}
	var reply *dns.Msg
	var lastErr error
	primaryReplied, untrusted := false, false
	for _, addr := range healthyFirst(upstreams, time.Now()) {
		got, err := exchange(ctx, state.Proto(), addr, r)
		if err != nil {
			noReply(addr, time.Now())
			lastErr = err
			continue
		}
		replied(addr)
		reply = got
		primaryReplied = primaryReplied || addr == upstreams[0]
		untrusted = got.Rcode == dns.RcodeNameError && !primaryReplied
		if !untrusted && got.Rcode != dns.RcodeServerFailure && got.Rcode != dns.RcodeRefused {
			break
		}
	}
	if reply == nil {
		return dns.RcodeServerFailure, lastErr
	}
	if untrusted {
		return dns.RcodeServerFailure, fmt.Errorf("NXDOMAIN for %s from a fallback server while %s gave no reply", state.Name(), upstreams[0])
	}
	if cacheable {
		s.cache.put(key, from, reply, time.Now())
	}
	return s.answer(state, w, r, reply)
}

// answer writes the upstream's reply, or the block answer when it is an alias of a blocked name
// (blockedTarget). Checked on every answer, cached ones too, so a list change applies at once.
func (s *SchoolFilter) answer(state request.Request, w dns.ResponseWriter, r, reply *dns.Msg) (int, error) {
	if s.blockedTarget(state.Name(), reply) {
		return writeReply(state, w, s.blockedReply(r))
	}
	return writeReply(state, w, reply)
}

// writeReply: cut to what the client can take over UDP.
func writeReply(state request.Request, w dns.ResponseWriter, reply *dns.Msg) (int, error) {
	if state.Proto() == "udp" {
		reply.Truncate(state.Size())
	}
	if err := w.WriteMsg(reply); err != nil {
		return dns.RcodeServerFailure, err
	}
	return dns.RcodeSuccess, nil
}

const upstreamDownFor = 30 * time.Second

// upstreamDownAfter: replies a server must miss in a row before it is asked last. One slow answer (a busy
// domain controller) must not send every name to the secondary for upstreamDownFor.
const upstreamDownAfter = 3

type upstreamHealth struct {
	misses int       // replies missed in a row
	until  time.Time // asked last until then
}

var (
	upstreamMu   sync.Mutex
	upstreamDown = map[string]upstreamHealth{} // addr -> its missed replies; only the configured servers
)

// noReply: the server gave no reply; after upstreamDownAfter in a row it is asked last for upstreamDownFor.
func noReply(addr string, now time.Time) {
	upstreamMu.Lock()
	defer upstreamMu.Unlock()
	h := upstreamDown[addr]
	h.misses++
	if h.misses >= upstreamDownAfter {
		h.until = now.Add(upstreamDownFor)
	}
	upstreamDown[addr] = h
}

// replied: the server answered, so it is healthy again.
func replied(addr string) {
	upstreamMu.Lock()
	defer upstreamMu.Unlock()
	delete(upstreamDown, addr)
}

// healthyFirst: the servers in their order, those marked down (noReply) moved to the end (still asked).
func healthyFirst(upstreams []string, now time.Time) []string {
	upstreamMu.Lock()
	defer upstreamMu.Unlock()
	var up, down []string
	for _, addr := range upstreams {
		if now.Before(upstreamDown[addr].until) {
			down = append(down, addr)
		} else {
			up = append(up, addr)
		}
	}
	return append(up, down...)
}

// exchange: over the client's transport; a truncated UDP answer is asked again over TCP. The query goes
// upstream with a random ID of its own (the client's may be guessable: DNS over HTTPS queries all have ID
// 0), so a forged answer has to guess it; the reply gets the client's ID back.
func exchange(ctx context.Context, proto, addr string, r *dns.Msg) (*dns.Msg, error) {
	query := r.Copy()
	query.Id = dns.Id()
	c := dns.Client{Net: proto, Timeout: upstreamTimeout}
	reply, _, err := c.ExchangeContext(ctx, query, addr)
	if err == nil && reply.Truncated && proto == "udp" {
		c.Net = "tcp"
		query.Id = dns.Id()
		reply, _, err = c.ExchangeContext(ctx, query, addr)
	}
	if err == nil {
		reply.Id = r.Id
	}
	return reply, err
}

func setup(c *caddy.Controller) error {
	if !c.Next() {
		return nil
	}
	args := c.RemainingArgs()
	if len(args) < 2 || len(args) > 4 {
		return c.Err("schoolfilter requires blocklist path, sinkhole IP, optional HTTP address, and optional sync token")
	}
	// BLOCKLIST_PATH (set by docker compose) puts the synced lists on a data volume,
	// so they survive container rebuilds; the Corefile's path suits a local demo.
	blocklistPath := args[0]
	if env := strings.TrimSpace(os.Getenv("BLOCKLIST_PATH")); env != "" {
		blocklistPath = env
	}
	// Lists that can't be loaded (a file damaged on disk or edited by hand: Save never writes one)
	// don't stop the server. Exiting would leave the whole school without DNS, the container
	// restarting in a loop with nothing listening for the sync that would repair it. So it starts
	// with empty lists (the built-in private DNS blocks still apply), says so loudly, and the next
	// sync from the control plane replaces the file.
	blocklist, err := LoadBlocklist(blocklistPath)
	var loadError string
	if err != nil {
		loadError = err.Error()
		log.Printf("[ERROR] schoolfilter: the blocklist in %s could not be loaded: %v", blocklistPath, err)
		log.Printf("[ERROR] schoolfilter: DNS FILTERING IS OFF: starting with empty lists (only the built-in private DNS blocks apply) and the Corefile's forward until the SMP server syncs the lists again (any blocklist change, or `smp dns-sync`)")
		blocklist = NewBlocklist()
	}
	// SINKHOLE_IP (set by docker compose from SMP_SINKHOLE_IP) overrides the Corefile:
	// blocked names must resolve to the server's LAN address, where nginx shows the
	// block page; the Corefile's 127.0.0.1 only suits a local demo.
	sinkholeArg := args[1]
	if env := strings.TrimSpace(os.Getenv("SINKHOLE_IP")); env != "" {
		sinkholeArg = env
	}
	sinkhole := net.ParseIP(sinkholeArg)
	if sinkhole == nil || sinkhole.To4() == nil {
		return c.Errf("invalid IPv4 sinkhole address %q", sinkholeArg)
	}
	httpAddr := ":8080"
	if len(args) >= 3 {
		httpAddr = args[2]
	}
	// (a token that can't be read disables only the API, like a missing one: DNS keeps working)
	syncToken, err := envOrFile("DNS_SYNC_TOKEN")
	if err != nil {
		log.Printf("[ERROR] schoolfilter: %v", err)
	}
	if len(args) == 4 {
		syncToken = args[3]
	}
	filter := &SchoolFilter{
		blocklist:     blocklist,
		sinkhole:      sinkhole,
		httpAddr:      httpAddr,
		blocklistPath: blocklistPath,
		syncToken:     syncToken,
	}
	if loadError != "" {
		filter.loadError.Store(&loadError)
	}

	log.Printf("[INFO] schoolfilter: SMP website blocker %s", Version)
	if syncToken == "" {
		log.Printf("[WARNING] schoolfilter: DNS_SYNC_TOKEN is not set; the /api/blocklist/* endpoints are disabled (DNS filtering and the block page still work)")
	}

	c.OnStartup(func() error {
		return filter.startHTTP()
	})
	c.OnShutdown(func() error {
		return filter.stopHTTP()
	})
	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		filter.Next = next
		return filter
	})
	return nil
}

func (s *SchoolFilter) startHTTP() error {
	listener, err := net.Listen("tcp", s.httpAddr)
	if err != nil {
		return fmt.Errorf("listen for block page on %s: %w", s.httpAddr, err)
	}
	s.server = newHTTPServer(s.routes())
	go func() {
		if err := s.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("schoolfilter block page stopped: %v", err)
		}
	}()
	return nil
}

// newHTTPServer: the block page port is reachable by every client on the school network, so slow
// clients must not be able to hold connections open forever. The read and write timeouts leave room
// for the biggest sync (maxSyncBody over the docker network, parsed and saved).
func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       time.Minute,
	}
}

// Request body limits of the token API (vars for the tests). A sync carries the school's whole
// lists, about 200 bytes an entry as the SMP server sends them: 512 MiB is ~2.7 million entries,
// more than a 50 MB hosts file imported through SMP adds (dns/imports.py MAX_IMPORT_BYTES: ~2
// million). An import here is one hosts file, as big as nginx lets through to SMP (64 MB). An entry
// is one name.
var (
	maxSyncBody   int64 = 512 << 20
	maxImportBody int64 = 64 << 20
	maxEntryBody  int64 = 64 << 10
)

// badBody answers a body that could not be read: 413 if it was over its limit, else 400 with msg.
func badBody(w http.ResponseWriter, err error, msg string) {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		http.Error(w, fmt.Sprintf("request body over %d bytes", tooBig.Limit), http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, msg, http.StatusBadRequest)
}

// routes serves the public block page at "/" and the blocklist API under
// /api/blocklist/. The block page port is open to every client on the school
// network, so every API endpoint requires the shared sync token.
func (s *SchoolFilter) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/blocklist/import", s.requireToken(s.handleImport))
	mux.HandleFunc("/api/blocklist/entries", s.requireToken(s.handleEntryCreate))
	mux.HandleFunc("/api/blocklist/sync", s.requireToken(s.handleSync))
	mux.HandleFunc("/api/blocklist/status", s.requireToken(s.handleStatus))
	mux.HandleFunc("/", s.handleBlockPage)
	return mux
}

// envOrFile reads a secret setting: the variable NAME, or when it is empty the file named by NAME_FILE (a Docker
// secret, which `docker inspect` doesn't show; surrounding white space is dropped). A missing NAME_FILE counts as not
// set; one that can't be read is an error.
func envOrFile(name string) (string, error) {
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	path := os.Getenv(name + "_FILE")
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", name, err)
	}
	return strings.TrimSpace(string(data)), nil
}

// requireToken accepts only "Authorization: Bearer <DNS_SYNC_TOKEN>". With no
// token configured the API is disabled rather than open.
func (s *SchoolFilter) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.syncToken == "" {
			http.Error(w, "blocklist API disabled: DNS_SYNC_TOKEN is not configured", http.StatusServiceUnavailable)
			return
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(s.syncToken)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "invalid or missing sync token", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *SchoolFilter) stopHTTP() error {
	if s.server == nil {
		return nil
	}
	return s.server.Shutdown(context.Background())
}

func frontendUsername(r *http.Request) (string, error) {
	username := strings.TrimSpace(r.Header.Get("X-Username"))
	if username == "" {
		username = strings.TrimSpace(r.FormValue("username"))
	}
	if username == "" {
		return "", errors.New("username is required from the frontend")
	}
	if strings.ContainsAny(username, "\r\n") {
		return "", errors.New("invalid username")
	}
	return username, nil
}

func (s *SchoolFilter) handleImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// The whole upload is kept in memory (it is at most maxImportBody): no temporary files.
	r.Body = http.MaxBytesReader(w, r.Body, maxImportBody)
	if err := r.ParseMultipartForm(maxImportBody); err != nil {
		badBody(w, err, "invalid multipart hosts upload")
		return
	}
	defer r.MultipartForm.RemoveAll()
	username, err := frontendUsername(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	file, _, err := r.FormFile("hosts")
	if err != nil {
		http.Error(w, "hosts file is required", http.StatusBadRequest)
		return
	}
	defer file.Close()

	domains, err := ParseHosts(file)
	if err != nil {
		http.Error(w, "could not parse hosts file", http.StatusBadRequest)
		return
	}
	// Every name is checked before the lists change: a bad one leaves them as they were.
	now := time.Now().UTC().Format(time.RFC3339)
	for _, domain := range domains {
		if _, err := normalizeDomain(domain); err != nil {
			http.Error(w, "invalid imported domain", http.StatusBadRequest)
			return
		}
	}
	for _, domain := range domains {
		_ = s.blocklist.Add(Entry{ // checked above
			Domain:            domain,
			IncludeSubdomains: true,
			Reason:            "imported",
			AddedBy:           "imported by: " + username,
			AddedAt:           now,
		})
	}
	if err := s.blocklist.Save(s.blocklistPath); err != nil {
		log.Printf("[ERROR] schoolfilter: %v", err)
		http.Error(w, "could not persist blocklist", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"imported": len(domains)})
}

func (s *SchoolFilter) handleEntryCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		Username          string   `json:"username"`
		Domain            string   `json:"domain"`
		IncludeSubdomains *bool    `json:"includeSubdomains"`
		Reason            string   `json:"reason"`
		Confidence        *float64 `json:"confidence,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxEntryBody)).Decode(&request); err != nil {
		badBody(w, err, "invalid JSON")
		return
	}
	username := strings.TrimSpace(request.Username)
	if username == "" {
		username = strings.TrimSpace(r.Header.Get("X-Username"))
	}
	if username == "" || strings.ContainsAny(username, "\r\n") {
		http.Error(w, "username is required from the frontend", http.StatusBadRequest)
		return
	}
	includeSubdomains := true
	if request.IncludeSubdomains != nil {
		includeSubdomains = *request.IncludeSubdomains
	}
	entry := Entry{
		Domain:            request.Domain,
		IncludeSubdomains: includeSubdomains,
		Reason:            strings.TrimSpace(request.Reason),
		AddedBy:           username,
		Confidence:        request.Confidence,
		AddedAt:           time.Now().UTC().Format(time.RFC3339),
	}
	if err := s.blocklist.Add(entry); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.blocklist.Save(s.blocklistPath); err != nil {
		log.Printf("[ERROR] schoolfilter: %v", err)
		http.Error(w, "could not persist blocklist", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"domain": entry.Domain})
}

func (s *SchoolFilter) handleSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var payload blocklistFile
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSyncBody)).Decode(&payload); err != nil {
		badBody(w, err, "invalid blocklist JSON")
		return
	}
	// Checked as a whole before anything changes, with the rules LoadBlocklist uses (validateFile): a
	// bad sync leaves the current lists in place, and what is saved loads at the next start. No
	// blockPageLanguage = the default; no upstreams (an old control plane) = the Corefile's forward.
	if err := s.blocklist.apply(payload); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.blocklist.Save(s.blocklistPath); err != nil {
		log.Printf("[ERROR] schoolfilter: %v", err)
		http.Error(w, "could not persist blocklist", http.StatusInternalServerError)
		return
	}
	s.loadError.Store(nil) // the lists from disk that could not be loaded are replaced
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]int{"entries": len(payload.Entries), "allowlist": len(payload.Allowlist)})
}

func (s *SchoolFilter) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	status := map[string]any{
		"status":    "ok",
		"version":   Version,
		"entries":   s.blocklist.Count(),
		"allowlist": s.blocklist.AllowCount(),
		// the block page's default language (blockPageLanguage of the last sync)
		"blockPageLanguage": s.blocklist.Language(),
		"upstreams":         s.blocklist.Upstreams(),
	}
	if loadError := s.loadError.Load(); loadError != nil {
		// Filtering runs on empty lists until the next sync (see setup).
		status["loadError"] = *loadError
	}
	_ = json.NewEncoder(w).Encode(status)
}

func (s *SchoolFilter) handleBlockPage(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if hostName, _, err := net.SplitHostPort(host); err == nil {
		host = hostName
	}
	host = strings.TrimSuffix(host, ".")
	entry, ok := s.blocklist.Match(host)
	if !ok {
		http.NotFound(w, r)
		return
	}
	// The visitor's choice (the page's HU | EN switch: ?lang=), else the school's default.
	lang := r.URL.Query().Get("lang")
	if !validLanguage(lang) {
		lang = s.blocklist.Language()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", lang)
	w.Header().Set("Cache-Control", "no-store") // it depends on the blocklist and ?lang=
	// Who added the entry is not shown: the page is public, and staff login names are no visitor's business.
	if err := blockPageTemplate.ExecuteTemplate(w, blockPageFiles[lang], struct {
		Domain     string
		Reason     string
		Confidence *float64
	}{host, entry.Reason, entry.Confidence}); err != nil {
		log.Printf("render block page: %v", err)
	}
}
