// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

package schoolfilter

import (
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// answerCache keeps the answers of the synced upstreams (forwardTo) for a short while, so the many
// PCs asking for the same names don't each cost a round trip upstream. (A cache plugin in the
// Corefile would not help: it comes after this plugin, which answers these queries itself.)
//
// It never holds a block decision: ServeDNS matches every query against the lists before it gets
// here, so a name blocked a moment ago gets the sinkhole answer at once, even while its real answer
// is cached. Only answers are cached, for at most cacheMaxTTL and never longer than their own TTL,
// which is counted down: a PC never keeps an answer longer than the upstream said.
type answerCache struct {
	mu      sync.Mutex
	from    string // the upstreams the answers came from; others start afresh
	entries map[cacheKey]cachedAnswer
}

// cacheKey: what makes the upstream answer differently.
type cacheKey struct {
	name          string // lowercased
	qtype, qclass uint16
	edns          bool // the question had an OPT record, so the answer has one
	do, cd        bool // DNSSEC OK, checking disabled
}

type cachedAnswer struct {
	msg     *dns.Msg // never changed once stored: get hands out copies
	stored  time.Time
	expires time.Time
}

// At most cacheMaxEntries answers of at most cacheMaxAnswer bytes each (a few MB in all; nearly all
// answers are a few hundred bytes), so PCs asking for many names with huge answers can't fill memory.
const (
	cacheMaxTTL     = time.Minute
	cacheMaxEntries = 10_000
	cacheMaxAnswer  = 4096
)

// cacheKeyOf: the key of a plain query with one question; false for anything else (not cached).
func cacheKeyOf(r *dns.Msg) (cacheKey, bool) {
	if r.Opcode != dns.OpcodeQuery || len(r.Question) != 1 {
		return cacheKey{}, false
	}
	q := r.Question[0]
	key := cacheKey{name: strings.ToLower(q.Name), qtype: q.Qtype, qclass: q.Qclass, cd: r.CheckingDisabled}
	if opt := r.IsEdns0(); opt != nil {
		key.edns, key.do = true, opt.Do()
	}
	return key, true
}

// get: the cached answer for key as the reply to r, its TTLs counted down; nil if there is none
// (or only one from other upstreams, or an expired one).
func (c *answerCache) get(key cacheKey, from string, r *dns.Msg, now time.Time) *dns.Msg {
	c.mu.Lock()
	entry, ok := c.entries[key]
	ok = ok && c.from == from && now.Before(entry.expires)
	c.mu.Unlock()
	if !ok {
		return nil
	}
	reply := entry.msg.Copy()
	reply.Id = r.Id
	reply.RecursionDesired = r.RecursionDesired
	reply.Question = append([]dns.Question(nil), r.Question...) // as this client spelled it
	age := uint32(now.Sub(entry.stored) / time.Second)
	for _, section := range [][]dns.RR{reply.Answer, reply.Ns, reply.Extra} {
		for _, rr := range section {
			if h := rr.Header(); h.Rrtype != dns.TypeOPT {
				h.Ttl -= min(age, h.Ttl) // age < the smallest TTL (see put); min only guards
			}
		}
	}
	return reply
}

// put keeps reply (a copy) for key, if it may be cached at all (cacheTTL).
func (c *answerCache) put(key cacheKey, from string, reply *dns.Msg, now time.Time) {
	ttl, ok := cacheTTL(reply)
	if !ok {
		return
	}
	msg := reply.Copy()
	if opt := msg.IsEdns0(); opt != nil {
		opt.Option = nil // EDNS options (a cookie, say) belong to the client that asked
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil || c.from != from {
		c.entries, c.from = make(map[cacheKey]cachedAnswer), from
	}
	if len(c.entries) >= cacheMaxEntries {
		for k, e := range c.entries {
			if !now.Before(e.expires) {
				delete(c.entries, k)
			}
		}
		// Still full: drop a tenth, whichever (map order is random), so this isn't done on every put.
		for k := range c.entries {
			if len(c.entries) < cacheMaxEntries*9/10 {
				break
			}
			delete(c.entries, k)
		}
	}
	c.entries[key] = cachedAnswer{msg: msg, stored: now, expires: now.Add(ttl)}
}

// cacheTTL: how long m may be kept: its smallest TTL (for a negative answer the SOA's minimum, if
// lower, as RFC 2308 says), at most cacheMaxTTL. Only whole NOERROR and NXDOMAIN answers are kept,
// never a failure, a truncated answer, one with a TTL of 0 or one over cacheMaxAnswer bytes.
func cacheTTL(m *dns.Msg) (time.Duration, bool) {
	if m.Truncated || (m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError) || m.Len() > cacheMaxAnswer {
		return 0, false
	}
	var lowest uint32
	found := false
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			ttl := rr.Header().Ttl
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			if soa, ok := rr.(*dns.SOA); ok && len(m.Answer) == 0 {
				ttl = min(ttl, soa.Minttl)
			}
			if !found || ttl < lowest {
				lowest, found = ttl, true
			}
		}
	}
	if !found || lowest == 0 {
		return 0, false
	}
	return min(time.Duration(lowest)*time.Second, cacheMaxTTL), true
}
