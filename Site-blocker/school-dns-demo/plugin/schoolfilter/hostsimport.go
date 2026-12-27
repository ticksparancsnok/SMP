// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

package schoolfilter

import (
	"bufio"
	"io"
	"net"
	"regexp"
	"strings"
)

// A '#' starts a comment only at the start of a line or after whitespace:
// "0.0.0.0 ads.example # tracker" is a comment, "example.com##.banner" is not.
var importComment = regexp.MustCompile(`(^|\s)#.*$`)

// Browser ad-blocker rules that hide parts of a page (element hiding, scriptlets:
// "example.com##.banner", "example.com#@#.ad", "#?#", "#$#", "#%#", ...). They name
// the site the rule works on, not a site to block, so the whole line is skipped.
// TODO(evaluate): such per-site rules could become something other than a DNS block.
var cosmeticRule = regexp.MustCompile(`#@?[$?%]{0,2}#`)

// ParseHosts reads hosts files, plain domain lists and Adblock-style "||domain^" lists.
func ParseHosts(reader io.Reader) ([]string, error) {
	domains := make([]string, 0)
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 1024), 1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		line = strings.TrimSpace(importComment.ReplaceAllString(line, ""))
		if line == "" || cosmeticRule.MatchString(line) {
			continue
		}

		tokens := strings.Fields(line)
		firstDomain := 0
		lastDomain := len(tokens)
		if ip := net.ParseIP(strings.TrimSpace(tokens[0])); ip != nil {
			if shouldSkipHostsAddress(strings.ToLower(ip.String())) {
				continue
			}
			firstDomain = 1
		} else {
			lastDomain = 1
			if strings.HasPrefix(tokens[0], "@@") {
				continue
			}
		}
		for _, token := range tokens[firstDomain:lastDomain] {
			if isNarrow(token) {
				continue
			}
			domain, ok := normalizeImportedDomain(token)
			if !ok {
				continue
			}
			if _, exists := seen[domain]; exists {
				continue
			}
			seen[domain] = struct{}{}
			domains = append(domains, domain)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return domains, nil
}

// narrowModifiers make an ad-blocker rule about less than the site: badfilter withdraws the list's own rule,
// domain/from/denyallow block it only inside some pages, the others change a request or an answer instead of
// blocking it. Keep equal to _NARROW_MODIFIERS in server/smp/modules/dns/domains.py.
var narrowModifiers = map[string]bool{
	"badfilter": true, "domain": true, "from": true, "denyallow": true, "removeparam": true,
	"queryprune": true, "csp": true, "permissions": true, "replace": true,
}

// isNarrow: an ad-blocker rule that doesn't mean "block this site": one part of it
// (||example.com^*/ads.php) or a modifier of narrowModifiers. DNS can only block the whole name.
func isNarrow(rule string) bool {
	pattern, modifiers, _ := strings.Cut(rule, "$")
	if _, rest, _ := strings.Cut(pattern, "^"); rest != "" && rest != "|" {
		return true
	}
	for _, modifier := range strings.Split(modifiers, ",") {
		name, _, _ := strings.Cut(modifier, "=")
		if narrowModifiers[strings.ToLower(strings.TrimSpace(name))] {
			return true
		}
	}
	return false
}

// shouldSkipHostsAddress: is this hosts line a real mapping rather than a block? Block lists point the
// names at an address nobody serves: 0.0.0.0 or ::, or a loopback address (127.0.0.0/8, ::1). Multicast,
// broadcast and link-local addresses are skipped; any other address counts as a block, as before.
func shouldSkipHostsAddress(address string) bool {
	ip := net.ParseIP(address)
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return false
	}
	if ip.IsMulticast() {
		return true
	}
	ip = ip.To4()
	if ip != nil {
		return ip[0] == 224 || ip[0] == 255
	}
	ip16 := net.ParseIP(address).To16()
	if ip16 == nil {
		return true
	}
	return ip16[0] == 0xfe || ip16[0] == 0xff
}

// normalizeImportedDomain: the rule as a domain name the lists accept (normalizeDomain), or false. Names
// of the machine itself (localhost, ip6-localhost, ...: one label) and addresses are not sites and are skipped.
func normalizeImportedDomain(domain string) (string, bool) {
	domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	domain = strings.TrimPrefix(domain, "||")
	domain = strings.TrimPrefix(domain, "|")
	if modifier := strings.IndexByte(domain, '$'); modifier >= 0 {
		domain = domain[:modifier]
	}
	if ruleEnd := strings.IndexByte(domain, '^'); ruleEnd >= 0 {
		domain = domain[:ruleEnd]
	}
	domain = strings.TrimPrefix(domain, "*.") // a blocked name covers its subdomains
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return "", false
	}
	switch domain {
	case "localhost.localdomain", "localhost6.localdomain6", "ip6-localhost.localdomain":
		return "", false
	}
	if strings.ContainsAny(domain, " /\\#") || !strings.Contains(domain, ".") || net.ParseIP(domain) != nil {
		return "", false
	}
	normalized, err := normalizeDomain(domain)
	if err != nil || normalized != domain || strings.HasPrefix(domain, ".") || strings.Contains(domain, "..") {
		return "", false
	}
	return domain, true
}
