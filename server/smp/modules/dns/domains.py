# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Domain rules for the DNS module: validation, public suffixes, matching, hosts files.

Decision order for a query (the Go schoolfilter implements the same in Match):

    1. allowlist           -> allowed   (user entries; exact, or a parent with include_subdomains)
    2. built-in blocklist  -> blocked   (BUILTIN_BLOCKLIST: ways around SMP's DNS)
    3. blocklist           -> blocked
    4. anything else       -> allowed

Public suffixes (com, co.uk, hu, ...) are a built-in part of the allowlist: they can
never be put on the blocklist or the allowlist, because one such entry would block
(or unblock) a whole top-level domain for the school. They come from the Public
Suffix List bundled with `tldextract` (its offline snapshot, ICANN section only; the
server never downloads it). Updating the `tldextract` package updates the list.

Total allowlist control ("allow only", issue #3) is not a step of this order: it is a mode of the `dns` policy
(DnsListPolicy.mode), enforced by the agent's resolver and the server's DoH relay (allowed.py, agentdns/), because
the sinkhole knows nothing per computer. PCs without an agent are not covered.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from functools import cache
from typing import Protocol

import idna

# One DNS label: letters, digits, hyphen (not at either end), underscore (seen in
# real blocklists, e.g. "_dmarc" style names); 1-63 characters.
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
MAX_DOMAIN = 253


def normalize_domain(raw: str) -> str | None:
    """A well-formed, lowercased, dot-less-at-the-end domain name in ASCII (IDN as
    punycode, which is what DNS queries carry), or None.

    Rejected: empty, IP addresses, single labels (localhost, ip6-localhost, local,
    broadcasthost: names that only mean something on the machine itself), wildcards,
    empty or over-long labels, labels starting/ending with "-", a last label of digits
    only (1.2.3.4.5, foo.123: no top-level domain is a number, and the agent refuses such
    a name in the browsers' block list), anything over 253 chars.
    Public suffixes are a separate check (is_public_suffix)."""
    domain = raw.strip().lower().rstrip(".")
    if not domain or len(domain) > MAX_DOMAIN:
        return None
    try:
        ipaddress.ip_address(domain)
        return None
    except ValueError:
        pass
    if not domain.isascii():
        mapped = _to_ascii(domain)
        if mapped is None:
            return None
        domain = mapped
    labels = domain.split(".")
    if len(labels) < 2 or len(domain) > MAX_DOMAIN:
        return None
    if not all(_LABEL.match(label) for label in labels) or labels[-1].isdigit():
        return None
    return domain


def _to_ascii(domain: str) -> str | None:
    """An internationalised name as browsers query it (UTS 46, non-transitional, as in the URL standard):
    faß.de -> xn--fa-hia.de, not fass.de as the older IDNA 2003 rules (Python's "idna" codec) give. Only the
    non-ASCII labels are converted, so an ASCII label keeps what DNS allows there (e.g. "_"). None if invalid."""
    try:
        mapped = idna.uts46_remap(domain, std3_rules=False, transitional=False)
        return ".".join(label if label.isascii() else idna.alabel(label).decode("ascii") for label in mapped.split("."))
    except (UnicodeError, ValueError):  # idna.IDNAError is a UnicodeError
        return None


@cache
def _extractor():
    import tldextract

    # suffix_list_urls=(): the bundled snapshot only, never a network fetch;
    # cache_dir=None: nothing written to disk (the server runs as an unprivileged user).
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=False)


def is_public_suffix(domain: str) -> bool:
    """True for com, hu, co.uk, co.hu, ... (also wildcard rules such as *.ck)."""
    r = _extractor()(domain)
    return bool(r.suffix) and not r.domain and not r.subdomain


@cache
def plain_public_suffixes() -> tuple[str, ...]:
    """The suffixes themselves (com, co.uk, ...), without the list's wildcard and exception
    rules: what a legacy blocklist row could be (the sync leaves those out in SQL)."""
    return tuple(sorted(t for t in _extractor().tlds if not t.startswith(("*", "!"))))


def public_suffix_count() -> int:
    return len(_extractor().tlds)


def public_suffix_source() -> str:
    import tldextract

    return f"Public Suffix List (ICANN section, tldextract {tldextract.__version__} bundled snapshot)"


class _Entry(Protocol):  # read only: a frozen BuiltinBlock is one too
    @property
    def domain(self) -> str: ...
    @property
    def include_subdomains(self) -> bool: ...


# The built-in part of the blocklist: public DNS-over-HTTPS servers and Apple's iCloud
# Private Relay. A browser or phone using one of them resolves names without asking
# SMP's DNS, so nothing else on the blocklist would apply to it. Always blocked with
# their subdomains, unless an allowlist entry covers them (a school that wants one).
# The sinkhole has the same list built in (defaultPrivateDNSDomains in
# Site-blocker/school-dns-demo/plugin/schoolfilter/blocklist.go), so it blocks them even
# before its first sync; test_units.py keeps the two lists equal.
BUILTIN_BLOCKLIST: tuple[str, ...] = (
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
)


@dataclass(frozen=True)
class BuiltinBlock:
    domain: str
    include_subdomains: bool = True


_BUILTIN = {d: BuiltinBlock(d) for d in BUILTIN_BLOCKLIST}


def match(domain: str, entries: Mapping[str, _Entry]) -> _Entry | None:
    """The entry covering `domain`: itself, or the nearest parent with include_subdomains."""
    if (e := entries.get(domain)) is not None:
        return e
    labels = domain.split(".")
    for i in range(1, len(labels)):
        e = entries.get(".".join(labels[i:]))
        if e is not None and e.include_subdomains:
            return e
    return None


def blocked_by(domain: str, allow: Mapping[str, _Entry], block: Mapping[str, _Entry]) -> _Entry | None:
    """The entry that blocks `domain` (a BuiltinBlock for the built-in part), applying
    the decision order above."""
    if is_public_suffix(domain) or match(domain, allow) is not None:
        return None
    if (builtin := match(domain, _BUILTIN)) is not None:
        return builtin
    entry = match(domain, block)
    if entry is not None and is_public_suffix(entry.domain):
        return None  # legacy entry for a whole TLD: never applied
    return entry


def by_domain(entries: Iterable[_Entry]) -> dict[str, _Entry]:
    return {e.domain: e for e in entries}


# Names hosts files list for the machine itself (StevenBlack's header has them), not sites.
_HOSTS_SYSTEM_NAMES = frozenset({"localhost.localdomain", "localhost6.localdomain6", "ip6-localhost.localdomain"})

# A "#" starts a comment only at the start of a line or after whitespace:
# "0.0.0.0 ads.example # tracker" is a comment, "example.com##.banner" is not.
_COMMENT = re.compile(r"(^|\s)#.*$")
# Browser ad-blocker rules that hide parts of a page (element hiding, scriptlets:
# "example.com##.banner", "example.com#@#.ad", "#?#", "#$#", "#%#", ...). They name the
# site the rule works on, not a site to block, so the whole line is skipped.
# TODO(evaluate): such per-site rules could become something other than a DNS block.
_COSMETIC = re.compile(r"#@?[$?%]{0,2}#")


# Ad-blocker modifiers that make a rule about less than the site: badfilter withdraws the list's own rule, domain/from/
# denyallow block it only inside some pages, the others change a request or an answer instead of blocking it.
_NARROW_MODIFIERS = frozenset({"badfilter", "domain", "from", "denyallow", "removeparam", "queryprune", "csp", "permissions", "replace"})


def _is_narrow(rule: str) -> bool:
    """An ad-blocker rule that doesn't mean "block this site": one part of it (`||example.com^*/ads.php`) or a
    modifier of _NARROW_MODIFIERS. DNS can only block the whole name, so such a rule is skipped."""
    pattern, _, modifiers = rule.partition("$")
    if pattern.partition("^")[2] not in ("", "|"):
        return True
    return any(m.partition("=")[0].strip().lower() in _NARROW_MODIFIERS for m in modifiers.split(","))


def parse_hosts(content: bytes, progress: Callable[[int, int], None] | None = None) -> list[str]:
    """Domains to block from hosts files and plain/adblock domain lists, in file order,
    without duplicates. Hosts mappings must use a block address (0.0.0.0, ::, 127.0.0.0/8, ::1) or a normal
    unicast one.
    `*.example.com` counts as example.com (a blocked name covers its subdomains).
    Comments, allow rules (@@), rules about less than a site (_is_narrow), element-hiding rules
    (example.com##...), system entries and malformed names are skipped.

    `progress(lines_done, lines_total)` is called every few thousand lines (imports run
    this in a worker thread and show how far it got)."""
    found: list[str] = []
    seen: set[str] = set()
    lines = content.decode("utf-8", errors="replace").removeprefix("\ufeff").splitlines()
    for number, raw_line in enumerate(lines):
        if progress is not None and number % 5000 == 0:
            progress(number, len(lines))
        line = _COMMENT.sub("", raw_line).strip()
        if not line or line.startswith("!") or _COSMETIC.search(line):
            continue
        tokens = line.split()
        first_domain = 0
        last_domain = len(tokens)
        try:
            ip = ipaddress.ip_address(tokens[0])
        except ValueError:
            if tokens[0].startswith("@@"):
                continue
            last_domain = 1
        else:
            # Block lists point names at an address nobody serves: 0.0.0.0, ::, or a loopback one (127.0.0.0/8, ::1).
            # Other special addresses (multicast, link-local, reserved) are system entries, not blocks.
            if not (ip.is_unspecified or ip.is_loopback) and (ip.is_multicast or ip.is_reserved or ip.is_link_local):
                continue
            first_domain = 1
        for token in tokens[first_domain:last_domain]:
            if token.startswith("@@") or _is_narrow(token):
                continue
            rule = token.lower().strip()
            if rule.startswith("||"):
                rule = rule[2:]
            elif rule.startswith("|"):
                rule = rule[1:]
            rule = rule.split("$", 1)[0].split("^", 1)[0].removeprefix("*.")
            domain = normalize_domain(rule)
            if domain and domain not in seen and domain not in _HOSTS_SYSTEM_NAMES:
                seen.add(domain)
                found.append(domain)
    if progress is not None:
        progress(len(lines), len(lines))
    return found
