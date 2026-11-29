# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The block list as the agent writes it into the browsers' enterprise policies (Chrome and Edge
`URLBlocklist`, Firefox `WebsiteFilter`), so that blocked HTTPS sites show the browser's own
"blocked by your organization" page instead of a certificate error (a sinkholed HSTS site can't
show the block page). The agent side is agent/smp-agent/src/capabilities/dns/policies.rs.

Which domains: the school's blocklist minus what the allowlist re-allows, with the same matching
the sinkhole applies (domains.match). Left out, because the policy could not say the same thing:

  * a blocked name with an allowlist entry *below* it (block example.com, allow sub.example.com):
    a browser policy for example.com would also block the allowed name (the browsers' own
    allow lists are not used), so DNS alone keeps handling that one;
  * the built-in blocklist (DNS-over-HTTPS servers, iCloud Private Relay): nobody browses to them.

Size: the browsers take 1000 entries per policy (Chrome and Edge: "limited to 1000 entries;
subsequent entries are ignored"; Firefox WebsiteFilter: "limited to 1000 entries each"), so at most
BROWSER_LIST_MAX are sent. A school's own entries come first: when everything doesn't fit, the
hosts-file imports (tens of thousands of domains, no order of importance) are dropped as a whole
and only the hand-added entries are sent, so that what the admins chose is never cut off in the
middle of an alphabet. `truncated` says so.

Format of an entry: the domain with its subdomains ("example.com"), or ".example.com" for that
exact name only (an entry added without "include subdomains"), as Chrome writes them.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from smp.modules.dns.domains import by_domain, is_public_suffix, match
from smp.modules.dns.imports import IMPORTED_BY
from smp.modules.dns.models import DnsAllowlistEntry, DnsBlocklistEntry

BROWSER_LIST_MAX = 1000


@dataclass(frozen=True)
class BrowserList:
    entries: tuple[str, ...]
    truncated: bool


def _render(domain: str, include_subdomains: bool) -> str:
    return domain if include_subdomains else "." + domain


async def browser_blocklist(s: AsyncSession, org_id: uuid.UUID, limit: int = BROWSER_LIST_MAX) -> BrowserList:
    """The school's effective blocked domains for the browsers (sorted, at most `limit`)."""
    allow_rows = (await s.execute(select(DnsAllowlistEntry).where(DnsAllowlistEntry.org_id == org_id))).scalars()
    allow = by_domain(list(allow_rows))
    # names that have an allowlist entry below them: "a.b.c" -> b.c and c
    carved: set[str] = set()
    for domain in allow:
        labels = domain.split(".")
        carved.update(".".join(labels[i:]) for i in range(1, len(labels)))

    def effective(domain: str, include_subdomains: bool) -> bool:
        if is_public_suffix(domain) or match(domain, allow) is not None:
            return False
        return not (include_subdomains and domain in carved)

    base = select(DnsBlocklistEntry.domain, DnsBlocklistEntry.include_subdomains).where(DnsBlocklistEntry.org_id == org_id)
    imported = DnsBlocklistEntry.added_by.startswith(IMPORTED_BY, autoescape=True)

    manual: list[str] = []
    result = await s.stream(base.where(~imported).order_by(DnsBlocklistEntry.domain).execution_options(yield_per=500))
    try:
        async for domain, include_subdomains in result:
            if effective(domain, include_subdomains):
                manual.append(_render(domain, include_subdomains))
                if len(manual) > limit:
                    return BrowserList(tuple(sorted(manual[:limit])), True)
    finally:
        await result.close()

    # Imported domains only if all of them fit: stop reading as soon as they don't.
    room = limit - len(manual)
    extra: list[str] = []
    result = await s.stream(base.where(imported).order_by(DnsBlocklistEntry.domain).execution_options(yield_per=500))
    try:
        async for domain, include_subdomains in result:
            if effective(domain, include_subdomains):
                extra.append(_render(domain, include_subdomains))
                if len(extra) > room:
                    return BrowserList(tuple(sorted(manual)), True)
    finally:
        await result.close()
    return BrowserList(tuple(sorted(manual + extra)), False)
