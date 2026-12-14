# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The tunnel network: the pool of addresses PCs get, and the gateway's own.

Layout of a subnet such as 10.77.0.0/16: .1 is the gateway, .2-.15 are kept for the
infrastructure behind it (domain controller, DNS, block page: Phases 5 and 6), PCs get
addresses from .16 upward. Pure functions, no I/O, so the rules are easy to test."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

POOL_START_OFFSET = 16  # first PC address = network address + 16
MIN_PREFIX = 16  # a /16 holds 65 000 PCs: bigger is never needed
MAX_PREFIX = 27  # smaller leaves no room for the reserved range plus a PC


def parse_subnet(value: str) -> ipaddress.IPv4Network:
    """The tunnel subnet, or ValueError saying what is wrong with it."""
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as e:
        raise ValueError(f"not a network: {e}") from e
    if not isinstance(net, ipaddress.IPv4Network):
        raise ValueError("the tunnel network must be IPv4")
    if not (MIN_PREFIX <= net.prefixlen <= MAX_PREFIX):
        raise ValueError(f"the prefix length must be between /{MIN_PREFIX} and /{MAX_PREFIX}")
    # Private space only (RFC 1918, or 100.64.0.0/10): this network must never collide with the Internet.
    if not (net.is_private or net.subnet_of(ipaddress.IPv4Network("100.64.0.0/10"))):
        raise ValueError("the tunnel network must be a private range (10.x, 172.16-31.x, 192.168.x or 100.64-127.x)")
    return net


# Where a tunnel network may lie: the private ranges (RFC 1918) and shared address space (RFC 6598). Python's
# is_private (parse_subnet) also takes ranges no tunnel can use, such as 127.0.0.0/8, 0.0.0.0/8, 169.254.0.0/16,
# 198.18.0.0/15 and 240.0.0.0/4; settings saved with one still load, but a new one is refused (service.check_settings).
ROUTABLE = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"))


def routable(net: ipaddress.IPv4Network) -> bool:
    """Can a tunnel use this network (ROUTABLE)?"""
    return any(net.subnet_of(r) for r in ROUTABLE)


def gateway_address(net: ipaddress.IPv4Network) -> ipaddress.IPv4Address:
    return net.network_address + 1


def pool_bounds(net: ipaddress.IPv4Network) -> tuple[int, int]:
    """First and last PC address of the pool, as integers."""
    return int(net.network_address) + POOL_START_OFFSET, int(net.broadcast_address) - 1


def in_pool(net: ipaddress.IPv4Network, address: str) -> bool:
    """Is this stored address a valid PC address of the (current) subnet?"""
    try:
        value = int(ipaddress.IPv4Address(address))
    except ValueError:
        return False
    first, last = pool_bounds(net)
    return first <= value <= last


def first_free(net: ipaddress.IPv4Network, used: Iterable[str]) -> str | None:
    """The lowest unused PC address, or None when the pool is full. `used` may hold
    addresses outside the pool (left over from an older subnet): they are ignored."""
    first, last = pool_bounds(net)
    taken = set()
    for address in used:
        try:
            value = int(ipaddress.IPv4Address(address))
        except ValueError:
            continue
        if first <= value <= last:
            taken.add(value)
    candidate = first
    while candidate in taken:
        candidate += 1
    return str(ipaddress.IPv4Address(candidate)) if candidate <= last else None
