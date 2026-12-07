# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""What tunnel PCs may reach beyond the gateway (the setting `allowed_destinations`).

An entry is `ip-or-cidr` or `ip-or-cidr,proto,port`; proto is tcp, udp, icmp or any, port
a number or any (icmp has no port). The gateway's firewall gets the long form
("10.77.0.2,udp,53"), the PCs only the network (their routes)."""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass

log = logging.getLogger(__name__)

PROTOCOLS = ("any", "tcp", "udp", "icmp")

# Address space that is never the public Internet: what a school network can be made of.
LOCAL_NETWORKS = tuple(
    ipaddress.IPv4Network(n)
    for n in ("10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16")
)
# How much of the public address space the list may cover in all: a /8's worth, far more than
# any school owns, far less than "the Internet" split into pieces (0.0.0.0/1 + 128.0.0.0/1).
MAX_PUBLIC_ADDRESSES = 1 << 24


@dataclass(frozen=True)
class Destination:
    network: ipaddress.IPv4Network
    proto: str = "any"
    port: str = "any"

    @property
    def cidr(self) -> str:
        """A single host as a bare address ("10.77.0.2"), a network as "10.0.0.0/24"."""
        return str(self.network.network_address) if self.network.prefixlen == 32 else str(self.network)

    def rule(self) -> str:
        return f"{self.cidr},{self.proto},{self.port}"


def parse(entry: str) -> Destination:
    """ValueError (with a message for the admin) unless `entry` is a valid destination."""
    parts = [p.strip().lower() for p in entry.split(",")]
    if len(parts) not in (1, 3):
        raise ValueError(f"{entry!r}: expected 'address' or 'address,protocol,port'")
    try:
        net = ipaddress.ip_network(parts[0], strict=False)
    except ValueError as e:
        raise ValueError(f"{entry!r}: not an IP address or network") from e
    if not isinstance(net, ipaddress.IPv4Network):
        raise ValueError(f"{entry!r}: only IPv4 is supported")
    if net.prefixlen == 0:
        raise ValueError(f"{entry!r}: the whole Internet is not a destination (web traffic must not use the tunnel)")
    if len(parts) == 1:
        return Destination(net)
    proto, port = parts[1], parts[2]
    if proto not in PROTOCOLS:
        raise ValueError(f"{entry!r}: protocol must be one of {', '.join(PROTOCOLS)}")
    if port != "any" and not (port.isascii() and port.isdigit() and 1 <= int(port) <= 65535):
        raise ValueError(f"{entry!r}: port must be 1-65535 or 'any'")
    if proto in ("any", "icmp") and port != "any":
        raise ValueError(f"{entry!r}: protocol '{proto}' has no port")
    return Destination(net, proto, port if port == "any" else str(int(port)))


def public_addresses(networks: list[ipaddress.IPv4Network]) -> int:
    """How many addresses outside LOCAL_NETWORKS the networks cover together (overlaps once)."""
    total = 0
    for net in ipaddress.collapse_addresses(networks):
        # CIDR blocks either nest or don't touch, so the overlap is the smaller block or nothing
        local = sum(min(net.num_addresses, n.num_addresses) for n in LOCAL_NETWORKS if net.overlaps(n))
        total += net.num_addresses - local
    return total


def parse_all(entries: list[str]) -> list[Destination]:
    """The destinations without duplicates, in the order given. ValueError when one entry is bad,
    or when together they cover more of the public Internet than a school network can be (the
    whole Internet split into pieces would get past the check in `parse`)."""
    seen: dict[str, Destination] = {}
    for entry in entries:
        d = parse(entry)
        seen.setdefault(d.rule(), d)
    if public_addresses([d.network for d in seen.values()]) > MAX_PUBLIC_ADDRESSES:
        raise ValueError(
            "together the destinations cover too much of the Internet (more than 16 million public addresses); "
            "web traffic must not use the tunnel"
        )
    return list(seen.values())


def rules(entries: list[str]) -> list[str]:
    """The gateway's `allow` list: normalised, no duplicates, sorted."""
    return sorted({d.rule() for d in parse_all(entries)})


def routes(entries: list[str]) -> list[str]:
    """The PCs' allowed IPs (CIDRs) for these destinations: no duplicates, in order. Bare
    hosts get /32; the protocol and port are the gateway firewall's business."""
    out: list[str] = []
    for d in parse_all(entries):
        cidr = str(d.network)
        if cidr not in out:
            out.append(cidr)
    return out


def with_domain_controller(entries: list[str], dc_ip: str) -> list[str]:
    """`entries` plus the domain controller's address (the unit's first DC, Phase 6): tunnel PCs always
    reach it when it is set, and the DC's own firewall decides which ports answer. A value that
    isn't one IPv4 address is left out (fewer rights, never more)."""
    dc = dc_ip.strip()
    if not dc:
        return entries
    try:
        ipaddress.IPv4Address(dc)
    except ValueError:
        log.warning("tunnel: SMP_DC_IP %r is not one IPv4 address; the domain controller is left out", dc)
        return entries
    return [*entries, dc]
