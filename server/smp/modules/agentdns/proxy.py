# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The DNS-over-HTTPS proxy: authenticate a PC cheaply, check the query, forward it to the sinkhole.

Authentication is the agent's signed request (modules/agent/crypto.py: key fingerprint, time,
signature over method, path, time and body hash), with two differences from `authenticate_agent`,
because a PC may send hundreds of lookups a minute:

  * Devices are remembered in memory (fingerprint -> id, org, public key, whether the policy
    is on, the upstream), for `ttl` seconds (60), unknown fingerprints for `negative_ttl`
    (10). A device retired, removed or switched off is therefore refused up to 60 s late;
    the events that change this (policy, settings, devices, rooms) clear the cache at once
    in this process (AgentDnsModule.subscribe), so in practice it is seconds.
  * The host name is remembered too (host -> unit, `ttl`): a device may only use the host name of
    its own unit (several units can share a server, smp/core/orgs.py).
  * A staff PC (DeviceEntry.unfiltered) is forwarded to the unfiltered upstream, decided from the cached
    entry; the staff-session event clears the cache like the other changes. If that upstream fails the
    query takes the filtered path (fails closed), see api.query. That fallback is the normal filter, never allow-only
    (DeviceEntry.allow_only is skipped for a staff PC): allow-only is for the students' PCs.
  * No replay guard. A replayed query only gets the same public DNS answer back; the guard
    keeps every signature for 10 minutes and gets slow above ~10 000 entries, which one
    school's lookups would reach in a minute. The signature and the clock-skew check stay.

Nothing here writes to the database, and query names are logged at DEBUG only (privacy).
"""

from __future__ import annotations

import asyncio
import logging
import re
import socket
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import status
from sqlalchemy import select

from smp.core import db
from smp.core.errors import AppError
from smp.core.events import Event
from smp.core.models import Device, DeviceStatus
from smp.core.orgs import host_name, resolve_org
from smp.modules.agent import crypto
from smp.modules.agentdns import BLOCK_TTL, DnsFilter

log = logging.getLogger(__name__)

MIN_QUERY = 12  # a DNS header
MAX_QUERY = 1232  # the usual EDNS payload size limit; our own agents send one lookup at a time
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class DeviceEntry:
    device_id: uuid.UUID
    org_id: object
    key: ec.EllipticCurvePublicKey
    enabled: bool
    upstream: tuple[str, int]
    unfiltered: tuple[str, int] | None = None  # a staff PC's queries go here instead (agentdns.unfiltered_target)
    extra_block: frozenset[str] = frozenset()  # the building/room/device's own blocked domains (dns policy, DnsListPolicy)
    allow_only: frozenset[str] | None = None  # allow_only mode of that policy: the only names that resolve (None: block mode)


def unauthorized(why: str) -> AppError:
    # The same answer as every agent endpoint, with no hint about which keys exist.
    return AppError(status.HTTP_401_UNAUTHORIZED, "agent.unauthorized", f"agent request rejected: {why}")


def check_query(wire: bytes) -> None:
    """Raise ValueError (with the reason) unless this is one plain DNS query."""
    if not MIN_QUERY <= len(wire) <= MAX_QUERY:
        raise ValueError(f"a DNS query is {MIN_QUERY}-{MAX_QUERY} bytes")
    flags = int.from_bytes(wire[2:4], "big")
    if flags & 0x8000:
        raise ValueError("not a query (QR is set)")
    if (flags >> 11) & 0xF != 0:
        raise ValueError("only standard queries (opcode 0)")
    if int.from_bytes(wire[4:6], "big") != 1:
        raise ValueError("exactly one question per query")


def query_name(wire: bytes) -> str:
    """The first question's name, for DEBUG logging only. Never raises."""
    labels: list[str] = []
    i = 12
    try:
        while (n := wire[i]) and len(labels) < 128:
            if n & 0xC0:  # a compression pointer has no place in a question
                return "?"
            labels.append(wire[i + 1 : i + 1 + n].decode("ascii", "replace"))
            i += 1 + n
    except IndexError:
        return "?"
    return ".".join(labels) or "."


_TYPE_A, _TYPE_AAAA, _TYPE_SVCB, _TYPE_HTTPS = 1, 28, 64, 65


def blocked_answer(wire: bytes, blocked: frozenset[str], *, allow_only: bool = False) -> bytes | None:
    """The sinkhole's answer for a blocked name (schoolfilter.go ServeDNS), or None when the query is not for a
    blocked name (the name or a parent domain in `blocked`) or not of a type the sinkhole answers itself (A, AAAA,
    HTTPS, SVCB; any other type goes on to the real resolver there too). With `allow_only`, `blocked` is the set of
    names that may resolve and every other name is blocked. A: 0.0.0.0 and AAAA: :: with BLOCK_TTL,
    which is what the agent turns the sinkhole's block page address and ::1 into on the DoH route; HTTPS/SVCB:
    an empty NOERROR. Authoritative, recursion available, the question copied.
    shortcut: no EDNS OPT record in the answer (the sinkhole's server adds one), the agent does not need it."""
    name = query_name(wire).lower()
    if name in ("?", "."):
        return None
    labels = name.split(".")
    if any(".".join(labels[i:]) in blocked for i in range(len(labels))) == allow_only:
        return None
    try:
        end = 12
        while wire[end]:
            end += 1 + wire[end]
        qtype = int.from_bytes(wire[end + 1 : end + 3], "big")
        question = wire[12 : end + 5]
    except IndexError:
        return None
    if len(question) != end + 5 - 12 or qtype not in (_TYPE_A, _TYPE_AAAA, _TYPE_SVCB, _TYPE_HTTPS):
        return None
    rd = wire[2] & 0x01  # RD is copied from the query
    answer = bytes(wire[0:2]) + bytes([0x84 | rd, 0x80]) + b"\x00\x01"  # QR AA RD / RA, NOERROR; one question
    if qtype in (_TYPE_SVCB, _TYPE_HTTPS):
        return answer + b"\x00\x00\x00\x00\x00\x00" + question
    rdata = bytes(4) if qtype == _TYPE_A else bytes(16)
    return (answer + b"\x00\x01\x00\x00\x00\x00" + question + b"\xc0\x0c" + qtype.to_bytes(2, "big")
            + b"\x00\x01" + BLOCK_TTL.to_bytes(4, "big") + len(rdata).to_bytes(2, "big") + rdata)


class _UdpQuery(asyncio.DatagramProtocol):
    def __init__(self, query: bytes, answer: asyncio.Future[bytes]) -> None:
        self.query, self.answer = query, answer

    def connection_made(self, transport) -> None:
        transport.sendto(self.query)

    def datagram_received(self, data: bytes, addr) -> None:
        # Only an answer to this query (same ID, QR set); anything else is ignored.
        if len(data) >= MIN_QUERY and data[:2] == self.query[:2] and data[2] & 0x80 and not self.answer.done():
            self.answer.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.answer.done():
            self.answer.set_exception(exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if exc is not None and not self.answer.done():
            self.answer.set_exception(exc)


class DohProxy:
    def __init__(self, module=None) -> None:
        self.module = module  # the AgentDnsModule: its registry decides who is unfiltered
        self.ttl = 60.0
        self.negative_ttl = 10.0
        self.max_entries = 8192
        self.clock: Callable[[], float] = time.monotonic
        self.udp_timeout = 3.0  # per attempt; two UDP attempts and a TCP one stay below nginx's 10 s
        self.tcp_timeout = 3.0
        self.retries = 1
        self.unfiltered_timeout = 1.0  # the whole unfiltered try, its name lookup included: then the filtered try still fits nginx's 10 s
        self.dead_ttl = 20.0  # an unfiltered upstream that failed is not tried again for this long (the filtered path at once)
        self._dead: dict[tuple[str, int], float] = {}
        self.max_inflight = 256
        self.inflight = 0
        self._devices: dict[str, tuple[float, DeviceEntry | None]] = {}
        self._units: dict[str, tuple[float, object]] = {}  # host name -> (until, the unit's org id, None: no unit)
        self._addresses: dict[tuple[str, int], tuple[float, tuple[str, int]]] = {}
        self.address_ttl = 30.0

    # ------------------------------------------------------------------ devices

    async def on_event(self, _event: Event) -> None:
        self._devices.clear()
        self._units.clear()

    async def _unit(self, host: str | None) -> object:
        """The org id the host name serves (None: no unit does), one lookup per host name per ttl."""
        name = host_name(host)
        now = self.clock()
        hit = self._units.get(name)
        if hit is not None and hit[0] > now:
            return hit[1]
        async with db.sessionmaker()() as s:
            org = await resolve_org(s, name)
        org_id = org.id if org is not None else None
        if len(self._units) >= 64:  # a stranger can send any Host: keep only the live ones
            self._units = {k: v for k, v in self._units.items() if v[0] > now}
            if len(self._units) >= 64:
                self._units.clear()
        self._units[name] = (now + self.ttl, org_id)
        return org_id

    async def _load(self, fingerprint: str) -> DeviceEntry | None:
        """The one database lookup per device per ttl."""
        from smp.modules.agentdns import agentdns_enabled, extra_filter, load_settings, unfiltered_target, upstream_of

        async with db.sessionmaker()() as s:
            rows = (await s.execute(
                select(Device).where(Device.agent_id == fingerprint, Device.agent_public_key.is_not(None)).limit(2)
            )).scalars().all()
            if len(rows) != 1 or rows[0].status != DeviceStatus.ACTIVE:
                return None
            device = rows[0]
            parsed = crypto.parse_public_key(device.agent_public_key or "")
            if parsed is None:
                return None
            policy = await agentdns_enabled(s, device)
            enabled, unfiltered = policy is not None, None
            flt = await extra_filter(s, device) if policy is not None else DnsFilter()
            try:
                settings = await load_settings(s, device.org_id)
                upstream = upstream_of(settings)
                if policy is not None and self.module is not None:
                    unfiltered = await unfiltered_target(s, self.module.registry, device, settings)
            except ValueError:  # a bad SMP_DNS_UPSTREAM: nothing can be forwarded
                log.warning("agentdns: SMP_DNS_UPSTREAM is not host:port")
                enabled = False
                upstream = ("", 0)
            return DeviceEntry(device.id, device.org_id, parsed[0], enabled, upstream, unfiltered, flt.blocked, flt.allowed)

    async def device(self, fingerprint: str) -> DeviceEntry | None:
        now = self.clock()
        hit = self._devices.get(fingerprint)
        if hit is not None and hit[0] > now:
            return hit[1]
        entry = await self._load(fingerprint)
        if len(self._devices) >= self.max_entries:
            self._devices = {k: v for k, v in self._devices.items() if v[0] > now}
            if len(self._devices) >= self.max_entries:  # still full: drop the oldest
                self._devices.pop(next(iter(self._devices)))
        self._devices[fingerprint] = (now + (self.ttl if entry is not None else self.negative_ttl), entry)
        return entry

    async def authenticate(self, method: str, path: str, headers, body: bytes) -> DeviceEntry:
        """The device behind a signed request, or 401. No replay check (see the module docstring)."""
        fingerprint = headers.get("x-smp-key", "")
        if not _FINGERPRINT.fullmatch(fingerprint):
            raise unauthorized("unknown device")
        entry = await self.device(fingerprint)
        if entry is None:
            raise unauthorized("unknown device")
        if await self._unit(headers.get("host")) != entry.org_id:  # not this unit's host name
            raise unauthorized("unknown device")
        ts = headers.get("x-smp-time", "")
        try:
            skew = abs(time.time() - int(ts))
        except ValueError:
            raise unauthorized("bad time") from None
        if skew > crypto.MAX_SKEW_SECONDS:
            raise unauthorized("clock skew")
        if not crypto.verify(entry.key, headers.get("x-smp-signature", ""), crypto.signed_message(method, path, ts, body)):
            raise unauthorized("bad signature")
        return entry

    # ------------------------------------------------------------------ forwarding

    async def _address(self, upstream: tuple[str, int]) -> tuple[str, int]:
        now = self.clock()
        hit = self._addresses.get(upstream)
        if hit is not None and hit[0] > now:
            return hit[1]
        loop = asyncio.get_running_loop()
        async with asyncio.timeout(self.udp_timeout):
            infos = await loop.getaddrinfo(upstream[0], upstream[1], type=socket.SOCK_DGRAM)
        address = (str(infos[0][4][0]), upstream[1])
        self._addresses[upstream] = (now + self.address_ttl, address)
        return address

    async def _udp(self, address: tuple[str, int], query: bytes) -> bytes:
        loop = asyncio.get_running_loop()
        proto = _UdpQuery(query, loop.create_future())
        transport, _ = await loop.create_datagram_endpoint(lambda: proto, remote_addr=address)
        try:
            async with asyncio.timeout(self.udp_timeout):
                return await proto.answer
        finally:
            transport.close()

    async def _tcp(self, address: tuple[str, int], query: bytes) -> bytes:
        async with asyncio.timeout(self.tcp_timeout):
            reader, writer = await asyncio.open_connection(*address)
            try:
                writer.write(len(query).to_bytes(2, "big") + query)
                await writer.drain()
                size = int.from_bytes(await reader.readexactly(2), "big")
                answer = await reader.readexactly(size)
            finally:
                writer.close()
        if len(answer) < MIN_QUERY or answer[:2] != query[:2] or not answer[2] & 0x80:
            raise OSError("the upstream's answer does not match the query")
        return answer

    async def resolve_unfiltered(self, upstream: tuple[str, int], query: bytes) -> bytes | None:
        """The unfiltered upstream's answer, or None when the query must take the filtered path (it is dead, slow or
        failed). A failure marks it dead for dead_ttl, so a down resolver costs the first query one unfiltered_timeout
        and the rest nothing, and the two tries together stay below nginx's 10 s."""
        now = self.clock()
        if self._dead.get(upstream, 0.0) > now:
            return None
        try:
            async with asyncio.timeout(self.unfiltered_timeout):
                return await self.resolve(upstream, query)
        except AppError as e:
            if e.status_code != status.HTTP_503_SERVICE_UNAVAILABLE:  # busy says nothing about the upstream
                self._dead[upstream] = now + self.dead_ttl
        except TimeoutError:
            self._dead[upstream] = now + self.dead_ttl
        return None

    async def resolve(self, upstream: tuple[str, int], query: bytes) -> bytes:
        """Forward one query and return the answer unchanged. 503 over the in-flight cap,
        504 when the upstream does not answer, 502 when it cannot be reached."""
        if self.inflight >= self.max_inflight:
            raise AppError(status.HTTP_503_SERVICE_UNAVAILABLE, "agentdns.busy", "too many DNS queries in flight",
                           headers={"Retry-After": "1"})
        self.inflight += 1
        try:
            if log.isEnabledFor(logging.DEBUG):
                log.debug("agentdns: query for %s", query_name(query))
            try:
                address = await self._address(upstream)
                last: Exception = TimeoutError()
                for _ in range(1 + self.retries):
                    try:
                        answer = await self._udp(address, query)
                    except (TimeoutError, OSError) as e:
                        last = e
                        continue
                    if answer[2] & 0x02:  # TC: too big for UDP, ask again over TCP
                        answer = await self._tcp(address, query)
                    return answer
                raise last
            except TimeoutError:
                self._addresses.pop(upstream, None)
                raise AppError(status.HTTP_504_GATEWAY_TIMEOUT, "agentdns.upstream_timeout", "the DNS server did not answer") from None
            except (OSError, EOFError) as e:  # refused, unreachable, unknown host, closed early
                self._addresses.pop(upstream, None)
                log.warning("agentdns: upstream %s:%s failed: %s", upstream[0], upstream[1], e)
                raise AppError(status.HTTP_502_BAD_GATEWAY, "agentdns.upstream_unreachable", "the DNS server is not reachable") from None
        finally:
            self.inflight -= 1
