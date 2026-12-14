# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The DoH proxy's own parts, without the API around it (test_agentdns*.py): the query name it logs, which
UDP datagrams it takes as the answer, its caches staying bounded, and a TCP answer that doesn't match."""

import asyncio
import logging
import struct
import uuid

import pytest

from smp.core.errors import AppError
from smp.core.events import Event
from smp.modules.agentdns import proxy as proxy_mod
from smp.modules.agentdns.proxy import DeviceEntry, DohProxy, _UdpQuery, query_name


def wire(*labels: bytes, qid: int = 0x1234, flags: int = 0x0100) -> bytes:
    name = b"".join(bytes([len(x)]) + x for x in labels) + b"\x00"
    return struct.pack(">HHHHHH", qid, flags, 1, 0, 0, 0) + name + b"\x00\x01\x00\x01"


def answer_to(query: bytes, *, flags: int = 0x8180) -> bytes:
    return query[:2] + flags.to_bytes(2, "big") + query[4:]


# ---------------------------------------------------------------- the name in the DEBUG log


def test_query_name():
    assert query_name(wire(b"www", b"example", b"org")) == "www.example.org"
    assert query_name(wire()) == "."
    assert query_name(wire(b"bad\xffbyte")) == "bad�byte"


@pytest.mark.parametrize(
    "broken",
    [
        wire()[:12],  # no question at all
        wire(b"www", b"example")[:16],  # cut off inside a label
        wire()[:12] + b"\xc0\x0c",  # a compression pointer (a loop, in this case)
    ],
)
def test_query_name_never_raises(broken):
    assert query_name(broken) == "?"


def test_query_names_are_logged_only_at_debug(caplog):
    """Privacy: which sites a PC looks up stays out of the log unless someone turns DEBUG on
    (the upstream failing logs a warning, without the name)."""
    p = DohProxy()

    async def refused(_upstream):
        raise ConnectionRefusedError("refused")

    p._address = refused  # type: ignore[method-assign]
    query = wire(b"secret-site", b"example")
    with caplog.at_level(logging.INFO, logger=proxy_mod.__name__), pytest.raises(AppError) as e:
        asyncio.run(p.resolve(("dns.invalid", 53), query))
    assert e.value.status_code == 502
    assert "dns.invalid" in caplog.text and "secret-site" not in caplog.text

    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger=proxy_mod.__name__), pytest.raises(AppError):
        asyncio.run(p.resolve(("dns.invalid", 53), query))
    assert "secret-site.example" in caplog.text


# ---------------------------------------------------------------- the UDP answer


async def test_udp_takes_only_the_answer_to_its_own_query():
    query = wire(b"a", b"example")
    fut = asyncio.get_running_loop().create_future()
    q = _UdpQuery(query, fut)
    q.datagram_received(b"\x00" * 5, None)  # too short
    q.datagram_received(answer_to(wire(b"a", b"example", qid=0x9999)), None)  # someone else's ID
    q.datagram_received(query, None)  # QR not set: not an answer
    assert not fut.done()
    q.datagram_received(answer_to(query), None)
    assert fut.result() == answer_to(query)
    q.datagram_received(answer_to(query, flags=0x8183), None)  # a second answer doesn't replace the first
    q.error_received(OSError("late"))
    assert fut.result() == answer_to(query)


async def test_udp_errors_end_the_wait():
    loop = asyncio.get_running_loop()
    refused = loop.create_future()
    _UdpQuery(wire(), refused).error_received(ConnectionRefusedError())
    with pytest.raises(ConnectionRefusedError):
        refused.result()

    closed = loop.create_future()
    q = _UdpQuery(wire(), closed)
    q.connection_lost(None)  # a normal close sets nothing
    assert not closed.done()
    q.connection_lost(OSError("gone"))
    with pytest.raises(OSError, match="gone"):
        closed.result()


# ---------------------------------------------------------------- the TCP answer


async def test_tcp_refuses_an_answer_to_another_query():
    query = wire(b"a", b"example")
    reply = answer_to(wire(b"a", b"example", qid=0x4321))

    async def upstream(reader, writer):
        size = int.from_bytes(await reader.readexactly(2), "big")
        await reader.readexactly(size)
        writer.write(len(reply).to_bytes(2, "big") + reply)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(upstream, "127.0.0.1", 0)
    async with server:
        address = server.sockets[0].getsockname()[:2]
        with pytest.raises(OSError, match="does not match"):
            await DohProxy()._tcp(address, query)


# ---------------------------------------------------------------- bounded caches


def entry(org="org") -> DeviceEntry:
    return DeviceEntry(uuid.uuid4(), org, None, True, ("dns", 53))  # type: ignore[arg-type]


async def test_unknown_devices_are_remembered_shorter():
    p = DohProxy()
    now = [100.0]
    p.clock = lambda: now[0]
    loads: list[str] = []
    known = entry()

    async def load(fp):
        loads.append(fp)
        return known if fp == "k" * 64 else None

    p._load = load  # type: ignore[method-assign]
    assert await p.device("k" * 64) is known and await p.device("u" * 64) is None
    now[0] += p.negative_ttl + 1
    assert await p.device("k" * 64) is known  # still cached
    assert await p.device("u" * 64) is None  # looked up again
    assert loads == ["k" * 64, "u" * 64, "u" * 64]


async def test_made_up_keys_cost_one_address_only_a_few_lookups():
    """A new random key per request would cost a database lookup each: an address gets miss_budget lookups that find
    nothing per miss_window, then unknown keys are refused without one. Its real PCs (and other addresses) still pass."""
    p = DohProxy()
    now = [100.0]
    p.clock = lambda: now[0]
    loads: list[str] = []
    known = entry()

    async def load(fp):
        loads.append(fp)
        return known if fp == "k" * 64 else None

    p._load = load  # type: ignore[method-assign]
    assert await p.device("k" * 64, "192.0.2.7") is known
    await p.on_event(Event(subject="core.device.updated", org_id=uuid.uuid4(), payload={}))  # a device event empties the cache: the real PC must be looked up again later
    for i in range(p.miss_budget + 30):
        assert await p.device(f"{i:064x}", "192.0.2.7") is None
    assert len(loads) == 1 + p.miss_budget  # no lookups once over the budget
    assert await p.device("k" * 64, "192.0.2.7") is known  # the address's real PC is not held back
    assert await p.device("f" * 64, "198.51.100.1") is None and loads[-1] == "f" * 64  # another address is not either
    before = len(loads)
    for i in range(p.miss_budget + 5):  # an IPv6 client counts by its /64, whatever address in it it uses
        await p.device(f"{i + 1000:064x}", f"2001:db8:1:2::{i + 1:x}")
    assert len(loads) - before == p.miss_budget
    now[0] += p.miss_window + 1  # a new window: lookups again
    assert await p.device("e" * 64, "192.0.2.7") is None and loads[-1] == "e" * 64


async def test_device_cache_stays_within_max_entries():
    p = DohProxy()
    p.max_entries = 3
    now = [0.0]
    p.clock = lambda: now[0]

    async def load(fp):
        return entry()

    p._load = load  # type: ignore[method-assign]
    for fp in "abc":
        await p.device(fp)
    await p.device("d")  # full of live entries: the oldest goes
    assert list(p._devices) == ["b", "c", "d"]

    now[0] += p.ttl + 1  # all expired: a sweep makes room without dropping a live one
    await p.device("e")
    assert list(p._devices) == ["e"]


# ---------------------------------------------------------------- overload


async def test_over_the_inflight_cap_is_503_with_retry_after():
    p = DohProxy()
    p.inflight = p.max_inflight
    with pytest.raises(AppError) as e:
        await p.resolve(("dns", 53), wire(b"a"))
    assert e.value.status_code == 503 and e.value.headers == {"Retry-After": "1"}
    assert p.inflight == p.max_inflight  # a refused query doesn't count


async def test_a_slow_sinkhole_fills_the_cap_and_frees_it_again():
    p = DohProxy()
    p.max_inflight = 2
    hang = asyncio.Event()

    async def address(upstream):
        return upstream

    async def udp(address, query):
        await hang.wait()
        return answer_to(query)

    p._address = address  # type: ignore[method-assign]
    p._udp = udp  # type: ignore[method-assign]
    slow = [asyncio.create_task(p.resolve(("slow", 53), wire(b"a", qid=i))) for i in range(2)]
    await asyncio.sleep(0)
    with pytest.raises(AppError) as e:
        await p.resolve(("slow", 53), wire(b"a"))
    assert e.value.status_code == 503
    hang.set()
    await asyncio.gather(*slow)
    assert p.inflight == 0
    assert await p.resolve(("slow", 53), wire(b"b")) == answer_to(wire(b"b"))


async def test_unknown_keys_have_a_cache_of_their_own():
    """Made-up keys can't push the known devices out of the cache."""
    p = DohProxy()
    p.max_entries, p.max_unknown = 3, 2
    loads: list[str] = []

    async def load(fp):
        loads.append(fp)
        return None if fp.startswith("x") else entry(fp[0])

    p._load = load  # type: ignore[method-assign]
    for fp in ("a1", "a2", "x1", "x2", "x3"):
        await p.device(fp)
    assert list(p._devices) == ["a1", "a2"]
    assert list(p._unknown) == ["x2", "x3"]
    loads.clear()
    a1 = await p.device("a1")
    assert a1 is not None and a1.org_id == "a" and await p.device("x3") is None
    assert loads == []  # both still cached
