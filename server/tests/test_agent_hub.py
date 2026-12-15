# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The agents' long-poll hub and the replay guard (modules/agent/hub.py)."""

import asyncio
import time
import uuid

from smp.modules.agent.hub import AgentHub, ReplayGuard


async def test_a_change_wakes_only_the_heartbeats_it_concerns():
    hub = AgentHub()
    a, b, pc = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    gen_a, gen_b, gen_pc = hub.generation_for(a), hub.generation_for(b), hub.generation_for(a, pc)

    waits = [asyncio.create_task(hub.wait(gen_a, 1.0, a)), asyncio.create_task(hub.wait(gen_b, 0.3, b)),
             asyncio.create_task(hub.wait(gen_pc, 1.0, a, pc))]
    await asyncio.sleep(0.01)
    hub.notify(a)  # school A changed
    woke_a, woke_b, woke_pc = await asyncio.gather(*waits)
    assert woke_a and woke_pc and not woke_b  # school B's computers slept on

    # one computer's own change: only its heartbeat
    gen_a, gen_pc = hub.generation_for(a), hub.generation_for(a, pc)
    hub.notify(a, pc)
    assert hub.generation_for(a) == gen_a and hub.generation_for(a, pc) > gen_pc
    # a change without a school: everyone
    gen_b = hub.generation_for(b)
    hub.notify()
    assert hub.generation_for(b) > gen_b and hub.generation_for(a) > gen_a
    assert not hub._waiters  # nothing is left behind by finished waits


async def test_a_change_between_config_and_wait_is_not_lost():
    hub, org = AgentHub(), uuid.uuid4()
    gen = hub.generation_for(org)
    hub.notify(org)
    t0 = time.monotonic()
    assert await hub.wait(gen, 5.0, org) and time.monotonic() - t0 < 0.1


def test_replay_guard_expires_in_order_and_is_capped():
    now = [0.0]
    guard = ReplayGuard(ttl_seconds=10, clock=lambda: now[0], max_entries=1000)
    assert guard.first_time("s1") and not guard.first_time("s1")
    now[0] = 5
    assert guard.first_time("s2")
    now[0] = 10.5  # s1 expired, s2 not
    assert guard.first_time("s1") and not guard.first_time("s2") and len(guard) == 2
    for i in range(5000):  # a flood stays within the cap
        guard.first_time(f"x{i}")
    assert len(guard) == 1000 and not guard.first_time("x4999")


def test_replay_guard_check_is_cheap_with_many_entries():
    guard = ReplayGuard(ttl_seconds=600)
    for i in range(50_000):
        guard.first_time(f"sig{i}")
    t0 = time.perf_counter()
    for i in range(1000):
        guard.first_time(f"new{i}")
    assert (time.perf_counter() - t0) / 1000 < 0.0005  # no rebuild of the whole table per check
