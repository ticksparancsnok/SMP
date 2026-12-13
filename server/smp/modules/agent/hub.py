# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""In-memory coordination for agents (SMP runs one server process).

AgentHub: heartbeats long-poll. An agent whose config hasn't changed waits here
until something that could change it happens (a policy, setting or device changed,
a teacher started watching a room, ...) or the wait times out. A change is announced
for one unit (school), for one computer, or for everyone (no unit known): only the
heartbeats it can concern wake up, so a busy school doesn't make every other school's
computers rebuild their configs. Generations count changes, so a change between
"computed the config" and "started waiting" isn't lost.

ReplayGuard: remembers recently seen request signatures so a captured request
can't be sent again within the allowed clock skew.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections import OrderedDict
from collections.abc import Hashable

log = logging.getLogger(__name__)

_ALL = "all"  # the key of changes that concern every unit


class AgentHub:
    def __init__(self) -> None:
        self._total = 0  # every change, wherever: only grows (tests and logs)
        self._generations: dict[Hashable, int] = {}
        self._waiters: dict[Hashable, set[asyncio.Future[None]]] = {}

    @property
    def generation(self) -> int:
        """How many changes were announced so far, for any unit or computer."""
        return self._total

    @staticmethod
    def _keys(org_id: uuid.UUID | None, device_id: uuid.UUID | None) -> tuple[Hashable, ...]:
        """What a heartbeat of `device_id` in `org_id` listens to."""
        keys: tuple[Hashable, ...] = (_ALL,)
        if org_id is not None:
            keys += (("org", org_id),)
        if device_id is not None:
            keys += (("device", device_id),)
        return keys

    def generation_for(self, org_id: uuid.UUID | None, device_id: uuid.UUID | None = None) -> int:
        """The changes so far that concern this computer of this unit (a sum of counters that only grow)."""
        return sum(self._generations.get(k, 0) for k in self._keys(org_id, device_id))

    def notify(self, org_id: uuid.UUID | None = None, device_id: uuid.UUID | None = None) -> None:
        """Something agents' configs depend on changed: wake the waiting heartbeats it concerns. `device_id`: only
        that computer's config changed; else `org_id`: that unit's computers; neither: every computer.
        (Coarse on purpose within a unit: recomputing a config is a couple of small queries.)"""
        key: Hashable = ("device", device_id) if device_id is not None else ("org", org_id) if org_id is not None else _ALL
        self._total += 1
        self._generations[key] = self._generations.get(key, 0) + 1
        for fut in self._waiters.pop(key, ()):
            if not fut.done():
                fut.set_result(None)

    async def wait(self, since_generation: int, max_wait: float, org_id: uuid.UUID | None = None,
                   device_id: uuid.UUID | None = None) -> bool:
        """Wait until generation_for(org_id, device_id) moves past `since_generation`. True if it did."""
        if self.generation_for(org_id, device_id) != since_generation:
            return True
        keys = self._keys(org_id, device_id)
        fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        for k in keys:
            self._waiters.setdefault(k, set()).add(fut)
        try:
            await asyncio.wait_for(fut, max_wait)
            return True
        except TimeoutError:
            return False
        finally:
            for k in keys:
                if (waiting := self._waiters.get(k)) is not None:
                    waiting.discard(fut)
                    if not waiting:
                        del self._waiters[k]


class ReplayGuard:
    """Signatures are remembered for `ttl_seconds` (all alike), so they expire in the order they were seen: the
    oldest are dropped from the front, never by scanning the rest. At most `max_entries` are kept; past that the
    oldest go early (a flood of signed requests can't make memory, or each check, grow without bound)."""

    def __init__(self, ttl_seconds: float, clock=time.monotonic, max_entries: int = 1_000_000) -> None:
        self.ttl = ttl_seconds
        self._clock = clock
        self._max = max_entries
        self._seen: OrderedDict[str, float] = OrderedDict()  # signature -> when it expires, oldest first
        self._warned = False

    def __len__(self) -> int:
        return len(self._seen)

    def first_time(self, signature: str) -> bool:
        """True (and remembered) if this signature wasn't seen within the TTL."""
        now = self._clock()
        seen = self._seen
        while seen:
            if next(iter(seen.values())) > now:
                break
            seen.popitem(last=False)
        if signature in seen:  # still in there: not expired
            return False
        seen[signature] = now + self.ttl
        while len(seen) > self._max:
            seen.popitem(last=False)
            if not self._warned:
                self._warned = True
                log.warning("agent replay guard: more than %d signed requests within %.0f s; the oldest are forgotten early",
                            self._max, self.ttl)
        return True
