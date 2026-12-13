# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Login throttling.

Two independent limits, both checked before any password hashing:

  * per account (in one unit: the same username in two schools is two accounts, each with its
    own counter): `max_failures` failed logins for one username (from any IP) within
    FAILURE_MEMORY_SECONDS lock that username for `lockout_seconds`. Every place that
    checks a password counts here: wrong current passwords in the password change too
    (an unlocked teacher PC is no way around it; reaching the limit there also ends the
    account's sessions). While locked,
    every attempt is refused, even with the right password, so rotating source IPs
    (an IPv6 /64 is 2^64 addresses) gains an attacker nothing. Each lockout starts a
    fresh count, but lockouts in a row escalate: each one doubles the last (60 s, 120 s,
    240 s, 480 s, ...) up to `lockout_max_seconds` (15 min). A successful login ends the
    streak; so does a quiet period of FAILURE_MEMORY_SECONDS after a lockout ended without
    the next lockout starting (the failures that would cause it were forgotten by then
    too, so the account is treated as fresh);
  * per IP: more than `ip_per_minute` attempts per minute from one address are
    refused (caps the CPU/RAM argon2 costs, and spraying many usernames).

Both apply identically to existing and unknown usernames, so neither is an
enumeration oracle. The price of the per-account limit: anyone can keep an account
(e.g. the admin's) locked by failing 5 times per lockout. That is bounded: a lockout lasts at
most 15 min at a time, and ends on its own, with no admin action. Full lockouts until an
admin unlocks, or resetting to a one-time password, would stop slow guessing completely
but make that denial of service against staff accounts far worse; they were considered
(issue #2) and left out on purpose.

State is in memory, per server process (SMP runs one process). It survives restarts
because every counted attempt is also in the audit log, and the server re-seeds the
throttle from it on startup (see seed_throttle_from_audit). Behind a reverse proxy
the client IP must be the real one (uvicorn --forwarded-allow-ips), otherwise
everybody shares the proxy's IP.
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable

from sqlalchemy.ext.asyncio.session import AsyncSession

# Failures older than this no longer count towards a lockout.
FAILURE_MEMORY_SECONDS = 15 * 60
# Most lockouts in a row that are counted (2^64 times the base is far past any cap).
MAX_STREAK = 64


class LoginThrottle:  # ruff: ignore[undocumented-public-class]
    __slots__ = (
        "_attempts",
        "_calls",
        "_clock",
        "_failures",
        "_locked_until",
        "_streak",
        "ip_per_minute",
        "lockout",
        "lockout_max",
        "max_failures"
    )

    def __init__(  # ruff: ignore[undocumented-public-init]
        self,
        max_failures: int,
        lockout_seconds: float,
        ip_per_minute: int,
        clock: Callable[[], float] = time.monotonic,
        lockout_max_seconds: float = 900.0
    ) -> None:
        self.max_failures = max_failures
        self.lockout = lockout_seconds
        self.lockout_max = lockout_max_seconds
        self.ip_per_minute = ip_per_minute
        self._clock = clock
        self._failures: dict[str, deque[float]] = {}  # username -> failure times  # ruff: ignore[line-too-long]
        self._locked_until: dict[str, float] = {}  # username -> end of lockout
        self._streak: dict[str, tuple[int, float]] = {}  # username -> (lockouts in a row, end of the last)  # ruff: ignore[line-too-long]
        self._attempts: dict[str, deque[float]] = {}  # ip -> attempt times
        self._calls = 0

    @staticmethod
    def _key(username: str, org: object = None) -> str:
        # The unit is part of the account: "anna" of school A is not "anna" of school B.
        return f"{org or ''}/{username.strip().casefold()}"

    @staticmethod
    def _prune(q: deque[float], older_than: float) -> None:
        while q and q[0] <= older_than:
            q.popleft()

    def _sweep(self, now: float) -> None:
        """Drop stale entries now and then so memory stays bounded."""
        self._calls += 1
        if self._calls % 1000:
            return
        for store, horizon in (
            (self._failures, FAILURE_MEMORY_SECONDS),
            (self._attempts, 60)
        ):
            for k in list(store):
                self._prune(store[k], now - horizon)
                if not store[k]:
                    del store[k]
        for k, until in list(self._locked_until.items()):
            if until <= now:
                del self._locked_until[k]
        for k, (_, ended) in list(self._streak.items()):
            if ended + FAILURE_MEMORY_SECONDS <= now:
                del self._streak[k]

    def lookback_seconds(self) -> float:
        """How far back the audit log must be replayed to rebuild every streak that still matters: enough lockouts to reach the cap (a lockout, its quiet gap and the next failures take at most lockout + 2 * memory each), plus one."""  # ruff: ignore[docstring-missing-returns, line-too-long]
        steps, length = 1, self.lockout
        while length < self.lockout_max and steps < MAX_STREAK:
            length, steps = length * 2, steps + 1
        return max(60.0, (steps + 1) * (self.lockout_max + 2 * FAILURE_MEMORY_SECONDS))

    def locked(self, username: str, org: object = None) -> bool:  # ruff: ignore[undocumented-public-method]
        until = self._locked_until.get(self._key(username, org))
        return (until is not None) and (until > self._clock())

    def allowed(self, ip: str, username: str, org: object = None) -> bool:  # ruff: ignore[undocumented-public-method]
        now = self._clock()
        self._sweep(now)
        attempts = self._attempts.get(ip)
        if attempts is not None:
            self._prune(attempts, now - 60.0)
            if len(attempts) >= self.ip_per_minute:
                return False
        return not self.locked(username, org)

    def record_attempt(self, ip: str, seconds_ago: float = 0.0) -> None:  # ruff: ignore[undocumented-public-method]
        self._attempts.setdefault(ip, deque()).append(self._clock() - seconds_ago)  # ruff: ignore[line-too-long]

    def record_failure(self, username: str, seconds_ago: float = 0.0, org: object = None) -> None:  # ruff: ignore[undocumented-public-method]
        at = self._clock() - seconds_ago
        key = self._key(username, org)
        until = self._locked_until.get(key)
        if until is not None and at < until:
            return  # refused while locked: such an attempt can't count (or a replay would escalate)
        q = self._failures.setdefault(key, deque())
        self._prune(q, at - FAILURE_MEMORY_SECONDS)
        q.append(at)
        if len(q) >= self.max_failures:
            n, ended = self._streak.get(key, (0, 0.0))
            if ended + FAILURE_MEMORY_SECONDS <= at:
                n = 0  # quiet since the last lockout ended: a new streak
            n = min(n + 1, MAX_STREAK)
            length = min(self.lockout * 2 ** (n - 1), self.lockout_max)
            self._locked_until[key] = at + length
            self._streak[key] = (n, at + length)
            q.clear()  # a new count starts after the lockout

    def record_success(self, username: str, org: object = None) -> None:  # ruff: ignore[undocumented-public-method]
        key = self._key(username, org)
        self._failures.pop(key, None)
        self._streak.pop(key, None)

    def reset(self) -> None:  # ruff: ignore[undocumented-public-method]
        self._failures.clear()
        self._locked_until.clear()
        self._streak.clear()
        self._attempts.clear()


async def seed_throttle_from_audit(throttle: LoginThrottle, db: AsyncSession) -> int:  # ruff: ignore[line-too-long]
    """Re-create recent throttle state after a restart from the audit log, so restarting the server doesn't hand an attacker a fresh set of attempts. Returns rows used."""  # ruff: ignore[docstring-missing-returns, line-too-long]
    from datetime import timedelta

    from sqlalchemy import select

    from smp.core.db import utcnow
    from smp.core.models import AuditLog

    now = utcnow()
    since = now - timedelta(seconds=throttle.lookback_seconds())
    rows = (
        await db.execute(
            select(AuditLog.action, AuditLog.ip, AuditLog.actor_name, AuditLog.at, AuditLog.org_id)
            .where(AuditLog.action.in_(("core.auth.login", "core.auth.login_failed", "core.auth.password_change_failed")),  # ruff: ignore[line-too-long]
                   AuditLog.at >= since)
            .order_by(AuditLog.at)
        )
    ).all()

    for action, ip_, username, at, org_id in rows:
        ago = (now - at).total_seconds()
        if ago <= 60:
            throttle.record_attempt(ip_ or "unknown", seconds_ago=ago)
        # One counter per account
        if action in {"core.auth.login_failed", "core.auth.password_change_failed"}:  # ruff: ignore[line-too-long]
            # Replayed in order: lockouts too
            throttle.record_failure(username or "", seconds_ago=ago, org=org_id)
        elif action == "core.auth.login":
            throttle.record_success(username or "", org=org_id)

    return len(rows)
