# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""LoginThrottle on its own, with a fake clock: the per-IP window, the per-account
lockout and the periodic sweep that keeps its memory bounded. (The login API's use of it
is in test_auth.py and test_multiunit.py.)"""

from smp.core.throttle import FAILURE_MEMORY_SECONDS, LoginThrottle


def throttle(**kw) -> tuple[LoginThrottle, list[float]]:
    now = [1000.0]
    args = {"max_failures": 3, "lockout_seconds": 60.0, "ip_per_minute": 5, **kw}
    return LoginThrottle(**args, clock=lambda: now[0]), now


def test_ip_limit_is_a_sliding_minute():
    t, now = throttle()
    for _ in range(5):
        assert t.allowed("10.0.0.1", "anna")
        t.record_attempt("10.0.0.1")
    assert not t.allowed("10.0.0.1", "anna")
    assert not t.allowed("10.0.0.1", "someone-else")  # the IP limit is not per username
    assert t.allowed("10.0.0.2", "anna")  # nor shared between addresses
    now[0] += 60  # the attempts are exactly a minute old: out of the window
    assert t.allowed("10.0.0.1", "anna")


def test_lockout_after_max_failures_then_a_fresh_count():
    t, now = throttle()
    for _ in range(2):
        t.record_failure("Anna")
    assert not t.locked("anna")
    t.record_failure(" ANNA ")  # the same account: trimmed, case-folded
    assert t.locked("anna") and not t.allowed("10.0.0.9", "anna")
    now[0] += 60
    assert not t.locked("anna")
    t.record_failure("anna")  # the lockout started a new count
    assert not t.locked("anna")


def test_old_failures_and_a_success_reset_the_count():
    t, now = throttle()
    t.record_failure("anna")
    t.record_failure("anna")
    now[0] += FAILURE_MEMORY_SECONDS + 1  # forgotten
    t.record_failure("anna")
    assert not t.locked("anna")
    t.record_failure("anna")
    t.record_success("anna")
    t.record_failure("anna")
    assert not t.locked("anna")


def test_accounts_of_different_units_are_separate():
    t, _ = throttle()
    for _ in range(3):
        t.record_failure("anna", org="school-a")
    assert t.locked("anna", org="school-a")
    assert not t.locked("anna", org="school-b")
    assert not t.locked("anna")


def test_sweep_drops_stale_state_and_keeps_live_state():
    t, now = throttle(ip_per_minute=10_000)
    t.record_attempt("10.0.0.1")
    t.record_failure("stale")
    for _ in range(3):
        t.record_failure("locked-then-expired")
    now[0] += FAILURE_MEMORY_SECONDS + 1
    t.record_attempt("10.0.0.2")  # fresh: stays
    t.record_failure("fresh")  # fresh: stays
    for _ in range(3):
        t.record_failure("locked-now")  # lockout still running: stays

    t._calls = 999  # the next allowed() is the 1000th call: it sweeps
    assert t.allowed("10.0.0.3", "nobody")

    assert set(t._attempts) == {"10.0.0.2"}
    assert set(t._failures) == {"/fresh"}  # a lockout empties the queue, and the sweep drops empty ones
    assert set(t._locked_until) == {"/locked-now"}
    assert t.locked("locked-now") and not t.locked("locked-then-expired")


def test_sweep_runs_only_every_thousandth_call():
    t, now = throttle(ip_per_minute=10_000)
    t.record_attempt("10.0.0.1")
    now[0] += 120
    for _ in range(999):
        t.allowed("10.0.0.2", "x")
    assert "10.0.0.1" in t._attempts  # not swept yet
    t.allowed("10.0.0.2", "x")  # the 1000th
    assert "10.0.0.1" not in t._attempts


def test_reset_clears_everything():
    t, _ = throttle()
    t.record_attempt("10.0.0.1")
    for _ in range(3):
        t.record_failure("anna")
    t.reset()
    assert not t.locked("anna") and not t._attempts and not t._failures
