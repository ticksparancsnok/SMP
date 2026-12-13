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
    assert set(t._failures) == {t._key("fresh")}  # a lockout empties the queue, and the sweep drops empty ones
    assert set(t._locked_until) == {t._key("locked-now")}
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


def test_an_ipv6_slash64_is_one_sender():
    t, _ = throttle()
    for i in range(5):  # five addresses of one /64: one machine can use them all
        assert t.allowed(f"2001:db8:1:2::{i + 1}", "anna")
        t.record_attempt(f"2001:db8:1:2::{i + 1}")
    assert not t.allowed("2001:db8:1:2:ffff:ffff:ffff:ffff", "bela")
    assert not t.allowed("2001:db8:1:2::abcd%eth0", "bela")  # a zone changes nothing
    assert t.allowed("2001:db8:1:3::1", "anna")  # the next /64 is someone else
    for _ in range(5):
        t.record_attempt("::ffff:10.0.0.7")  # an IPv4 address written as IPv6 is that IPv4 address
    assert not t.allowed("10.0.0.7", "anna")
    assert t.allowed("10.0.0.8", "anna")  # IPv4 stays per address
    t.record_attempt("unknown")
    assert t.allowed("unknown", "anna")  # not an address: counted on its own


def test_with_a_domain_the_limit_trips_before_the_domains_lockout():
    """Every failed domain login reaches the DC: SMP stays below the domain's threshold and locks for longer than the
    domain counts, so the domain's count starts again while SMP refuses (and never reaches its threshold)."""
    from smp.core.throttle import domain_safe_limits

    assert domain_safe_limits(5, 60, 20, 2) == (5, 125)  # the defaults: 2-minute count, so 125 s
    assert domain_safe_limits(5, 600, 20, 2) == (5, 600)  # already longer: kept
    assert domain_safe_limits(30, 60, 20, 2) == (19, 125)  # never as many as the domain allows
    assert domain_safe_limits(5, 60, 1, 2) == (1, 125)
    assert domain_safe_limits(5, 60, 0, 2) == (5, 60)  # the domain never locks

    # Simulated: a guesser failing as fast as SMP lets it, against a domain that locks after 20 wrong passwords and
    # forgets them 2 minutes after the last one, never locks the domain account.
    max_failures, lockout = domain_safe_limits(5, 60, 20, 2)
    now = [0.0]
    t = LoginThrottle(max_failures=max_failures, lockout_seconds=lockout, ip_per_minute=10**6, clock=lambda: now[0])
    dc_count, dc_last = 0, -1e9
    for _ in range(24 * 3600):  # one attempt a second for a day
        if t.allowed("1.2.3.4", "anna"):
            with t.checking("anna"):
                if now[0] - dc_last > 120:
                    dc_count = 0
                dc_count, dc_last = dc_count + 1, now[0]
                assert dc_count < 20
                t.record_failure("anna")
        now[0] += 1
