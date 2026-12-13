# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""A user who changes the one-time password in the domain (at the logon screen of a PC) is not "awaiting activation" any
more: the next reconcile clears the OTP state (the same as the portal login does). The domain controller is the fake of
tests/test_directory_support.py."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest
from sqlalchemy import select, update

from smp.core import db
from smp.core.db import utcnow
from smp.core.models import User
from smp.core.otp import set_otp
from smp.modules.directory.ldapclient import MODIFY_REPLACE
from smp.modules.directory.service import DirectoryService, service
from tests.test_directory import dc  # noqa: F401  (a fixture)
from tests.test_directory_service import audit, mk_user, quiet  # noqa: F401  (quiet is an autouse fixture)

FILETIME = "134100000000000000"  # some time after the OTP was set


async def otp_user(org, username="anna", *, source="ldap", local_only=False, otp=True) -> User:
    """A user as SMP leaves one after an admin reset / a one-time password: a domain user who must change the password."""
    u = await mk_user(org, username, "student", local_only=local_only)
    async with db.sessionmaker()() as s:
        row = await s.get(User, u.id)
        assert row is not None
        row.auth_source, row.password_hash = source, None if source == "ldap" else "x"
        if otp:
            set_otp(row, "OTP-secret-1", "digest", utcnow() + timedelta(days=7))
        else:
            row.must_change_password = True
        await s.commit()
    return u


async def state(u: User) -> tuple[bool, str | None, object]:
    async with db.sessionmaker()() as s:
        row = await s.get(User, u.id)
        assert row is not None
        return row.must_change_password, row.otp_secret, row.otp_expires_at


def set_pwd_last_set(dc, sam: str, value: str) -> None:  # noqa: F811
    dn, _ = dc.find(sam)
    assert dc.conn.modify(dn, {"pwdLastSet": [(MODIFY_REPLACE, [value])]})


async def test_a_password_changed_at_the_pc_is_cleared_at_the_next_run(app, org, dc):  # noqa: F811
    u = await otp_user(org)
    await service.run(org.id)  # the account is made: "must change at next logon" (pwdLastSet 0)
    assert dc.find("anna")[1]["pwdLastSet"] == ["0"]
    assert (await state(u))[0] is True  # still awaiting activation
    set_pwd_last_set(dc, "anna", FILETIME)  # the user changed it at the logon screen
    await service.run(org.id, reason="timer")
    must, secret, expires = await state(u)
    assert (must, secret, expires) == (False, None, None)
    (entry,) = await audit(org, "directory.user.activated")
    assert entry.actor_type == "system" and entry.target_id == str(u.id) and entry.details["username"] == "anna"
    await service.run(org.id, reason="timer")
    assert len(await audit(org, "directory.user.activated")) == 1  # once


async def test_an_admin_typed_password_that_must_change_is_cleared_too(app, org, dc):  # noqa: F811
    u = await otp_user(org, otp=False)  # must_change_password, no OTP copy
    await service.run(org.id)
    set_pwd_last_set(dc, "anna", FILETIME)
    await service.run(org.id)
    assert await state(u) == (False, None, None)


async def test_a_password_that_still_must_change_is_kept(app, org, dc):  # noqa: F811
    u = await otp_user(org)
    await service.run(org.id)
    before = await state(u)
    await service.run(org.id)
    await service.run(org.id)
    assert await state(u) == before and before[0] is True and before[1] is not None
    assert not await audit(org, "directory.user.activated")


async def test_a_new_otp_committed_after_the_directory_was_read_is_kept(app, org, dc, monkeypatch):  # noqa: F811
    """The run read pwdLastSet > 0 (the user had changed the old OTP), then an admin's reset committed a new OTP (written to the
    directory as "must change" after that read): the stale value must not clear the new OTP."""
    u = await otp_user(org)
    await service.run(org.id)
    set_pwd_last_set(dc, "anna", FILETIME)
    real = DirectoryService._persist

    async def reset_meanwhile(self, *a, **kw):
        async with db.sessionmaker()() as s:
            row = await s.get(User, u.id)
            assert row is not None
            set_otp(row, "OTP-secret-2", "digest2", utcnow() + timedelta(days=7))
            await s.commit()
        return await real(self, *a, **kw)

    monkeypatch.setattr(DirectoryService, "_persist", reset_meanwhile)
    await service.run(org.id, reason="timer")
    monkeypatch.undo()
    must, secret, _ = await state(u)
    assert must is True and secret is not None
    assert not await audit(org, "directory.user.activated")


async def test_a_new_otp_committed_before_the_run_with_pwd_last_set_zero_is_kept(app, org, dc):  # noqa: F811
    u = await otp_user(org)
    await service.run(org.id)
    set_pwd_last_set(dc, "anna", FILETIME)  # changed at the PC ...
    async with db.sessionmaker()() as s:  # ... then reset by an admin: the directory says "must change" again
        anna = await s.get(User, u.id)
        assert anna is not None
        set_otp(anna, "OTP-secret-2", "digest2", utcnow() + timedelta(days=7))
        await s.commit()
    set_pwd_last_set(dc, "anna", "0")
    await service.run(org.id, reason="timer")
    assert (await state(u))[0] is True


@pytest.mark.parametrize("kwargs", [{"source": "local"}, {"local_only": True}])
async def test_local_and_local_only_users_are_left_alone(app, org, dc, kwargs):  # noqa: F811
    u = await otp_user(org, "lokalis", **kwargs)
    await mk_user(org, "other", "student")  # one that is synced, so the account of the run exists
    await service.run(org.id)
    if not kwargs.get("local_only"):  # a local-only user has no account at all
        set_pwd_last_set(dc, "lokalis", FILETIME)
    before = await state(u)
    await service.run(org.id, reason="timer")
    assert await state(u) == before and before[0] is True
    assert not await audit(org, "directory.user.activated")


async def test_a_user_without_a_pending_password_is_untouched(app, org, dc):  # noqa: F811
    u = await mk_user(org, "kata", "student")
    async with db.sessionmaker()() as s:
        await s.execute(update(User).where(User.id == u.id).values(auth_source="ldap", password_hash=None))
        await s.commit()
    await service.run(org.id)
    set_pwd_last_set(dc, "kata", FILETIME)
    await service.run(org.id, reason="timer")
    assert await state(u) == (False, None, None)
    assert not await audit(org, "directory.user.activated")


# --------------------------------------------------------------------------- a one-time password that expired unused


def filetime(when) -> str:
    from datetime import UTC, datetime

    return str(int((when - datetime(1601, 1, 1, tzinfo=UTC)).total_seconds()) * 10_000_000)


async def expire(u: User, when) -> None:
    async with db.sessionmaker()() as s:
        await s.execute(update(User).where(User.id == u.id).values(otp_expires_at=when))
        await s.commit()


def password_of(dc, sam: str):  # noqa: F811
    return dc.raw(dc.find(sam)[0]).get("unicodePwd")


async def test_an_otp_that_expired_unused_stops_working_in_the_domain(app, org, dc):  # noqa: F811
    u = await otp_user(org)
    await service.run(org.id)
    slip = password_of(dc, "anna")
    when = utcnow() - timedelta(hours=1)
    await expire(u, when)
    await service.run(org.id, reason="timer")
    assert password_of(dc, "anna") != slip and dc.find("anna")[1]["pwdLastSet"] == ["0"]  # a random one, still "must change"
    must, secret, expires = await state(u)
    assert must is True and secret is None and expires == when  # no login slip any more; shown as expired
    (entry,) = await audit(org, "directory.user.otp_expired")
    assert entry.target_id == str(u.id) and entry.details["reason"] == "the one-time password expired before it was used"
    retired = password_of(dc, "anna")
    await service.run(org.id, reason="timer")
    assert password_of(dc, "anna") == retired and len(await audit(org, "directory.user.otp_expired")) == 1  # once
    assert not await audit(org, "directory.user.activated")


async def test_a_password_changed_at_the_pc_after_the_otp_expired_is_no_activation(app, org, dc):  # noqa: F811
    u = await otp_user(org)
    await service.run(org.id)
    when = utcnow() - timedelta(hours=1)
    await expire(u, when)
    set_pwd_last_set(dc, "anna", filetime(when + timedelta(minutes=10)))
    await service.run(org.id, reason="timer")
    assert not await audit(org, "directory.user.activated")
    (entry,) = await audit(org, "directory.user.otp_expired")
    assert "after the one-time password expired" in entry.details["reason"]
    assert dc.find("anna")[1]["pwdLastSet"] == ["0"] and (await state(u))[0] is True


async def test_a_password_changed_at_the_pc_before_the_otp_expired_is_an_activation(app, org, dc):  # noqa: F811
    u = await otp_user(org)
    await service.run(org.id)
    when = utcnow() - timedelta(hours=1)
    await expire(u, when)
    set_pwd_last_set(dc, "anna", filetime(when - timedelta(days=1)))
    await service.run(org.id, reason="timer")
    assert await state(u) == (False, None, None)
    assert len(await audit(org, "directory.user.activated")) == 1 and not await audit(org, "directory.user.otp_expired")


async def test_a_password_written_after_the_expiry_is_not_taken_away(app, org, dc):  # noqa: F811
    """An admin's reset writes the new password first and commits the new OTP after: in between, the row still has the old
    expired one, and the mapping row says when the password was written."""
    from smp.modules.directory.models import DirectoryObject
    from smp.modules.directory.passwords import PWD_SET_AT

    u = await otp_user(org)
    await service.run(org.id)
    when = utcnow() - timedelta(hours=1)
    await expire(u, when)
    async with db.sessionmaker()() as s:
        await s.execute(update(DirectoryObject).where(DirectoryObject.smp_key == str(u.id))
                        .values(data={PWD_SET_AT: utcnow().isoformat()}))
        await s.commit()
    slip = password_of(dc, "anna")
    await service.run(org.id, reason="timer")
    assert password_of(dc, "anna") == slip and not await audit(org, "directory.user.otp_expired")


async def test_a_user_row_locked_by_a_reset_is_left_to_the_next_run(app, org, dc):  # noqa: F811
    """A password reset holds the user's row while it waits for the run: the run must neither wait for it (a deadlock) nor
    change the user."""
    u = await otp_user(org)
    await service.run(org.id)
    when = utcnow() - timedelta(hours=1)
    await expire(u, when)
    set_pwd_last_set(dc, "anna", FILETIME)
    slip = password_of(dc, "anna")
    async with db.sessionmaker()() as s:
        await s.execute(select(User).where(User.id == u.id).with_for_update())
        await asyncio.wait_for(service.run(org.id, reason="timer"), 30)
        await s.rollback()
    assert (await state(u))[0] is True and password_of(dc, "anna") == slip
    assert not await audit(org, "directory.user.activated") and not await audit(org, "directory.user.otp_expired")
    await service.run(org.id, reason="timer")  # the next run does it
    assert len(await audit(org, "directory.user.activated")) == 1
