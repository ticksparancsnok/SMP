# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Fixes from the third security review (attack run, 2026-11)."""

import asyncio
import uuid

import httpx
import pytest

from tests.conftest import login_as, make_client


def bearer(app, token: str) -> httpx.AsyncClient:
    c = make_client(app)
    c.headers["authorization"] = f"Bearer {token}"
    return c


# --------------------------------------------------------------------------- 1: tokens die with their user


async def test_deleting_user_deletes_their_tokens_and_children(app, admin):
    async with login_as(app, admin, "leaving.admin", [{"role": "admin"}]) as leaving:
        r = await leaving.post("/api/v1/tokens", json={"name": "parent", "permissions": ["core.tokens.manage", "core.users.read"]})
        parent = r.json()
    async with bearer(app, parent["token"]) as p:  # a token minting a token
        child = (await p.post("/api/v1/tokens", json={"name": "child", "permissions": ["core.users.read"]})).json()
    keep = (await admin.post("/api/v1/tokens", json={"name": "dns-server", "permissions": ["core.users.read"]})).json()

    uid = (await admin.get("/api/v1/users", params={"q": "leaving.admin"})).json()["items"][0]["id"]
    assert (await admin.delete(f"/api/v1/users/{uid}")).status_code == 204

    for gone in (parent, child):
        async with bearer(app, gone["token"]) as c:
            assert (await c.get("/api/v1/users")).status_code == 401, gone["name"]
    async with bearer(app, keep["token"]) as c:  # other people's tokens are untouched
        assert (await c.get("/api/v1/users")).status_code == 200
    assert {t["name"] for t in (await admin.get("/api/v1/tokens")).json()} == {"dns-server"}

    entry = (await admin.get("/api/v1/audit", params={"action": "core.token.delete_with_user"})).json()[0]
    assert entry["target_id"] == uid and entry["details"]["username"] == "leaving.admin"
    assert entry["details"]["count"] == 2
    assert [(t["name"], t["created_by_token"]) for t in entry["details"]["tokens"]] == [("parent", False), ("child", True)]
    # nothing that could be used to authenticate ends up in the log
    text = str(entry)
    for t in (parent, child):
        assert t["token"] not in text and t["prefix"] not in text


async def test_removing_admin_role_deletes_their_tokens(app, admin):
    """The attack from the review: an admin mints a token, then is demoted. The token
    (and any token it minted) must stop working with the demotion itself."""
    async with login_as(app, admin, "demoted.admin", [{"role": "admin"}]) as demoted:
        parent = (await demoted.post("/api/v1/tokens", json={"name": "backup", "permissions": ["core.tokens.manage", "core.users.write"]})).json()
    async with bearer(app, parent["token"]) as p:
        child = (await p.post("/api/v1/tokens", json={"name": "child", "permissions": ["core.users.write"]})).json()
    keep = (await admin.post("/api/v1/tokens", json={"name": "dns-server", "permissions": ["core.users.read"]})).json()
    uid = (await admin.get("/api/v1/users", params={"q": "demoted.admin"})).json()["items"][0]["id"]

    # role edits that keep the admin role leave the tokens alone
    assert (await admin.put(f"/api/v1/users/{uid}/roles", json=[{"role": "admin"}, {"role": "teacher"}])).status_code == 200
    async with bearer(app, parent["token"]) as p:
        assert (await p.get("/api/v1/tokens")).status_code == 200  # still valid

    # admin role removed (the user stays, as a teacher): tokens gone
    assert (await admin.put(f"/api/v1/users/{uid}/roles", json=[{"role": "teacher"}])).status_code == 200
    for gone in (parent, child):
        async with bearer(app, gone["token"]) as c:
            r = await c.put(f"/api/v1/users/{uid}/roles", json=[{"role": "admin"}])  # the re-escalation from the PoC
            assert r.status_code == 401, gone["name"]
    async with bearer(app, keep["token"]) as c:
        assert (await c.get("/api/v1/users")).status_code == 200
    assert {t["name"] for t in (await admin.get("/api/v1/tokens")).json()} == {"dns-server"}

    entry = (await admin.get("/api/v1/audit", params={"action": "core.token.delete_with_admin_role"})).json()[0]
    assert entry["target_id"] == uid and entry["details"]["count"] == 2
    assert [t["name"] for t in entry["details"]["tokens"]] == ["backup", "child"]
    assert parent["token"] not in str(entry) and parent["prefix"] not in str(entry)

    # changing a non-admin's roles never touches tokens (and logs nothing about them)
    assert (await admin.put(f"/api/v1/users/{uid}/roles", json=[{"role": "student"}])).status_code == 200
    assert len((await admin.get("/api/v1/audit", params={"action": "core.token.delete_with_admin_role"})).json()) == 1


async def test_deleting_user_without_tokens_logs_no_token_entry(app, admin):
    u = (await admin.post("/api/v1/users", json={"username": "plain.user"})).json()
    assert (await admin.delete(f"/api/v1/users/{u['id']}")).status_code == 204
    assert (await admin.get("/api/v1/audit", params={"action": "core.token.delete_with_user"})).json() == []


async def test_revoking_a_token_revokes_the_tokens_it_created(app, admin):
    parent = (await admin.post("/api/v1/tokens", json={"name": "parent", "permissions": ["core.tokens.manage", "core.users.read"]})).json()
    async with bearer(app, parent["token"]) as p:
        child = (await p.post("/api/v1/tokens", json={"name": "child", "permissions": ["core.tokens.manage", "core.users.read"]})).json()
    async with bearer(app, child["token"]) as c:
        grandchild = (await c.post("/api/v1/tokens", json={"name": "grandchild", "permissions": ["core.users.read"]})).json()
    keep = (await admin.post("/api/v1/tokens", json={"name": "dns-server", "permissions": ["core.users.read"]})).json()

    # who made which is listed
    listed = {t["name"]: t for t in (await admin.get("/api/v1/tokens")).json()}
    me = (await admin.get("/api/v1/auth/me")).json()["id"]
    assert listed["parent"]["created_by"] == me
    assert listed["child"]["created_by"] == parent["id"] and listed["grandchild"]["created_by"] == child["id"]

    assert (await admin.delete(f"/api/v1/tokens/{parent['id']}")).status_code == 204
    for gone in (parent, child, grandchild):
        async with bearer(app, gone["token"]) as t:
            assert (await t.get("/api/v1/users")).status_code == 401, gone["name"]
    async with bearer(app, keep["token"]) as t:
        assert (await t.get("/api/v1/users")).status_code == 200
    listed = {t["name"]: t for t in (await admin.get("/api/v1/tokens")).json()}
    assert all(listed[n]["revoked_at"] for n in ("parent", "child", "grandchild")) and not listed["dns-server"]["revoked_at"]
    entry = (await admin.get("/api/v1/audit", params={"action": "core.token.revoke"})).json()[0]
    assert entry["target_id"] == parent["id"]
    assert [t["name"] for t in entry["details"]["child_tokens"]] == ["child", "grandchild"]
    assert child["token"] not in str(entry) and child["prefix"] not in str(entry)


async def test_a_token_only_works_while_its_creators_do(app, admin):
    """Checked on every request too, whatever ended the creator (a token revoked before revoking took its
    children along, a user disabled outside the users API)."""
    from sqlalchemy import update

    from smp.core import db
    from smp.core.db import utcnow
    from smp.core.models import ApiToken, User

    async with login_as(app, admin, "tok.owner", [{"role": "admin"}]) as owner:
        parent = (await owner.post("/api/v1/tokens", json={"name": "parent", "permissions": ["core.tokens.manage", "core.users.read"]})).json()
    async with bearer(app, parent["token"]) as p:
        child = (await p.post("/api/v1/tokens", json={"name": "child", "permissions": ["core.users.read"]})).json()

    async def works(token) -> bool:
        async with bearer(app, token["token"]) as t:
            return (await t.get("/api/v1/users")).status_code == 200

    async def set_db(stmt) -> None:
        async with db.sessionmaker()() as s:
            await s.execute(stmt)
            await s.commit()

    assert await works(parent) and await works(child)
    # A time limit also holds for what the token minted, or it could shed the limit by itself.
    await set_db(update(ApiToken).where(ApiToken.name == "parent").values(expires_at=utcnow()))
    assert not await works(parent) and not await works(child)
    await set_db(update(ApiToken).where(ApiToken.name == "parent").values(expires_at=None))
    await set_db(update(User).where(User.username == "tok.owner").values(disabled=True))
    assert not await works(parent) and not await works(child)
    await set_db(update(User).where(User.username == "tok.owner").values(disabled=False))
    assert await works(parent) and await works(child)
    await set_db(update(ApiToken).where(ApiToken.name == "parent").values(revoked_at=utcnow()))
    assert not await works(child)


async def test_disabling_a_user_or_resetting_their_password_revokes_their_tokens(app, admin):
    tokens, ids = {}, {}
    for name in ("off.admin", "reset.admin"):
        async with login_as(app, admin, name, [{"role": "admin"}]) as u:
            tokens[name] = (await u.post("/api/v1/tokens", json={"name": name, "permissions": ["core.tokens.manage", "core.users.read"]})).json()
        async with bearer(app, tokens[name]["token"]) as t:
            tokens[name + ".child"] = (await t.post("/api/v1/tokens", json={"name": name + ".child", "permissions": ["core.users.read"]})).json()
        ids[name] = (await admin.get("/api/v1/users", params={"q": name})).json()["items"][0]["id"]

    async def works(name) -> bool:
        async with bearer(app, tokens[name]["token"]) as t:
            return (await t.get("/api/v1/users")).status_code == 200

    assert all([await works(n) for n in tokens])
    assert (await admin.patch(f"/api/v1/users/{ids['off.admin']}", json={"disabled": True})).status_code == 200
    assert not await works("off.admin") and not await works("off.admin.child")
    assert await works("reset.admin") and await works("reset.admin.child")
    # enabled again: the tokens stay revoked
    assert (await admin.patch(f"/api/v1/users/{ids['off.admin']}", json={"disabled": False})).status_code == 200
    assert not await works("off.admin") and not await works("off.admin.child")

    assert (await admin.post(f"/api/v1/users/{ids['reset.admin']}/password", json={})).status_code == 200
    assert not await works("reset.admin") and not await works("reset.admin.child")

    listed = {t["name"]: t for t in (await admin.get("/api/v1/tokens")).json()}
    assert all(listed[n]["revoked_at"] for n in tokens)  # still listed, as revoked
    for action, uid in (("core.token.revoke_with_user_disabled", ids["off.admin"]),
                        ("core.token.revoke_with_password_reset", ids["reset.admin"])):
        (entry,) = (await admin.get("/api/v1/audit", params={"action": action})).json()
        assert entry["target_id"] == uid and entry["details"]["count"] == 2
        assert tokens[f"{entry['details']['username']}"]["token"] not in str(entry)


async def _user_id(admin, name: str) -> str:
    return (await admin.get("/api/v1/users", params={"q": name})).json()["items"][0]["id"]


@pytest.mark.parametrize("change", ["demote", "reset"])
async def test_a_token_created_while_its_creator_is_demoted_or_reset_is_refused(app, admin, change):
    """The change comes first (it holds the user's row): the token waits for it, then is checked against it."""
    from sqlalchemy import delete, select

    from smp.core import db
    from smp.core.models import ApiToken, AuthSession, RoleAssignment, User

    async with login_as(app, admin, f"{change}.um", [{"role": "unit_manager"}]) as um:
        uid = uuid.UUID(await _user_id(admin, f"{change}.um"))
        async with db.sessionmaker()() as s:
            user = (await s.execute(select(User).where(User.id == uid).with_for_update())).scalar_one()
            late = asyncio.create_task(um.post("/api/v1/tokens", json={"name": f"{change}.late", "permissions": ["core.users.write"]}))
            await asyncio.sleep(0.5)
            assert not late.done()  # waits for the change
            if change == "demote":
                await s.execute(delete(RoleAssignment).where(RoleAssignment.user_id == uid))
                s.add(RoleAssignment(org_id=user.org_id, user_id=uid, role="teacher"))
            else:
                await s.execute(delete(AuthSession).where(AuthSession.user_id == uid))
            await s.commit()
        r = await late
        assert r.status_code == (403 if change == "demote" else 401), r.text
    async with db.sessionmaker()() as s:
        assert (await s.execute(select(ApiToken).where(ApiToken.created_by == uid))).scalars().all() == []


async def test_a_token_created_just_before_a_demotion_goes_with_it(app, admin):
    """The token comes first (its creation holds the user's row): the demotion waits for it, then removes it too."""
    from sqlalchemy import select

    from smp.core import db
    from smp.core.models import ApiToken, User

    async with login_as(app, admin, "racing.um", [{"role": "unit_manager"}]):
        uid = uuid.UUID(await _user_id(admin, "racing.um"))
    async with db.sessionmaker()() as s:  # a token being created: the row share-locked, the token not committed yet
        user = (await s.execute(select(User).where(User.id == uid).with_for_update(read=True))).scalar_one()
        s.add(ApiToken(org_id=user.org_id, name="racing", prefix="smpt_racing", token_hash="0" * 64,
                       permissions=["core.users.write"], created_by=uid))
        await s.flush()
        demote = asyncio.create_task(admin.put(f"/api/v1/users/{uid}/roles", json=[{"role": "teacher"}]))
        await asyncio.sleep(0.5)
        assert not demote.done()  # waits for the token
        await s.commit()
    r = await demote
    assert r.status_code == 200, r.text
    assert "racing" not in {t["name"] for t in (await admin.get("/api/v1/tokens")).json()}


# --------------------------------------------------------------------------- 4/5: DNS allowlist, public suffixes, strict parsing


async def _dns_teacher(app, admin, monkeypatch, name):
    """A teacher client; the sinkhole sync is captured instead of sent (no Go service in tests)."""
    sent: list[dict] = []

    async def fake_sync(org_id):
        import json

        from smp.core import db
        from smp.modules.dns import api

        async with db.sessionmaker()() as s:
            payload = json.loads((await api.sync_payload(s, org_id)).body)
        sent.append({"entries": [e["domain"] for e in payload["entries"]],
                     "allowlist": [e["domain"] for e in payload["allowlist"]]})

    monkeypatch.setattr("smp.modules.dns.api.sync_org", fake_sync)
    return login_as(app, admin, name, [{"role": "teacher"}]), sent


async def test_public_suffixes_can_never_be_blocked_or_allowed(app, admin, monkeypatch):
    teacher, sent = await _dns_teacher(app, admin, monkeypatch, "dns.t1")
    async with teacher as t:
        for domain in ("com", "hu", "co.uk", "CO.HU."):
            for path in ("/api/v1/dns/blocklist", "/api/v1/dns/allowlist"):
                r = await t.post(path, json={"domain": domain})
                assert r.status_code == 422, (path, domain, r.text)
                assert r.json()["code"] in ("dns.public_suffix", "dns.invalid_domain")  # "com"/"hu" fail syntax first
        assert (await t.post("/api/v1/dns/blocklist", json={"domain": "co.uk"})).json()["code"] == "dns.public_suffix"
        for bad in ("a..b", "-x.com", "*.ads.com", "x" * 64 + ".com"):
            assert (await t.post("/api/v1/dns/blocklist", json={"domain": bad})).json()["code"] == "dns.invalid_domain"
        allow = (await t.get("/api/v1/dns/allowlist")).json()
        assert allow["entries"] == [] and allow["public_suffixes"] > 6000 and "tldextract" in allow["public_suffix_source"]
    assert sent == []  # nothing changed, nothing synced


async def test_allowlist_is_checked_before_blocklist(app, admin, monkeypatch):
    teacher, sent = await _dns_teacher(app, admin, monkeypatch, "dns.t2")
    async with teacher as t:
        assert (await t.post("/api/v1/dns/blocklist", json={"domain": "news.example"})).status_code == 201
        r = await t.post("/api/v1/dns/allowlist", json={"domain": "school.example", "reason": "our own site"})
        assert r.status_code == 201 and r.json()["addedBy"] == "dns.t2"
        assert (await t.post("/api/v1/dns/allowlist", json={"domain": "school.example"})).json()["code"] == "dns.allow_exists"

        # blocking something the allowlist covers is refused, with the covering entry named
        r = await t.post("/api/v1/dns/blocklist", json={"domain": "games.school.example"})
        assert r.status_code == 422 and r.json()["code"] == "dns.allowlisted"
        assert r.json()["params"]["allowlist_entry"] == "school.example"

        # an allowlist entry added later overrides an existing block (shown as inactive)
        await t.post("/api/v1/dns/allowlist", json={"domain": "edu.news.example"})
        check = (await t.get("/api/v1/dns/check", params={"domain": "edu.news.example"})).json()
        assert check == {"domain": "edu.news.example", "blocked": False, "blocked_by": None, "builtin": False,
                         "allowed_by": "edu.news.example"}
        assert (await t.get("/api/v1/dns/check", params={"domain": "www.news.example"})).json()["blocked_by"] == "news.example"
        await t.post("/api/v1/dns/allowlist", json={"domain": "news.example"})
        (entry,) = (await t.get("/api/v1/dns/blocklist")).json()["items"]
        assert entry["domain"] == "news.example" and not entry["active"] and entry["inactiveReason"] == "allowlisted"
        assert (await t.get("/api/v1/dns/check", params={"domain": "www.news.example"})).json()["blocked"] is False

        allow_id = next(e["id"] for e in (await t.get("/api/v1/dns/allowlist")).json()["entries"] if e["domain"] == "news.example")
        assert (await t.delete(f"/api/v1/dns/allowlist/{allow_id}")).status_code == 204
        assert (await t.get("/api/v1/dns/blocklist")).json()["items"][0]["active"] is True
    # every change was pushed to the sinkhole with both lists
    assert sent[-1] == {"entries": ["news.example"], "allowlist": ["edu.news.example", "school.example"]}
    audit = (await admin.get("/api/v1/audit", params={"action": "dns.allowlist."})).json()
    assert {a["action"] for a in audit} == {"dns.allowlist.create", "dns.allowlist.delete"}


async def test_legacy_public_suffix_entry_is_shown_but_never_synced(app, admin, monkeypatch):
    from datetime import UTC, datetime

    from sqlalchemy import select

    from smp.core import db
    from smp.core.models import Organization
    from smp.modules.dns.models import DnsBlocklistEntry

    async with db.sessionmaker()() as s:  # e.g. "co.uk" added before this check existed
        org = (await s.execute(select(Organization))).scalar_one()
        s.add(DnsBlocklistEntry(org_id=org.id, domain="co.uk", include_subdomains=True, reason="", added_by="old",
                                added_at=datetime.now(UTC)))
        await s.commit()
    teacher, sent = await _dns_teacher(app, admin, monkeypatch, "dns.t3")
    async with teacher as t:
        (entry,) = (await t.get("/api/v1/dns/blocklist")).json()["items"]
        assert entry["active"] is False and entry["inactiveReason"] == "public_suffix"
        assert (await t.get("/api/v1/dns/check", params={"domain": "bbc.co.uk"})).json()["blocked"] is False
        assert (await t.post("/api/v1/dns/blocklist", json={"domain": "ads.example"})).status_code == 201
    assert sent[-1]["entries"] == ["ads.example"]


async def test_hosts_import_skips_allowlisted_and_malformed(app, admin, monkeypatch):
    teacher, sent = await _dns_teacher(app, admin, monkeypatch, "dns.t4")
    hosts = b"""127.0.0.1 localhost
0.0.0.0 ads.example tracker.example
0.0.0.0 co.uk
0.0.0.0 cdn.school.example
0.0.0.0 a..b -bad.example
0.0.0.0 ads.example
"""
    async with teacher as t:
        await t.post("/api/v1/dns/allowlist", json={"domain": "school.example"})
        await t.post("/api/v1/dns/blocklist", json={"domain": "tracker.example"})
        from tests.test_dns_imports import domains_of, run_import, upload

        job = await upload(t, hosts)
        assert (job["new"], job["existing"], job["skipped"]) == (1, 1, 2)
        assert await domains_of(t, job, "new") == ["ads.example"]
        assert await domains_of(t, job, "existing") == ["tracker.example"]
        assert await domains_of(t, job, "skipped") == ["co.uk", "cdn.school.example"]
        done = await run_import(t, job)
        assert done["added"] == 1  # tracker.example was already there
        assert sorted(e["domain"] for e in (await t.get("/api/v1/dns/blocklist")).json()["items"]) == ["ads.example", "tracker.example"]
        nothing = await upload(t, b"0.0.0.0 co.uk\n127.0.0.1 localhost\n")
        r = await t.post(f"/api/v1/dns/blocklist/imports/{nothing['id']}/confirm")
        assert r.status_code == 422 and r.json()["code"] == "dns.no_valid_domains"


# --------------------------------------------------------------------------- 9: API docs for admins only


async def test_api_docs_are_admin_only(app, admin, anon):
    for path in ("/api/docs", "/api/openapi.json"):
        assert (await anon.get(path)).status_code == 401, path
    async with login_as(app, admin, "docs.teacher", [{"role": "teacher"}]) as teacher:
        for path in ("/api/docs", "/api/openapi.json"):
            r = await teacher.get(path)
            assert r.status_code == 403 and r.json()["code"] == "docs.admin_only", path
    # API tokens don't count as admins, whatever permissions they hold
    token = (await admin.post("/api/v1/tokens", json={"name": "all", "permissions": ["core.users.write", "core.settings.write"]})).json()
    async with bearer(app, token["token"]) as t:
        assert (await t.get("/api/openapi.json")).status_code == 403
    r = await admin.get("/api/docs")
    assert r.status_code == 200 and "swagger" in r.text.lower() and "/api/openapi.json" in r.text
    schema = (await admin.get("/api/openapi.json")).json()
    assert schema["info"]["title"] == "SMP" and "/api/v1/users" in schema["paths"]
    assert "/api/docs" not in schema["paths"] and "/api/openapi.json" not in schema["paths"]
