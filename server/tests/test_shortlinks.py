# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Short links after they are made: editing, switching off, deleting, and whose links who may touch.
(Making and following them: test_api.py.)"""

import asyncio
from datetime import datetime, timedelta

from smp.core.db import utcnow
from tests.conftest import login_as

L = "/api/v1/shortlinks/links"


async def test_owner_edits_disables_and_deletes_own_link(app, admin, anon):
    async with login_as(app, admin, "t-links", [{"role": "teacher"}]) as t:
        r = await t.post(L, json={"target_url": "https://a.example/1", "code": "mine1", "title": "first"})
        assert r.status_code == 201, r.text
        link = r.json()

        r = await t.patch(f"{L}/{link['id']}", json={"target_url": "https://b.example/2", "title": "second"})
        assert r.status_code == 200, r.text
        assert (r.json()["target_url"], r.json()["title"]) == ("https://b.example/2", "second")
        r = await anon.get("/s/mine1")
        assert r.status_code == 302 and r.headers["location"] == "https://b.example/2"

        assert (await t.patch(f"{L}/{link['id']}", json={"disabled": True})).json()["disabled"] is True
        assert (await anon.get("/s/mine1")).status_code == 404
        assert (await t.patch(f"{L}/{link['id']}", json={"disabled": False})).status_code == 200
        assert (await anon.get("/s/mine1")).status_code == 302

        assert (await t.patch(f"{L}/{link['id']}", json={"target_url": "javascript:alert(1)"})).status_code == 422

        assert (await t.delete(f"{L}/{link['id']}")).status_code == 204
        assert (await t.get(L)).json() == []
        assert (await anon.get("/s/mine1")).status_code == 404
        assert (await t.delete(f"{L}/{link['id']}")).status_code == 404

    actions = [e["action"] for e in (await admin.get("/api/v1/audit")).json()]
    assert {"shortlinks.link.update", "shortlinks.link.delete"} <= set(actions)


async def test_others_links_are_out_of_reach_without_manage_all(app, admin, anon):
    r = await admin.post(L, json={"target_url": "https://school.example/", "code": "school"})
    admins = r.json()
    async with login_as(app, admin, "t-other", [{"role": "teacher"}]) as t:
        theirs = (await t.post(L, json={"target_url": "https://t.example/", "code": "tlink"})).json()

        # A teacher can't see, change or delete someone else's link: 404, as if it weren't there.
        assert (await t.patch(f"{L}/{admins['id']}", json={"target_url": "https://evil.example/"})).status_code == 404
        assert (await t.patch(f"{L}/{admins['id']}", json={"disabled": True})).status_code == 404
        assert (await t.delete(f"{L}/{admins['id']}")).status_code == 404
        assert [x["code"] for x in (await t.get(L, params={"all": True})).json()] == ["tlink"]  # `all` needs manage_all
        r = await anon.get("/s/school")
        assert r.status_code == 302 and r.headers["location"] == "https://school.example/"

        # manage_all (the admin here) reaches everyone's links.
        assert [x["code"] for x in (await admin.get(L)).json()] == ["school"]
        assert {x["code"] for x in (await admin.get(L, params={"all": True})).json()} == {"school", "tlink"}
        r = await admin.patch(f"{L}/{theirs['id']}", json={"title": "checked"})
        assert r.status_code == 200 and r.json()["title"] == "checked"
        assert (await admin.delete(f"{L}/{theirs['id']}")).status_code == 204
        assert (await t.get(L)).json() == []


async def test_default_expiry_applies_only_without_own(admin):
    r = await admin.put("/api/v1/modules/shortlinks/settings", json={"default_expiry_days": 7})
    assert r.status_code == 200, r.text

    before = utcnow()
    dflt = (await admin.post(L, json={"target_url": "https://a.example/"})).json()
    expires = datetime.fromisoformat(dflt["expires_at"])
    assert before + timedelta(days=7) <= expires <= utcnow() + timedelta(days=7)
    assert len(dflt["code"]) == 6

    own = (utcnow() + timedelta(days=30)).replace(microsecond=0)
    mine = (await admin.post(L, json={"target_url": "https://b.example/", "expires_at": own.isoformat()})).json()
    assert datetime.fromisoformat(mine["expires_at"]) == own


async def test_duplicate_code_is_a_conflict(admin):
    assert (await admin.post(L, json={"target_url": "https://a.example/", "code": "same"})).status_code == 201
    assert (await admin.post(L, json={"target_url": "https://b.example/", "code": "same"})).status_code == 409


async def test_codes_match_whatever_the_letter_case(admin, anon):
    assert (await admin.post(L, json={"target_url": "https://a.example/", "code": "Lesson"})).status_code == 201
    r = await admin.post(L, json={"target_url": "https://b.example/", "code": "lesson"})
    assert r.status_code == 409 and r.json()["code"] == "shortlinks.code_taken"
    for code in ("Lesson", "lesson", "LESSON"):
        r = await anon.get(f"/s/{code}")
        assert r.status_code == 302 and r.headers["location"] == "https://a.example/"


async def test_a_link_follows_its_owners_standing(app, admin, anon):
    async with login_as(app, admin, "t-leaver", [{"role": "teacher"}]) as t:
        me = (await t.get("/api/v1/auth/me")).json()
        assert (await t.post(L, json={"target_url": "https://t.example/", "code": "leaver"})).status_code == 201
    users = f"/api/v1/users/{me['id']}"
    assert (await anon.get("/s/leaver")).status_code == 302

    assert (await admin.patch(users, json={"disabled": True})).status_code == 200
    assert (await anon.get("/s/leaver")).status_code == 404
    assert (await admin.patch(users, json={"disabled": False})).status_code == 200
    assert (await anon.get("/s/leaver")).status_code == 302

    assert (await admin.put(f"{users}/roles", json=[{"role": "student"}])).status_code == 200
    assert (await anon.get("/s/leaver")).status_code == 404
    assert (await admin.put(f"{users}/roles", json=[{"role": "teacher"}])).status_code == 200
    assert (await anon.get("/s/leaver")).status_code == 302

    assert (await admin.delete(users)).status_code == 204
    assert (await anon.get("/s/leaver")).status_code == 404


async def test_browsers_get_a_page_in_their_language(admin, anon):
    r = await anon.get("/s/nothing-here", headers={"Accept": "text/html,*/*"})
    assert r.status_code == 404 and r.headers["content-type"].startswith("text/html")
    assert 'lang="hu"' in r.text and "A link nem működik" in r.text
    r = await anon.get("/s/nothing-here", headers={"Accept": "text/html", "Accept-Language": "de, en;q=0.8, hu;q=0.5"})
    assert 'lang="en"' in r.text and "typed it correctly" in r.text
    r = await anon.get("/s/nothing-here")
    assert r.status_code == 404 and r.json()["code"] == "shortlinks.not_found_or_expired"


async def test_expiry_dates_must_be_sane(admin):
    for when in ("0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "1999-12-31T00:00:00Z"):
        assert (await admin.post(L, json={"target_url": "https://a.example/", "expires_at": when})).status_code == 422
    r = await admin.post(L, json={"target_url": "https://a.example/", "expires_at": "2030-01-01T12:00:00+02:00"})
    assert r.status_code == 201 and datetime.fromisoformat(r.json()["expires_at"]) == datetime.fromisoformat(
        "2030-01-01T10:00:00+00:00")
    link = r.json()
    assert (await admin.patch(f"{L}/{link['id']}", json={"expires_at": "9999-12-31T23:59:59Z"})).status_code == 422


async def test_parallel_creates_keep_to_the_link_limit(admin):
    assert (await admin.put("/api/v1/modules/shortlinks/settings", json={"max_links_per_user": 3})).status_code == 200
    rs = await asyncio.gather(*(admin.post(L, json={"target_url": f"https://a.example/{i}"}) for i in range(8)))
    assert sorted(r.status_code for r in rs) == [201] * 3 + [409] * 5
    assert len((await admin.get(L)).json()) == 3
