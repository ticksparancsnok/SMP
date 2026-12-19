# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The timetable: which lessons are held when (A/B weeks, days without school, changes of one date), who sees and edits
them, and the policy assignments that apply only during lessons."""

from dataclasses import dataclass
from datetime import date

import pytest
from sqlalchemy import select

from smp.core import db
from smp.core.models import AuditLog
from smp.modules.timetable import TimetableSettings
from smp.modules.timetable.service import place, week_letter
from tests.conftest import login_scoped, make_building

pytestmark = pytest.mark.asyncio(loop_scope="session")

T = "/api/v1/timetable"
ASSIGN = "/api/v1/policy-assignments"
# 2026-08-31 is the Monday of an A week (the default), so 2026-09-07 is a B week's and 2026-09-14 an A week's.
MON_A, MON_B, MON_A2 = "2026-08-31", "2026-09-07", "2026-09-14"


async def ok(response, status=200):
    r = await response
    assert r.status_code == status, r.text
    return r.json() if r.content else None


async def group(admin, name="9.A", **more) -> str:
    return (await ok(admin.post("/api/v1/groups", json={"name": name, "kind": "class", **more}), 201))["id"]


async def teacher(admin, username="t.teacher", **role) -> str:
    body = {"username": username, "password": "Teacher-Pass-1234", "display_name": f"T {username}",
            "roles": [{"role": "teacher", **role}]}
    return (await ok(admin.post("/api/v1/users", json=body), 201))["id"]


def lesson(group_id, room_id=None, teacher_id=None, **more) -> dict:
    return {"group_id": group_id, "room_id": room_id, "teacher_id": teacher_id, "subject": "Maths", "weekday": 0,
            "start_time": "08:00", "end_time": "08:45", **more}


async def add(client, *args, **more) -> dict:
    return (await ok(client.post(f"{T}/lessons", json=lesson(*args, **more)), 201))["lesson"]


async def held(client, day, **who) -> list[dict]:
    return (await ok(client.get(f"{T}/week", params={"day": day, **who})))["entries"]


async def in_effect(admin, at, **who) -> bool:
    """Does any testpol policy apply at `at` (the school's local time, Europe/Budapest, in September: UTC+2)?"""
    r = await ok(admin.get("/api/v1/policies-resolve", params={"kind": "testpol", "at": f"{at}+02:00", **who}))
    return bool(r["policies"])


async def test_weeks_alternate_across_years():
    s = TimetableSettings(a_week=date(2026, 9, 2))  # a Wednesday: its whole week counts
    assert [week_letter(date(2026, 8, d), s) for d in (30, 31)] == ["B", "A"]
    assert week_letter(date(2026, 9, 6), s) == "A" and week_letter(date(2026, 9, 7), s) == "B"
    assert {week_letter(date(2026, 12, 28), s), week_letter(date(2027, 1, 4), s)} == {"A", "B"}
    assert week_letter(date(2026, 8, 17), s) == "A"  # before it too


async def test_the_week_as_it_is_held(admin):
    _, (r1, r2) = await make_building("Main", ["Lab 1", "Lab 2"])
    g, t1, t2 = await group(admin), await teacher(admin, "t.one"), await teacher(admin, "t.two")
    every = await add(admin, g, r1, t1)
    only_b = await add(admin, g, r1, t1, week="B", start_time="09:00", end_time="09:45")
    assert every["group_name"] == "9.A" and every["room_name"] == "Lab 1" and every["teacher_name"] == "T t.one"

    assert [e["lesson"]["id"] for e in await held(admin, "2026-09-03", group_id=g)] == [every["id"]]  # any day of the week
    assert [e["lesson"]["id"] for e in await held(admin, MON_B, group_id=g)] == [every["id"], only_b["id"]]
    assert (await ok(admin.get(f"{T}/week", params={"day": MON_B})))["letter"] == "B"

    # One date: another room and a substitute. Both rooms and both teachers see it; the other weeks stay.
    change = f"{T}/lessons/{every['id']}/changes/{MON_A}"
    e = await ok(admin.put(change, json={"room_id": r2, "teacher_id": t2, "note": "projector"}))
    assert (e["room_name"], e["teacher_name"], e["changed"], e["cancelled"]) == ("Lab 2", "T t.two", True, False)
    for who in ({"room_id": r1}, {"room_id": r2}, {"teacher_id": t1}, {"teacher_id": t2}):
        (found,) = await held(admin, MON_A, **who)
        assert found["room_id"] == r2 and found["lesson"]["room_id"] == r1, who
    assert await held(admin, MON_A2, room_id=r2) == []
    # The change is replaced, not merged; a part left out is the usual one.
    e = await ok(admin.put(change, json={"cancelled": True}))
    assert e["cancelled"] and e["room_id"] == r1 and e["note"] == ""
    await ok(admin.delete(change), 204)
    assert (await admin.delete(change)).status_code == 404
    assert [e["changed"] for e in await held(admin, MON_A, group_id=g)] == [False]

    r = await admin.put(f"{T}/lessons/{only_b['id']}/changes/{MON_A}", json={"cancelled": True})  # not held in A weeks
    assert r.status_code == 422 and r.json()["code"] == "timetable.not_that_day"
    assert (await admin.put(change, json={})).status_code == 422  # nothing is different

    # A day without school: no lessons, and its name.
    off = await ok(admin.post(f"{T}/days-off", json={"name": "Trip", "first_day": MON_B, "last_day": "2026-09-08"}), 201)
    week = await ok(admin.get(f"{T}/week", params={"day": MON_B, "group_id": g}))
    assert week["entries"] == [] and [d["off"] for d in week["days"]][:3] == ["Trip", "Trip", None]
    await ok(admin.delete(f"{T}/days-off/{off['id']}"), 204)
    assert len(await held(admin, MON_B, group_id=g)) == 2

    # Swapping the weeks.
    await ok(admin.put("/api/v1/modules/timetable/settings", json={"a_week": MON_B}))
    assert len(await held(admin, MON_B, group_id=g)) == 1 and len(await held(admin, MON_A, group_id=g)) == 2


async def test_bad_lessons_are_refused_and_overlaps_are_told(admin):
    _, (r1, r2) = await make_building("Main", ["Lab 1", "Lab 2"])
    a, b, t1 = await group(admin), await group(admin, "9.B"), await teacher(admin)
    for bad in ({"end_time": "08:00"}, {"start_time": "8:00"}, {"end_time": "24:00"}, {"weekday": 7}, {"week": "C"}, {"subject": " "}):
        assert (await admin.post(f"{T}/lessons", json=lesson(a, r1, **bad))).status_code == 422, bad
    student = await ok(admin.post("/api/v1/users", json={"username": "s.s", "password": "Student-Pass-1234",
                                                         "roles": [{"role": "student"}]}), 201)
    r = await admin.post(f"{T}/lessons", json=lesson(a, r1, student["id"]))
    assert r.status_code == 422 and r.json()["code"] == "timetable.not_a_teacher"

    await add(admin, a, r1, t1, week="A")
    after = await ok(admin.post(f"{T}/lessons", json=lesson(b, r1, start_time="08:45", end_time="09:30")), 201)
    assert after["overlaps"] == []  # one ends as the other starts
    other_week = await ok(admin.post(f"{T}/lessons", json=lesson(b, r1, week="B")), 201)
    assert other_week["overlaps"] == []
    same = await ok(admin.post(f"{T}/lessons", json=lesson(b, r1, t1, start_time="08:30", end_time="08:40")), 201)
    assert sorted((sorted(o["same"]), o["lesson"]["group_name"]) for o in same["overlaps"]) == [
        (["group", "room"], "9.B"), (["room", "teacher"], "9.A")]
    moved = await ok(admin.put(f"{T}/lessons/{same['lesson']['id']}", json=lesson(b, r2, weekday=1)))
    assert moved["overlaps"] == [] and moved["lesson"]["weekday"] == 1


async def test_who_sees_and_edits_what(app, admin):
    main, (r1,) = await make_building("Main", ["Lab 1"])
    annex, (r2, r3) = await make_building("Annex", ["Lab 2", "Lab 3"])
    a, b = await group(admin, "9.A", building_ids=[main]), await group(admin, "9.B", building_ids=[annex])
    everyone = await group(admin, "Choir")
    in_main, in_annex, choir = await add(admin, a, r1), await add(admin, b, r2), await add(admin, everyone)

    async with login_scoped(app, "mgr", [{"role": "manager", "building_id": main}]) as mgr:
        seen = {e["lesson"]["id"]: e["lesson"]["can_write"] for e in await held(mgr, MON_A)}
        assert seen == {in_main["id"]: True}
        assert await held(mgr, MON_A, room_id=r2) == []  # asking for it by name doesn't show it either
        mine = await add(mgr, a, r1, weekday=2)
        # Another building's class or room, and a school-wide class, are not theirs to put in the timetable.
        for body in (lesson(b, r1), lesson(a, r2), lesson(everyone, r1), lesson(everyone)):
            r = await mgr.post(f"{T}/lessons", json=body)
            assert r.status_code == 403 and r.json()["code"] == "timetable.out_of_scope", body
        assert (await mgr.put(f"{T}/lessons/{mine['id']}", json=lesson(b, r1))).status_code == 403
        assert (await mgr.put(f"{T}/lessons/{mine['id']}", json=lesson(a, r2))).status_code == 403
        day = "2026-09-02"
        assert (await mgr.put(f"{T}/lessons/{mine['id']}/changes/{day}", json={"room_id": r3})).status_code == 403
        await ok(mgr.put(f"{T}/lessons/{mine['id']}/changes/{day}", json={"cancelled": True}))
        for hidden in (in_annex, choir):
            for r in (await mgr.put(f"{T}/lessons/{hidden['id']}", json=lesson(a, r1)), await mgr.delete(f"{T}/lessons/{hidden['id']}"),
                      await mgr.put(f"{T}/lessons/{hidden['id']}/changes/{MON_A}", json={"cancelled": True})):
                assert r.status_code == 404
        # The calendar is the whole school's.
        assert (await mgr.post(f"{T}/days-off", json={"name": "x", "first_day": MON_A, "last_day": MON_A})).status_code == 403
        assert (await mgr.put("/api/v1/modules/timetable/settings", json={"a_week": MON_B})).status_code == 403
        assert await ok(mgr.get(f"{T}/days-off")) == []
        # A lesson of theirs in a room of another building: seen, but only whoever has both edits it.
        shared = await add(admin, a, r2, weekday=3)
        assert (await mgr.delete(f"{T}/lessons/{shared['id']}")).status_code == 403

    async with login_scoped(app, "tch", [{"role": "teacher", "room_id": r1}]) as tch:
        me = (await ok(tch.get("/api/v1/auth/me")))["id"]
        assert (await tch.post(f"{T}/lessons", json=lesson(a, r1))).status_code == 403
        assert in_annex["id"] not in {e["lesson"]["id"] for e in await held(tch, MON_A)}
        # A teacher sees their own lessons wherever they are, a substitution too.
        await ok(admin.put(f"{T}/lessons/{in_annex['id']}/changes/{MON_A}", json={"teacher_id": me}))
        assert [e["lesson"]["id"] for e in await held(tch, MON_A, teacher_id=me)] == [in_annex["id"]]
        assert await held(tch, MON_A2, teacher_id=me) == []

    async with login_scoped(app, "umgr", [{"role": "unit_manager"}]) as umgr:
        await ok(umgr.put("/api/v1/modules/timetable/settings", json={"a_week": MON_B}))
        await ok(umgr.post(f"{T}/days-off", json={"name": "x", "first_day": MON_A, "last_day": MON_A}), 201)

    async with db.sessionmaker()() as s:
        logged = {a.action for a in await s.scalars(select(AuditLog).where(AuditLog.action.like("timetable.%")))}
    assert {"timetable.lesson.create", "timetable.change.set", "timetable.day_off.create"} <= logged


@dataclass
class P:
    number: int
    start_time: str
    end_time: str


def periods(*times, first=1) -> list[P]:
    return [P(n, *t.split("-")) for n, t in enumerate(times, first)]


async def test_where_a_lesson_goes_when_the_bell_plan_changes():
    old = periods("08:00-08:45", "08:55-09:40", "09:55-10:40")
    later = periods("08:15-09:00", "09:10-09:55", "10:10-10:55")
    # With its periods, one or more of them.
    assert place(("08:55", "09:40"), old, later) == ("09:10", "09:55")
    assert place(("08:00", "09:40"), old, later) == ("08:15", "09:55")
    # By number also when the times would fit another period.
    shifted = periods("07:05-07:50", "08:00-08:45", "08:55-09:40")
    assert place(("08:00", "08:45"), old, shifted) == ("07:05", "07:50")
    # A new 0th period moves nobody.
    assert place(("08:00", "08:45"), old, [P(0, "07:10", "07:55"), *old]) == ("08:00", "08:45")
    # No plan before, or the period is gone: the same times if they fit, else what it covers, else the closest one.
    assert place(("08:55", "10:40"), [], old) == ("08:55", "10:40")
    assert place(("08:05", "09:35"), [], old) == ("08:00", "09:40")
    assert place(("08:50", "09:10"), [], old) == ("08:55", "09:40")
    assert place(("00:00", "23:59"), [], old) == ("08:00", "10:40")
    assert place(("09:55", "10:40"), old, old[:2]) is None
    assert place(("14:00", "14:45"), [], old) is None
    assert place(("08:45", "08:55"), [], old) is None  # a break
    assert place(("14:00", "14:45"), [], []) == place(("14:00", "14:45"), old, []) == ("14:00", "14:45")


def plan(*times, **more) -> dict:
    return {"bells": [vars(p) for p in periods(*times)], **more}


async def test_lessons_obey_the_bell_plan(app, admin):
    main, (r1,) = await make_building("Main", ["Lab 1"])
    a = await group(admin, building_ids=[main])
    assert await ok(admin.get(f"{T}/bells")) == []
    free = await add(admin, a, r1, start_time="08:05", end_time="08:50")
    late = await add(admin, a, r1, start_time="18:00", end_time="18:45")
    two = ("08:00-08:45", "08:55-09:40")

    async def times(lesson_id) -> tuple[str, str]:
        (x,) = [e["lesson"] for e in await held(admin, MON_A) if e["lesson"]["id"] == lesson_id]
        return x["start_time"], x["end_time"]

    # Looking changes nothing; a lesson outside every period keeps the plan from being saved.
    look = await ok(admin.put(f"{T}/bells", json=plan(*two, dry_run=True)))
    assert [(m["lesson"]["id"], m["lesson"]["start_time"], m["start_time"], m["end_time"]) for m in look["moved"]] == [
        (free["id"], "08:05", "08:00", "08:45")]
    assert [x["id"] for x in look["unplaced"]] == [late["id"]]
    r = await admin.put(f"{T}/bells", json=plan(*two))
    assert r.status_code == 409 and r.json()["code"] == "timetable.outside_bells" and r.json()["params"] == {"count": 1}
    assert await ok(admin.get(f"{T}/bells")) == [] and await times(free["id"]) == ("08:05", "08:50")

    await ok(admin.delete(f"{T}/lessons/{late['id']}"), 204)
    await ok(admin.put(f"{T}/bells", json=plan(*two)))
    assert await ok(admin.get(f"{T}/bells")) == plan(*two)["bells"]
    assert await times(free["id"]) == ("08:00", "08:45")

    # From now on no lesson has other times: not a new one, not a changed one.
    for bad in (("08:05", "08:45"), ("08:00", "08:40"), ("08:45", "08:55")):
        body = lesson(a, r1, start_time=bad[0], end_time=bad[1])
        for r in (await admin.post(f"{T}/lessons", json=body), await admin.put(f"{T}/lessons/{free['id']}", json=body)):
            assert r.status_code == 422 and r.json()["code"] == "timetable.not_in_bells", bad
    double = await add(admin, a, r1, start_time="08:00", end_time="09:40", weekday=1)

    # Other times of the periods: their lessons go with them.
    saved = await ok(admin.put(f"{T}/bells", json=plan("08:15-09:00", "09:10-09:55")))
    assert len(saved["moved"]) == 2
    assert await times(free["id"]) == ("08:15", "09:00") and await times(double["id"]) == ("08:15", "09:55")

    twice = {"bells": [vars(P(1, "08:00", "08:45")), vars(P(1, "09:00", "09:45"))]}
    for bad_plan, code in ((plan("08:45-08:00"), "timetable.period_ends_early"), (plan("08:00-08:45", "08:40-09:25"), "timetable.periods_overlap"),
                           (twice, "timetable.period_twice"), (plan("8:00-08:45"), None)):  # not a time: refused before the code looks
        r = await admin.put(f"{T}/bells", json=bad_plan)
        assert r.status_code == 422 and r.json().get("code") == code, r.text
    backwards = {"bells": list(reversed(plan("08:15-09:00", "09:10-09:55")["bells"]))}  # in any order: the numbers decide
    assert [b["number"] for b in (await ok(admin.put(f"{T}/bells", json=backwards)))["bells"]] == [1, 2]

    # The bell plan is the whole school's: a building's manager sees it, but lessons are all they edit.
    async with login_scoped(app, "mgr", [{"role": "manager", "building_id": main}]) as mgr:
        assert len(await ok(mgr.get(f"{T}/bells"))) == 2
        assert (await mgr.put(f"{T}/bells", json=plan())).status_code == 403

    # Without a plan the times stay, and are free again.
    await ok(admin.put(f"{T}/bells", json=plan()))
    assert await times(free["id"]) == ("08:15", "09:00")
    await add(admin, a, r1, start_time="18:00", end_time="18:45")


async def device_in(admin, room_id) -> str:
    return (await ok(admin.post("/api/v1/devices", json={"hostname": "TT-PC", "room_id": room_id}), 201))["id"]


async def test_policies_follow_the_timetable(admin):
    main, (r1, r2) = await make_building("Main", ["Lab 1", "Lab 2"])
    a, b = await group(admin), await group(admin, "9.B")
    pc = await device_in(admin, r1)
    student = await ok(admin.post("/api/v1/users", json={"username": "s.s", "password": "Student-Pass-1234",
                                                         "roles": [{"role": "student"}]}), 201)
    await ok(admin.put(f"/api/v1/groups/{a}/members", json=[student["id"]]))
    x = await add(admin, a, r1)
    policy = (await ok(admin.post("/api/v1/policies", json={"kind": "testpol", "name": "p", "data": {}}), 201))["id"]

    async def assigned(target_type, target_id=None, **more) -> str:
        body = {"policy_id": policy, "target_type": target_type, "target_id": target_id, "during_lessons": True, **more}
        return (await ok(admin.post(ASSIGN, json=body), 201))["id"]

    during, start, end, before = f"{MON_A}T08:20:00", f"{MON_A}T08:00:00", f"{MON_A}T08:45:00", f"{MON_A}T07:59:59"
    for target in (("org",), ("building", main), ("room", r1), ("device", pc)):
        one = await assigned(*target)
        on = {at: await in_effect(admin, at, device_id=pc) for at in (before, start, during, end)}
        assert on == {before: False, start: True, during: True, end: False}, target
        await ok(admin.delete(f"{ASSIGN}/{one}"), 204)
    for target in (("group", a), ("user", student["id"])):  # the people's own lessons, wherever they are
        one = await assigned(*target)
        assert await in_effect(admin, during, user_id=student["id"]) and not await in_effect(admin, end, user_id=student["id"]), target
        await ok(admin.delete(f"{ASSIGN}/{one}"), 204)

    # Only one class's lessons: the policy goes where the class goes.
    of_a = await assigned("org", lesson_group_id=a)
    assert await in_effect(admin, during, device_id=pc)
    change = f"{T}/lessons/{x['id']}/changes/{MON_A}"
    await ok(admin.put(change, json={"room_id": r2}))
    assert not await in_effect(admin, during, device_id=pc)
    assert await in_effect(admin, f"{MON_A2}T08:20:00", device_id=pc)  # the next one is in the usual room
    await ok(admin.put(change, json={"cancelled": True}))
    assert not await in_effect(admin, during, device_id=pc)
    await ok(admin.delete(change), 204)
    await ok(admin.post(f"{T}/days-off", json={"name": "Trip", "first_day": MON_A, "last_day": MON_A}), 201)
    assert not await in_effect(admin, during, device_id=pc)
    await ok(admin.delete(f"{ASSIGN}/{of_a}"), 204)
    of_b = await assigned("org", lesson_group_id=b)
    assert not await in_effect(admin, f"{MON_A2}T08:20:00", device_id=pc)

    # The class deleted: the assignment goes too, it never starts to apply to every class.
    await ok(admin.delete(f"/api/v1/groups/{b}"), 204)
    assert of_b not in {p["id"] for p in await ok(admin.get(ASSIGN))}

    # Together with a schedule: both must be on.
    schedule = (await ok(admin.post("/api/v1/schedules", json={
        "name": "s", "timezone": "Europe/Budapest", "windows": [{"days": [0], "start": "08:30", "end": "12:00"}]}), 201))["id"]
    await assigned("room", r1, schedule_id=schedule)
    both = [await in_effect(admin, f"{MON_A2}T{at}:00", device_id=pc) for at in ("08:20", "08:35", "09:00")]
    assert both == [False, True, False]


async def test_assignments_during_lessons_in_the_list_and_when_switched_off(admin):
    _, (r1, r2) = await make_building("Main", ["Lab 1", "Lab 2"])
    a = await group(admin)
    for weekday in range(7):  # on at any moment this runs (but for the last minute of a day)
        await add(admin, a, r1, weekday=weekday, start_time="00:00", end_time="23:59")
    policy = (await ok(admin.post("/api/v1/policies", json={"kind": "testpol", "name": "p", "data": {}}), 201))["id"]

    def body(**more) -> dict:
        return {"policy_id": policy, "target_type": "room", "target_id": r1, "during_lessons": True, **more}

    await ok(admin.post(ASSIGN, json=body(lesson_group_id=a)), 201)
    await ok(admin.post(ASSIGN, json=body(target_id=r2)), 201)
    await ok(admin.post(ASSIGN, json=body(during_lessons=False)), 201)
    rows = {(p["target_id"], p["during_lessons"]): (p["lesson_on"], p["lesson_group_name"]) for p in await ok(admin.get(ASSIGN))}
    assert rows == {(r1, True): (True, "9.A"), (r2, True): (False, None), (r1, False): (None, None)}

    for bad in ({"during_lessons": False, "lesson_group_id": a}, {"target_type": "group", "target_id": a, "lesson_group_id": a}):
        assert (await admin.post(ASSIGN, json=body(**bad))).status_code == 422, bad

    await ok(admin.put("/api/v1/modules/features/timetable", json={"enabled": False}))
    assert (await admin.get(f"{T}/days-off")).status_code == 404
    assert {p["lesson_on"] for p in await ok(admin.get(ASSIGN)) if p["during_lessons"]} == {False}
    r = await admin.post(ASSIGN, json=body())
    assert r.json()["code"] == "module.disabled", r.text


async def test_computers_hear_about_every_change_of_the_timetable(app, admin, testpol):
    _, (r1,) = await make_building("Main", ["Lab 1"])
    a = await group(admin)

    async def told(call, status) -> bool:
        await app.state.bus.drain()
        testpol.received.clear()
        await ok(call, status)
        await app.state.bus.drain()
        return any(ev.subject in ("core.policy.changed", "core.settings.changed") for ev in testpol.received)

    assert await told(admin.post(f"{T}/lessons", json=lesson(a, r1)), 201)
    (e,) = await held(admin, MON_A, group_id=a)
    one = f"{T}/lessons/{e['lesson']['id']}"
    assert await told(admin.put(one, json=lesson(a, r1, subject="Physics")), 200)
    assert await told(admin.put(f"{one}/changes/{MON_A}", json={"cancelled": True}), 200)
    assert await told(admin.delete(f"{one}/changes/{MON_A}"), 204)
    assert await told(admin.post(f"{T}/days-off", json={"name": "x", "first_day": MON_A, "last_day": MON_A}), 201)
    assert await told(admin.put("/api/v1/modules/timetable/settings", json={"a_week": MON_B}), 200)
    assert await told(admin.put(f"{T}/bells", json=plan("08:10-08:55")), 200)
    assert await told(admin.delete(one), 204)
