# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Registry policies (issue #117): the value checks, who may create/assign them (`registry.write`), and the
"registry" section of the agent config (only for active PCs whose agent reports the capability)."""

import re
import uuid
from pathlib import Path

import pytest
from sqlalchemy import select

from smp.core import db
from smp.core.models import Device, DeviceStatus, Policy
from smp.modules.agent.api import agent_config
from smp.modules.registry import _AGENT_KEYS, _AGENT_VALUES, RegistryPolicy
from tests.conftest import login_scoped, make_building
from tests.test_tunnel import pc

API = "/api/v1"


def item(key="SOFTWARE\\Policies\\Example", name="Flag", type="dword", data=1):
    return {"key": key, "name": name, "type": type, "data": data}


def clean(*items):
    return RegistryPolicy.model_validate({"items": list(items)}).model_dump()["items"]


@pytest.mark.parametrize(
    "key, expected",
    [
        ("HKLM\\SOFTWARE\\Policies\\X", "SOFTWARE\\Policies\\X"),
        ("hkey_local_machine\\SOFTWARE\\X\\", "SOFTWARE\\X"),
        ("SOFTWARE/Policies/X", "SOFTWARE\\Policies\\X"),
        ("Computer\\HKEY_LOCAL_MACHINE\\SOFTWARE\\X", "SOFTWARE\\X"),  # Registry Editor's address bar
        ("Computer\\HKLM\\SOFTWARE\\X", "SOFTWARE\\X"),
        ("Számítógép\\HKEY_LOCAL_MACHINE\\SOFTWARE\\X", "SOFTWARE\\X"),
    ],
)
def test_key_is_normalised(key, expected):
    assert clean(item(key=key))[0]["key"] == expected


@pytest.mark.parametrize(
    "bad",
    [
        item(key="HKCU\\SOFTWARE\\X"),
        item(key="HKEY_USERS\\.DEFAULT\\X"),
        item(key="HKLM\\HKCR\\X"),
        item(key="Computer\\HKEY_CURRENT_USER\\Software\\X"),
        item(key="Számítógép\\HKEY_USERS\\X"),
        item(key=""),
        item(key="HKLM\\"),
        item(key="SOFTWARE\\\\X"),
        item(key="SOFTWARE\\" + "a" * 256),
        item(key="SOFTWARE\\" + "\\".join(["abcdefghij"] * 60)),
        item(name="n" * 256),
        item(name="\U0001f600" * 128),  # 256 UTF-16 units
        item(type="string", data="\U0001f600" * 1024),
        item(key="SOFTWARE\\Policies\\Google\\Chrome", name="BookmarkBarEnabled"),  # the agent's own values
        item(key="software\\policies\\microsoft\\edge\\urlblocklist", name="1", type="string", data="x"),
        item(key="SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", name="HideFastUserSwitching"),
        item(type="dword", data=-1),
        item(type="dword", data=4294967296),
        item(type="dword", data="1"),
        item(type="dword", data=True),
        item(type="string", data=5),
        item(type="string", data="x" * 2048),
        item(type="string", data="a\0b"),
        item(type="binary", data=1),
        {**item(), "extra": 1},
        item(key="SOFTWARE\\SMP\\Agent"),
        item(key="HKLM\\software\\wow6432node\\smp"),
        item(key="SYSTEM\\CurrentControlSet\\Services\\SMPAgent\\Parameters"),
        item(key="SYSTEM\\ControlSet001\\Services\\Tcpip\\Parameters"),
        item(key="system\\currentcontrolset\\services\\tcpip6"),
        item(key="SAM\\SAM"),
        item(key="security"),
    ],
)
def test_bad_items_are_refused(bad):
    with pytest.raises(ValueError):
        clean(bad)


def test_lengths_count_like_windows():
    clean(item(name="é" * 255), item(name="b", type="string", data="é" * 2047))


def test_the_agents_own_values_are_the_agents_tables():
    """What the agent would skip (capabilities/registry_values/mod.rs, `protected`) is refused here, and nothing else."""
    src = Path(__file__).resolve().parents[2] / "agent/smp-agent/src/capabilities"
    dns = (src / "dns/policies.rs").read_text(encoding="utf-8")
    values = {(k, n) for k, n in re.findall(r'^    Policy \{ mark: "\w+", key: r"([^"]+)", name: "(\w+)"', dns, re.M)}
    for k, n, bar in re.findall(r'^    bookmark_policy\("\w+", "\w+", r"([^"]+)", "(\w+)", "(\w+)"', dns, re.M):
        values |= {(k, n), (k, bar)}
    lock = (src / "lock/ctrl_alt_del.rs").read_text(encoding="utf-8")
    system = re.search(r'const HKLM_SYSTEM: &str = r"([^"]+)"', lock)
    assert system is not None
    values |= {(system[1], n) for n in re.findall(r'user: false, path: HKLM_SYSTEM, name: "(\w+)"', lock)}
    assert {(k.lower(), n.lower()) for k, n in values} == _AGENT_VALUES
    lists = re.findall(r'^    ListPolicy \{ mark: "\w+", key: r"([^"]+)"', dns, re.M)
    assert {k.lower() for k in lists} == set(_AGENT_KEYS)


def test_similar_keys_are_not_denied():
    clean(item(key="SOFTWARE\\SMPLike"), item(key="SYSTEM\\CurrentControlSet\\Services\\Tcpip2"), item(key="SOFTWARE\\SAMPLE"))


def test_duplicates_and_size():
    with pytest.raises(ValueError):
        clean(item(key="HKLM\\SOFTWARE\\X", name="A"), item(key="software\\x", name="a", type="string", data="y"))
    clean(item(name="A"), item(name="B"), item(name=""))  # same key, other names
    clean(*[item(name=f"n{i}") for i in range(100)])
    with pytest.raises(ValueError):
        clean(*[item(name=f"n{i}") for i in range(101)])


async def test_the_api_answers_422_for_a_bad_item(app, admin):
    r = await admin.post(f"{API}/policies", json={"kind": "registry", "name": "bad", "data": {"items": [item(key="HKCU\\X")]}})
    assert r.status_code == 422, r.text
    r = await admin.post(f"{API}/policies", json={"kind": "registry", "name": "ok", "data": {"items": [item(key="HKLM\\SOFTWARE\\X")]}})
    assert r.status_code == 201 and r.json()["data"]["items"][0]["key"] == "SOFTWARE\\X"


async def test_the_manifest_names_the_permission(app, admin):
    mods = {m["name"]: m for m in (await admin.get(f"{API}/modules")).json()}
    assert mods["registry"]["policy_permission"] == "registry.write"
    assert mods["tunnel"]["policy_permission"] is None
    assert [p["code"] for p in mods["registry"]["permissions"]] == ["registry.write"]


async def test_only_registry_writers_create_change_assign_and_unassign(app, admin):
    b, rooms = await make_building("Reg", ["R1"])
    body = {"kind": "registry", "name": "reg", "data": {"items": [item()]}}
    made = await admin.post(f"{API}/policies", json=body)
    assert made.status_code == 201, made.text
    pid = made.json()["id"]
    by_admin = await admin.post(f"{API}/policy-assignments", json={"policy_id": pid, "target_type": "room", "target_id": rooms[0]})
    assert by_admin.status_code == 201, by_admin.text

    def denied(r):
        assert (r.status_code, r.json()["code"], r.json()["params"]["permission"]) == (403, "permission.missing", "registry.write"), r.text

    async with login_scoped(app, "teach", [{"role": "teacher", "room_id": rooms[0]}]) as t:
        denied(await t.post(f"{API}/policy-assignments", json={"policy_id": pid, "target_type": "room", "target_id": rooms[0]}))
        denied(await t.delete(f"{API}/policy-assignments/{by_admin.json()['id']}"))
    own = (await admin.post(f"{API}/policies", json={**body, "name": "bldg", "building_id": b})).json()["id"]
    async with login_scoped(app, "mgr", [{"role": "manager", "building_id": b}]) as m:
        denied(await m.post(f"{API}/policies", json={**body, "name": "mine", "building_id": b}))
        denied(await m.patch(f"{API}/policies/{own}", json={"name": "x"}))
        denied(await m.delete(f"{API}/policies/{own}"))
        denied(await m.post(f"{API}/policy-assignments", json={"policy_id": pid, "target_type": "room", "target_id": rooms[0]}))
        denied(await m.delete(f"{API}/policy-assignments/{by_admin.json()['id']}"))
    async with login_scoped(app, "unit", [{"role": "unit_manager"}]) as u:
        r = await u.post(f"{API}/policies", json={**body, "name": "by unit"})
        assert r.status_code == 201, r.text
        assert (await u.patch(f"{API}/policies/{r.json()['id']}", json={"name": "renamed"})).status_code == 200
        a = await u.post(f"{API}/policy-assignments", json={"policy_id": r.json()["id"], "target_type": "org"})
        assert a.status_code == 201, a.text
        assert (await u.delete(f"{API}/policy-assignments/{a.json()['id']}")).status_code == 204
        assert (await u.delete(f"{API}/policies/{r.json()['id']}")).status_code == 204


async def test_a_schedule_used_by_a_registry_policy_needs_the_permission(app, admin):
    b, rooms = await make_building("RegSched", ["R1"])
    body = {"name": "times", "building_id": b, "windows": [{"days": [0], "start": "08:00", "end": "09:00"}]}
    sid = (await admin.post(f"{API}/schedules", json=body)).json()["id"]
    pid = (await admin.post(f"{API}/policies", json={"kind": "registry", "name": "reg", "data": {"items": [item()]}})).json()["id"]
    async with login_scoped(app, "mgr", [{"role": "manager", "building_id": b}]) as m:
        assert (await m.put(f"{API}/schedules/{sid}", json=body)).status_code == 200  # not used by one yet
        a = await admin.post(f"{API}/policy-assignments", json={"policy_id": pid, "target_type": "room", "target_id": rooms[0], "schedule_id": sid})
        assert a.status_code == 201, a.text
        r = await m.put(f"{API}/schedules/{sid}", json={**body, "windows": []})
        assert (r.status_code, r.json()["params"]["permission"]) == (403, "registry.write"), r.text
    async with login_scoped(app, "unit", [{"role": "unit_manager"}]) as u:
        assert (await u.put(f"{API}/schedules/{sid}", json=body)).status_code == 200


async def section(app, agent):
    async with db.sessionmaker()() as s:
        device = (await s.execute(select(Device).where(Device.agent_id == agent.fingerprint))).scalar_one()
        return (await agent_config(app.state.registry, s, device))[0].get("registry")


async def test_the_section_goes_to_active_pcs_with_the_marker_only(app, admin):
    p = await admin.post(f"{API}/policies", json={"kind": "registry", "name": "reg", "data": {"items": [item(), item(name="T", type="string", data="x")]}})
    assert (await admin.post(f"{API}/policy-assignments", json={"policy_id": p.json()["id"], "target_type": "org"})).status_code == 201
    old, _ = await pc(app, admin)
    await old.heartbeat(capabilities=["classroom", "lock"])
    assert await section(app, old) is None  # a 1.1.x agent: no marker, no section
    new, new_id = await pc(app, admin)
    await new.heartbeat(capabilities=["classroom", "registry"])
    assert await section(app, new) == {"items": clean(item(), item(name="T", type="string", data="x"))}
    # One winner per kind: a more specific policy replaces the list.
    q = await admin.post(f"{API}/policies", json={"kind": "registry", "name": "dev", "data": {"items": [item(name="Only")]}})
    assert (await admin.post(f"{API}/policy-assignments", json={"policy_id": q.json()["id"], "target_type": "device", "target_id": new_id})).status_code == 201
    assert [i["name"] for i in (await section(app, new))["items"]] == ["Only"]
    # A value saved before a check was added is left out; the others stay on the PCs.
    async with db.sessionmaker()() as s:
        row = await s.get(Policy, uuid.UUID(q.json()["id"]))
        assert row is not None
        row.data = {"items": [item(key="SOFTWARE\\Policies\\Google\\Chrome", name="BookmarkBarEnabled"), item(name="Only")]}
        await s.commit()
    assert await section(app, new) == {"items": clean(item(name="Only"))}
    # Not active (retired): nothing.
    async with db.sessionmaker()() as s:
        d = (await s.execute(select(Device).where(Device.agent_id == new.fingerprint))).scalar_one()
        d.status = DeviceStatus.RETIRED
        await s.commit()
    assert await section(app, new) is None
