# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The Domain controllers status (core/dc_status.py): what the primary DC's dc-status.json says, the page's endpoint
and the home-page card. A bad file means "no data", never an error."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from smp.core import dc_status
from smp.core.config import get_settings
from tests.conftest import login_scoped

API = "/api/v1"
NOW = datetime(2026, 12, 14, 15, 10, tzinfo=UTC)
ROLES = ["SchemaMasterRole", "InfrastructureMasterRole", "RidAllocationMasterRole", "PdcEmulationMasterRole",
         "DomainNamingMasterRole", "DomainDnsZonesMasterRole", "ForestDnsZonesMasterRole"]


def link(partner="DC2", failures=0, success="2026-12-14T15:08:22Z", error="") -> dict:
    return {"direction": "in", "partner": partner, "naming_context": "DC=ad,DC=example,DC=org",
            "last_attempt": "2026-12-14T15:08:22Z", "last_success": success, "consecutive_failures": failures,
            "last_error": error}


def doc(**over) -> dict:
    d = {
        "version": 1, "generated_at": "2026-12-14T15:08:22Z", "reporter": "DC",
        "dcs": [
            {"name": "DC", "dns_name": "dc.ad.example.org", "site": "Default-First-Site-Name", "ips": ["10.0.0.5"]},
            {"name": "DC2", "dns_name": "dc2.ad.example.org", "site": "Default-First-Site-Name", "ips": []},
        ],
        "fsmo": {r: "DC" for r in ROLES}, "replication": [link()], "error": "",
    }
    return d | over


# --------------------------------------------------------------------------- summarize


def test_ok_with_roles_and_published_flags():
    st = dc_status.summarize(doc(), ["10.0.0.5"], NOW)
    assert (st.mode, st.state, st.stale) == ("samba", "ok", False)
    dc, dc2 = st.dcs
    assert dc.roles == sorted(ROLES) and dc.published and not dc.failing
    assert dc2.roles == [] and not dc2.published  # no IP reported: it can't be published
    assert st.unpublished_ips == []
    assert st.replication[0].partner == "DC2" and not st.replication[0].failing


def test_failing_link_marks_state_and_partner():
    st = dc_status.summarize(doc(replication=[link(failures=3, error="boom")]), ["10.0.0.5"], NOW)
    assert st.state == "failing"
    assert [d.failing for d in st.dcs] == [False, True]
    assert st.replication[0].failing and st.replication[0].last_error == "boom"


def test_never_succeeded_counts_as_failing_and_matches_the_dns_name():
    st = dc_status.summarize(doc(replication=[link(partner="dc2.ad.example.org", success=None)]), [], NOW)
    assert st.state == "failing" and st.dcs[1].failing and st.replication[0].last_success is None


def test_the_dcs_own_error_is_failing():
    assert dc_status.summarize(doc(error="samba-tool not answering"), [], NOW).state == "failing"


def test_stale_when_older_than_15_minutes_and_wins_over_failing():
    old = (NOW - timedelta(minutes=16)).isoformat()
    st = dc_status.summarize(doc(generated_at=old, replication=[link(failures=1)]), [], NOW)
    assert (st.state, st.stale) == ("stale", True)
    fresh = (NOW - timedelta(minutes=14)).isoformat()
    assert dc_status.summarize(doc(generated_at=fresh), [], NOW).state == "ok"
    assert dc_status.summarize(doc(generated_at=None), [], NOW).stale  # no usable timestamp


def test_no_file_is_unknown_and_stale():
    st = dc_status.summarize(None, ["10.0.0.5"], NOW)
    assert (st.mode, st.state, st.stale, st.dcs) == ("samba", "unknown", True, [])
    assert st.unpublished_ips == ["10.0.0.5"]


def test_unpublished_ips_are_the_configured_ones_no_dc_has():
    st = dc_status.summarize(doc(), ["10.0.0.5", "10.0.0.6"], NOW)
    assert st.unpublished_ips == ["10.0.0.6"]


def test_external_and_none_modes_are_empty():
    for mode in ("external", "none"):
        st = dc_status.summarize(doc(), ["10.0.0.5"], NOW, mode)
        assert (st.mode, st.dcs, st.replication, st.fsmo, st.unpublished_ips) == (mode, [], [], {}, [])
        assert dc_status.widget(st) is None


def test_odd_entries_are_skipped_not_fatal():
    d = doc(dcs=["junk", {"name": 5, "ips": [None, 3]}], replication=[None, {"consecutive_failures": "x"}])
    st = dc_status.summarize(d, [], NOW)
    assert len(st.dcs) == 1 and st.dcs[0].name == "" and len(st.replication) == 1
    assert st.replication[0].last_success is None  # an entry without a success time is failing


# --------------------------------------------------------------------------- the file


def put(tmp_path, content: str | bytes) -> None:
    (tmp_path / dc_status.STATUS_FILE).write_bytes(content.encode() if isinstance(content, str) else content)


def test_read_status_good_file(tmp_path):
    put(tmp_path, json.dumps(doc()))
    assert dc_status.read_status(tmp_path) == doc()


@pytest.mark.parametrize("content", [
    "{not json", b"\xff\xfe\x00", "[]", "null", "42", "",
    json.dumps(doc(dcs="DC")), json.dumps(doc(fsmo=[])), json.dumps(doc(replication={})),
    json.dumps(doc(error="x" * (dc_status.MAX_BYTES + 1))),  # oversize
])
def test_read_status_bad_file_is_no_data(tmp_path, content):
    put(tmp_path, content)
    assert dc_status.read_status(tmp_path) is None


def test_read_status_missing_file_or_folder(tmp_path):
    assert dc_status.read_status(tmp_path) is None
    assert dc_status.read_status(tmp_path / "nope") is None


# --------------------------------------------------------------------------- endpoint and card


@pytest.fixture
def share(tmp_path, monkeypatch):
    """A Samba-DC install whose DC share is tmp_path and whose configured DC IPs are 10.0.0.5 and 10.0.0.6."""
    monkeypatch.setenv("SMP_AD_SHARE_DIR", str(tmp_path))
    monkeypatch.setenv("SMP_DC_IP", "10.0.0.5")
    monkeypatch.setenv("SMP_DC2_IP", "10.0.0.6")
    monkeypatch.setenv("SMP_DC_MODE", "")
    get_settings.cache_clear()
    yield tmp_path
    monkeypatch.undo()
    get_settings.cache_clear()


async def widgets(client):
    return {w["id"]: w for w in (await client.get(f"{API}/dashboard")).json()}


async def test_endpoint_needs_the_permission(app, admin, share):
    put(share, json.dumps(doc()))
    assert (await admin.get(f"{API}/domain-controllers")).status_code == 200
    for role in ("teacher", "unit_manager", "manager"):
        async with login_scoped(app, f"u_{role}", [{"role": role}]) as c:
            assert (await c.get(f"{API}/domain-controllers")).status_code == 403
            assert "core.domain_controllers" not in await widgets(c)


async def test_endpoint_and_card_for_a_healthy_dc(admin, share):
    put(share, json.dumps(doc(generated_at=datetime.now(UTC).isoformat())))
    r = (await admin.get(f"{API}/domain-controllers")).json()
    assert (r["mode"], r["state"]) == ("samba", "ok")
    assert [d["published"] for d in r["dcs"]] == [True, False] and r["unpublished_ips"] == ["10.0.0.6"]
    card = (await widgets(admin))["core.domain_controllers"]
    assert card["value"] == 2 and card["link"] == "/domain-controllers" and card["order"] == 85
    assert card["data"] == {"state": "ok", "dcs": 2, "failing": 0} and card["icon"] != "⚠️"


async def test_card_warns_when_failing_or_stale(admin, share):
    put(share, json.dumps(doc(generated_at=datetime.now(UTC).isoformat(), replication=[link(failures=2)])))
    card = (await widgets(admin))["core.domain_controllers"]
    assert card["data"]["state"] == "failing" and card["data"]["failing"] == 1 and card["icon"] == "⚠️"
    put(share, json.dumps(doc(generated_at="2020-01-01T00:00:00Z")))
    card = (await widgets(admin))["core.domain_controllers"]
    assert card["data"]["state"] == "stale" and card["icon"] == "⚠️"


async def test_no_file_is_unknown_but_a_bad_file_never_a_500(admin, share):
    r = await admin.get(f"{API}/domain-controllers")
    assert r.status_code == 200 and r.json()["state"] == "unknown" and r.json()["unpublished_ips"] == ["10.0.0.5", "10.0.0.6"]
    put(share, "{garbage")
    assert (await admin.get(f"{API}/domain-controllers")).json()["state"] == "unknown"
    assert (await widgets(admin))["core.domain_controllers"]["data"]["state"] == "unknown"


async def test_external_dc_has_no_card(admin, share, monkeypatch):
    put(share, json.dumps(doc(generated_at=datetime.now(UTC).isoformat())))
    monkeypatch.setenv("SMP_DC_MODE", "external")
    get_settings.cache_clear()
    r = (await admin.get(f"{API}/domain-controllers")).json()
    assert r["mode"] == "external" and r["dcs"] == [] and r["state"] == "unknown"
    assert "core.domain_controllers" not in await widgets(admin)


async def test_no_dc_at_all_has_no_card(admin, share, monkeypatch):
    for k in ("SMP_DC_IP", "SMP_DC2_IP"):
        monkeypatch.setenv(k, "")
    get_settings.cache_clear()
    assert (await admin.get(f"{API}/domain-controllers")).json()["mode"] == "none"
    assert "core.domain_controllers" not in await widgets(admin)
