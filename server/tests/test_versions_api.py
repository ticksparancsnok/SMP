# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""GET /versions: the Versions page (admins only). GitHub is mocked; nothing here touches the network."""

import json
from contextlib import asynccontextmanager

import httpx
import pytest

from smp import version
from smp.core import release_check
from tests.conftest import login_scoped

API = "/api/v1"
RUNNING = version.RELEASE_VERSION  # e.g. "1.1.4"


def bump(part: int) -> str:
    """The running release with one number raised: 0 major, 1 minor, 2 patch."""
    n = [int(x) for x in RUNNING.split(".")]
    n[part] += 1
    n[part + 1 :] = [0] * (2 - part)
    return ".".join(map(str, n))


def toml(release: str, **parts: str) -> str:
    sections = {"server": release, "WEBUI": release, "agent": release, "Site-blocker": "1.0.0", "release": release} | parts
    return "".join(f'[{k}]\nversion = "{v}"\n' for k, v in sections.items())


@pytest.fixture
def github(monkeypatch):
    """The fake GitHub: set .latest (JSON text or an int status), .toml (text or an int status), or .down."""

    class Fake:
        latest: str | int = 404
        toml: str | int = 404
        down = False
        calls = 0

        def handler(self, request: httpx.Request) -> httpx.Response:
            self.calls += 1
            if self.down:
                raise httpx.ConnectError("no internet")
            answer = self.latest if request.url.host == "api.github.com" else self.toml
            return httpx.Response(answer) if isinstance(answer, int) else httpx.Response(200, text=answer)

    fake = Fake()

    @asynccontextmanager
    async def client():
        async with httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)) as c:
            yield c

    monkeypatch.setattr(release_check, "_client", client)
    monkeypatch.setattr(release_check, "_cache", None)
    return fake


def release(tag: str, **extra) -> str:
    return json.dumps({"tag_name": tag, "published_at": "2026-12-20T10:00:00Z", **extra})


async def get(admin) -> dict:
    r = await admin.get(f"{API}/versions")
    assert r.status_code == 200
    return r.json()


async def test_admin_only(app, admin, github):
    assert (await admin.get(f"{API}/versions")).status_code == 200
    for role in ("teacher", "manager", "unit_manager"):
        async with login_scoped(app, f"u_{role}", [{"role": role}]) as c:
            assert (await c.get(f"{API}/versions")).status_code == 403


async def test_running_versions_and_up_to_date(admin, github):
    github.latest = release(f"v{RUNNING}")
    out = await get(admin)
    assert out["running"] == version.VERSIONS
    assert out["update"] is None
    assert out["error"] is None
    assert out["checked_at"]


@pytest.mark.parametrize(("part", "kind"), [(0, "major"), (1, "minor"), (2, "patch")])
async def test_newer_release(admin, github, part, kind):
    new = bump(part)
    github.latest = release(f"v{new}")
    github.toml = toml(new, agent=f"{new} B")
    u = (await get(admin))["update"]
    assert u["tag"] == f"v{new}"
    assert u["version"] == new
    assert u["kind"] == kind
    assert u["url"] == f"https://github.com/ticksparancsnok/SMP/releases/tag/v{new}"
    assert u["published_at"].startswith("2026-12-20T10:00:00")
    assert u["components"]["agent"] == f"{new} B"
    assert u["components"]["release"] == new


async def test_older_release_is_no_update(admin, github):
    github.latest = release("v0.0.1")
    assert (await get(admin))["update"] is None


async def test_drafts_and_prereleases_are_ignored(admin, github):
    new = bump(1)
    github.toml = toml(new)
    for flag in ("draft", "prerelease"):
        github.latest = release(f"v{new}", **{flag: True})
        out = await get(admin)
        assert out["update"] is None
        assert out["error"] == "bad_response"
        release_check._cache = None


async def test_no_release_published(admin, github):
    out = await get(admin)  # 404
    assert out["update"] is None
    assert out["error"] is None


async def test_github_unreachable_is_still_200(admin, github):
    github.down = True
    out = await get(admin)
    assert out["error"] == "unreachable"
    assert out["update"] is None
    assert out["running"] == version.VERSIONS


async def test_rate_limit_is_an_error_not_a_failure(admin, github):
    github.latest = 403
    assert (await get(admin))["error"] == "bad_response"


@pytest.mark.parametrize(
    ("latest", "file"),
    [
        ("not json", None),
        ("[]", None),
        (release("1.9.9"), None),  # no "v"
        (release("v1.9.9-rc1"), None),
        (release("v9.9.9"), "not toml ["),
        (release("v9.9.9"), '[server]\nversion = "oops"\n'),  # the rules of smp.version
        (release("v9.9.9"), 404),  # the tag has no Version.toml
        (release("v9.9.9"), "# x\n" * 300_000),  # over the size limit
    ],
)
async def test_bad_data_is_ignored(admin, github, latest, file):
    github.latest = latest
    github.toml = file if file is not None else 404
    out = await get(admin)
    assert out["update"] is None
    assert out["error"] == "bad_response"


async def test_answer_is_cached_and_failures_retried_sooner(admin, github, monkeypatch):
    new = bump(1)
    github.latest = release(f"v{new}")
    github.toml = toml(new)
    await get(admin)
    calls = github.calls
    assert (await get(admin))["update"]["version"] == new
    assert github.calls == calls  # from the cache

    now = release_check.time.monotonic()
    monkeypatch.setattr(release_check.time, "monotonic", lambda: now + release_check.OK_CACHE_S + 1)
    await get(admin)
    assert github.calls > calls  # expired: asked again

    release_check._cache = None
    github.down = True
    await get(admin)
    calls = github.calls
    await get(admin)
    assert github.calls == calls  # the failure is cached too, for a shorter time
    cached = release_check._cache
    assert cached is not None
    assert cached[0] - release_check.time.monotonic() <= release_check.FAILED_CACHE_S
