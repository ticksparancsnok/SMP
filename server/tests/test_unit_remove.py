# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""`smp unit remove`: a departing school's data is erased, its audit log included; the other units are untouched,
their docker networks too (each unit's network has a number of its own, Organization.unit_net_index)."""

import yaml
from sqlalchemy import func, select, text

from smp.core import db
from smp.core.models import AuditLog, Organization, User
from smp.core.security import hash_password
from tests.test_cli import smp


async def _counts(org_id) -> tuple[int, int]:
    async with db.sessionmaker()() as s:
        audit = await s.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.org_id == org_id))
        users = await s.scalar(select(func.count()).select_from(User).where(User.org_id == org_id))
        return audit or 0, users or 0


async def _indexes() -> dict[str, int | None]:
    async with db.sessionmaker()() as s:
        return {slug: i for slug, i in (await s.execute(select(Organization.slug, Organization.unit_net_index))).all()}


async def _rows_left(org_id) -> dict[str, int]:
    """Rows of `org_id` in every table that has an org_id column (each is a unit's data)."""
    async with db.sessionmaker()() as s:
        tables = (await s.execute(text("SELECT table_name FROM information_schema.columns WHERE table_schema = 'public' "
                                       "AND column_name = 'org_id' ORDER BY table_name"))).scalars().all()
        assert len(tables) > 10
        counts = {t: await s.scalar(text(f'SELECT count(*) FROM "{t}" WHERE org_id = :o'), {"o": org_id}) for t in tables}
        return {t: n for t, n in counts.items() if n}


async def test_unit_remove_erases_a_unit_and_all_its_data(org, tmp_path):
    assert smp("unit", "set-hostname", "--slug", "default", "--hostname", "a.smp.tools").returncode == 0
    assert smp("unit", "add", "--slug", "b", "--name", "School B", "--hostname", "b.smp.tools",
               "--ad-domain", "ad.b.smp.tools", "--netbios", "bschool", "--dc-ip", "10.78.0.2").returncode == 0
    assert smp("unit", "add", "--slug", "t", "--name", "School T", "--hostname", "t.smp.tools",
               "--tunnel-subnet", "10.78.1.0/24").returncode == 0
    async with db.sessionmaker()() as s:
        t = (await s.execute(select(Organization).where(Organization.slug == "t"))).scalar_one()
        s.add(User(org_id=t.id, username="pupil", display_name="Pupil", password_hash=hash_password("x" * 12)))
        s.add(AuditLog(org_id=t.id, actor_type="system", actor_name="test", action="test.done"))
        await s.commit()
        t_id = t.id
    installers = tmp_path / "software"
    (installers / str(t_id) / "files").mkdir(parents=True)
    (installers / str(t_id) / "files" / ("a" * 64)).write_bytes(b"x")
    (installers / str(org.id)).mkdir()
    before_default, before_t = await _counts(org.id), await _counts(t_id)
    assert before_t[0] >= 1 and before_t[1] == 1

    r = smp("unit", "remove", "--slug", "t")
    assert r.returncode != 0 and "--confirm t" in r.stderr
    r = smp("unit", "remove", "--slug", "default", "--confirm", "default")
    assert r.returncode != 0 and "the install's own" in r.stderr
    assert await _counts(t_id) == before_t  # nothing changed by the refusals

    r = smp("unit", "remove", "--slug", "t", "--confirm", "t", SMP_SOFTWARE_DIR=str(installers))
    assert r.returncode == 0, r.stderr
    assert "docker compose rm -sf dns-sinkhole-t samba-dc-t" in r.stdout and "secrets/units/t" in r.stdout
    async with db.sessionmaker()() as s:
        assert (await s.execute(select(Organization.slug).order_by(Organization.slug))).scalars().all() == ["b", "default"]
    assert await _counts(t_id) == (0, 0)  # the audit log too, although it is append-only otherwise
    assert await _rows_left(t_id) == {}  # and every other table of a unit's data
    assert not (installers / str(t_id)).exists() and (installers / str(org.id)).is_dir()
    assert await _counts(org.id) == before_default
    assert "no unit 't'" in smp("unit", "remove", "--slug", "t", "--confirm", "t").stderr


async def test_any_unit_but_the_installs_own_can_go_and_the_others_keep_their_networks(org):
    assert smp("unit", "set-hostname", "--slug", "default", "--hostname", "a.smp.tools").returncode == 0
    for slug, extra in (("b", ("--ad-domain", "ad.b.smp.tools", "--netbios", "bschool", "--tunnel-subnet", "10.78.1.0/24")),
                        ("c", ("--ad-domain", "ad.c.smp.tools", "--netbios", "cschool", "--tunnel-subnet", "10.78.2.0/24")),
                        ("d", ("--tunnel-subnet", "10.78.3.0/24"))):
        r = smp("unit", "add", "--slug", slug, "--name", f"School {slug}", "--hostname", f"{slug}.smp.tools", *extra)
        assert r.returncode == 0, r.stderr
    # the test's unit was made without a number (as by an older release): `unit add` numbered it first, as the oldest
    assert await _indexes() == {"default": 0, "b": 1, "c": 2, "d": 3}
    async with db.sessionmaker()() as s:
        b = (await s.execute(select(Organization).where(Organization.slug == "b"))).scalar_one()
        s.add(User(org_id=b.id, username="pupil", display_name="Pupil", password_hash=hash_password("x" * 12)))
        await s.commit()
        b_id = b.id
    assert "users" in await _rows_left(b_id) and "module_settings" in await _rows_left(b_id)
    before = yaml.safe_load(smp("unit", "compose").stdout)
    assert before["networks"]["unit-c"]["ipam"]["config"] == [{"subnet": "172.30.0.32/28"}]

    r = smp("unit", "remove", "--slug", "b", "--confirm", "b")  # a unit in the middle, with a DC of its own
    assert r.returncode == 0, r.stderr
    assert "docker compose rm -sf dns-sinkhole-b samba-dc-b" in r.stdout
    assert await _rows_left(b_id) == {}
    assert await _indexes() == {"default": 0, "c": 2, "d": 3}
    after = yaml.safe_load(smp("unit", "compose").stdout)

    def without_b(doc: dict) -> dict:
        def keep(name: str) -> bool:
            return not (name == "unit-b" or name.endswith("-b") or name.endswith("_b"))

        out = {part: {k: v for k, v in doc[part].items() if keep(k)} for part in ("networks", "volumes", "secrets")}
        out["services"] = {k: v for k, v in doc["services"].items() if keep(k) and k not in ("server", "wg")}
        for name in ("server", "wg"):
            svc = doc["services"][name]
            out[name] = {**svc, "networks": [n for n in svc["networks"] if keep(n)],
                         "volumes": [v for v in svc.get("volumes", []) if "-b:" not in str(v) and "/units/b/" not in str(v)]}
        return out

    assert not any(k.endswith("-b") for k in after["services"]) and "unit-b" not in after["networks"]
    assert without_b(after) == without_b(before)  # every other unit: the same network, DC, sinkhole, mounts

    # the next unit takes the number b left free, the lowest one
    assert smp("unit", "add", "--slug", "e", "--name", "School E", "--hostname", "e.smp.tools").returncode == 0
    assert (await _indexes())["e"] == 1
    doc = yaml.safe_load(smp("unit", "compose").stdout)
    assert doc["networks"]["unit-e"]["ipam"]["config"] == [{"subnet": "172.30.0.16/28"}]
    assert {k: doc["networks"][k] for k in after["networks"]} == after["networks"]


async def test_the_only_unit_and_the_installs_own_stay(org):
    r = smp("unit", "remove", "--slug", "default", "--confirm", "default")
    assert r.returncode != 0 and "only unit" in r.stderr
    assert smp("unit", "set-hostname", "--slug", "default", "--hostname", "a.smp.tools").returncode == 0
    # the install's own unit (the oldest one without a domain of its own) stays while others come and go
    assert smp("unit", "add", "--slug", "b", "--name", "School B", "--hostname", "b.smp.tools").returncode == 0
    r = smp("unit", "remove", "--slug", "default", "--confirm", "default")
    assert r.returncode != 0 and "the install's own" in r.stderr
    assert smp("unit", "remove", "--slug", "b", "--confirm", "b").returncode == 0
    assert await _indexes() == {"default": 0}


async def test_bootstrap_numbers_the_unit_it_makes(org):
    async with db.sessionmaker()() as s:  # an older release's unit, and a gap
        (await s.execute(select(Organization).where(Organization.slug == "default"))).scalar_one().unit_net_index = 1
        await s.commit()
    r = smp("bootstrap", "--org-slug", "second", "--org-name", "Second", "--admin-username", "admin2",
            SMP_BOOTSTRAP_PASSWORD="a-long-enough-password-1")
    assert r.returncode == 0, r.stderr
    assert await _indexes() == {"default": 1, "second": 0}
