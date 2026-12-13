# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""`smp unit remove`: a departing school's data is erased, its audit log included; the other units are untouched."""

from sqlalchemy import func, select

from smp.core import db
from smp.core.models import AuditLog, Organization, User
from smp.core.security import hash_password
from tests.test_cli import smp


async def _counts(org_id) -> tuple[int, int]:
    async with db.sessionmaker()() as s:
        audit = await s.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.org_id == org_id))
        users = await s.scalar(select(func.count()).select_from(User).where(User.org_id == org_id))
        return audit or 0, users or 0


async def test_unit_remove_erases_the_newest_unit_only(org, tmp_path):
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
    r = smp("unit", "remove", "--slug", "b", "--confirm", "b")
    assert r.returncode != 0 and "only the newest unit (t)" in r.stderr
    r = smp("unit", "remove", "--slug", "default", "--confirm", "default")
    assert r.returncode != 0 and "the install's own" in r.stderr
    assert await _counts(t_id) == before_t  # nothing changed by the refusals

    r = smp("unit", "remove", "--slug", "t", "--confirm", "t", SMP_SOFTWARE_DIR=str(installers))
    assert r.returncode == 0, r.stderr
    assert "docker compose rm -sf dns-sinkhole-t samba-dc-t" in r.stdout and "secrets/units/t" in r.stdout
    async with db.sessionmaker()() as s:
        assert (await s.execute(select(Organization.slug).order_by(Organization.slug))).scalars().all() == ["b", "default"]
    assert await _counts(t_id) == (0, 0)  # the audit log too, although it is append-only otherwise
    assert not (installers / str(t_id)).exists() and (installers / str(org.id)).is_dir()
    assert await _counts(org.id) == before_default
    assert "no unit 't'" in smp("unit", "remove", "--slug", "t", "--confirm", "t").stderr
