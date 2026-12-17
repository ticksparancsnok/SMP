# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)   
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Admin CLI.

    smp preflight                     check config + database login, explain what's wrong
    smp status                        is the database reachable, is the school set up?
    smp migrate                       apply DB migrations
    smp dns-sync                      push the DNS block/allowlists to the sinkhole (install.sh does)
    smp directory-sync                sync SMP's users, groups and rooms to the Windows domain (Samba AD)
    smp tunnel-seed [...]             does nothing now (kept for old scripts): the device tunnel's endpoints come from .env
    smp policies-seed --domain-join --tunnel
                                      whole-school Agent DNS + Domain join / Tunnel policies, per kind only if the school has
                                      none of that kind yet (install.sh, first-time setup)
    smp bootstrap --org-name "X" ...  create the school + its first admin (the school is made only once)
                  --otp               ...with a one-time password instead of a typed one
    smp create-token --name dns --perm core.policies.read --perm core.devices.read
    smp reencrypt-otps                re-encrypt stored OTPs after rotating SMP_SECRET_KEY
    smp backup encrypt|decrypt|verify database dumps with SMP_BACKUP_KEY, stdin -> stdout
    smp backup report --result ok|failed --interval daily ...   what a scheduled run did (tools/backup.sh): the home-page card
    smp files-backup export|list|keep|missing|import   the users' files in the scheduled backups (tools/db-backup.sh)
    smp openapi -o ../WEBUI/openapi.json   dump the API schema for the UI
    smp serve                         run the API server
"""  # ruff: ignore[line-too-long, over-indentation]

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import pathlib
import sys
import time
from collections import Counter
from typing import TYPE_CHECKING

from alembic.config import Config  # ruff: ignore[typing-only-third-party-import]
from sqlalchemy import delete, func, select

if TYPE_CHECKING:
    from datetime import datetime


def alembic_config() -> Config:  # ruff: ignore[undocumented-public-function]
    from alembic.config import Config  # ruff: ignore[import-outside-top-level]

    from smp.core.config import get_settings  # ruff: ignore[import-outside-top-level]

    cfg = Config()
    cfg.set_main_option("script_location", "smp:migrations")
    cfg.set_main_option("sqlalchemy.url", get_settings().database_url.replace("%", "%%"))  # ruff: ignore[line-too-long]
    return cfg


def cmd_migrate(_args) -> None:  # pyright: ignore[reportMissingParameterType, reportUnknownParameterType]  # ruff: ignore[missing-type-function-argument, undocumented-public-function]
    from alembic import command  # ruff: ignore[import-outside-top-level]

    command.upgrade(alembic_config(), "head")


# bootstrap: the admin user exists already (install.sh relies on it)
EXIT_ALREADY_EXISTS = 3


async def _bootstrap(args) -> None:  # ruff: ignore[complex-structure, too-many-branches, too-many-statements]
    """Create the school (organization) and its first admin.

    --otp: the admin gets a one-time password (printed once) and must choose their own
    at first login, like every other account someone else sets up. Otherwise the
    password is typed here (or SMP_BOOTSTRAP_PASSWORD) and kept.
    --machine: print KEY=value lines (for install.sh) instead of sentences.
    """
    from datetime import timedelta  # ruff: ignore[import-outside-top-level]

    from smp.core import db  # ruff: ignore[import-outside-top-level]
    from smp.core.config import get_settings  # ruff: ignore[import-outside-top-level]
    from smp.core.core_module import CoreSettings  # ruff: ignore[import-outside-top-level]
    from smp.core.db import utcnow  # ruff: ignore[import-outside-top-level]
    from smp.core.models import (  # ruff: ignore[import-outside-top-level]
        AuditLog,
        ModuleSetting,
        Organization,
        Role,
        RoleAssignment,
        User,
    )
    from smp.core.orgs import SLUG_RE, SLUG_RULE, the_org  # ruff: ignore[import-outside-top-level]
    from smp.core.otp import set_otp  # ruff: ignore[import-outside-top-level]
    from smp.core.passwords import password_problem  # ruff: ignore[import-outside-top-level]
    from smp.core.security import (  # ruff: ignore[import-outside-top-level]
        SecretKeyMissing,
        generate_otp,
        hash_otps,
        hash_password,
        require_secret_key,
    )

    name = args.org_name.strip()
    if not name:
        sys.exit("the school name can't be empty")
    password = None
    if args.otp:
        try:
            require_secret_key()  # the OTP is stored encrypted for the login slips
        except SecretKeyMissing as e:
            sys.exit(str(e))
    else:
        password = os.environ.get("SMP_BOOTSTRAP_PASSWORD") or getpass.getpass("Admin password: ")  # ruff: ignore[line-too-long]
        if problem := password_problem(password, args.admin_username):
            sys.exit(f"password rejected: {problem}")
    from smp.core.usernames import check_username, username_key

    try:
        check_username(args.admin_username)
    except ValueError as e:
        sys.exit(f"username rejected: {e}")
    db.init_engine()
    async with db.sessionmaker()() as s:
        org = await the_org(s)
        if org is None:
            slug = get_settings().default_org
            if not SLUG_RE.fullmatch(slug):  # (an existing school keeps the slug it has)
                sys.exit(f"SMP_DEFAULT_ORG: {SLUG_RULE}")
            org = Organization(slug=slug, name=name, timezone=args.timezone)  # ruff: ignore[line-too-long]
            s.add(org)
            await s.flush()
            # Keep the "school name" setting (Settings page) in step with the organization.  # ruff: ignore[line-too-long]
            s.add(ModuleSetting(org_id=org.id, module="core", data=CoreSettings(school_name=name).model_dump(mode="json")))  # ruff: ignore[line-too-long]
            if not args.machine:
                print(f"created organization {org.slug}: {org.name}")  # ruff: ignore[print]
        user = (
            # whatever the case: usernames don't differ by it (smp/core/usernames.py)
            await s.execute(select(User).where(User.org_id == org.id, func.lower(User.username) == username_key(args.admin_username)))  # ruff: ignore[line-too-long]
        ).scalars().first()
        if user is not None:
            print(f"user {args.admin_username!r} already exists in {org.slug}; refusing to overwrite", file=sys.stderr)  # ruff: ignore[line-too-long, print]
            sys.exit(EXIT_ALREADY_EXISTS)
        user = User(
            org_id=org.id,
            username=args.admin_username,
            display_name="Administrator",
            roles=[RoleAssignment(org_id=org.id, role=Role.ADMIN)],
            local_only=True,  # the break-glass login: no domain account, so it works when the DC is down
        )
        otp = None
        if args.otp:
            otp = generate_otp()
            (digest,) = hash_otps([otp])
            set_otp(user, otp, digest, utcnow() + timedelta(days=CoreSettings().otp_valid_days))
        else:
            assert password is not None  # read above whenever args.otp is off
            user.password_hash = hash_password(password)  # chosen here, so no forced change
        s.add(user)
        await s.flush()
        s.add(AuditLog(org_id=org.id, actor_type="system", actor_name="cli", action="core.bootstrap",
                       target_type="user", target_id=str(user.id),
                       details={"username": user.username, "one_time_password": otp is not None}))
        await s.commit()
        until = user.otp_expires_at.strftime("%Y-%m-%d %H:%M UTC") if user.otp_expires_at else ""
    await db.dispose_engine()
    if args.machine:
        print(f"SMP_ADMIN_USERNAME={user.username}")
        print(f"SMP_SCHOOL_NAME={org.name}")
        if otp:
            print(f"SMP_ADMIN_OTP={otp}")
            print(f"SMP_ADMIN_OTP_VALID_UNTIL={until}")
    else:
        print(f"created admin user {user.username}")
        if otp:
            print(f"one-time password: {otp} (valid until {until}; must be changed at first login)")


def _confirm(question: str) -> bool:
    """Ask on the terminal; no terminal (a script) counts as no."""
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


async def _modules(args) -> None:
    """`smp modules`: which features the school has on; `--enable/--disable FEATURE` switches one
    (the same column and audit entry as the Modules page; agents pick it up at their next heartbeat)."""
    from smp.core import db  # ruff: ignore[import-outside-top-level]
    from smp.core.config import get_settings  # ruff: ignore[import-outside-top-level]
    from smp.core.errors import AppError  # ruff: ignore[import-outside-top-level]
    from smp.core.features import check_toggle  # ruff: ignore[import-outside-top-level]
    from smp.core.models import AuditLog  # ruff: ignore[import-outside-top-level]
    from smp.core.orgs import feature_enabled, set_feature, the_org  # ruff: ignore[import-outside-top-level]
    from smp.modules import build_registry  # ruff: ignore[import-outside-top-level]

    registry = build_registry(get_settings().enabled_module_names())
    features = {m.feature: None for m in registry if m.feature}
    change = args.enable or args.disable
    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            if change:
                if change not in features:
                    sys.exit(f"unknown feature {change!r}; known: {', '.join(features)}")
                # Locked until the commit, as the Modules page does: a switch made there meanwhile waits, or is waited for.
                org = await the_org(s)
                if org is None:
                    sys.exit("no school is set up yet")
                await s.refresh(org, with_for_update=True)
                try:
                    details = await check_toggle(registry, s, org, change, bool(args.enable))
                except AppError as e:
                    sys.exit(str(e.detail))
                for key, counts in details.items():  # the Domain switch: how many PCs it moves
                    print(f"{key}: " + ", ".join(f"{k}={v}" for k, v in counts.items()))  # ruff: ignore[print]
                if details:
                    if not args.yes and not _confirm(f"switch {change} {'on' if args.enable else 'off'} for {org.slug}?"):
                        sys.exit("not switched (answer y, or pass --yes)")
                set_feature(registry, org, change, bool(args.enable))
                s.add(AuditLog(org_id=org.id, actor_type="system", actor_name="cli", action="core.modules.toggle",
                               target_type="organization", target_id=str(org.id),
                               details={"feature": change, "enabled": bool(args.enable)}))
                if change == "monitoring" and not args.enable:  # no event from here: drop the saved locks now
                    from smp.modules.classroom.models import ClassroomLock  # ruff: ignore[import-outside-top-level]

                    await s.execute(delete(ClassroomLock).where(ClassroomLock.org_id == org.id))
                await s.commit()
                if change == "dns":  # no event from here: push the lists now (empty while off), or the sinkhole keeps filtering
                    from smp.modules.dns.api import sync_org  # ruff: ignore[import-outside-top-level]

                    try:
                        await sync_org(org.id)
                    except Exception as e:  # noqa: BLE001 - the switch is saved; `smp dns-sync` retries the push
                        print(f"warning: the DNS sinkhole wasn't updated ({e}); run `smp dns-sync` once it answers")  # ruff: ignore[print]
            o = await the_org(s)
            if o is None:
                sys.exit("no school is set up yet")
            print(o.slug, *(f"{f}={'on' if feature_enabled(registry, o, f) else 'off'}" for f in features))  # ruff: ignore[print]
    finally:
        await db.dispose_engine()


async def _status(args) -> None:
    """KEY=value lines: database reachable? school set up? Exit 1 if the DB is unreachable."""  # ruff: ignore[line-too-long]
    from sqlalchemy import func, text

    from smp.core import db
    from smp.core.models import Role, RoleAssignment
    from smp.core.orgs import the_org

    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            await s.execute(text("SELECT 1"))
            org = await the_org(s)
            admins = 0
            if org is not None:
                admins = await s.scalar(
                    select(func.count()).where(RoleAssignment.org_id == org.id, RoleAssignment.role == Role.ADMIN)
                ) or 0
    except Exception as e:  # ruff: ignore[blind-except]
        print("database=error")  # ruff: ignore[print]
        print(f"error={type(e).__name__}")  # ruff: ignore[print]
        sys.exit(1)
    finally:
        await db.dispose_engine()
    print("database=ok")  # ruff: ignore[print]
    print(f"bootstrapped={'yes' if org is not None and admins else 'no'}")  # ruff: ignore[print]
    print(f"school_name={org.name if org else ''}")  # ruff: ignore[print]
    print(f"admins={admins}")  # ruff: ignore[print]


async def _dns_sync(args) -> None:
    """Push the school's DNS lists to the sinkhole. The server pushes after every change.

    This covers the rest (a new or emptied sinkhole volume, a restored database).
    """  # ruff: ignore[line-too-long]
    import httpx

    from smp.core import db
    from smp.core.models import AuditLog
    from smp.core.orgs import the_org
    from smp.modules.dns.api import env_target, push_to_sinkhole, sync_payload

    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            org = await the_org(s)
            if org is None:
                print("dns-sync: school not set up yet, nothing to sync")  # ruff: ignore[print]
                return
            payload = await sync_payload(s, org.id)
            target = env_target()  # the sinkhole's address
            org_id = org.id
        url = target.url
        failed = ""
        try:
            await push_to_sinkhole(payload, target)
        except httpx.HTTPError as e:
            failed = f"{type(e).__name__}: {e}"
        # Who pushed the lists, and whether the sinkhole took them (the server's own pushes follow the edits they carry).
        async with db.sessionmaker()() as s:
            details: dict[str, object] = {"blocked": payload.entries, "allowed": payload.allowlist, "ok": not failed}
            s.add(AuditLog(org_id=org_id, actor_type="system", actor_name="cli", action="dns.sync", details=details))
            await s.commit()
    finally:
        await db.dispose_engine()
    if failed:
        sys.exit(f"dns-sync: the DNS sinkhole at {url} didn't take the lists ({failed})")  # ruff: ignore[line-too-long]
    print(f"dns-sync: {payload.entries} blocked and {payload.allowlist} allowed domain(s) sent to {url}")  # ruff: ignore[line-too-long, print]


def _tunnel_seed(args) -> None:
    """Kept so older install.sh / upgrade.sh copies and scripts that still call it don't fail. The device tunnel's
    endpoints and ports come from .env now (SMP_SINKHOLE_IP, SMP_PUBLIC_HOSTNAME, SMP_WG_*), and Settings -> Device
    tunnel only overrides them: nothing is written here."""
    print("tunnel-seed: nothing to do: the device tunnel's endpoints now come from .env automatically "  # ruff: ignore[print]
          "(Settings -> Device tunnel only overrides them)")


# What `smp policies-seed` makes: kind -> (name, description, policy data). Whole-school, priority 0.
_SEED_POLICIES = {
    "agentdns": ("Whole school: Agent DNS", "Every PC resolves DNS through the school's sinkhole (made by install.sh)",
                 {"enabled": True, "failure_mode": "fail_open"}),
    "domainjoin": ("Whole school: Domain join", "Every approved PC joins the school's domain (made by install.sh)",
                   {"enabled": True}),
    "tunnel": ("Whole school: Tunnel", "Every PC keeps a tunnel to the school's server (made by install.sh)",
               {"enabled": True}),
}


async def _policies_seed(args) -> None:
    """install.sh's first-time setup: the whole-school policies the chosen features need, so they work without a
    visit to the Policies page. --domain-join: Agent DNS + Domain join; --tunnel: Tunnel. Per kind only while the school
    has no policy of that kind at all (an admin's own are never touched; a re-run changes nothing). Each is validated
    by its module's policy model, assigned to the whole school at priority 0 and audited like the Policies page does."""
    from smp.core import db
    from smp.core.api.policies import AssignmentIn
    from smp.core.config import get_settings
    from smp.core.models import AuditLog, Policy, PolicyAssignment, TargetType
    from smp.core.orgs import module_on, the_org
    from smp.modules import build_registry

    kinds = [*(("agentdns", "domainjoin") if args.domain_join else ()), *(("tunnel",) if args.tunnel else ())]
    if not kinds:
        sys.exit("policies-seed: give --domain-join and/or --tunnel")
    registry = build_registry(get_settings().enabled_module_names())
    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            org = await the_org(s)
            if org is None:
                sys.exit("policies-seed: school not set up yet")
            for kind in kinds:
                name, description, wanted = _SEED_POLICIES[kind]
                if (model := registry.policy_model(kind)) is None or not module_on(registry, org, kind):
                    print(f"policies-seed: {kind}: the module is not on for this school; no policy made")  # ruff: ignore[print]
                    continue
                if (await s.execute(select(Policy.id).where(Policy.org_id == org.id, Policy.kind == kind).limit(1))).first():
                    print(f"policies-seed: {kind}: the school has a policy of this kind already; left as it is")  # ruff: ignore[print]
                    continue
                data = model.model_validate(wanted).model_dump(mode="json")
                policy = Policy(org_id=org.id, building_id=None, kind=kind, name=name, description=description, data=data)
                s.add(policy)
                await s.flush()
                s.add(AuditLog(org_id=org.id, actor_type="system", actor_name="cli", action="core.policy.create",
                               target_type="policy", target_id=str(policy.id),
                               details={"kind": kind, "name": name, "data": data, "building_id": None}))
                assignment = AssignmentIn(policy_id=policy.id, target_type=TargetType.ORG, priority=0)
                row = PolicyAssignment(org_id=org.id, **assignment.model_dump())
                s.add(row)
                await s.flush()
                s.add(AuditLog(org_id=org.id, actor_type="system", actor_name="cli", action="core.policy.assign",
                               target_type="policyassignment", target_id=str(row.id),
                               details={**assignment.model_dump(mode="json"), "policy_name": name, "kind": kind}))
                print(f"policies-seed: {kind}: made {name!r} and assigned it to the whole school")  # ruff: ignore[print]
            await s.commit()
    finally:
        await db.dispose_engine()


async def _directory_sync(args) -> None:
    """Sync users, groups and rooms to the domain now (the server does it after each change and every few
    minutes; this is for a first fill, a restored database or a replaced DC). Exit 1 if it failed."""
    from smp.core import db
    from smp.core.config import get_settings
    from smp.core.orgs import the_org
    from smp.modules import build_registry
    from smp.modules.directory.ldapconn import DirectoryError
    from smp.modules.directory.service import service

    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            org = await the_org(s)
        if org is None:
            print("directory-sync: school not set up yet, nothing to sync")  # ruff: ignore[print]
            return
        try:
            result = await service.run(org.id, reason="cli", registry=build_registry(get_settings().enabled_module_names()))
        except DirectoryError as e:
            sys.exit(f"directory-sync: {e.message}")
    finally:
        await db.dispose_engine()
    if get_settings().external_dc:  # a read-only sync of an external AD: nothing is written there
        print("directory-sync: external domain controller (read only): " + (", ".join(f"{n} {k}" for k, n in sorted(result.counts.items())) or "done"))  # ruff: ignore[line-too-long, print]
        return
    writes = ", ".join(f"{n} {k}" for k, n in sorted(result.writes.items())) or "nothing to change"
    print(f"directory-sync: {result.counts.get('users', 0)} user(s), {result.counts.get('groups', 0)} group(s): {writes}")  # ruff: ignore[print]
    for w in result.warnings:
        print(f"directory-sync: note: {w}", file=sys.stderr)  # ruff: ignore[print]
    if not result.ok:
        for err in result.errors:
            print(f"directory-sync: error: {err}", file=sys.stderr)  # ruff: ignore[print]
        sys.exit(f"directory-sync: {len(result.errors)} object(s) could not be synced")


def _preflight_problems() -> list[tuple[str, str]]:
    """Get information for every configuration problem that stops the server.

    Returns:
        list[tuple[str, str]]: (what, how to fix)

    """
    import asyncpg
    from sqlalchemy.engine import make_url

    from smp.core.config import get_settings

    settings = get_settings()
    problems: list[tuple[str, str]] = []
    if p := settings.secret_key_problem():
        problems.append((
            p,
            'Generate one with  python3 -c "import secrets; print(secrets.token_urlsafe(32))"  and set\n'  # ruff: ignore[implicit-string-concatenation-in-collection-literal, line-too-long]
            "SMP_SECRET_KEY=<that value> in .env (./install.sh does this for you), then\n"  # ruff: ignore[line-too-long]
            "docker compose up -d",
        ))
    if p := settings.ext_dc_problem():  # None unless SMP_DC_MODE=external
        problems.append((p, "Fix the SMP_EXT_DC_* settings in .env (docs/domain-controller.md), then\ndocker compose up -d"))
    elif settings.external_dc and (p := settings.ext_join_problem()):  # only a warning: joining is off, the rest works
        print(f"preflight: WARNING: {p}; joining PCs to the external domain is off until it is fixed", file=sys.stderr, flush=True)

    url = make_url(settings.database_url)
    dsn = url.set(drivername="postgresql").render_as_string(hide_password=False)

    async def connect() -> None:
        conn = await asyncpg.connect(dsn, timeout=5)
        await conn.close()

    for attempt in range(5):  # the database may still be starting
        try:
            asyncio.run(connect())
            break
        except (asyncpg.InvalidPasswordError, asyncpg.InvalidAuthorizationSpecificationError):  # ruff: ignore[line-too-long]
            problems.append((
                f"the database refused the login for user {url.username!r} (wrong password)",  # ruff: ignore[line-too-long]
                "Postgres sets its password only when the database volume is first created, so\n"  # ruff: ignore[implicit-string-concatenation-in-collection-literal, line-too-long]
                "SMP_DB_PASSWORD in .env must still be the value it had back then (e.g. .env was\n"  # ruff: ignore[line-too-long]
                "regenerated, or copied again from .env.example). Either:\n"
                "  - put the original SMP_DB_PASSWORD back into .env, or\n"
                "  - start over, DELETING ALL DATA:  docker compose down -v  then  ./install.sh",  # ruff: ignore[line-too-long]
            ))
            break
        except asyncpg.InvalidCatalogNameError:
            problems.append((f"the database {url.database!r} doesn't exist", "Check SMP_DATABASE_URL."))  # ruff: ignore[line-too-long]
            break
        except (OSError, TimeoutError, asyncpg.CannotConnectNowError) as e:
            if attempt == 4:
                problems.append((
                    f"can't reach the database at {url.host}:{url.port or 5432} ({type(e).__name__})",  # ruff: ignore[line-too-long]
                    "Is the db container running?  docker compose ps",
                ))
            else:
                time.sleep(2)
    return problems


def cmd_preflight(args) -> None:
    """Run before migrate/serve in the container. A wrong .env otherwise shows up as a
    container that restarts every few seconds with a traceback in its log. Instead:
    say what's wrong and how to fix it, then wait before exiting so the restart loop is
    slow and the message stays readable (docker compose logs server)."""
    problems = _preflight_problems()
    if not problems:
        print("preflight: configuration and database login OK", flush=True)
        return
    bar = "=" * 78
    lines = [bar, "SMP can't start:", ""]
    for i, (what, fix) in enumerate(problems, 1):
        lines += [f"{i}. {what}", *("   " + line for line in fix.splitlines()), ""]
    lines += [f"(waiting {args.fail_delay}s before exiting, so this message isn't lost in a restart loop)", bar]
    print("\n".join(lines), file=sys.stderr, flush=True)
    time.sleep(args.fail_delay)
    sys.exit(1)


async def _create_token(args) -> None:
    from smp.core import db
    from smp.core.models import ApiToken, AuditLog
    from smp.core.orgs import the_org
    from smp.core.security import new_token
    from smp.modules import build_registry

    known = build_registry().permissions
    if unknown := set(args.perm) - set(known):
        sys.exit(f"unknown permissions: {sorted(unknown)}")
    db.init_engine()
    async with db.sessionmaker()() as s:
        org = await the_org(s)
        if org is None:
            sys.exit("no school is set up yet; run bootstrap first")
        plain, digest = new_token("smpt")
        t = ApiToken(org_id=org.id, name=args.name, prefix=plain[:12], token_hash=digest, permissions=sorted(set(args.perm)))
        s.add(t)
        await s.flush()
        s.add(AuditLog(org_id=org.id, actor_type="system", actor_name="cli", action="core.token.create",
                       target_type="apitoken", target_id=str(t.id), details={"name": t.name, "permissions": t.permissions}))
        await s.commit()
    await db.dispose_engine()
    print(plain)


async def _reencrypt_otps(_args) -> None:
    """After rotating SMP_SECRET_KEY (old key in SMP_SECRET_KEY_PREVIOUS): re-encrypt
    every stored one-time password and guest password, and every waiting domain-join file, with the new key."""
    from smp.core import db
    from smp.core.config import get_settings
    from smp.core.models import AuditLog, User
    from smp.core.orgs import the_org
    from smp.core.security import reencrypt_secret
    from smp.modules.domainjoin.models import DomainJoin

    if problem := get_settings().secret_key_problem():
        sys.exit(problem)
    db.init_engine()
    done = unreadable = 0
    counts: Counter[str] = Counter()  # what was re-encrypted (for the audit entry)
    async with db.sessionmaker()() as s:
        users = (await s.execute(
            select(User).where(User.otp_secret.is_not(None) | User.guest_password.is_not(None))
        )).scalars().all()
        for u in users:
            for field in ("otp_secret", "guest_password"):
                if (old := getattr(u, field)) is None:
                    continue
                new = reencrypt_secret(old)
                if new is None:
                    unreadable += 1
                    counts["unreadable_passwords"] += 1
                else:
                    setattr(u, field, new)
                    done += 1
                    counts["passwords"] += 1
        # A join file not fetched yet: one the PC can't get any more is made again (domainjoin/api.py), so an unreadable
        # one is only counted.
        blobs = lost_blobs = 0
        for row in (await s.execute(select(DomainJoin).where(DomainJoin.blob_enc.is_not(None)))).scalars():
            if row.blob_enc is None:
                continue
            if (new := reencrypt_secret(row.blob_enc)) is None:
                lost_blobs += 1
                counts["unreadable_join_files"] += 1
            else:
                row.blob_enc = new
                blobs += 1
                counts["join_files"] += 1
        if (org := await the_org(s)) is not None:  # told also when there was nothing to re-encrypt
            s.add(AuditLog(org_id=org.id, actor_type="system", actor_name="cli", action="core.secrets.reencrypt",
                           details=dict(counts)))
        await s.commit()
    await db.dispose_engine()
    print(f"re-encrypted {done} stored password(s) with the current key")  # ruff: ignore[print]
    if blobs or lost_blobs:
        print(f"re-encrypted {blobs} waiting domain-join file(s); {lost_blobs} unreadable one(s) will be made again")  # ruff: ignore[line-too-long, print]
    if unreadable:
        print(f"{unreadable} could not be decrypted with any configured key: issue new one-time passwords, or set guests' passwords again")  # ruff: ignore[line-too-long, print]
    else:
        print("you can now remove SMP_SECRET_KEY_PREVIOUS")  # ruff: ignore[print]


def cmd_openapi(args) -> None:
    """Write the OpenAPI schema (used by the web UI to generate TypeScript types)."""  # ruff: ignore[line-too-long]
    import json  # ruff: ignore[import-outside-top-level]

    from smp.main import create_app  # ruff: ignore[import-outside-top-level]

    data = json.dumps(create_app().openapi(), indent=1, ensure_ascii=False)
    if args.output == "-":
        print(data)  # ruff: ignore[print]
        return

    pathlib.Path(args.output).write_text(data + "\n", encoding="utf-8")


def cmd_serve(args) -> None:  # ruff: ignore[undocumented-public-function]
    import uvicorn  # ruff: ignore[import-outside-top-level]

    from smp.core.config import get_settings  # ruff: ignore[import-outside-top-level]

    uvicorn.run(
        "smp.main:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        proxy_headers=True,
        forwarded_allow_ips=get_settings().forwarded_allow_ips,
    )


def _report_time(value: str | None) -> datetime | None:
    """An ISO 8601 time of `smp backup report` (UTC when it names no zone); None for none."""
    from datetime import UTC, datetime  # ruff: ignore[import-outside-top-level]

    if not value:
        return None
    try:
        t = datetime.fromisoformat(value)
    except ValueError:
        sys.exit(f"smp backup report: not an ISO 8601 time: {value}")
    return t if t.tzinfo else t.replace(tzinfo=UTC)


async def _backup_report(args) -> None:
    """What tools/backup.sh did, for the admins' home-page card (smp/core/backup_status.py): stored for the school."""
    from smp.core import db  # ruff: ignore[import-outside-top-level]
    from smp.core.backup_status import record  # ruff: ignore[import-outside-top-level]
    from smp.core.orgs import the_org  # ruff: ignore[import-outside-top-level]

    if not (args.interval or args.result):
        sys.exit("smp backup report: give --interval and/or --result")
    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            org = await the_org(s)
            if org is None:
                sys.exit("smp backup report: no school is set up yet")
            # --at / --last-ok-at: a run told again with its own times (tools/backup.sh after a restore, whose database
            # holds what was reported before the backup was made)
            now = _report_time(args.at) or db.utcnow()
            ok_at = _report_time(args.last_ok_at)
            await record(
                s, org.id, now, interval=args.interval, result=args.result, remote=args.remote,
                message=args.message, ok_at=ok_at,
            )
            await s.commit()
    finally:
        await db.dispose_engine()


def cmd_backup(args) -> None:
    """Stdin -> stdout, for pipes like `pg_dump -Fc | smp backup encrypt > file` (see smp/core/backup.py and tools/db-backup.sh)."""  # ruff: ignore[line-too-long]
    if args.action == "report":  # no key, no stdin: only the database
        asyncio.run(_backup_report(args))
        return
    from smp.core.backup import BackupError, decrypt, encrypt  # ruff: ignore[import-outside-top-level]
    from smp.core.config import get_settings  # ruff: ignore[import-outside-top-level]

    settings = get_settings()
    if problem := settings.backup_key_problem():
        sys.exit(f"smp backup: {problem}")
    if args.action != "verify" and sys.stdout.isatty():
        sys.exit("smp backup: the output is binary; redirect it to a file or a pipe")  # ruff: ignore[line-too-long]
    try:
        if args.action == "encrypt":
            encrypt(sys.stdin.buffer, sys.stdout.buffer, settings.backup_key)
        elif args.action == "decrypt":
            decrypt(sys.stdin.buffer, sys.stdout.buffer, settings.backup_key)
        else:
            size = decrypt(sys.stdin.buffer, None, settings.backup_key)
            print(f"backup ok: {size} bytes of database dump")  # ruff: ignore[print]
        sys.stdout.flush()
    except BackupError as e:
        sys.exit(f"smp backup: {e}")
    except BrokenPipeError:
        # The reader stopped early (e.g. dc-restore refused the backup and said why): its message is the one that
        # matters, not a traceback. stdout is pointed at /dev/null so the flush at exit doesn't fail again.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)


def cmd_files_backup(args) -> None:
    """The users' files in the scheduled backups, stdin -> stdout (smp/modules/files/backup.py, tools/db-backup.sh)."""
    from pathlib import Path  # ruff: ignore[import-outside-top-level]

    from smp.core.backup import BackupError  # ruff: ignore[import-outside-top-level]
    from smp.core.config import get_settings  # ruff: ignore[import-outside-top-level]
    from smp.modules.files import backup as fb  # ruff: ignore[import-outside-top-level]

    settings = get_settings()
    if problem := settings.backup_key_problem():
        sys.exit(f"smp files-backup: {problem}")
    key = settings.backup_key
    base = Path(settings.files_dir) if settings.files_dir else None
    if args.action == "export" and sys.stdout.isatty():
        sys.exit("smp files-backup: the output is binary; redirect it to a file or a pipe")
    if args.action in ("export", "missing", "import") and base is not None:
        from smp.modules.files.storage import check_store_now  # ruff: ignore[import-outside-top-level]

        # An unmounted share is an empty folder: a backup of it would list no files (and pruning would then drop
        # the older backups' contents), and a restore would write beside the real store.
        if problem := check_store_now(base):
            sys.exit(f"smp files-backup: the users' files are unavailable: {problem}")
    out = sys.stdout
    try:
        if args.action == "export":
            have = {line.strip() for line in sys.stdin}
            added, size = fb.export(base, have, sys.stdout.buffer, key)
            print(f"files: {added} new content(s), {size} bytes", file=sys.stderr)  # ruff: ignore[print]
        elif args.action == "list":
            out.writelines(f"{org}/{sha256}\n" for org, sha256 in fb.read_index(sys.stdin.buffer, key))
        elif args.action == "keep":
            out.writelines(f"{name}\n" for name in sorted(fb.keep(sys.stdin.buffer, key)))
        elif args.action == "missing":
            out.writelines(f"{name}\n" for name in fb.missing(fb.read_index(sys.stdin.buffer, key), base, key))
        else:
            if base is None:
                sys.exit("smp files-backup: this server has no folder for users' files (SMP_FILES_DIR)")
            written, already, problems = fb.import_(sys.stdin.buffer, base, key)
            for p in problems:
                print(f"smp files-backup: {p}", file=sys.stderr)  # ruff: ignore[print]
            print(f"files: {written} content(s) put back, {already} were there already")  # ruff: ignore[print]
            if problems:
                sys.exit(f"smp files-backup: {len(problems)} content(s) could not be put back (see above)")
        sys.stdout.flush()
    except (BackupError, fb.FilesBackupError) as e:
        sys.exit(f"smp files-backup: {e}")
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)


def cmd_files_store(args) -> None:
    """Moving the users' files to or from a file server (smp/modules/files/move.py, tools/files-storage.sh)."""
    from pathlib import Path  # ruff: ignore[import-outside-top-level]

    from smp.core.config import get_settings  # ruff: ignore[import-outside-top-level]
    from smp.modules.files import move  # ruff: ignore[import-outside-top-level]
    from smp.modules.files.storage import check_store_now  # ruff: ignore[import-outside-top-level]

    settings = get_settings()
    try:
        if args.action == "check":
            base = Path(args.dir or settings.files_dir or "")
            if args.store_id:
                settings.files_store_id = args.store_id
            if problem := check_store_now(base):
                sys.exit(f"smp files-store: {problem}")
            print("files store ok" if settings.files_store_id else "files on this host: nothing to check")  # ruff: ignore[print]
        elif args.action == "prepare":
            if not (args.dir and args.store_id):
                sys.exit("smp files-store prepare: --dir and --store-id are required")
            move.prepare(Path(args.dir), args.store_id)
            print(f"files store ok: {args.dir} is store {args.store_id}")  # ruff: ignore[print]
        else:
            if not (args.source and args.target):
                sys.exit("smp files-store copy: --from and --to are required")
            r = move.copy(Path(args.source), Path(args.target))
            for p in r.problems:
                print(f"smp files-store: {p}", file=sys.stderr)  # ruff: ignore[print]
            print(f"files: {r.copied} content(s) copied ({r.copied_bytes} bytes), "  # ruff: ignore[print]
                  f"{r.already} were there already")
            if r.problems:
                sys.exit(f"smp files-store: {len(r.problems)} content(s) could not be copied (see above)")
    except move.MoveError as e:
        sys.exit(f"smp files-store: {e}")


def _timezone(name: str) -> str:
    """--timezone: an IANA name (Europe/Budapest); refused here, not stored to fail every later export."""
    from smp.core.inputs import check_timezone  # ruff: ignore[import-outside-top-level]

    try:
        return check_timezone(name)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from e


def main(argv: list[str] | None = None) -> None:  # ruff: ignore[undocumented-public-function]
    p = argparse.ArgumentParser(prog="smp")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("migrate", help="apply database migrations").set_defaults(func=cmd_migrate)  # ruff: ignore[line-too-long]

    b = sub.add_parser("bootstrap", help="create the first organization and admin user")  # ruff: ignore[line-too-long]
    b.add_argument("--org-name", required=True)
    b.add_argument("--timezone", default="Europe/Budapest", type=_timezone)
    b.add_argument("--admin-username", default="admin")
    b.add_argument("--otp", action="store_true", help="give the admin a one-time password (changed at first login)")  # ruff: ignore[line-too-long]
    b.add_argument("--machine", action="store_true", help="print KEY=value lines instead of sentences")  # ruff: ignore[line-too-long]
    b.set_defaults(func=lambda a: asyncio.run(_bootstrap(a)))

    mo = sub.add_parser("modules", help="list the school's features (dns, monitoring, domain, software, shortlinks), or switch one")
    mg = mo.add_mutually_exclusive_group()
    mg.add_argument("--enable", metavar="FEATURE", default=None)
    mg.add_argument("--disable", metavar="FEATURE", default=None)
    mo.add_argument("--yes", "-y", action="store_true", help="don't ask before a switch that moves PCs (Domain)")
    mo.set_defaults(func=lambda a: asyncio.run(_modules(a)))

    st = sub.add_parser("status", help="database reachable? school set up? (KEY=value lines)")  # ruff: ignore[line-too-long]
    st.set_defaults(func=lambda a: asyncio.run(_status(a)))

    ds = sub.add_parser("dns-sync", help="push the DNS block/allowlists to the sinkhole")  # ruff: ignore[line-too-long]
    ds.set_defaults(func=lambda a: asyncio.run(_dns_sync(a)))

    # Accepted and ignored: the endpoints come from .env now (older scripts still call this).
    ts = sub.add_parser("tunnel-seed", help="does nothing now: the device tunnel's endpoints come from .env automatically")
    ts.add_argument("--lan", default="", help="ignored")
    ts.add_argument("--public", default="", help="ignored")
    ts.add_argument("--port", type=int, default=None, help="ignored")
    ts.add_argument("--public-port", type=int, default=None, help="ignored")
    ts.add_argument("--org-slug", default=None, help="ignored")
    ts.set_defaults(func=_tunnel_seed)

    ps = sub.add_parser("policies-seed", help="make the whole-school policies the chosen features need (install.sh, first-time setup)")
    ps.add_argument("--domain-join", action="store_true", help="Agent DNS and Domain join policies")
    ps.add_argument("--tunnel", action="store_true", help="a Tunnel policy")
    ps.set_defaults(func=lambda a: asyncio.run(_policies_seed(a)))

    dr = sub.add_parser("directory-sync", help="sync users, groups and rooms to the Windows domain (Samba AD)")  # ruff: ignore[line-too-long]
    dr.set_defaults(func=lambda a: asyncio.run(_directory_sync(a)))

    pf = sub.add_parser("preflight", help="check configuration and database login; explain problems")  # ruff: ignore[line-too-long]
    pf.add_argument("--fail-delay", type=int, default=30, help="seconds to wait before exiting on failure")  # ruff: ignore[line-too-long]
    pf.set_defaults(func=cmd_preflight)

    t = sub.add_parser("create-token", help="create an API token for a service")
    t.add_argument("--name", required=True)
    t.add_argument("--perm", action="append", default=[], help="permission code, repeatable")  # ruff: ignore[line-too-long]
    t.set_defaults(func=lambda a: asyncio.run(_create_token(a)))

    r = sub.add_parser("reencrypt-otps", help="re-encrypt stored one-time passwords after rotating SMP_SECRET_KEY")  # ruff: ignore[line-too-long]
    r.set_defaults(func=lambda a: asyncio.run(_reencrypt_otps(a)))

    bk = sub.add_parser("backup", help="encrypt/decrypt a database dump with SMP_BACKUP_KEY (stdin -> stdout), or `report` a scheduled run")  # ruff: ignore[line-too-long]
    bk.add_argument("action", choices=["encrypt", "decrypt", "verify", "report"])
    bk.add_argument("--interval", choices=["off", "hourly", "daily", "weekly"], help="report: SMP_BACKUP_INTERVAL")
    bk.add_argument("--result", choices=["ok", "failed"], help="report: how the run went")
    bk.add_argument("--remote", choices=["ok", "failed", "off"], help="report: the copy off the server")
    bk.add_argument("--message", default="", help="report: why it failed")
    bk.add_argument("--at", help="report: when the run was (ISO 8601; default: now)")
    bk.add_argument("--last-ok-at", help="report: when the last successful run was (ISO 8601)")
    bk.set_defaults(func=cmd_backup)

    fb = sub.add_parser("files-backup", help="the users' files in the scheduled backups (stdin -> stdout; tools/db-backup.sh)")  # ruff: ignore[line-too-long]
    fb.add_argument("action", choices=["export", "list", "keep", "missing", "import"])
    fb.set_defaults(func=cmd_files_backup)

    fs = sub.add_parser("files-store", help="the users' files on a file server: check a store, prepare one, copy into one (tools/files-storage.sh)")  # ruff: ignore[line-too-long]
    fs.add_argument("action", choices=["check", "prepare", "copy"])
    fs.add_argument("--dir", help="check/prepare: the folder (check: default SMP_FILES_DIR)")
    fs.add_argument("--store-id", help="check/prepare: the store's id (check: default SMP_FILES_STORE_ID)")
    fs.add_argument("--from", dest="source", help="copy: the store to copy from")
    fs.add_argument("--to", dest="target", help="copy: the store to copy into")
    fs.set_defaults(func=cmd_files_store)

    o = sub.add_parser("openapi", help="dump the OpenAPI schema as JSON")
    o.add_argument("-o", "--output", default="-")
    o.set_defaults(func=cmd_openapi)

    s = sub.add_parser("serve", help="run the API server")
    s.add_argument("--host", default="0.0.0.0")  # ruff: ignore[hardcoded-bind-all-interfaces]
    s.add_argument("--port", type=int, default=8000)
    s.set_defaults(func=cmd_serve)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
