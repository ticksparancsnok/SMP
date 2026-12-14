# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)   
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Admin CLI.

    smp preflight                     check config + database login, explain what's wrong
    smp status                        is the database reachable, is the school set up?
    smp migrate                       apply DB migrations
    smp dns-sync                      push the DNS block/allowlists to the sinkhole (install.sh does)
    smp directory-sync [--org-slug X] sync SMP's users, groups and rooms to the Windows domain (Samba AD)
    smp tunnel-seed [...]             does nothing now (kept for old scripts): the device tunnel's endpoints come from .env
    smp policies-seed --domain-join --tunnel [--unit SLUG]
                                      whole-school Agent DNS + Domain join / Tunnel policies, per kind only if the unit has
                                      none of that kind yet (install.sh, first-time setup)
    smp unit add --slug a --name "X" --hostname a.smp.tools [--ad-domain --netbios --dc-ip --tunnel-subnet --timezone]
                                      add a school to this server (several share one stack, one host name each)
    smp unit list                     the schools on this server
    smp unit remove --slug b --confirm b   erase a school and all its data (not the install's own; the others keep their networks)
    smp unit set-hostname --slug a --hostname a.smp.tools | --clear
                                      give a school its host name (the first one needs it before `unit add`), or change it
    smp unit compose [--network-base 172.30.0.0/16] [--list]
                                      the docker-compose.units.yml (an override: each extra school's DNS sinkhole and
                                      domain controller); tools/units.sh runs it. --list: what it would make, as KEY lines
    smp bootstrap --org-name "X" ...  create the first org + admin (idempotent per org slug)
                  --otp               ...with a one-time password instead of a typed one
    smp create-token --name dns --perm core.policies.read --perm core.devices.read
    (the commands with --org-slug need it once the server has several units; with one, it is that one)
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
import ipaddress
import itertools
import json
import os
import pathlib
import re
import sys
import time
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING

from alembic.config import Config  # ruff: ignore[typing-only-third-party-import]
from sqlalchemy import delete, func, select

if TYPE_CHECKING:
    from datetime import datetime

    from smp.core.models import Organization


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


async def _org_slug(s, given: str | None) -> str:  # pyright: ignore[reportMissingParameterType]  # ruff: ignore[missing-type-function-argument]
    """The unit a command works on: --org-slug, else the server's only unit (SMP_DEFAULT_ORG's slug
    while there is none yet). With several units there is no default: exit and say so."""
    from smp.core.config import get_settings  # ruff: ignore[import-outside-top-level]
    from smp.core.models import Organization  # ruff: ignore[import-outside-top-level]

    if given:
        return given
    slugs = list((await s.execute(select(Organization.slug).order_by(Organization.slug))).scalars())
    if len(slugs) > 1:
        sys.exit(f"--org-slug is required: this server has several units ({', '.join(slugs)})")
    return slugs[0] if slugs else get_settings().default_org


async def _bootstrap(args) -> None:  # ruff: ignore[complex-structure, too-many-branches, too-many-statements]
    """Create the school (organization) and its first admin.

    --otp: the admin gets a one-time password (printed once) and must choose their own
    at first login, like every other account someone else sets up. Otherwise the
    password is typed here (or SMP_BOOTSTRAP_PASSWORD) and kept.
    --machine: print KEY=value lines (for install.sh) instead of sentences.
    """
    from datetime import timedelta  # ruff: ignore[import-outside-top-level]

    from smp.core import db  # ruff: ignore[import-outside-top-level]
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
    from smp.core.orgs import UNIT_SLUG_RE, UNIT_SLUG_RULE, assign_unit_net_indexes  # ruff: ignore[import-outside-top-level]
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
        slug = await _org_slug(s, args.org_slug)
        org = (await s.execute(select(Organization).where(Organization.slug == slug))).scalar_one_or_none()  # ruff: ignore[line-too-long]
        if org is None:
            if not UNIT_SLUG_RE.fullmatch(slug):  # (an existing unit keeps the slug it has)
                sys.exit(f"--org-slug: {UNIT_SLUG_RULE}")
            org = Organization(slug=slug, name=name, timezone=args.timezone)  # ruff: ignore[line-too-long]
            s.add(org)
            await s.flush()
            await assign_unit_net_indexes(s)  # its docker network's number (smp unit add does the same)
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


_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
_NETBIOS_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?$")


async def _unit_add(args) -> None:
    """Add a school to this server. Several share one stack, one host name each: a request is
    the unit whose --hostname its Host header names (smp/core/orgs.py). Then `bootstrap
    --org-slug <slug> ...` makes its first admin."""
    from smp.core import db  # ruff: ignore[import-outside-top-level]
    from smp.core.config import get_settings  # ruff: ignore[import-outside-top-level]
    from smp.core.core_module import CoreSettings  # ruff: ignore[import-outside-top-level]
    from smp.core.models import AuditLog, ModuleSetting, Organization  # ruff: ignore[import-outside-top-level]
    from smp.core.orgs import (  # ruff: ignore[import-outside-top-level]
        UNIT_SLUG_RE,
        UNIT_SLUG_RULE,
        assign_unit_net_indexes,
        host_name,
        iter_orgs,
        unit_of,
    )
    from smp.modules import build_registry  # ruff: ignore[import-outside-top-level]

    settings = get_settings()
    slug, name, hostname = args.slug.strip(), args.name.strip(), args.hostname.strip().lower().rstrip(".")
    ad_domain = (args.ad_domain or "").strip().lower().rstrip(".") or None
    netbios = (args.netbios or "").strip().upper() or None
    dc_ip = (args.dc_ip or "").strip() or None
    if not UNIT_SLUG_RE.fullmatch(slug):
        sys.exit(f"--slug: {UNIT_SLUG_RULE}")
    if not name:
        sys.exit("the school name can't be empty")
    if not _HOSTNAME_RE.fullmatch(hostname):
        sys.exit("--hostname: a plain host name like a.smp.tools (no port, no path)")
    if ad_domain and not _HOSTNAME_RE.fullmatch(ad_domain):
        sys.exit("--ad-domain: a DNS name like ad.a.smp.tools")
    if netbios and not _NETBIOS_RE.fullmatch(netbios):
        sys.exit("--netbios: at most 15 letters, digits and '-'")
    if dc_ip:
        try:
            ipaddress.ip_address(dc_ip)
        except ValueError:
            sys.exit("--dc-ip: not an IP address")
    tunnel_net = None
    if args.tunnel_subnet:
        from smp.modules.tunnel import allocator  # ruff: ignore[import-outside-top-level]

        try:
            tunnel_net = allocator.parse_subnet(args.tunnel_subnet)
        except ValueError as e:
            sys.exit(f"--tunnel-subnet: {e}")
        if not dc_ip:  # the DC sits at .2 of the unit's tunnel network (allocator.py)
            dc_ip = str(tunnel_net.network_address + 2)
        elif int(ipaddress.ip_address(dc_ip)) - int(tunnel_net.network_address) not in range(2, allocator.POOL_START_OFFSET):
            sys.exit(f"--dc-ip: with a tunnel network the DC must lie in it at .2 to .15 ({tunnel_net})")
    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            if (await s.execute(select(Organization.id).where(Organization.slug == slug))).first():
                sys.exit(f"unit {slug!r} already exists")
            if (taken := (await s.execute(select(Organization.slug).where(Organization.hostname == hostname))).scalar_one_or_none()):
                sys.exit(f"the host name {hostname} already belongs to unit {taken!r}")
            others = await iter_orgs(s)
            # With several units a request is the unit its host name names: one without a name (the first school, made by
            # bootstrap) would answer nothing any more once this one exists.
            if nameless := [o.slug for o in others if not o.hostname]:
                suggest = host_name(settings.public_hostname) or "<its host name>"
                sys.exit(f"unit {nameless[0]!r} has no host name yet, and with several units each one answers only on its own. "
                         f"Give it one first: smp unit set-hostname --slug {nameless[0]} --hostname {suggest}")
            # Two units in one domain would share its accounts, its DC's share and its join queue: the directory sync of one
            # would take over the other's accounts. Each unit with the directory sync needs a domain of its own.
            domain = ad_domain or settings.ad_domain.strip().lower().rstrip(".")
            if domain and build_registry(settings.enabled_module_names()).get("directory") is not None:
                if sharing := [o.slug for o in others if unit_of(o).ad_domain.strip().lower().rstrip(".") == domain]:
                    sys.exit(f"the domain {domain} is used by unit {sharing[0]!r} already: give this unit a domain of its own "
                             "(--ad-domain, with --netbios and --tunnel-subnet for its domain controller)")
            if tunnel_net is not None:  # one gateway serves every unit: their tunnel networks must not overlap
                rows = (await s.execute(select(Organization.slug, ModuleSetting.data).outerjoin(
                    ModuleSetting, (ModuleSetting.org_id == Organization.id) & (ModuleSetting.module == "tunnel")))).all()
                without = []
                for other, data in rows:
                    if not (other_net := (data or {}).get("subnet")):
                        without.append(other)
                    elif tunnel_net.overlaps(ipaddress.ip_network(other_net, strict=False)):
                        sys.exit(f"--tunnel-subnet: {tunnel_net} overlaps the tunnel network {other_net} of unit {other!r}")
                if without:
                    print(f"note: unit(s) {', '.join(without)} have no tunnel network of their own: with several units their "  # ruff: ignore[print]
                          "tunnel stays off until each one's tunnel settings name a subnet", file=sys.stderr)
            org = Organization(slug=slug, name=name, timezone=args.timezone, hostname=hostname,
                               ad_domain=ad_domain, ad_netbios=netbios, dc_ip=dc_ip)
            s.add(org)
            await s.flush()
            await assign_unit_net_indexes(s)  # the lowest network number free (one a removed unit left, or the next)
            if tunnel_net is not None:
                s.add(ModuleSetting(org_id=org.id, module="tunnel", data={"subnet": str(tunnel_net)}))
            s.add(ModuleSetting(org_id=org.id, module="core", data=CoreSettings(school_name=name).model_dump(mode="json")))
            s.add(AuditLog(org_id=org.id, actor_type="system", actor_name="cli", action="core.unit.create",
                           target_type="organization", target_id=str(org.id),
                           details={"slug": slug, "hostname": hostname}))
            await s.commit()
    finally:
        await db.dispose_engine()
    print(f"created unit {slug}: {name} on {hostname}")  # ruff: ignore[print]
    print(f"next: smp bootstrap --org-slug {slug} --org-name {name!r} ...  (its first admin)")  # ruff: ignore[print]


async def _unit_set_hostname(args) -> None:
    """Give a unit its host name, or a new one (--clear: none, on a server with one unit only: it then follows
    SMP_PUBLIC_HOSTNAME, as a fresh install does). Needed before a second unit is added to an install whose first school
    has no name of its own, and when an upgraded single-unit install changes SMP_PUBLIC_HOSTNAME (an upgrade to units
    made by an older release stored the name of that time in the database, which is preferred over .env)."""
    from smp.core import db  # ruff: ignore[import-outside-top-level]
    from smp.core.models import AuditLog  # ruff: ignore[import-outside-top-level]
    from smp.core.orgs import iter_orgs  # ruff: ignore[import-outside-top-level]

    slug = args.slug.strip()
    hostname = None if args.clear else (args.hostname or "").strip().lower().rstrip(".")
    if hostname is not None and not _HOSTNAME_RE.fullmatch(hostname):
        sys.exit("--hostname: a plain host name like a.smp.tools (no port, no path)")
    several = False
    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            orgs = await iter_orgs(s)
            org = next((o for o in orgs if o.slug == slug), None)
            if org is None:
                sys.exit(f"no unit {slug!r} (smp unit list shows them)")
            if hostname is None and len(orgs) > 1:
                sys.exit("--clear: only on a server with one unit (with several, each one answers only on its own name)")
            if hostname is not None and (taken := next((o.slug for o in orgs if o.hostname == hostname and o is not org), None)):
                sys.exit(f"the host name {hostname} already belongs to unit {taken!r}")
            old = org.hostname
            if old == hostname:
                print(f"unit {slug}: the host name is {hostname or '-'} already; nothing changed")  # ruff: ignore[print]
                return
            org.hostname = hostname
            s.add(AuditLog(org_id=org.id, actor_type="system", actor_name="cli", action="core.unit.update",
                           target_type="organization", target_id=str(org.id),
                           details={"slug": slug, "hostname": hostname, "old_hostname": old}))
            await s.commit()
            several = len(orgs) > 1
    finally:
        await db.dispose_engine()
    print(f"unit {slug}: host name {old or '-'} -> {hostname or '- (SMP_PUBLIC_HOSTNAME)'}")  # ruff: ignore[print]
    if hostname and several:
        print("note: the name must be in SMP_SERVER_NAMES and on the certificate; PCs and links that use another name for "  # ruff: ignore[print]
              "this school stop reaching it. Run tools/units.sh again (its domain controller is told the name).")


def _confirm(question: str) -> bool:
    """Ask on the terminal; no terminal (a script) counts as no."""
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


async def _modules(args) -> None:
    """`smp modules`: which features each unit has on; `--enable/--disable FEATURE` switches one for a unit
    (the same column and audit entry as the Modules page; agents pick it up at their next heartbeat)."""
    from smp.core import db  # ruff: ignore[import-outside-top-level]
    from smp.core.config import get_settings  # ruff: ignore[import-outside-top-level]
    from smp.core.errors import AppError  # ruff: ignore[import-outside-top-level]
    from smp.core.features import check_toggle  # ruff: ignore[import-outside-top-level]
    from smp.core.models import AuditLog, Organization  # ruff: ignore[import-outside-top-level]
    from smp.core.orgs import feature_enabled, iter_orgs, set_feature  # ruff: ignore[import-outside-top-level]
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
                org = (await s.execute(select(Organization).where(Organization.slug == await _org_slug(s, args.org_slug))
                                       .with_for_update())).scalar_one_or_none()
                if org is None:
                    sys.exit("no such unit")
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
                if change == "monitoring" and not args.enable:  # no event from here: drop the saved locks now (D-L2)
                    from smp.modules.classroom.models import ClassroomLock  # ruff: ignore[import-outside-top-level]

                    await s.execute(delete(ClassroomLock).where(ClassroomLock.org_id == org.id))
                await s.commit()
                if change == "dns":  # no event from here: push the lists now (empty while off), or the sinkhole keeps filtering
                    from smp.modules.dns.api import sync_org  # ruff: ignore[import-outside-top-level]

                    try:
                        await sync_org(org.id)
                    except Exception as e:  # noqa: BLE001 - the switch is saved; `smp dns-sync` retries the push
                        print(f"warning: the DNS sinkhole wasn't updated ({e}); run `smp dns-sync` once it answers")  # ruff: ignore[print]
            orgs = [o for o in await iter_orgs(s) if not args.org_slug or o.slug == args.org_slug]
            for o in orgs:
                print(o.slug, *(f"{f}={'on' if feature_enabled(registry, o, f) else 'off'}" for f in features))  # ruff: ignore[print]
    finally:
        await db.dispose_engine()


async def _load_unit_facts(*, number: bool = False) -> list[tuple[Organization, str | None]]:
    """Every unit, oldest first, with the tunnel subnet its tunnel settings name (None: none). `number`: first store a
    network number for each unit that has none (orgs.assign_unit_net_indexes), as `smp unit compose` needs."""
    from smp.core import db  # ruff: ignore[import-outside-top-level]
    from smp.core.models import ModuleSetting  # ruff: ignore[import-outside-top-level]
    from smp.core.orgs import assign_unit_net_indexes, iter_orgs  # ruff: ignore[import-outside-top-level]

    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            out: list[tuple[Organization, str | None]] = []
            for o in await (assign_unit_net_indexes(s) if number else iter_orgs(s)):
                row = await s.get(ModuleSetting, (o.id, "tunnel"))
                raw = ((row.data if row else None) or {}).get("subnet")
                out.append((o, (str(raw).strip() or None) if raw else None))
            await s.commit()
            return out
    finally:
        await db.dispose_engine()


async def _unit_remove(args) -> None:
    """Erase a unit (school) and everything SMP holds for it: users, devices, policies, settings, its audit log (a
    departing school's data, which the host must erase), and its uploaded installers. Any unit but the install's own (the
    one .env describes, with the main file's DC) and the only one: each unit's docker network has a number of its own
    (Organization.unit_net_index, plan_units), so the other units keep theirs, and the next unit added takes the free
    one. What lives outside the database (its containers, volumes and secrets/units/<slug>/) is printed as the next
    steps; backups made before keep its data until they expire."""
    import shutil  # ruff: ignore[import-outside-top-level]

    from sqlalchemy import text  # ruff: ignore[import-outside-top-level]

    from smp.core import db  # ruff: ignore[import-outside-top-level]
    from smp.core.config import get_settings  # ruff: ignore[import-outside-top-level]
    from smp.core.models import Organization  # ruff: ignore[import-outside-top-level]
    from smp.core.orgs import iter_orgs  # ruff: ignore[import-outside-top-level]
    from smp.modules.tunnel.service import env_unit  # ruff: ignore[import-outside-top-level]

    slug = args.slug.strip()
    if args.confirm != slug:
        sys.exit(f"this erases everything SMP holds for unit {slug!r}, its audit log included, and can't be undone: "
                 f"repeat its slug to confirm (--confirm {slug})")
    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            orgs = await iter_orgs(s)
            org = next((o for o in orgs if o.slug == slug), None)
            if org is None:
                sys.exit(f"no unit {slug!r} (smp unit list shows them)")
            if len(orgs) < 2:
                sys.exit("this is the only unit: remove SMP itself instead (./uninstall.sh)")
            if env_unit(orgs) == slug:
                sys.exit(f"unit {slug!r} is the install's own (the one .env describes, with the main domain controller): it can't be removed")
            # The install's own unit is the oldest one without a domain of its own. Every unit older than it has a domain,
            # so removing any other unit can't make a different one the install's own (which would hand the main DC and
            # .env to another school). Checked anyway, so a change to that rule can't do it unnoticed.
            if env_unit([o for o in orgs if o is not org]) != env_unit(orgs):
                sys.exit(f"removing unit {slug!r} would make another unit the install's own (the one .env describes): not removed")
            org_id = org.id
            # The audit log is append-only; its rows go with their unit only through this escape hatch.
            await s.execute(text("SET LOCAL smp.audit_purge = 'on'"))
            await s.execute(delete(Organization).where(Organization.id == org_id))
            await s.commit()
    finally:
        await db.dispose_engine()
    folder = get_settings().software_dir
    if folder and (pathlib.Path(folder) / str(org_id)).is_dir():
        shutil.rmtree(pathlib.Path(folder) / str(org_id), ignore_errors=True)
    print(f"unit {slug}: removed from the database (users, devices, settings, audit log) and its installers deleted")  # ruff: ignore[print]
    print("next, on the host, in the install folder:")  # ruff: ignore[print]
    for step in (
        f"docker compose rm -sf dns-sinkhole-{slug} samba-dc-{slug}   (its containers)",
        "tools/units.sh   (docker-compose.units.yml without it; with one unit left: take docker-compose.units.yml out of "
        "COMPOSE_FILE in .env and delete the file instead)",
        "docker compose restart server   (the tunnel gateway's peer list without its PCs)",
        f"docker volume ls -q | grep -E -- '_(dnsdata|sambadata|dcshare|dcjobs-tmpfs)-{slug}$'   then docker volume rm each one",
        f"rm -r secrets/units/{slug}",
        "its data stays in the backups made before (backups/, and the copy off the server) until they expire",
    ):
        print(f"  {step}")  # ruff: ignore[print]


async def _unit_list(_args) -> None:
    """One line per unit: slug, host name, domain, DC address, tunnel subnet, name."""
    units = await _load_unit_facts()
    if not units:
        print("no units yet; run bootstrap first")  # ruff: ignore[print]
    for o, subnet in units:
        print("\t".join([o.slug, o.hostname or "-", o.ad_domain or "-", o.dc_ip or "-", subnet or "-", o.name]))  # ruff: ignore[print]


# ---- `smp unit compose`: docker-compose.units.yml ------------------------------------------------------------------
#
# Several units (schools) on one stack: the unit the install-wide settings describe (the oldest one with no `ad_domain`
# of its own, `unit_of`: it reads /dc-share and /dc-jobs themselves) keeps the main file's `samba-dc`. Every other unit
# gets, from here: a DC (if it has a domain, a NetBIOS name and a tunnel subnet) and, every unit, a DNS sinkhole of its own
# (an install with several units has no shared one: dns/api.py `sinkhole_target`). Each unit has a docker network
# `unit-<slug>` holding its DC and sinkhole; the server joins them all, `wg` those of units with a tunnel, so a DC finds
# the gateway as `wg` (samba-dc/entrypoint.sh resolves that name through docker's DNS) and routes its tunnel subnet via it.

# What the compose file can take: 'dns-sinkhole-' + slug stays one DNS label (63). Wider than orgs.UNIT_SLUG_RE, the rule for
# new units, so a unit made before that rule keeps working.
_COMPOSE_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?$")
UNIT_NETWORK_BASE = "172.30.0.0/16"  # a unit's network is the n-th /28 of it, n its stored `unit_net_index`
UNIT_NETWORK_PREFIX = 28
_NO_NETBIOS = "no NetBIOS name"


@dataclass(frozen=True)
class UnitFacts:
    """What the generator needs of a unit (all strings empty / None when not set)."""

    slug: str
    hostname: str
    ad_domain: str
    netbios: str
    dc_ip: str
    tunnel_subnet: str | None
    net_index: int | None = None  # Organization.unit_net_index; None: the lowest free one (orgs.fill_net_indexes)


@dataclass(frozen=True)
class UnitPlan:
    """What is made for one unit: a sinkhole always, a DC when `dc_ip` is set."""

    slug: str
    hostname: str
    network: ipaddress.IPv4Network
    tunnel: ipaddress.IPv4Network | None
    ad_domain: str = ""
    netbios: str = ""
    dc_ip: str = ""  # empty: no DC


def plan_units(units: list[UnitFacts], base: str = UNIT_NETWORK_BASE) -> tuple[list[UnitPlan], list[str]]:
    """The units' plans (in the given order, oldest first) and warnings. Raises ValueError for what must
    stop the generator (a bad slug, no room in the network base, overlapping networks). Fewer than two
    units: nothing (a single-unit install is the main file's). Unit u's network is the `u.net_index`-th /28
    of `base`: a number stored with the unit, not its position, so removing a unit moves no other unit's
    network (its number is left free for the next unit added)."""
    from smp.core.orgs import fill_net_indexes  # ruff: ignore[import-outside-top-level]
    from smp.modules.tunnel import allocator  # ruff: ignore[import-outside-top-level]

    if len(units) < 2:
        return [], []
    for u in units:
        if not _COMPOSE_SLUG_RE.fullmatch(u.slug):
            raise ValueError(f"unit {u.slug!r}: the slug becomes service, volume and network names: lower-case letters, digits "
                             "and '-' (not at the ends), at most 50 characters")
    try:
        parent = ipaddress.ip_network(base, strict=True)
    except ValueError as e:
        raise ValueError(f"--network-base: {e}") from e
    if not isinstance(parent, ipaddress.IPv4Network) or not parent.is_private or parent.prefixlen > UNIT_NETWORK_PREFIX:
        raise ValueError(f"--network-base: a private IPv4 network of at least a /{UNIT_NETWORK_PREFIX}")
    room = 2 ** (UNIT_NETWORK_PREFIX - parent.prefixlen)
    if len(units) > room:
        raise ValueError(f"--network-base {parent} has room for {room} units, not {len(units)}")
    # (the stored numbers are unique in the database; a missing one, of a unit not numbered yet, is filled in here
    # by the rule the CLI stores it with, so what is printed now is what that unit keeps)
    indexes = fill_net_indexes([u.net_index for u in units])
    if len(set(indexes)) != len(indexes):
        raise ValueError("two units have the same network number")
    for u, i in zip(units, indexes, strict=True):
        if not 0 <= i < room:
            raise ValueError(f"unit {u.slug}: its network is /{UNIT_NETWORK_PREFIX} number {i} of the --network-base, which "
                             f"has room for {room} (numbers 0 to {room - 1}): use a larger --network-base")
    size = 2 ** (32 - UNIT_NETWORK_PREFIX)
    warnings: list[str] = []
    env_slug = next((u.slug for u in units if not u.ad_domain), None)  # the unit that is the main file's
    plans: list[UnitPlan] = []
    for i, u in zip(indexes, units, strict=True):
        net = ipaddress.IPv4Network((int(parent.network_address) + i * size, UNIT_NETWORK_PREFIX))
        tunnel = None
        if u.tunnel_subnet:
            try:
                tunnel = allocator.parse_subnet(u.tunnel_subnet)
            except ValueError as e:
                warnings.append(f"unit {u.slug}: its tunnel subnet {u.tunnel_subnet!r} is not usable ({e}): no tunnel, no DC")
        domain = netbios = dc_ip = ""
        if u.slug == env_slug:
            pass  # its DC is the main file's samba-dc
        elif u.ad_domain and tunnel is not None:
            if not u.netbios:
                warnings.append(f"unit {u.slug}: has a domain but {_NO_NETBIOS}: no DC (the DC needs SMP_AD_NETBIOS)")
            else:
                dc_ip = u.dc_ip or str(tunnel.network_address + 2)
                try:
                    offset = int(ipaddress.IPv4Address(dc_ip)) - int(tunnel.network_address)
                except ValueError:
                    offset = -1
                if offset not in range(2, allocator.POOL_START_OFFSET) or ipaddress.IPv4Address(dc_ip) not in tunnel:
                    warnings.append(f"unit {u.slug}: its DC address {dc_ip} is not in its tunnel subnet {tunnel} at .2 to .15: no DC")
                    dc_ip = ""
                else:
                    domain, netbios = u.ad_domain, u.netbios.upper()
        elif u.ad_domain and not u.tunnel_subnet:  # (an unusable subnet was warned about above)
            warnings.append(f"unit {u.slug}: has a domain but no tunnel subnet: no DC (a hosted unit's DC is reached through the tunnel)")
        plans.append(UnitPlan(u.slug, u.hostname, net, tunnel, domain, netbios, dc_ip))
    for a, b in itertools.combinations(plans, 2):
        if a.tunnel and b.tunnel and a.tunnel.overlaps(b.tunnel):
            raise ValueError(f"the tunnel subnets of units {a.slug} ({a.tunnel}) and {b.slug} ({b.tunnel}) overlap")
    for p in plans:
        if p.tunnel and any(p.tunnel.overlaps(q.network) for q in plans):
            raise ValueError(f"unit {p.slug}: its tunnel subnet {p.tunnel} overlaps a unit network of {parent}: use another --network-base")
    domains = [p.ad_domain for p in plans if p.dc_ip]
    if len(domains) != len(set(domains)):
        raise ValueError("two units have the same domain: each DC's name (dc.<domain>) must be unique")
    return plans, warnings


# The units' services log like the main file's (its x-logging): rotated at 10 MB, five files kept.
UNIT_LOGGING = {"driver": "json-file", "options": {"max-size": "10m", "max-file": "5"}}


def render_units_compose(plans: list[UnitPlan]) -> dict:  # pyright: ignore[reportMissingTypeArgument, reportUnknownParameterType]
    """The compose override for `plans` (the output of plan_units)."""
    services: dict = {}  # pyright: ignore[reportMissingTypeArgument, reportUnknownVariableType]
    networks: dict = {}  # pyright: ignore[reportMissingTypeArgument, reportUnknownVariableType]
    volumes: dict = {}  # pyright: ignore[reportMissingTypeArgument, reportUnknownVariableType]
    secrets: dict = {}  # pyright: ignore[reportMissingTypeArgument, reportUnknownVariableType]
    if not plans:
        return {"services": services}
    # `default` has to be listed again: naming any network drops the implicit one.
    server: dict = {"networks": ["default", *(f"unit-{p.slug}" for p in plans)], "volumes": []}  # pyright: ignore[reportMissingTypeArgument, reportUnknownVariableType]
    services["server"] = server
    if tunnel_units := [p for p in plans if p.tunnel]:
        services["wg"] = {
            "environment": {"SMP_WG_DNS_UPSTREAM": ""},  # each unit's peers.json entry names its own sinkhole
            "networks": ["default", *(f"unit-{p.slug}" for p in tunnel_units)],
        }
    for p in plans:
        slug, net = p.slug, f"unit-{p.slug}"
        networks[net] = {"ipam": {"config": [{"subnet": str(p.network)}]}}
        secrets[f"dns_sync_token_{slug}"] = {"file": f"./secrets/units/{slug}/dns-sync-token"}
        volumes[f"dnsdata-{slug}"] = {}
        server["volumes"].append({"type": "bind", "source": f"./secrets/units/{slug}/dns-sync-token",
                                  "target": f"/units/{slug}/dns-sync-token", "read_only": True,
                                  "bind": {"create_host_path": False}})
        services[f"dns-sinkhole-{slug}"] = {
            "build": {"context": ".", "dockerfile": "Site-blocker/school-dns-demo/Dockerfile"},
            # the sinkhole reads its token from the environment only: put the secret file there
            "command": ["/bin/sh", "-c", 'export DNS_SYNC_TOKEN="$$(cat /run/secrets/dns_sync_token)"; exec ./school-dns-demo'],
            "environment": {"SINKHOLE_IP": "0.0.0.0", "BLOCKLIST_PATH": "/app/data/blocklist.json"},  # ruff: ignore[hardcoded-bind-all-interfaces]
            "expose": ["8080"],
            "networks": [net],
            "secrets": [{"source": f"dns_sync_token_{slug}", "target": "dns_sync_token"}],
            "volumes": [f"dnsdata-{slug}:/app/data"],
            "logging": UNIT_LOGGING,
            "restart": "unless-stopped",
        }
        if not p.dc_ip:
            continue
        secrets[f"ad_admin_password_{slug}"] = {"file": f"./secrets/units/{slug}/ad_admin_password"}
        # The join queue holds machine passwords: in memory, like the main file's dcjobs-tmpfs (docs/domainjoin.md).
        volumes |= {f"sambadata-{slug}": {}, f"dcshare-{slug}": {},
                    f"dcjobs-tmpfs-{slug}": {"driver": "local", "driver_opts": {
                        "type": "tmpfs", "device": "tmpfs", "o": "size=16m,mode=0711,nodev,nosuid,noexec"}}}
        server["volumes"] += [f"dcshare-{slug}:/dc-share-{slug}:ro", f"dcjobs-tmpfs-{slug}:/dc-jobs-{slug}"]
        services[f"samba-dc-{slug}"] = {
            "profiles": ["domain"],
            "build": "./samba-dc",
            "hostname": "dc",  # the controller is dc.<domain>; its own network, so the name never clashes
            "init": True,
            "environment": {
                "SMP_AD_DOMAIN": p.ad_domain,
                "SMP_AD_NETBIOS": p.netbios,
                "SMP_DC_IP": p.dc_ip,
                "SMP_DC_LAN_ACCESS": "off",  # hosted units: tunnel and DoH only (D-M6)
                "SMP_DOCKER_SUBNET": str(p.network),  # the DC's firewall lets this network in (server, wg)
                "SMP_WG_SUBNET": str(p.tunnel),  # routed back through `wg`, found by name on the unit network
                "SMP_AD_LOCKOUT_THRESHOLD": "${SMP_AD_LOCKOUT_THRESHOLD:-20}",
                "SMP_AD_LOCKOUT_MINUTES": "${SMP_AD_LOCKOUT_MINUTES:-2}",
                "SMP_GPO_STAFF_LOCK_MINUTES": "${SMP_GPO_STAFF_LOCK_MINUTES:-10}",
                "SMP_GPO_CACHED_LOGONS": "${SMP_GPO_CACHED_LOGONS:-50}",
                "SMP_GPO_PROFILE_MAX_AGE_DAYS": "${SMP_GPO_PROFILE_MAX_AGE_DAYS:-30}",
                "SMP_PUBLIC_HOSTNAME": p.hostname or "${SMP_PUBLIC_HOSTNAME:-}",
            },
            "networks": {net: {"aliases": [f"dc.{p.ad_domain}"]}},  # the name in the DC's TLS certificate: the server's LDAPS host
            "secrets": [{"source": f"ad_admin_password_{slug}", "target": "ad_admin_password"}],
            "dns": ["127.0.0.1"],
            "volumes": [f"sambadata-{slug}:/var/lib/samba", f"dcshare-{slug}:/dc-share", f"dcjobs-tmpfs-{slug}:/dc-jobs"],
            "security_opt": ["no-new-privileges:true"],
            "cap_drop": ["ALL"],
            "cap_add": ["NET_ADMIN", "CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "NET_BIND_SERVICE"],
            "healthcheck": {"test": ["CMD", "/smp/healthcheck"], "interval": "30s", "timeout": "15s", "retries": 3,
                            "start_period": "180s"},
            "logging": UNIT_LOGGING,
            "restart": "unless-stopped",
        }
    return {"services": services, "networks": networks, "volumes": volumes, "secrets": secrets}


async def _unit_compose(args) -> None:
    """Print docker-compose.units.yml (YAML, or JSON without PyYAML), or with --list one line per unit."""
    facts = [UnitFacts(o.slug, o.hostname or "", o.ad_domain or "", o.ad_netbios or "", o.dc_ip or "", subnet, o.unit_net_index)
             for o, subnet in await _load_unit_facts(number=True)]
    try:
        plans, warnings = plan_units(facts, args.network_base)
    except ValueError as e:
        sys.exit(f"smp unit compose: {e}")
    for w in warnings:
        print(f"smp unit compose: warning: {w}", file=sys.stderr)  # ruff: ignore[print]
    if args.list:  # slug, DC (yes/no), tunnel (yes/no): what tools/units.sh makes secrets for
        for p in plans:
            print(f"{p.slug}\t{'yes' if p.dc_ip else 'no'}\t{'yes' if p.tunnel else 'no'}")  # ruff: ignore[print]
        return
    doc = render_units_compose(plans)
    try:
        import yaml  # ruff: ignore[import-outside-top-level]
    except ImportError:  # JSON is valid YAML
        print(json.dumps(doc, indent=2))  # ruff: ignore[print]
        return
    print("# Generated by `smp unit compose` (tools/units.sh): do not edit, it is rewritten when units change.")  # ruff: ignore[print]
    print(yaml.safe_dump(doc, sort_keys=False, default_flow_style=False, width=1000), end="")  # ruff: ignore[print]


async def _status(args) -> None:
    """KEY=value lines: database reachable? school set up? Exit 1 if the DB is unreachable."""  # ruff: ignore[line-too-long]
    from sqlalchemy import func, text

    from smp.core import db
    from smp.core.models import Organization, Role, RoleAssignment

    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            await s.execute(text("SELECT 1"))
            org = (await s.execute(select(Organization).where(Organization.slug == await _org_slug(s, args.org_slug)))).scalar_one_or_none()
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
    from smp.core.models import AuditLog, Organization
    from smp.modules.dns.api import push_to_sinkhole, sinkhole_target, sync_payload

    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            org = (await s.execute(select(Organization).where(Organization.slug == await _org_slug(s, args.org_slug)))).scalar_one_or_none()
            if org is None:
                print("dns-sync: school not set up yet, nothing to sync")  # ruff: ignore[print]
                return
            payload = await sync_payload(s, org.id)
            try:
                target = await sinkhole_target(s, org.id)  # the unit's own sinkhole, else the install's
            except httpx.HTTPError as e:
                sys.exit(f"dns-sync: {e}")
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
    visit to the Policies page. --domain-join: Agent DNS + Domain join; --tunnel: Tunnel. Per kind only while the unit
    has no policy of that kind at all (an admin's own are never touched; a re-run changes nothing). Each is validated
    by its module's policy model, assigned to the whole school at priority 0 and audited like the Policies page does."""
    from smp.core import db
    from smp.core.api.policies import AssignmentIn
    from smp.core.config import get_settings
    from smp.core.models import AuditLog, Organization, Policy, PolicyAssignment, TargetType
    from smp.core.orgs import module_on
    from smp.modules import build_registry

    kinds = [*(("agentdns", "domainjoin") if args.domain_join else ()), *(("tunnel",) if args.tunnel else ())]
    if not kinds:
        sys.exit("policies-seed: give --domain-join and/or --tunnel")
    registry = build_registry(get_settings().enabled_module_names())
    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            org = (await s.execute(select(Organization).where(Organization.slug == await _org_slug(s, args.org_slug)))).scalar_one_or_none()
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
    from smp.core.models import Organization
    from smp.modules import build_registry
    from smp.modules.directory.ldapconn import DirectoryError
    from smp.modules.directory.service import service

    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            org = (await s.execute(select(Organization).where(Organization.slug == await _org_slug(s, args.org_slug)))).scalar_one_or_none()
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
    from smp.core.models import ApiToken, AuditLog, Organization
    from smp.core.security import new_token
    from smp.modules import build_registry

    known = build_registry().permissions
    if unknown := set(args.perm) - set(known):
        sys.exit(f"unknown permissions: {sorted(unknown)}")
    db.init_engine()
    async with db.sessionmaker()() as s:
        slug = await _org_slug(s, args.org_slug)
        org = (await s.execute(select(Organization).where(Organization.slug == slug))).scalar_one_or_none()
        if org is None:
            sys.exit(f"no organization {slug!r}; run bootstrap first")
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
    from smp.core.models import AuditLog, Organization, User
    from smp.core.security import reencrypt_secret
    from smp.modules.domainjoin.models import DomainJoin

    if problem := get_settings().secret_key_problem():
        sys.exit(problem)
    db.init_engine()
    done = unreadable = 0
    per_unit: dict[str, Counter[str]] = {}  # org id -> what was re-encrypted there (for its audit entry)
    async with db.sessionmaker()() as s:
        users = (await s.execute(
            select(User).where(User.otp_secret.is_not(None) | User.guest_password.is_not(None))
        )).scalars().all()
        for u in users:
            for field in ("otp_secret", "guest_password"):
                if (old := getattr(u, field)) is None:
                    continue
                new = reencrypt_secret(old)
                count = per_unit.setdefault(str(u.org_id), Counter())
                if new is None:
                    unreadable += 1
                    count["unreadable_passwords"] += 1
                else:
                    setattr(u, field, new)
                    done += 1
                    count["passwords"] += 1
        # A join file not fetched yet: one the PC can't get any more is made again (domainjoin/api.py), so an unreadable
        # one is only counted.
        blobs = lost_blobs = 0
        for row in (await s.execute(select(DomainJoin).where(DomainJoin.blob_enc.is_not(None)))).scalars():
            if row.blob_enc is None:
                continue
            count = per_unit.setdefault(str(row.org_id), Counter())
            if (new := reencrypt_secret(row.blob_enc)) is None:
                lost_blobs += 1
                count["unreadable_join_files"] += 1
            else:
                row.blob_enc = new
                blobs += 1
                count["join_files"] += 1
        # Every unit is told, also one that had nothing to re-encrypt: the key is the install's.
        for org_id in (await s.execute(select(Organization.id))).scalars():
            s.add(AuditLog(org_id=org_id, actor_type="system", actor_name="cli", action="core.secrets.reencrypt",
                           details=dict(per_unit.get(str(org_id), Counter()))))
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
    """What tools/backup.sh did, for the admins' home-page card (smp/core/backup_status.py): stored for every unit. The
    message (why a run failed: the remote's name, the domain controllers of other units) only for the install's own
    unit, the one .env describes (tunnel env_unit); with several schools on one stack the others get the outcome alone."""
    from smp.core import db  # ruff: ignore[import-outside-top-level]
    from smp.core.backup_status import record  # ruff: ignore[import-outside-top-level]
    from smp.core.orgs import iter_orgs  # ruff: ignore[import-outside-top-level]
    from smp.modules.tunnel.service import env_unit  # ruff: ignore[import-outside-top-level]

    if not (args.interval or args.result):
        sys.exit("smp backup report: give --interval and/or --result")
    db.init_engine()
    try:
        async with db.sessionmaker()() as s:
            orgs = await iter_orgs(s)
            if not orgs:
                sys.exit("smp backup report: no unit is set up yet")
            # --at / --last-ok-at: a run told again with its own times (tools/backup.sh after a restore, whose database
            # holds what was reported before the backup was made)
            now = _report_time(args.at) or db.utcnow()
            ok_at = _report_time(args.last_ok_at)
            own = orgs[0].slug if len(orgs) == 1 else env_unit(orgs)
            for o in orgs:
                await record(
                    s, o.id, now, interval=args.interval, result=args.result, remote=args.remote,
                    message=args.message if o.slug == own else "", ok_at=ok_at,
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
    b.add_argument("--org-slug", default=None, help="the unit (required once the server has several)")
    b.add_argument("--timezone", default="Europe/Budapest", type=_timezone)
    b.add_argument("--admin-username", default="admin")
    b.add_argument("--otp", action="store_true", help="give the admin a one-time password (changed at first login)")  # ruff: ignore[line-too-long]
    b.add_argument("--machine", action="store_true", help="print KEY=value lines instead of sentences")  # ruff: ignore[line-too-long]
    b.set_defaults(func=lambda a: asyncio.run(_bootstrap(a)))

    un = sub.add_parser("unit", help="the schools (units) sharing this server").add_subparsers(dest="unit_cmd", required=True)
    ua = un.add_parser("add", help="add a school: its host name decides which school a request is for")
    ua.add_argument("--slug", required=True)
    ua.add_argument("--name", required=True)
    ua.add_argument("--hostname", required=True, help="e.g. a.smp.tools; the one name this school answers on")
    ua.add_argument("--ad-domain", help="its own Windows domain (default: the server's SMP_AD_DOMAIN, refused while another unit "
                                        "uses that domain)")
    ua.add_argument("--netbios", help="its domain's NetBIOS name (at most 15 characters)")
    ua.add_argument("--dc-ip", help="its domain controller's address (default: the server's SMP_DC_IP; with --tunnel-subnet: its .2)")
    ua.add_argument("--tunnel-subnet", help="its network in the device tunnel, e.g. 10.77.1.0/24 (one gateway serves every unit: "
                                            "they must not overlap; a unit without one has no tunnel)")
    ua.add_argument("--timezone", default="Europe/Budapest", type=_timezone)
    ua.set_defaults(func=lambda a: asyncio.run(_unit_add(a)))
    un.add_parser("list", help="the schools on this server").set_defaults(func=lambda a: asyncio.run(_unit_list(a)))
    ur = un.add_parser("remove", help="erase a school and everything SMP holds for it (any but the install's own and the last one; "
                                       "the other schools keep their docker networks)")
    ur.add_argument("--slug", required=True)
    ur.add_argument("--confirm", default="", help="the same slug again: nothing can be undone")
    ur.set_defaults(func=lambda a: asyncio.run(_unit_remove(a)))
    uh = un.add_parser("set-hostname", help="give a school its host name (needed before a second school is added), or change it")
    uh.add_argument("--slug", required=True)
    uhg = uh.add_mutually_exclusive_group(required=True)
    uhg.add_argument("--hostname", help="e.g. a.smp.tools; the one name this school answers on")
    uhg.add_argument("--clear", action="store_true", help="no name of its own: follow SMP_PUBLIC_HOSTNAME (one unit only)")
    uh.set_defaults(func=lambda a: asyncio.run(_unit_set_hostname(a)))
    uc = un.add_parser("compose", help="print docker-compose.units.yml: each extra school's DNS sinkhole and, if it has a domain and a tunnel subnet, domain controller")
    uc.add_argument("--network-base", default=UNIT_NETWORK_BASE,
                    help=f"the docker networks of the units are /{UNIT_NETWORK_PREFIX}s of this (default %(default)s; must not clash with "
                         "the main network or the tunnel subnets)")
    uc.add_argument("--list", action="store_true", help="one line per unit instead of the YAML: slug, DC yes/no, tunnel yes/no")
    uc.set_defaults(func=lambda a: asyncio.run(_unit_compose(a)))

    mo = sub.add_parser("modules", help="list each unit's features (dns, monitoring, domain, software, shortlinks), or switch one")
    mo.add_argument("--unit", "--org-slug", dest="org_slug", default=None, help="the unit (required to switch once the server has several)")
    mg = mo.add_mutually_exclusive_group()
    mg.add_argument("--enable", metavar="FEATURE", default=None)
    mg.add_argument("--disable", metavar="FEATURE", default=None)
    mo.add_argument("--yes", "-y", action="store_true", help="don't ask before a switch that moves PCs (Domain)")
    mo.set_defaults(func=lambda a: asyncio.run(_modules(a)))

    st = sub.add_parser("status", help="database reachable? school set up? (KEY=value lines)")  # ruff: ignore[line-too-long]
    st.add_argument("--org-slug", default=None, help="the unit (required once the server has several)")
    st.set_defaults(func=lambda a: asyncio.run(_status(a)))

    ds = sub.add_parser("dns-sync", help="push the DNS block/allowlists to the sinkhole")  # ruff: ignore[line-too-long]
    ds.add_argument("--org-slug", default=None, help="the unit (required once the server has several)")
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
    ps.add_argument("--unit", "--org-slug", dest="org_slug", default=None, help="the unit (required once the server has several)")
    ps.set_defaults(func=lambda a: asyncio.run(_policies_seed(a)))

    dr = sub.add_parser("directory-sync", help="sync users, groups and rooms to the Windows domain (Samba AD)")  # ruff: ignore[line-too-long]
    dr.add_argument("--org-slug", "--org", dest="org_slug", default=None, help="the unit (required once the server has several)")
    dr.set_defaults(func=lambda a: asyncio.run(_directory_sync(a)))

    pf = sub.add_parser("preflight", help="check configuration and database login; explain problems")  # ruff: ignore[line-too-long]
    pf.add_argument("--fail-delay", type=int, default=30, help="seconds to wait before exiting on failure")  # ruff: ignore[line-too-long]
    pf.set_defaults(func=cmd_preflight)

    t = sub.add_parser("create-token", help="create an API token for a service")
    t.add_argument("--name", required=True)
    t.add_argument("--perm", action="append", default=[], help="permission code, repeatable")  # ruff: ignore[line-too-long]
    t.add_argument("--org-slug", default=None, help="the unit (required once the server has several)")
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
