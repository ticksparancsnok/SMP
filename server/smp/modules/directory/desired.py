# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The desired state: what the directory under OU=SMP should look like, computed from a snapshot of SMP.

Pure: no database, no LDAP. The layout is the one in docs/directory.md, "Layout":

    OU=SMP
    +- OU=Users: OU=Staff | OU=Students | OU=Guests | OU=Disabled
    +- OU=Groups                 one security group per SMP group (class)
    +- OU=Roles                  SMP-<Role>s, SMP-Staff, and per building B<hex6>-<Role>s
    +- OU=Computers: OU=<building> / OU=<room>, OU=No building / OU=<room>, OU=Unassigned
                     (computer accounts live in the room OUs, or in Unassigned when the device has no room)

Objects are identified by a key (the SMP id), never by their name: the names are derived from the
keys' data, so a rename in SMP is a rename in the directory.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass, field

from smp.core.roles import GUEST, ROLE_DEFS, SCOPE_BUILDING, SCOPE_ROOM
from smp.core.usernames import BUILTIN_ACCOUNTS
from smp.modules.directory import naming
from smp.modules.directory.models import KIND_GROUP, KIND_OU, KIND_ROLEGROUP, KIND_USER
from smp.modules.directory.snapshot import Snapshot, SUser

# Keys of the fixed OUs
OU_USERS, OU_STAFF, OU_STUDENTS, OU_DISABLED = "users", "staff", "students", "disabled"
OU_GUESTS = "guests"
OU_GROUPS, OU_ROLES, OU_COMPUTERS = "groups", "roles", "computers"
OU_NO_BUILDING, OU_UNASSIGNED = "nobuilding", "unassigned"
NO_BUILDING_NAME = "No building"
UNASSIGNED_NAME = "Unassigned"
STAFF_GROUP_KEY = "staff"


@dataclass(frozen=True)
class DOu:
    key: str
    parent: str | None  # key of the parent OU; None = OU=SMP itself
    name: str


@dataclass(frozen=True)
class DUser:
    key: str  # the SMP user's id
    username: str
    ou: str  # key of the OU: staff | students | guests | disabled
    name: str  # CN
    sam: str
    upn: str
    display_name: str
    mail: str | None
    description: str
    disabled: bool  # the account is disabled (SMP says so, or the user has no role)
    building_ids: tuple[uuid.UUID, ...] = ()
    guest: bool = False  # a guest: "user cannot change password" is set
    # The guest's fixed password (decrypted), put back when someone changes it in the domain; never logged.
    guest_password: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class DComputer:
    key: str  # the SMP device's id
    name: str  # the machine name, "" when unknown
    sam: str  # "<NAME>$" (to adopt an account that is not mapped yet), "" when the name is unknown
    ou: str  # key of the OU the account belongs in: r:<room id> | unassigned
    building_ids: tuple[uuid.UUID, ...] = ()
    disabled: bool = False  # retired in SMP while its PC still holds the account: disabled (SComputer.disable)


@dataclass(frozen=True)
class DGroup:
    key: str
    kind: str  # "group" (a class/group of SMP) | "rolegroup" (generated)
    ou: str  # groups | roles
    name: str  # CN
    sam: str
    description: str
    members: frozenset[str]  # user keys


@dataclass
class Desired:
    ous: list[DOu] = field(default_factory=list)  # parents before children
    users: list[DUser] = field(default_factory=list)
    groups: list[DGroup] = field(default_factory=list)
    computers: list[DComputer] = field(default_factory=list)
    # Every device key that has a computer account and still exists in SMP: a mapped computer not in this set is deleted in SMP.
    present_computers: set[str] = field(default_factory=set)
    # objectSid (upper case) -> the device key whose domain join holds that computer account (snapshot.computer_sids)
    computer_sids: dict[str, str] = field(default_factory=dict)
    # Every user key SMP has and the directory should have (including those that could not be given a
    # name this time): a mapped user that is not in this set is deleted in SMP.
    present_users: set[str] = field(default_factory=set)
    skipped: dict[str, str] = field(default_factory=dict)  # user key -> why it is not synced now
    skipped_groups: set[str] = field(default_factory=set)  # group keys that exist in SMP but got no name now
    warnings: list[str] = field(default_factory=list)


@dataclass
class BuildContext:
    domain: str
    staff_roles: frozenset[str]  # roles that hold the staff permission (directory.staff_session)
    taken_sam: set[str] = field(default_factory=set)  # lower-case names used outside OU=SMP (and by unmanaged objects)
    taken_upn: set[str] = field(default_factory=set)
    mapped_sam: dict[str, str] = field(default_factory=dict)  # user key -> the name the account has now
    # (kind, key) -> (key of the OU it is in, None: not an OU of ours; its CN or OU name) of each mapped object now
    # (sync.current_names): an object keeps a name it has already when a newcomer's name is the same to Samba
    current: dict[tuple[str, str], tuple[str | None, str]] = field(default_factory=dict)


def computer_ou_key(room_id: uuid.UUID | None, room_keys: set[uuid.UUID] | frozenset[uuid.UUID]) -> str:
    """The key of the OU a device's computer account belongs in: its room's OU (under its building, or under OU=No building),
    OU=Unassigned when it has no room (or the room is gone)."""
    return f"r:{room_id}" if room_id is not None and room_id in room_keys else OU_UNASSIGNED


def placement(user: SUser, staff_roles: frozenset[str]) -> str:
    """Which OU a user lives in: Staff when a role of theirs carries the staff permission, Guests when they are a guest,
    Students when they have any other role, Disabled when they have none."""
    roles = {a[0] for a in user.assignments}
    if roles & staff_roles:
        return OU_STAFF
    if GUEST in roles:
        return OU_GUESTS
    return OU_STUDENTS if roles else OU_DISABLED


def _role_order() -> list[str]:
    return [d.name for d in sorted(ROLE_DEFS.values(), key=lambda d: -d.rank)]


def build(snap: Snapshot, ctx: BuildContext) -> Desired:  # noqa: PLR0915
    out = Desired()
    used_sam = set(ctx.taken_sam)
    used_upn = set(ctx.taken_upn)

    users = sorted((u for u in snap.users if not u.local_only), key=lambda u: (u.created_at, u.id))
    user_keys = {u.id: str(u.id) for u in users}
    out.present_users = set(user_keys.values())
    place = {u.id: placement(u, ctx.staff_roles) for u in users}

    # ---- OUs
    out.ous += [
        DOu(OU_USERS, None, "Users"), DOu(OU_STAFF, OU_USERS, "Staff"), DOu(OU_STUDENTS, OU_USERS, "Students"),
        DOu(OU_GUESTS, OU_USERS, "Guests"), DOu(OU_DISABLED, OU_USERS, "Disabled"), DOu(OU_GROUPS, None, "Groups"), DOu(OU_ROLES, None, "Roles"),
        DOu(OU_COMPUTERS, None, "Computers"), DOu(OU_NO_BUILDING, OU_COMPUTERS, NO_BUILDING_NAME),
        DOu(OU_UNASSIGNED, OU_COMPUTERS, UNASSIGNED_NAME),
    ]
    def keep(alloc: naming.NameAllocator, kind: str, key: str, alloc_key: str, parent: str | None, name: str) -> None:
        """The object has this name (as Samba compares names) where it belongs already: it keeps it (NameAllocator.claim)."""
        cur = ctx.current.get((kind, key))
        if cur is not None and cur[0] == parent and naming.rdn_key(cur[1]) == naming.rdn_key(name):
            alloc.claim(name, alloc_key)

    building_alloc = naming.NameAllocator((NO_BUILDING_NAME, UNASSIGNED_NAME))
    buildings = sorted(snap.buildings, key=lambda b: (b.created_at, b.id))
    for b in buildings:
        keep(building_alloc, KIND_OU, f"b:{b.id}", str(b.id), OU_COMPUTERS, naming.clean_rdn(b.name))
    for b in buildings:
        out.ous.append(DOu(f"b:{b.id}", OU_COMPUTERS, building_alloc.take(naming.clean_rdn(b.name), str(b.id))))
    room_alloc: dict[str, naming.NameAllocator] = defaultdict(naming.NameAllocator)
    known_buildings = {b.id for b in buildings}
    room_building: dict[uuid.UUID, uuid.UUID] = {}
    rooms = sorted(snap.rooms, key=lambda r: (r.created_at, r.id))
    room_parent = {r.id: f"b:{r.building_id}" if r.building_id in known_buildings else OU_NO_BUILDING for r in rooms}
    for r in rooms:
        keep(room_alloc[room_parent[r.id]], KIND_OU, f"r:{r.id}", str(r.id), room_parent[r.id], naming.clean_rdn(r.name))
    for r in rooms:
        parent = room_parent[r.id]
        if r.building_id in known_buildings:
            assert r.building_id is not None
            room_building[r.id] = r.building_id
        out.ous.append(DOu(f"r:{r.id}", parent, room_alloc[parent].take(naming.clean_rdn(r.name), str(r.id))))

    # ---- groups (their names first: they are fixed, a user called "SMP-Staff" gets a generated name instead)
    def group_sam(candidate: str, what: str, key: str) -> str | None:
        if candidate.lower() in used_sam:
            out.skipped_groups.add(key)
            out.warnings.append(f"{what}: the name {candidate} is already used in the domain; the group is not created")
            return None
        used_sam.add(candidate.lower())
        return candidate

    by_role: dict[str, set[str]] = defaultdict(set)
    by_building_role: dict[tuple[uuid.UUID, str], set[str]] = defaultdict(set)
    for u in users:
        key = user_keys[u.id]
        for role, room_id, building_id in u.assignments:
            by_role[role].add(key)
            bid = building_id or (room_building.get(room_id) if room_id else None)
            if bid is not None:
                by_building_role[(bid, role)].add(key)

    roles_alloc = naming.NameAllocator()
    for role in _role_order():
        keep(roles_alloc, KIND_ROLEGROUP, f"role:{role}", f"role:{role}", OU_ROLES, naming.role_group_sam(role))
    keep(roles_alloc, KIND_ROLEGROUP, STAFF_GROUP_KEY, STAFF_GROUP_KEY, OU_ROLES, "SMP-Staff")
    building_roles = [r for r in _role_order() if ROLE_DEFS[r].scopes & {SCOPE_BUILDING, SCOPE_ROOM}]
    for b in buildings:
        for role in building_roles:
            suffix = f" - {naming.role_plural(role)}"
            keep(roles_alloc, KIND_ROLEGROUP, f"b:{b.id}:{role}", f"b:{b.id}:{role}", OU_ROLES,
                 naming.clean_rdn(b.name, naming.RDN_MAX - len(suffix)) + suffix)
    for role in _role_order():
        if (sam := group_sam(naming.role_group_sam(role), f"role {role}", f"role:{role}")) is not None:
            cn = roles_alloc.take(sam, f"role:{role}")
            out.groups.append(DGroup(f"role:{role}", "rolegroup", OU_ROLES, cn, sam,
                                     f"Everyone who holds the {naming.role_plural(role).lower()} role anywhere in SMP",
                                     frozenset(by_role.get(role, ()))))
    if (sam := group_sam("SMP-Staff", "staff", STAFF_GROUP_KEY)) is not None:
        out.groups.append(DGroup(STAFF_GROUP_KEY, "rolegroup", OU_ROLES, roles_alloc.take(sam, STAFF_GROUP_KEY), sam,
                                 "Staff: everyone in OU=Staff (users with the directory.staff_session permission)",
                                 frozenset(user_keys[u.id] for u in users if place[u.id] == OU_STAFF)))
    for b in buildings:
        for role in building_roles:
            if (sam := group_sam(naming.building_group_sam(b.id, role), f"building {b.name!r}, {role}", f"b:{b.id}:{role}")) is None:
                continue
            suffix = f" - {naming.role_plural(role)}"
            cn = roles_alloc.take(naming.clean_rdn(b.name, naming.RDN_MAX - len(suffix)) + suffix, f"b:{b.id}:{role}")
            out.groups.append(DGroup(f"b:{b.id}:{role}", "rolegroup", OU_ROLES, cn, sam,
                                     naming.cut_utf16(f"{naming.role_plural(role)} of the building {b.name}", 1000),
                                     frozenset(by_building_role.get((b.id, role), ()))))

    # Class groups all sit in OU=Groups, while two buildings may each have a "10.B": the newer one is told apart by its
    # building ("10.B (Annex)"), or by ` (<hex>)` when that is taken too (or it is school-wide). A group keeps the name
    # it has in the directory (any of those forms) while its plain name is someone else's: an upgrade, or a third
    # class of the name, renames nobody.
    building_names = {b.id: b.name for b in buildings}
    class_alloc = naming.NameAllocator()
    class_forms: dict[uuid.UUID, tuple[str, tuple[str, ...]]] = {}  # the plain name, the building-suffixed one
    kept: dict[uuid.UUID, str] = {}  # a suffixed name the group has in the directory already
    for g in snap.groups:
        plain = naming.clean_rdn(g.name)
        named = naming.with_buildings(plain, sorted((building_names[b] for b in g.building_ids if b in building_names),
                                                    key=lambda n: (n.casefold(), n)))
        class_forms[g.id] = (plain, (named,) if named else ())
        cur = ctx.current.get((KIND_GROUP, f"g:{g.id}"))
        if cur is None or cur[0] != OU_GROUPS:
            continue
        for form in (plain, *class_forms[g.id][1], *naming.hex_forms(plain, str(g.id))):
            if naming.rdn_key(cur[1]) == naming.rdn_key(form):
                class_alloc.claim(form, str(g.id))
                if form != plain:
                    kept[g.id] = form
                break
    for g in sorted(snap.groups, key=lambda g: (g.created_at, g.id)):
        if (sam := group_sam(naming.class_group_sam(g.id), f"group {g.name!r}", f"g:{g.id}")) is None:
            continue
        plain, alternatives = class_forms[g.id]
        own = kept.get(g.id)
        if own is not None and not class_alloc.free_for(plain, str(g.id)) and class_alloc.free_for(own, str(g.id)):
            cn = class_alloc.take(own, str(g.id))
        else:
            cn = class_alloc.take(plain, str(g.id), alternatives=alternatives)
        description = g.name + (f": {g.description}" if g.description else "")
        out.groups.append(DGroup(f"g:{g.id}", "group", OU_GROUPS, cn, sam, naming.cut_utf16(description, 1000),
                                 frozenset(user_keys[m] for m in g.member_ids if m in user_keys)))

    # ---- computers: where the account of each device belongs; the OU of its room (under its building) or Unassigned
    room_keys = {r.id for r in snap.rooms}
    out.computer_sids = {sid: str(dev) for sid, dev in snap.computer_sids.items()}
    for c in snap.computers:
        out.present_computers.add(str(c.device_id))
        out.computers.append(DComputer(
            key=str(c.device_id), name=c.name, sam=f"{c.name.upper()}$" if c.name else "",
            ou=computer_ou_key(c.room_id, room_keys),
            building_ids=(room_building[c.room_id],) if c.room_id in room_building else (), disabled=c.disable,
        ))

    # ---- users
    cn_alloc: dict[str, naming.NameAllocator] = defaultdict(naming.NameAllocator)
    for u in users:
        keep(cn_alloc[place[u.id]], KIND_USER, user_keys[u.id], user_keys[u.id], place[u.id],
             naming.clean_rdn(naming.cut_utf16(u.display_name.strip() or u.username, 256)))
    for u in users:
        key = user_keys[u.id]
        if u.username.lower() in BUILTIN_ACCOUNTS:  # made before the name was refused: the domain has that account already
            out.skipped[key] = "the name is a built-in Windows domain account"
            out.warnings.append(f"user {u.username!r}: the name is a built-in Windows domain account; the user gets no domain account")
            continue
        sam = _user_sam(u, key, used_sam, ctx)
        if sam is None:
            out.skipped[key] = "no free Windows logon name"
            out.warnings.append(f"user {u.username!r}: no free Windows logon name; the user is not synced")
            continue
        upn = naming.upn_of_username(u.username, ctx.domain)
        if upn.lower() in used_upn:
            out.skipped[key] = "the logon name user@domain is used by another account"
            out.warnings.append(f"user {u.username!r}: {upn} is already used in the domain; the user is not synced")
            continue
        used_upn.add(upn.lower())
        used_sam.add(sam.lower())
        if naming.upn_local(u.username) != u.username:
            out.warnings.append(f"user {u.username!r}: the characters of the name are not fit for a logon name; using {upn}")
        elif sam != u.username:
            out.warnings.append(f"user {u.username!r}: the Windows logon name is {sam} (the user name is too long or has "
                                "characters Windows does not allow); the user logs on as " + upn)
        ou = place[u.id]
        display = naming.cut_utf16(u.display_name.strip() or u.username, 256)
        out.users.append(DUser(
            key=key, username=u.username, ou=ou, name=cn_alloc[ou].take(naming.clean_rdn(display), key), sam=sam, upn=upn,
            display_name=display, mail=(u.email or None), description=naming.cut_utf16(u.username, 1000),
            disabled=u.disabled or ou == OU_DISABLED, building_ids=_user_buildings(u, room_building),
            guest=ou == OU_GUESTS, guest_password=u.guest_password if ou == OU_GUESTS else None,
        ))
    return out


def _user_sam(u: SUser, key: str, used: set[str], ctx: BuildContext) -> str | None:
    if naming.sam_valid(u.username) and u.username.lower() not in used:
        return u.username
    kept = ctx.mapped_sam.get(key)
    if kept and naming.is_generated_sam(kept) and kept.lower() not in used:
        return kept  # a generated name stays once assigned
    return naming.generated_sam(u.username, key, used)


def _user_buildings(u: SUser, room_building: dict[uuid.UUID, uuid.UUID]) -> tuple[uuid.UUID, ...]:
    found: set[uuid.UUID] = set()
    for _role, room_id, building_id in u.assignments:
        if building_id is not None:
            found.add(building_id)
        elif room_id is not None and room_id in room_building:
            found.add(room_building[room_id])
    return tuple(sorted(found))
