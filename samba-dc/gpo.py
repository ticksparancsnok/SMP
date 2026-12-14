#!/usr/bin/python3
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The domain controller's baseline Group Policy (roadmap Phase 10).

Four SMP-MANAGED group policy objects (GPOs), made and kept equal to SMP's baseline here:

    SMP Baseline - Students    user policy, linked to OU=Students,OU=Users,OU=SMP
    SMP Baseline - Guests      user policy, linked to OU=Guests,OU=Users,OU=SMP
    SMP Baseline - Staff       user policy, linked to OU=Staff,OU=Users,OU=SMP
    SMP Baseline - Computers   computer policy, linked to OU=Computers,OU=SMP

What they contain is in docs/domain-controller.md ("Group Policy baseline"). SMP never touches
a GPO it did not make: ours carry the marker adminDisplayName = "smp-baseline:<key>" (found by
it even if an admin renames the GPO). A GPO with one of our names but no marker is left alone
(a warning, no baseline of that kind). Admins add their own settings in their OWN GPOs.

Usage (entrypoint.sh):
    gpo.py settle <domain>    converge the GPOs, then link them (see below); exit 0 = finished,
                              3 = something is still missing (an OU or a role group that the
                              directory sync has not made yet): call again later, 2 = a setting
                              or a same-named GPO of someone else is in the way (do not retry), 1 = failed (retry)
    gpo.py sig                a checksum of the SMP server's settings files ("none" when there is none to
                              read): the entrypoint's loop settles again when it changes
    gpo.py selftest           offline checks of the pure parts (no Samba needed)

How: no network and no password. Like the rest of the entrypoint, this talks to the domain's
database (private/sam.ldb, as root) and to the SYSVOL folder directly; it works with Samba
stopped (the start) and running (the retries, until the directory sync has made the OUs).

- Converge (exact, idempotent): for each GPO the wanted files (Registry.pol, GptTmpl.inf,
  scripts.ini and the scripts) are built in memory and compared byte for byte with the files
  in SYSVOL; extra files are removed. Nothing differs = nothing is written, no version changes.
  Otherwise the differing files are written, the part that changed (Machine / User) gets its
  version raised (GPT.INI and the versionNumber attribute, so PCs re-apply it) and the SYSVOL
  ACLs are rebuilt (`samba-tool ntacl sysvolreset`, the same call dc-restore makes). The
  extension lists (gPCMachineExtensionNames / gPCUserExtensionNames) are kept equal as well.
  With a second domain controller (SMP_DC_PEERS set) the SYSVOL stamp is written last, after the
  permissions (publish_stamp: the replica copies SYSVOL only when the stamp says it is complete).
  The GPO's flags (an admin may disable it in GPMC) are not touched.
- Link: the GPO is added to the gPLink of its OU when the OU exists and the GPO is not in the list
  yet, at the START of the string = the lowest priority (where GPMC and samba-tool put a new link
  too; the end of the string is link order 1). Other links, their order, and the link options an
  admin set (disabled, enforced) are never changed. A GPO that is in the list stays: an admin who unlinks
  it or disables the link keeps it that way until the next container start, which links it again.
- Local administrators (O9): GptTmpl.inf puts the groups SMP-Admins and SMP-UnitManagers
  (OU=Roles,OU=SMP) into the PCs' local group Administrators, by SID (see the docs). They exist
  only after the directory sync's first run, so `settle` reports 3 until both are there.
- Profiles of purged users: the server lists the SIDs of the user accounts it deleted for good lately in
  /dc-jobs/settings/purged-sids.json; the ones of this domain go next to the profile cleanup script in SYSVOL
  (smp-purged-sids.txt), which removes the local profiles that are still left of them.
"""

import hashlib
import json
import os
import re
import stat
import struct
import subprocess
import sys
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Literal, Protocol, TypedDict

SAM_LDB = os.environ.get("SMP_DC_SAM_LDB", "/var/lib/samba/private/sam.ldb")
SMB_CONF = "/etc/samba/smb.conf"
SYSVOL = "/var/lib/samba/sysvol"
TEMPLATES = os.environ.get("SMP_GPO_TEMPLATES", "/smp/gpo")
# Written by the SMP server (server/smp/modules/agent/dcsettings.py): {"repair_agent": false} = leave the agent repair script out.
SETTINGS_FILE = os.environ.get("SMP_GPO_SETTINGS_FILE", "/dc-jobs/settings/gpo.json")
SETTINGS_MAX_BYTES = 4096
# Written by this tool after a complete settle: {"repair_agent": <what it applied>}. The server shows it (no file = an older
# DC image, which never says). Next to gpo.json, not in results/ (the server's queue sweep deletes unknown files there).
APPLIED_FILE = os.environ.get("SMP_GPO_APPLIED_FILE", "/dc-jobs/settings/gpo-applied.json")
# Written by the SMP server too: {"sids": [...]}, the SIDs of the user accounts its directory sync deleted for good
# lately. The computers' startup script removes the local profiles that are still left of them (see wanted_computers).
PURGED_SIDS_FILE = os.environ.get("SMP_GPO_PURGED_SIDS_FILE", "/dc-jobs/settings/purged-sids.json")
PURGED_SIDS_MAX = 2000                  # the server sends at most this many (the newest)
PURGED_SIDS_MAX_BYTES = 256 * 1024
PURGED_SIDS_NAME = "smp-purged-sids.txt"   # next to the cleanup script in SYSVOL
# A domain account's SID, nothing else: S-1-5-21-<three numbers>-<RID>, each at most 32 bits. Checked again against
# this domain's own SID in settle, and RIDs below 1000 (the built-in accounts) are never taken.
SID_RE = re.compile(r"S-1-5-21-([0-9]{1,10})-([0-9]{1,10})-([0-9]{1,10})-([0-9]{1,10})")
NTACL_XATTR = "user.NTACL"   # smb.conf: acl_xattr:security_acl_name (entrypoint.sh); same for the life of the volume

EXIT_DONE, EXIT_FAILED, EXIT_CONFIG, EXIT_PENDING = 0, 1, 2, 3

MARKER_PREFIX = "smp-baseline:"
ADMIN_GROUP_NAMES = ("SMP-Admins", "SMP-UnitManagers")   # directory/naming.py: role_group_sam()
ADMINISTRATORS_SID = "S-1-5-32-544"                       # BUILTIN\Administrators (local, on every PC)

# Client side extensions: (CSE GUID, tool GUID) as the gPCMachine/UserExtensionNames lists want them.
CSE_REGISTRY_MACHINE = ("{35378EAC-683F-11D2-A89A-00C04FBBCFA2}", "{D02B1F72-3407-48AE-BA88-E8213C6761F1}")
CSE_REGISTRY_USER = ("{35378EAC-683F-11D2-A89A-00C04FBBCFA2}", "{D02B1F73-3407-48AE-BA88-E8213C6761F1}")
CSE_SECURITY = ("{827D319E-6EAC-11D2-A4EA-00C04F79F83A}", "{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}")
CSE_SCRIPTS = ("{42B5FAAE-6536-11D2-AE5A-0000F87571E3}", "{40B6664F-4972-11D1-A7CA-0000F87571E3}")

REG_SZ, REG_DWORD = 1, 4

GPT_PATH_SCRIPTS = "Machine/Scripts/Startup/"
GPT_PATH_SCRIPTS_INI = "Machine/Scripts/scripts.ini"
GPT_PATH_TMPL = "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf"

HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


# ---- types -------------------------------------------------------------------------

type RegEntry = tuple[str, str, int, str | int]   # (key, value, REG_SZ|REG_DWORD, data)
type Extension = tuple[str, str]                  # (CSE GUID, tool GUID)
type Files = dict[str, bytes]                     # path below the GPO folder (with /) -> content
type Built = tuple[Files, list[Extension], list[Extension]]   # files, machine extensions, user extensions


class Settings(TypedDict):
    staff_lock_minutes: int
    cached_logons: int
    profile_max_age_days: int
    public_host: str
    repair_agent: bool
    purged_sids: list[str]
    notes: list[str]


class BaseContext(TypedDict):
    domain: str
    students_ou: str
    guests_ou: str
    disabled_ou: str
    admin_sids: list[str]
    purged_sids: list[str]   # of this domain only


class Context(BaseContext):
    guid: str


type Builder = Callable[[Settings, Context], Built]


# The parts of Samba's Python bindings (ldb, samba.samdb) used here; they ship no type information.
class LdbDn(Protocol):
    def get_rdn_value(self) -> object: ...


class LdbElement(Protocol):
    def __getitem__(self, index: int, /) -> bytes: ...


class LdbMessage(Protocol):
    dn: LdbDn

    def __getitem__(self, attr: str, /) -> LdbElement: ...
    def __setitem__(self, attr: str, value: object, /) -> None: ...
    def __contains__(self, attr: object, /) -> bool: ...
    def __len__(self) -> int: ...


class SamDBLike(Protocol):
    def get_default_basedn(self) -> LdbDn: ...
    def get_domain_sid(self) -> str: ...
    def search(self, base: str, scope: int, expression: str | None = None,
               attrs: list[str] | None = None) -> Sequence[LdbMessage]: ...
    def add(self, message: dict[str, str]) -> None: ...
    def modify(self, message: LdbMessage) -> None: ...
    def transaction_start(self) -> None: ...
    def transaction_cancel(self) -> None: ...
    def transaction_commit(self) -> None: ...


class GpoInfo(TypedDict):
    guid: str
    name: str
    version: int
    machine_ext: str
    user_ext: str
    path: str
    dn: LdbDn


type LinkResult = Literal["linked", "present", "no OU"]


def log(msg: str) -> None:
    print("smp-dc: gpo: " + msg, flush=True)


def warn(msg: str) -> None:
    print("smp-dc: gpo: " + msg, file=sys.stderr, flush=True)


# ---- settings ----------------------------------------------------------------------


class ConfigError(Exception):
    pass


def _int_setting(env: Mapping[str, str], name: str, default: int, lo: int, hi: int, what: str) -> int:
    raw = (env.get(name) or "").strip()
    if raw == "":
        return default
    if not re.fullmatch(r"[0-9]{1,6}", raw) or not lo <= int(raw) <= hi:
        raise ConfigError(f"{name} '{raw}' is not a whole number from {lo} to {hi} ({what})")
    return int(raw)


def read_settings_file(path: str, max_bytes: int = SETTINGS_MAX_BYTES) -> bytes | None:
    """The content of the SMP server's settings file, or None when there is none to read. The file is in a folder the
    server owns and this runs as root (before Samba starts, too), so only a plain file is read: a link is not followed
    (O_NOFOLLOW), a FIFO or a device is not waited for (O_NONBLOCK, then a regular file only), and a file over
    max_bytes counts as none."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = b""
        while len(data) <= max_bytes:
            chunk = os.read(fd, max_bytes + 1 - len(data))
            if not chunk:
                break
            data += chunk
        return data if len(data) <= max_bytes else None
    except OSError:
        return None
    finally:
        os.close(fd)


def settings_sig(path: str, max_bytes: int = SETTINGS_MAX_BYTES) -> str:
    data = read_settings_file(path, max_bytes)
    return "none" if data is None else hashlib.sha256(data).hexdigest()


def all_settings_sig(env: Mapping[str, str]) -> str:
    """One checksum of both files the server writes ("none" when neither can be read)."""
    a = settings_sig(env.get("SMP_GPO_SETTINGS_FILE") or SETTINGS_FILE)
    b = settings_sig(env.get("SMP_GPO_PURGED_SIDS_FILE") or PURGED_SIDS_FILE, PURGED_SIDS_MAX_BYTES)
    if a == "none" and b == "none":
        return "none"
    return hashlib.sha256(f"{a} {b}".encode()).hexdigest()


def repair_agent_wanted(path: str) -> bool:
    """The server's "Repair the agent at boot" setting. A missing or unreadable file (an old server, no queue folder)
    means on: the baseline as it always was."""
    data = read_settings_file(path)
    if data is None:
        return True
    try:
        return json.loads(data).get("repair_agent") is not False
    except (ValueError, AttributeError):
        return True


def purged_sids_wanted(path: str, notes: list[str]) -> list[str]:
    """The SIDs in the server's purged-users file: sorted, each once, only what is a domain account's SID (SID_RE,
    numbers within 32 bits, RID 1000 or more). Anything else in the list is skipped (a note says how much); a missing,
    unreadable or malformed file, or one with more than PURGED_SIDS_MAX entries, means none."""
    data = read_settings_file(path, PURGED_SIDS_MAX_BYTES)
    if data is None:
        return []
    try:
        raw = json.loads(data).get("sids")
    except (ValueError, AttributeError):
        raw = None
    if not isinstance(raw, list) or len(raw) > PURGED_SIDS_MAX:
        notes.append(f"{path} is not a list of at most {PURGED_SIDS_MAX} SIDs: no profiles of purged users are removed")
        return []
    out: set[str] = set()
    bad = 0
    for s in raw:
        m = SID_RE.fullmatch(s) if isinstance(s, str) else None
        if m is None or any(int(n) > 0xFFFFFFFF for n in m.groups()) or int(m.group(4)) < 1000:
            bad += 1
            continue
        out.add(s)
    if bad:
        notes.append(f"{path}: {bad} entr{'y is' if bad == 1 else 'ies are'} not a domain account's SID and skipped")
    return sorted(out)


def read_settings(env: Mapping[str, str]) -> Settings:
    """The knobs (docker-compose.yml passes them with defaults). Raises ConfigError for a bad one."""
    cfg: Settings = {
        "staff_lock_minutes": _int_setting(env, "SMP_GPO_STAFF_LOCK_MINUTES", 10, 0, 1440, "minutes of idle time before a staff session locks; 0 = off"),
        "cached_logons": _int_setting(env, "SMP_GPO_CACHED_LOGONS", 50, 0, 50, "logons Windows remembers per PC; Windows allows at most 50"),
        "profile_max_age_days": _int_setting(env, "SMP_GPO_PROFILE_MAX_AGE_DAYS", 30, 0, 3650, "days a student profile may stay unused; 0 = off (guest profiles are cleaned regardless)"),
        "public_host": "",
        "repair_agent": repair_agent_wanted(env.get("SMP_GPO_SETTINGS_FILE") or SETTINGS_FILE),
        "purged_sids": [],
        "notes": [],
    }
    cfg["purged_sids"] = purged_sids_wanted(env.get("SMP_GPO_PURGED_SIDS_FILE") or PURGED_SIDS_FILE, cfg["notes"])
    host = (env.get("SMP_PUBLIC_HOSTNAME") or "").strip().lower().rstrip(".")
    if host and not HOSTNAME_RE.match(host):
        cfg["notes"].append(f"SMP_PUBLIC_HOSTNAME '{host}' is not a host name: the agent repair script is left out")
        host = ""
    cfg["public_host"] = host
    return cfg


# ---- file formats ------------------------------------------------------------------


def reg_pol(entries: Iterable[RegEntry]) -> bytes:
    """Registry.pol: 'PReg', version 1, then [key;value;type;size;data] for each entry.
    entries: (key, value, REG_SZ|REG_DWORD, str|int), written in the order given."""
    out = b"PReg" + struct.pack("<I", 1)
    for key, value, typ, data in entries:
        if typ == REG_SZ:
            if not isinstance(data, str):
                raise TypeError(f"REG_SZ data must be a str, not {type(data).__name__}")
            raw = data.encode("utf-16-le") + b"\0\0"
        elif typ == REG_DWORD:
            raw = struct.pack("<I", data)
        else:
            raise ValueError(f"unsupported registry type {typ!r}")
        out += (
            "[".encode("utf-16-le") + key.encode("utf-16-le") + b"\0\0" + ";".encode("utf-16-le")
            + value.encode("utf-16-le") + b"\0\0" + ";".encode("utf-16-le") + struct.pack("<I", typ)
            + ";".encode("utf-16-le") + struct.pack("<I", len(raw)) + ";".encode("utf-16-le") + raw + "]".encode("utf-16-le")
        )
    return out


def parse_reg_pol(data: bytes) -> list[RegEntry]:
    """The inverse of reg_pol (selftest, and a check that what is on disk is what we wrote)."""
    if data[:4] != b"PReg" or struct.unpack("<I", data[4:8])[0] != 1:
        raise ValueError("not a Registry.pol")
    out: list[RegEntry] = []
    i = 8

    def expect(ch: str) -> None:
        nonlocal i
        if data[i:i + 2] != ch.encode("utf-16-le"):
            raise ValueError(f"bad Registry.pol at byte {i}")
        i += 2

    def cstr() -> str:
        nonlocal i
        j = i
        while data[j:j + 2] != b"\0\0":
            j += 2
        s = data[i:j].decode("utf-16-le")
        i = j + 2
        return s

    while i < len(data):
        expect("[")
        key = cstr()
        expect(";")
        value = cstr()
        expect(";")
        typ: int = struct.unpack("<I", data[i:i + 4])[0]
        i += 4
        expect(";")
        size: int = struct.unpack("<I", data[i:i + 4])[0]
        i += 4
        expect(";")
        raw = data[i:i + size]
        i += size
        expect("]")
        out.append((key, value, typ, raw.decode("utf-16-le").rstrip("\0") if typ == REG_SZ else struct.unpack("<I", raw)[0]))
    return out


def utf16_crlf(text: str) -> bytes:
    """INF/INI files as Windows writes them: UTF-16 little endian with a byte order mark, CRLF."""
    return b"\xff\xfe" + text.replace("\n", "\r\n").encode("utf-16-le")


def gpt_tmpl(admin_sids: Iterable[str]) -> bytes:
    """Restricted Groups, "this group is a member of": each group becomes a member of the local
    Administrators and nothing else changes (existing local administrators stay). GPMC writes the
    empty `__Members` line next to each `__Memberof`; it restricts nothing for a domain group."""
    lines = ["[Unicode]", "Unicode=yes", "[Version]", 'signature="$CHICAGO$"', "Revision=1", "[Group Membership]"]
    for sid in admin_sids:
        lines.extend((f"*{sid}__Memberof = *{ADMINISTRATORS_SID}", f"*{sid}__Members ="))
    return utf16_crlf("\n".join(lines) + "\n")


def scripts_ini(commands: Iterable[tuple[str, str]]) -> bytes:
    """Startup scripts. commands: (program, parameters), run in this order as SYSTEM at boot."""
    lines = ["[Startup]"]
    for n, (cmd, params) in enumerate(commands):
        lines.extend((f"{n}CmdLine={cmd}", f"{n}Parameters={params}"))
    return utf16_crlf("\n".join(lines) + "\n")


def ext_string(pairs: Iterable[Extension]) -> str:
    """gPC*ExtensionNames: [{CSE}{tool}] for each extension, sorted by CSE GUID (as GPMC writes it)."""
    return "".join("[{}{}]".format(*p) for p in sorted(set(pairs)))


def gpt_ini(version: int) -> bytes:
    return (f"[General]\r\nVersion={version}\r\n").encode("ascii")


# ---- what the baseline is ----------------------------------------------------------


def template(name: str) -> bytes:
    with open(os.path.join(TEMPLATES, name), "rb") as f:
        return f.read()


STUDENT_ENTRIES: list[RegEntry] = [("Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoControlPanel", REG_DWORD, 1)]


def wanted_students(cfg: Settings, ctx: Context) -> Built:
    """Only: Control Panel and Settings are blocked."""
    return {"User/Registry.pol": reg_pol(STUDENT_ENTRIES)}, [], [CSE_REGISTRY_USER]


def wanted_guests(cfg: Settings, ctx: Context) -> Built:
    """The students' settings, and 'Change a password' is hidden on Ctrl+Alt+Del (a guest account's
    password is shared and fixed)."""
    entries: list[RegEntry] = STUDENT_ENTRIES + [("Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "DisableChangePassword", REG_DWORD, 1)]
    return {"User/Registry.pol": reg_pol(entries)}, [], [CSE_REGISTRY_USER]


def wanted_staff(cfg: Settings, ctx: Context) -> Built:
    """The Windows session locks after N idle minutes: a password protected screen saver (the
    ADMX 'Desktop' policies store all four as REG_SZ). 0 minutes = an empty policy (the PCs then
    clear what an earlier value set)."""
    entries: list[RegEntry] = []
    if cfg["staff_lock_minutes"] > 0:
        key = "Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop"
        entries = [
            (key, "ScreenSaveActive", REG_SZ, "1"),
            (key, "ScreenSaverIsSecure", REG_SZ, "1"),
            (key, "ScreenSaveTimeOut", REG_SZ, str(cfg["staff_lock_minutes"] * 60)),
            (key, "SCRNSAVE.EXE", REG_SZ, "scrnsave.scr"),
        ]
    return {"User/Registry.pol": reg_pol(entries)}, [], [CSE_REGISTRY_USER]


def wanted_computers(cfg: Settings, ctx: Context) -> Built:
    files: Files = {}
    machine_ext: list[Extension] = [CSE_REGISTRY_MACHINE]
    entries: list[RegEntry] = [
        ("Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "CachedLogonsCount", REG_SZ, str(cfg["cached_logons"])),
        ("Software\\Policies\\Microsoft\\Windows NT\\DNSClient", "RegistrationEnabled", REG_DWORD, 0),
        ("Software\\Policies\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "SyncForegroundPolicy", REG_DWORD, 1),
        # DC locator: a failed DC lookup (tunnel still coming up) is remembered 5 s instead of 45 s.
        ("Software\\Policies\\Microsoft\\Netlogon\\Parameters", "NegativeCachePeriod", REG_DWORD, 5),
    ]
    files["Machine/Registry.pol"] = reg_pol(entries)

    if ctx["admin_sids"]:
        files[GPT_PATH_TMPL] = gpt_tmpl(ctx["admin_sids"])
        machine_ext.append(CSE_SECURITY)

    unc = "\\\\{}\\SysVol\\{}\\Policies\\{}\\Machine\\Scripts\\Startup\\".format(ctx["domain"], ctx["domain"], ctx["guid"])
    ps = "powershell.exe"
    ps_args = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "
    commands: list[tuple[str, str]] = []
    # always: guest profiles are removed at every boot; -MaxAgeDays 0 only switches the student rule off
    name = "smp-profile-cleanup.ps1"
    files[GPT_PATH_SCRIPTS + name] = template(name)
    cleanup = '{}"{}{}" -MaxAgeDays {} -StudentsOu "{}" -GuestsOu "{}" -DisabledOu "{}"'.format(
        ps_args, unc, name, cfg["profile_max_age_days"], ctx["students_ou"], ctx["guests_ou"], ctx["disabled_ou"])
    if ctx["purged_sids"]:
        # the users deleted for good lately (the server's list): their leftover profiles go too (see the script)
        files[GPT_PATH_SCRIPTS + PURGED_SIDS_NAME] = "".join(s + "\r\n" for s in ctx["purged_sids"]).encode("ascii")
        cleanup += f' -PurgedSidsFile "{unc}{PURGED_SIDS_NAME}"'
    commands.append((ps, cleanup))
    if cfg["public_host"] and cfg["repair_agent"]:
        name = "smp-agent-repair.ps1"
        files[GPT_PATH_SCRIPTS + name] = template(name)
        commands.append((ps, '{}"{}{}" -Server "https://{}"'.format(ps_args, unc, name, cfg["public_host"])))
    if commands:
        files[GPT_PATH_SCRIPTS_INI] = scripts_ini(commands)
        machine_ext.append(CSE_SCRIPTS)
    return files, machine_ext, []


# key, GPO name, builder, OU to link (below the SMP OU), which part of the GPO it fills
SPECS: tuple[tuple[str, str, Builder, str], ...] = (
    ("students", "SMP Baseline - Students", wanted_students, "OU=Students,OU=Users"),
    ("guests", "SMP Baseline - Guests", wanted_guests, "OU=Guests,OU=Users"),
    ("staff", "SMP Baseline - Staff", wanted_staff, "OU=Staff,OU=Users"),
    ("computers", "SMP Baseline - Computers", wanted_computers, "OU=Computers"),
)


# ---- the directory -----------------------------------------------------------------


def open_samdb() -> SamDBLike:
    from samba.auth import system_session
    from samba.param import LoadParm
    from samba.samdb import SamDB

    lp = LoadParm()
    lp.load(SMB_CONF)
    db: SamDBLike = SamDB(url=SAM_LDB, session_info=system_session(), lp=lp)
    return db


def _one(msg: LdbMessage, attr: str, default: str = "") -> str:
    return str(msg[attr][0]) if attr in msg else default


def find_gpos(db: SamDBLike) -> tuple[dict[str, GpoInfo], dict[str, str]]:
    """key -> (guid, version, machine_ext, user_ext, path) of our GPOs; also the names of GPOs that
    carry one of our names without our marker (left alone)."""
    import ldb

    policies = f"CN=Policies,CN=System,{db.get_default_basedn()}"
    ours: dict[str, GpoInfo] = {}
    foreign: dict[str, str] = {}
    for m in db.search(base=policies, scope=ldb.SCOPE_ONELEVEL, expression="(objectClass=groupPolicyContainer)",
                       attrs=["displayName", "adminDisplayName", "versionNumber", "gPCMachineExtensionNames", "gPCUserExtensionNames", "gPCFileSysPath"]):
        guid = str(m.dn.get_rdn_value())
        marker = _one(m, "adminDisplayName")
        info: GpoInfo = {
            "guid": guid, "name": _one(m, "displayName"), "version": int(_one(m, "versionNumber", "0") or 0),
            "machine_ext": _one(m, "gPCMachineExtensionNames"), "user_ext": _one(m, "gPCUserExtensionNames"),
            "path": _one(m, "gPCFileSysPath"), "dn": m.dn,
        }
        if marker.startswith(MARKER_PREFIX):
            ours[marker[len(MARKER_PREFIX):]] = info
        else:
            foreign[info["name"].lower()] = guid
    return ours, foreign


def create_gpo(db: SamDBLike, key: str, name: str, domain: str) -> GpoInfo:
    import ldb

    guid = f"{{{str(uuid.uuid4()).upper()}}}"
    dn = f"CN={guid},CN=Policies,CN=System,{db.get_default_basedn()}"
    db.transaction_start()
    try:
        db.add({
            "dn": dn, "objectClass": "groupPolicyContainer", "displayName": name,
            "adminDisplayName": MARKER_PREFIX + key,
            "adminDescription": "Managed by SMP (samba-dc/gpo.py): edits here are overwritten when the domain controller starts. Put your own settings in your own GPO.",
            "gPCFileSysPath": f"\\\\{domain}\\sysvol\\{domain}\\Policies\\{guid}",
            "versionNumber": "0", "flags": "0", "gpcFunctionalityVersion": "2",
        })
        db.add({"dn": f"CN=User,{dn}", "objectClass": "container"})
        db.add({"dn": f"CN=Machine,{dn}", "objectClass": "container"})
    except Exception:
        db.transaction_cancel()
        raise
    db.transaction_commit()
    log(f"created the GPO '{name}' as {guid}")
    return {"guid": guid, "name": name, "version": 0, "machine_ext": "", "user_ext": "",
            "path": f"\\\\{domain}\\sysvol\\{domain}\\Policies\\{guid}", "dn": ldb.Dn(db, dn)}


def role_group_sids(db: SamDBLike, smp_ou: str) -> dict[str, str]:
    """name -> SID string of the ADMIN_GROUP_NAMES groups that exist now. Looked up below
    OU=Roles,OU=SMP only (a same-named group elsewhere must not become a local administrator)."""
    import ldb
    from samba.dcerpc import security
    from samba.ndr import ndr_unpack

    sids: dict[str, str] = {}
    try:
        for name in ADMIN_GROUP_NAMES:
            res = db.search(base=f"OU=Roles,{smp_ou}", scope=ldb.SCOPE_SUBTREE,
                            expression=f"(&(objectClass=group)(sAMAccountName={name}))", attrs=["objectSid"])
            if len(res) == 1 and "objectSid" in res[0]:
                sids[name] = str(ndr_unpack(security.dom_sid, res[0]["objectSid"][0]))
    except ldb.LdbError:   # OU=Roles is not there yet
        pass
    return sids


# ---- SYSVOL ------------------------------------------------------------------------


def disk_tree(root: str) -> Files:
    """relative path (with /) -> bytes, for everything below Machine/ and User/."""
    out: Files = {}
    for part in ("Machine", "User"):
        for dirpath, _dirs, names in os.walk(os.path.join(root, part)):
            for n in names:
                p = os.path.join(dirpath, n)
                with open(p, "rb") as f:
                    out[os.path.relpath(p, root).replace(os.sep, "/")] = f.read()
    return out


def write_file(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), mode=0o770, exist_ok=True)
    tmp = os.path.join(os.path.dirname(path), "." + os.path.basename(path) + ".smp-new")
    with open(tmp, "wb") as f:
        f.write(data)
    os.chmod(tmp, 0o660)
    os.replace(tmp, path)


def prune_empty_dirs(root: str) -> None:
    for part in ("Machine", "User"):
        base = os.path.join(root, part)
        for dirpath, _dirs, _names in os.walk(base, topdown=False):
            if dirpath != base and not os.listdir(dirpath):
                os.rmdir(dirpath)


def read_gpt_version(root: str) -> int | None:
    try:
        with open(os.path.join(root, "GPT.INI"), "rb") as f:
            m = re.search(rb"^Version\s*=\s*([0-9]+)", f.read(), re.MULTILINE)
        return int(m.group(1)) if m else 0
    except FileNotFoundError:
        return None


def missing_acls(root: str) -> bool:
    """True when some file or folder of the GPO has no Windows ACL yet (made by us, not by Samba)."""
    paths = [root]
    for dirpath, dirs, names in os.walk(root):
        paths += [os.path.join(dirpath, n) for n in dirs + names]
    for p in paths:
        try:
            os.getxattr(p, NTACL_XATTR)
        except OSError:
            return True
    return False


def converge_one(db: SamDBLike, key: str, name: str, build: Builder, domain: str, ctx_base: BaseContext,
                 found: dict[str, GpoInfo], foreign: dict[str, str], cfg: Settings) -> tuple[str | None, bool, bool]:
    """Returns (guid or None, changed, acl_needed)."""
    import ldb

    info = found.get(key)
    if info is None:
        if name.lower() in foreign:
            warn(f"a GPO named '{name}' exists that SMP did not make: it is left alone and the SMP baseline of this kind is NOT applied (rename or delete it, then restart the domain controller)")
            return None, False, False
        info = create_gpo(db, key, name, domain)
    guid = info["guid"]
    root = os.path.join(SYSVOL, domain, "Policies", guid)
    ctx: Context = {**ctx_base, "guid": guid}
    files, machine_ext, user_ext = build(cfg, ctx)
    machine_ext_s, user_ext_s = ext_string(machine_ext), ext_string(user_ext)

    have = disk_tree(root) if os.path.isdir(root) else {}
    changed_parts: set[str] = set()
    for rel in set(files) | set(have):
        if files.get(rel) != have.get(rel):
            changed_parts.add(rel.split("/", 1)[0])
    if info["machine_ext"] != machine_ext_s:
        changed_parts.add("Machine")
    if info["user_ext"] != user_ext_s:
        changed_parts.add("User")

    changed = False
    if changed_parts:
        os.makedirs(os.path.join(root, "Machine"), mode=0o770, exist_ok=True)
        os.makedirs(os.path.join(root, "User"), mode=0o770, exist_ok=True)
        for rel in sorted(set(have) - set(files)):
            os.remove(os.path.join(root, rel))
        for rel, data in sorted(files.items()):
            if have.get(rel) != data:
                write_file(os.path.join(root, rel), data)
        prune_empty_dirs(root)
        changed = True

    version = read_gpt_version(root)
    new_version = info["version"] if version is None else version
    if changed_parts:
        low, high = new_version & 0xFFFF, new_version >> 16
        if "Machine" in changed_parts:
            low = (low + 1) & 0xFFFF
        if "User" in changed_parts:
            high = (high + 1) & 0xFFFF
        new_version = (high << 16) | low
    if version != new_version:
        write_file(os.path.join(root, "GPT.INI"), gpt_ini(new_version))
        changed = True

    msg: LdbMessage = ldb.Message()
    msg.dn = info["dn"]
    flag = ldb.FLAG_MOD_REPLACE
    unc = f"\\\\{domain}\\sysvol\\{domain}\\Policies\\{guid}"
    for attr, now, want in (
        ("versionNumber", str(info["version"]), str(new_version)),
        ("gPCMachineExtensionNames", info["machine_ext"], machine_ext_s),
        ("gPCUserExtensionNames", info["user_ext"], user_ext_s),
        ("gPCFileSysPath", info["path"], unc),
    ):
        if now != want:
            msg[attr] = ldb.MessageElement([want] if want else [], flag, attr)
    if len(msg) > 0:
        db.modify(msg)
        changed = True
    if changed:
        log(f"'{name}' brought to the baseline (version: computer part {new_version & 0xFFFF}, user part {new_version >> 16})")
    return guid, changed, changed or missing_acls(root)


def reset_sysvol_acls() -> None:
    r = subprocess.run(["samba-tool", "ntacl", "sysvolreset"], check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError("samba-tool ntacl sysvolreset failed: " + r.stdout.strip()[-400:])


def publish_stamp(domain: str) -> None:
    """With a second domain controller (SMP_DC_PEERS set): tell it SYSVOL is complete again. Written
    LAST, after the files and their permissions, because the replica copies SYSVOL only when the
    stamp says so (sysvol_sync.py). Never fatal: the stamp loop writes it a minute later anyway."""
    if not (os.environ.get("SMP_DC_PEERS") or "").strip():
        return
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        r = subprocess.run([sys.executable, "-I", os.path.join(here, "sysvol_sync.py"), "stamp-now", domain],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
        if r.returncode != 0:
            warn(f"the SYSVOL stamp for the second domain controller could not be written ({r.stdout.strip()[-200:]})")
        elif r.stdout.strip():
            print(r.stdout.strip(), flush=True)
    except (OSError, subprocess.TimeoutExpired) as e:
        warn(f"the SYSVOL stamp for the second domain controller could not be written ({e})")


# ---- linking -----------------------------------------------------------------------


def parse_gplink(text: str) -> list[tuple[str, str]]:
    """'[LDAP://cn={G},cn=policies,cn=system,DC=x;0][...]' -> list of (dn, options)."""
    return re.findall(r"\[LDAP://([^;\]]*);([0-9]+)\]", text, re.IGNORECASE)


def link_one(db: SamDBLike, ou_dn: str, gpo_guid: str, base_dn: str) -> LinkResult:
    """Returns 'linked', 'present' or 'no OU'."""
    import ldb

    try:
        res = db.search(base=ou_dn, scope=ldb.SCOPE_BASE, attrs=["gPLink"])
    except ldb.LdbError as e:
        if e.args[0] == ldb.ERR_NO_SUCH_OBJECT:
            return "no OU"
        raise
    cur = _one(res[0], "gPLink")
    needle = f"cn={gpo_guid.lower()},"
    if any(dn.lower().startswith(needle) for dn, _opts in parse_gplink(cur)):
        return "present"
    msg: LdbMessage = ldb.Message()
    msg.dn = res[0].dn
    msg["gPLink"] = ldb.MessageElement([f"[LDAP://cn={gpo_guid},cn=policies,cn=system,{base_dn};0]{cur}"], ldb.FLAG_MOD_REPLACE, "gPLink")
    db.modify(msg)
    return "linked"


# ---- settle ------------------------------------------------------------------------


def write_applied(path: str, repair_agent: bool) -> None:
    """Tell the server what settle applied. Only when it changed; a temp file and a rename, so the server never reads half
    of it. The folder is the server's: no link is followed, and nothing is written when the folder is missing (no queue)."""
    body = json.dumps({"repair_agent": repair_agent}).encode()
    if read_settings_file(path, SETTINGS_MAX_BYTES) == body or not os.path.isdir(os.path.dirname(path)):
        return
    tmp = os.path.join(os.path.dirname(path), "." + os.path.basename(path) + ".tmp")
    try:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "wb") as fh:
            fh.write(body)
        os.replace(tmp, path)
    except OSError as e:
        warn(f"cannot write {path}: {e}")


def of_domain(sids: Iterable[str], domain_sid: str) -> list[str]:
    """The SIDs of accounts of the domain domain_sid (S-1-5-21-a-b-c): never a PC's local account or another domain's."""
    if not re.fullmatch(r"S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}", domain_sid):
        return []
    prefix = domain_sid + "-"
    return [s for s in sids if SID_RE.fullmatch(s) and s.startswith(prefix)]


def settle(domain: str) -> int:
    try:
        cfg = read_settings(os.environ)
    except ConfigError as e:
        warn("not applied: " + str(e))
        return EXIT_CONFIG
    for n in cfg["notes"]:
        warn(n)
    db = open_samdb()
    base_dn = str(db.get_default_basedn())
    smp_ou = f"OU=SMP,{base_dn}"
    sids = role_group_sids(db, smp_ou)
    purged = of_domain(cfg["purged_sids"], str(db.get_domain_sid()))
    if len(purged) < len(cfg["purged_sids"]):
        warn(f"{len(cfg['purged_sids']) - len(purged)} SID(s) in the server's purged-users list are not of this domain: skipped")
    ctx_base: BaseContext = {
        "domain": domain, "students_ou": f"OU=Students,OU=Users,{smp_ou}",
        "guests_ou": f"OU=Guests,OU=Users,{smp_ou}", "disabled_ou": f"OU=Disabled,OU=Users,{smp_ou}",
        "admin_sids": [sids[n] for n in ADMIN_GROUP_NAMES if n in sids],
        "purged_sids": purged,
    }
    pending: list[str] = []
    missing = [n for n in ADMIN_GROUP_NAMES if n not in sids]
    if missing:
        pending.append("the group(s) {} in OU=Roles,{} (made by the directory sync; their local administrators entry follows)".format(", ".join(missing), smp_ou))

    found, foreign = find_gpos(db)
    guids: dict[str, str] = {}
    acl_needed, skipped = False, False
    for key, name, build, _ou in SPECS:
        guid, _changed, acl = converge_one(db, key, name, build, domain, ctx_base, found, foreign, cfg)
        acl_needed = acl_needed or acl
        if guid:
            guids[key] = guid
        else:
            skipped = True
    if acl_needed:
        reset_sysvol_acls()
        log("SYSVOL permissions rebuilt")
        publish_stamp(domain)

    for key, name, _build, ou in SPECS:
        if key not in guids:
            continue
        ou_dn = f"{ou},{smp_ou}"
        result = link_one(db, ou_dn, guids[key], base_dn)
        if result == "linked":
            log(f"'{name}' linked to {ou_dn}")
        elif result == "no OU":
            pending.append(f"{ou_dn} (made by the directory sync)")
    if pending:
        log("waiting for: " + "; ".join(pending))
        return EXIT_PENDING
    if skipped:
        return EXIT_CONFIG   # said above which GPO; nothing to retry
    log("baseline in place and linked")
    write_applied(APPLIED_FILE, cfg["repair_agent"])
    return EXIT_DONE


# ---- selftest ----------------------------------------------------------------------


def selftest() -> None:
    import tempfile

    here = os.path.dirname(os.path.abspath(__file__))
    global TEMPLATES
    TEMPLATES = os.path.join(here, "gpo")

    def check(cond: bool, what: str) -> None:
        if not cond:
            raise SystemExit("selftest FAILED: " + what)

    entries: list[RegEntry] = [("Software\\A", "V", REG_SZ, "50"), ("Software\\B", "D", REG_DWORD, 1)]
    blob = reg_pol(entries)
    check(parse_reg_pol(blob) == [("Software\\A", "V", 1, "50"), ("Software\\B", "D", 4, 1)], "Registry.pol round trip")
    check(blob == reg_pol(entries), "Registry.pol deterministic")
    check(reg_pol([]) == b"PReg\x01\x00\x00\x00", "empty Registry.pol is the header")
    try:
        from samba.dcerpc import preg
        from samba.ndr import ndr_unpack

        pf = ndr_unpack(preg.file, blob)
        check(pf.num_entries == 2 and pf.entries[0].valuename == "V" and pf.entries[1].data == 1, "samba parses our Registry.pol")
    except ImportError:
        pass
    check(ext_string([CSE_SCRIPTS, CSE_REGISTRY_MACHINE, CSE_SECURITY]) == "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}][{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}][{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]", "extension list")
    inf = gpt_tmpl(["S-1-5-21-1-2-3-1111"]).decode("utf-16")
    check("*S-1-5-21-1-2-3-1111__Memberof = *S-1-5-32-544\r\n" in inf and inf.startswith("[Unicode]"), "GptTmpl.inf")
    check(parse_gplink("[LDAP://cn={A},cn=policies,cn=system,DC=x;0][LDAP://cn={B},cn=policies,cn=system,DC=x;2]") == [("cn={A},cn=policies,cn=system,DC=x", "0"), ("cn={B},cn=policies,cn=system,DC=x", "2")], "gPLink parsing")

    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d, "gpo.json")
        env = {"SMP_GPO_SETTINGS_FILE": f}
        check(read_settings(env)["repair_agent"] is True, "no settings file = repair on")
        for body, want in ((b'{"repair_agent": false}', False), (b'{"repair_agent": true}', True), (b"{}", True), (b"not json", True), (b"[1]", True), (b'{"repair_agent": 0}', True)):
            with open(f, "wb") as fh:
                fh.write(body)
            check(read_settings(env)["repair_agent"] is want, f"settings file {body!r}")
        check(settings_sig(f) == hashlib.sha256(b'{"repair_agent": 0}').hexdigest() and settings_sig(f + ".x") == "none", "settings checksum")
        # only a plain file of at most SETTINGS_MAX_BYTES is read: a link, a FIFO (it would block) or a big file = none
        os.remove(f)
        target = os.path.join(d, "real.json")
        with open(target, "wb") as fh:
            fh.write(b'{"repair_agent": false}')
        os.symlink(target, f)
        check(read_settings(env)["repair_agent"] is True and settings_sig(f) == "none", "a link is not followed")
        os.remove(f)
        os.mkfifo(f)
        check(read_settings(env)["repair_agent"] is True and settings_sig(f) == "none", "a FIFO is not read")
        os.remove(f)
        with open(f, "wb") as fh:
            fh.write(b'{"repair_agent": false}' + b" " * SETTINGS_MAX_BYTES)
        check(read_settings(env)["repair_agent"] is True and settings_sig(f) == "none", "a big file is not read")
        # the purged users' SIDs: only well-formed domain account SIDs, sorted, each once
        pf = os.path.join(d, "purged-sids.json")
        penv = {"SMP_GPO_SETTINGS_FILE": f + ".none", "SMP_GPO_PURGED_SIDS_FILE": pf}
        check(read_settings(penv)["purged_sids"] == [] and all_settings_sig(penv) == "none", "no purged-users file = none")
        good: list[object] = ["S-1-5-21-10-20-30-1105", "S-1-5-21-10-20-30-1000", "S-1-5-21-10-20-30-1105", "S-1-5-21-4294967295-1-2-4294967295"]
        junk: list[object] = ["S-1-5-21-10-20-30-500", "S-1-5-21-10-20-30-999", "S-1-5-32-544", "S-1-5-21-10-20-30-1105\n", " S-1-5-21-10-20-30-1106",
               "S-1-5-21-10-20-30-\uff11\uff12\uff13\uff14", "S-1-5-21-4294967296-1-2-1000", "S-1-5-21-10-20-1000", "S-1-5-21-10-20-30-40-1000",
               "s-1-5-21-10-20-30-1107", "S-1-5-21-10-20-30-1108\" -x", 1105, None, ["S-1-5-21-10-20-30-1109"]]
        with open(pf, "w") as tf:
            json.dump({"sids": good + junk}, tf)
        pcfg = read_settings(penv)
        check(pcfg["purged_sids"] == ["S-1-5-21-10-20-30-1000", "S-1-5-21-10-20-30-1105", "S-1-5-21-4294967295-1-2-4294967295"], f"purged SIDs: {pcfg['purged_sids']!r}")
        check(any(f"{len(junk)} entries" in n for n in pcfg["notes"]), "skipped SIDs are noted")
        sig1 = all_settings_sig(penv)
        check(sig1 != "none", "the purged-users file is part of the checksum")
        for body in (b'{"sids": "S-1-5-21-10-20-30-1000"}', b"[]", b"x", json.dumps({"sids": ["S-1-5-21-10-20-30-1000"] * (PURGED_SIDS_MAX + 1)}).encode()):
            with open(pf, "wb") as fh:
                fh.write(body)
            check(read_settings(penv)["purged_sids"] == [], f"purged-users file {body[:40]!r} = none")
        check(all_settings_sig(penv) != sig1, "a changed purged-users file changes the checksum")
        os.remove(pf)
        os.symlink(target, pf)
        check(read_settings(penv)["purged_sids"] == [] and all_settings_sig(penv) == "none", "a link as the purged-users file is not followed")
    with tempfile.TemporaryDirectory() as d:
        af = os.path.join(d, "gpo-applied.json")
        for want in (False, True, True):
            write_applied(af, want)
            with open(af, "rb") as rf:
                check(json.loads(rf.read()) == {"repair_agent": want}, f"applied file says {want}")
        check(os.listdir(d) == ["gpo-applied.json"], "no temp file left behind")
        os.remove(af)
        os.symlink(os.path.join(d, "elsewhere"), os.path.join(d, ".gpo-applied.json.tmp"))
        write_applied(af, True)
        check(not os.path.exists(os.path.join(d, "elsewhere")) and read_settings_file(af, SETTINGS_MAX_BYTES) == b'{"repair_agent": true}', "a link in place of the temp file is not followed")
        write_applied(os.path.join(d, "no", "gpo-applied.json"), True)  # no folder: nothing, no error
        check(not os.path.exists(os.path.join(d, "no")), "no folder is not made")
    check(of_domain(["S-1-5-21-10-20-30-1000", "S-1-5-21-10-20-31-1000", "S-1-5-21-10-20-301-1000", "S-1-5-21-1-10-20-30-1000"], "S-1-5-21-10-20-30") == ["S-1-5-21-10-20-30-1000"], "only this domain's SIDs")
    check(of_domain(["S-1-5-21-10-20-30-1000"], "") == [] and of_domain(["S-1-5-21-10-20-30-1000"], "S-1-5-21-10-20") == [], "no or odd domain SID = none")
    cfg = read_settings({"SMP_GPO_SETTINGS_FILE": "/nonexistent/gpo.json"})
    check(cfg["staff_lock_minutes"] == 10 and cfg["cached_logons"] == 50 and cfg["profile_max_age_days"] == 30 and cfg["public_host"] == "" and cfg["repair_agent"], "defaults")
    for bad in ({"SMP_GPO_CACHED_LOGONS": "51"}, {"SMP_GPO_STAFF_LOCK_MINUTES": "-1"}, {"SMP_GPO_PROFILE_MAX_AGE_DAYS": "x"}, {"SMP_GPO_STAFF_LOCK_MINUTES": "99999999"}):
        try:
            read_settings(bad)
            check(False, f"bad knob accepted: {bad!r}")
        except ConfigError:
            pass
    check(read_settings({"SMP_PUBLIC_HOSTNAME": "SMP.School.hu."})["public_host"] == "smp.school.hu", "host name normalised")
    check(read_settings({"SMP_PUBLIC_HOSTNAME": 'a" b'})["public_host"] == "", "bad host name dropped")

    ctx: Context = {"domain": "ad.x.lan", "guid": "{G}", "students_ou": "OU=Students,OU=Users,OU=SMP,DC=ad,DC=x,DC=lan", "guests_ou": "OU=Guests,OU=Users,OU=SMP,DC=ad,DC=x,DC=lan", "disabled_ou": "OU=Disabled,OU=Users,OU=SMP,DC=ad,DC=x,DC=lan", "admin_sids": ["S-1-5-21-1-2-3-1111"], "purged_sids": []}
    files, mext, uext = wanted_computers({**cfg, "public_host": "smp.x.hu"}, ctx)
    check(sorted(files) == sorted([GPT_PATH_TMPL, GPT_PATH_SCRIPTS + "smp-agent-repair.ps1", GPT_PATH_SCRIPTS + "smp-profile-cleanup.ps1", GPT_PATH_SCRIPTS_INI, "Machine/Registry.pol"]), f"computer files: {sorted(files)!r}")
    ini = files[GPT_PATH_SCRIPTS_INI].decode("utf-16")
    check('-MaxAgeDays 30 -StudentsOu "OU=Students' in ini and '-DisabledOu "OU=Disabled,OU=Users,OU=SMP,DC=ad' in ini and '-GuestsOu "OU=Guests,OU=Users,OU=SMP' in ini and "-Server \"https://smp.x.hu\"" in ini and "\\\\ad.x.lan\\SysVol\\ad.x.lan\\Policies\\{G}\\Machine\\Scripts\\Startup\\" in ini, "scripts.ini")
    check(GPT_PATH_SCRIPTS + PURGED_SIDS_NAME not in files and "-PurgedSidsFile" not in ini, "no purged users = no list, no parameter")
    files, _, _ = wanted_computers(cfg, {**ctx, "purged_sids": ["S-1-5-21-1-2-3-1105", "S-1-5-21-1-2-3-1200"]})
    ini = files[GPT_PATH_SCRIPTS_INI].decode("utf-16")
    check(files[GPT_PATH_SCRIPTS + PURGED_SIDS_NAME] == b"S-1-5-21-1-2-3-1105\r\nS-1-5-21-1-2-3-1200\r\n"
          and '-DisabledOu "OU=Disabled,OU=Users,OU=SMP,DC=ad,DC=x,DC=lan" -PurgedSidsFile "\\\\ad.x.lan\\SysVol\\ad.x.lan\\Policies\\{G}\\Machine\\Scripts\\Startup\\smp-purged-sids.txt"' in ini,
          "purged users: the SID list next to the script, passed to it")
    files, _, _ = wanted_computers({**cfg, "public_host": "smp.x.hu", "repair_agent": False}, ctx)
    check(GPT_PATH_SCRIPTS + "smp-agent-repair.ps1" not in files and "smp-agent-repair" not in files[GPT_PATH_SCRIPTS_INI].decode("utf-16") and GPT_PATH_SCRIPTS + "smp-profile-cleanup.ps1" in files, "repair off leaves only the repair script out")
    files, mext, _ = wanted_computers({**cfg, "profile_max_age_days": 0}, {**ctx, "admin_sids": []})
    check(sorted(files) == sorted(["Machine/Registry.pol", GPT_PATH_SCRIPTS + "smp-profile-cleanup.ps1", GPT_PATH_SCRIPTS_INI]) and mext == [CSE_REGISTRY_MACHINE, CSE_SCRIPTS], "guest cleanup stays when the student one is off")
    check("-MaxAgeDays 0 -StudentsOu" in files[GPT_PATH_SCRIPTS_INI].decode("utf-16") and "-GuestsOu" in files[GPT_PATH_SCRIPTS_INI].decode("utf-16"), "students off = -MaxAgeDays 0, guests still passed")
    files, _, uext = wanted_guests(cfg, ctx)
    pol = parse_reg_pol(files["User/Registry.pol"])
    check(pol[:1] == parse_reg_pol(wanted_students(cfg, ctx)[0]["User/Registry.pol"]) and ("Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "DisableChangePassword", REG_DWORD, 1) in pol and uext == [CSE_REGISTRY_USER], "guests = students + DisableChangePassword")
    check([k for k, *_ in SPECS] == ["students", "guests", "staff", "computers"] and len({s[3] for s in SPECS}) == 4, "specs")
    files, _, _ = wanted_staff({**cfg, "staff_lock_minutes": 0}, ctx)
    check(files["User/Registry.pol"] == reg_pol([]), "staff lock off = empty policy")
    files, _, _ = wanted_staff(cfg, ctx)
    check(("Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop", "ScreenSaveTimeOut", REG_SZ, "600") in parse_reg_pol(files["User/Registry.pol"]), "staff lock 10 min = 600 s")

    with tempfile.TemporaryDirectory() as d:
        write_file(os.path.join(d, "Machine/Scripts/Startup/a.ps1"), b"x")
        check(disk_tree(d) == {"Machine/Scripts/Startup/a.ps1": b"x"}, "disk_tree")
        os.remove(os.path.join(d, "Machine/Scripts/Startup/a.ps1"))
        prune_empty_dirs(d)
        check(os.listdir(os.path.join(d, "Machine")) == [], "empty folders pruned")
    print("gpo.py selftest ok")


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "selftest":
        selftest()
        return 0
    if len(argv) == 2 and argv[1] == "sig":
        print(all_settings_sig(os.environ))
        return 0
    if len(argv) == 3 and argv[1] == "settle":
        try:
            return settle(argv[2].lower())
        except Exception as e:   # the caller only warns: logons keep working
            warn(f"failed: {type(e).__name__}: {e}")
            return EXIT_FAILED
    print(__doc__, file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv))
