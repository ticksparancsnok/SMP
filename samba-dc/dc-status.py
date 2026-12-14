#!/usr/bin/python3
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The primary domain controller's status file for the SMP server's "Domain controllers" panel.

Started by entrypoint.sh (`dc-status.py serve`) on the primary only, in the background next to Samba. It writes
/dc-share/dc-status.json (atomically, mode 644, read-only for the server): which controllers the domain has, who holds
the FSMO roles, and how replication with each partner is going. Once Samba answers, then every 5 minutes
(not before: a file of errors would replace the good one of the previous run). It needs no credentials: it runs as root in the container and asks the local DC.

    {"version": 1, "generated_at": "2026-12-14T15:08:22Z", "reporter": "DC",
     "dcs": [{"name": "DC", "dns_name": "dc.ad.example.org", "site": "Default-First-Site-Name", "ips": ["10.0.0.5"]}],
     "fsmo": {"SchemaMasterRole": "DC", ...7 roles...},
     "replication": [{"direction": "in" | "out", "partner": "DC2", "naming_context": "DC=ad,DC=example,DC=org",
                      "last_attempt": ISO Z | null, "last_success": ISO Z | null,
                      "consecutive_failures": 0, "last_error": ""}],
     "error": ""}

A part that fails (showrepl times out, say) is left empty and named in "error" (short, never a secret); the rest is
still written.

    dc-status.py serve        the loop (the entrypoint restarts it if it ever stops)
    dc-status.py once         one write, then exit
    dc-status.py selftest     offline checks of the pure parts (no Samba needed)
"""

import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime

OUT = "/dc-share/dc-status.json"
SAM_LDB = "/var/lib/samba/private/sam.ldb"
SMB_CONF = "/etc/samba/smb.conf"
INTERVAL = 300        # seconds between two writes
READY_WAIT = 600      # how long to wait for Samba before the second write anyway
CMD_TIMEOUT = 60
ROLES = ("SchemaMasterRole", "InfrastructureMasterRole", "RidAllocationMasterRole", "PdcEmulationMasterRole",
         "DomainNamingMasterRole", "DomainDnsZonesMasterRole", "ForestDnsZonesMasterRole")


def log(msg):
    print("smp-dc: status: " + msg, flush=True)


# ---- pure parts ---------------------------------------------------------------------


def iso_now():
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_from_samba(text):
    """'Mon Dec 14 15:08:22 2026 UTC' -> '2026-12-14T15:08:22Z'; NTTIME(0), garbage and non-strings -> None."""
    if not isinstance(text, str):
        return None
    parts = text.split()
    if len(parts) != 6 or parts[5] != "UTC":
        return None
    try:
        # the month and day names are parsed by hand: strptime's depend on the locale
        mon = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec").index(parts[1]) + 1
        h, m, s = (int(x) for x in parts[3].split(":"))
        return datetime(int(parts[4]), mon, int(parts[2]), h, m, s).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def partner_of(dsa):
    """'Default-First-Site-Name\\DC2' -> 'DC2' (the server name, as in dcs[].name)."""
    return str(dsa).rsplit("\\", 1)[-1]


def rdn_values(dn):
    """'CN=a,CN=b\\,c' -> ['a', 'b\\,c'] (the values of the RDNs; split on commas that are not escaped)."""
    return [r.split("=", 1)[-1] for r in re.split(r"(?<!\\),", dn)]


def ntds_server_and_site(dn):
    """'CN=NTDS Settings,CN=DC,CN=Servers,CN=Site,CN=Sites,CN=Configuration,...' -> ('DC', 'Site'); else ('', '')."""
    v = rdn_values(dn)
    if len(v) < 4 or not dn.lower().startswith("cn=ntds settings,"):
        return "", ""
    return v[1], v[3]


def parse_fsmo(text):
    """The output of `samba-tool fsmo show` -> {role: server name} for all 7 roles ('' = unknown owner)."""
    roles = dict.fromkeys(ROLES, "")
    for line in text.splitlines():
        role, sep, owner = line.partition(" owner: ")
        if sep and role.strip() in roles:
            roles[role.strip()] = ntds_server_and_site(owner.strip())[0]
    return roles


def build_replication(showrepl):
    """The dict of `samba-tool drs showrepl --json` -> the list for the status file."""
    out = []
    for key, direction in (("repsFrom", "in"), ("repsTo", "out")):
        for e in showrepl.get(key) or []:
            if e.get("is deleted"):
                continue
            fails = e.get("consecutive failures")
            fails = fails if isinstance(fails, int) and not isinstance(fails, bool) else 0
            out.append({
                "direction": direction,
                "partner": partner_of(e.get("DSA", "")),
                "naming_context": str(e.get("NC dn", "")),
                "last_attempt": iso_from_samba(e.get("last attempt time")),
                "last_success": iso_from_samba(e.get("last success")),
                "consecutive_failures": fails,
                "last_error": str(e.get("last attempt message", "")) if fails > 0 else "",
            })
    return out


# ---- Samba --------------------------------------------------------------------------


def text_of(v):
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)


def open_samdb():
    from samba.auth import system_session
    from samba.param import LoadParm
    from samba.samdb import SamDB

    lp = LoadParm()
    lp.load(SMB_CONF)
    return SamDB(url=SAM_LDB, session_info=system_session(lp), lp=lp)


def read_dcs():
    """-> (this DC's server name, [{name, dns_name, site, ips}]) from the local directory."""
    import ldb

    samdb = open_samdb()
    reporter = ntds_server_and_site(text_of(samdb.get_serverName()))[0]
    sites = ldb.Dn(samdb, "CN=Sites," + str(samdb.get_config_basedn()))
    dcs = []
    for m in samdb.search(base=sites, scope=ldb.SCOPE_SUBTREE, expression="(objectClass=nTDSDSA)", attrs=[]):
        name, site = ntds_server_and_site(str(m.dn))
        if not name:
            continue
        srv = samdb.search(base=m.dn.parent(), scope=ldb.SCOPE_BASE, attrs=["dNSHostName"])
        dns_name = text_of(srv[0]["dNSHostName"][0]) if srv and "dNSHostName" in srv[0] else ""
        dcs.append({"name": name, "dns_name": dns_name, "site": site, "ips": ips_of(dns_name)})
    return reporter, sorted(dcs, key=lambda d: d["name"])


def parse_host_a(text):
    """The output of `host -t A NAME SERVER` -> the addresses, in order."""
    return [line.rsplit(" ", 1)[1] for line in text.splitlines() if " has address " in line]


def ips_of(dns_name):
    """The A records in Samba's own DNS (what the PCs get), best effort. Not the resolver: the container's
    /etc/hosts maps the name to its Docker address."""
    if not dns_name:
        return []
    try:
        r = subprocess.run(["host", "-t", "A", "-W", "3", dns_name + ".", "127.0.0.1"], capture_output=True, text=True,
                           timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return parse_host_a(r.stdout) if r.returncode == 0 else []


def run_tool(args):
    r = subprocess.run(args, capture_output=True, text=True, timeout=CMD_TIMEOUT, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"exit {r.returncode}")
    return r.stdout


def collect():
    """-> the status dict. Every part is caught on its own; what failed is left empty and named in 'error'."""
    status = {"version": 1, "generated_at": iso_now(), "reporter": "", "dcs": [], "fsmo": dict.fromkeys(ROLES, ""),
              "replication": [], "error": ""}
    errors = []
    for part, work in (("directory", lambda: status.update(zip(("reporter", "dcs"), read_dcs()))),
                       ("fsmo", lambda: status.update(fsmo=parse_fsmo(run_tool(["samba-tool", "fsmo", "show"])))),
                       ("showrepl", lambda: status.update(replication=build_replication(
                           json.loads(run_tool(["samba-tool", "drs", "showrepl", "--json"])))))):
        try:
            work()
        except subprocess.TimeoutExpired:
            errors.append(f"{part}: timed out")
        except Exception as e:  # noqa: BLE001 - one part must not stop the others
            errors.append(f"{part}: {type(e).__name__}" + (f" ({e})" if isinstance(e, RuntimeError) else ""))
    if not status["reporter"]:
        status["reporter"] = socket.gethostname().upper()
    status["error"] = "; ".join(errors)
    return status


def write_atomic(path, data):
    tmp = os.path.join(os.path.dirname(path), f".{os.path.basename(path)}.{os.urandom(4).hex()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_status():
    status = collect()
    write_atomic(OUT, (json.dumps(status, indent=2) + "\n").encode("utf-8"))
    return status


def samba_ready():
    try:
        with socket.create_connection(("127.0.0.1", 389), timeout=2):
            return True
    except OSError:
        return False


def safe_write():
    """-> the file's 'error' text ('' = all parts worked); None when it could not be written at all."""
    try:
        s = write_status()
    except Exception as e:  # noqa: BLE001 - the loop must not die
        log("write failed: " + type(e).__name__)
        return None
    log("written" + (f" ({s['error']})" if s["error"] else ""))
    return s["error"]


def serve():
    waited = 0
    while waited < READY_WAIT and not samba_ready():
        time.sleep(2)
        waited += 2
    # port 389 answers before the RPC services do: try again soon rather than show an error for 5 minutes
    for _ in range(8):
        if safe_write() == "":
            break
        time.sleep(15)
    while True:
        time.sleep(INTERVAL)
        safe_write()


# ---- self test ----------------------------------------------------------------------


def selftest():
    fails = 0

    def check(name, got, want):
        nonlocal fails
        if got != want:
            print(f"FAIL {name}: got {got!r}, want {want!r}")
            fails += 1

    for text, want in (("Mon Dec 14 15:08:22 2026 UTC", "2026-12-14T15:08:22Z"),
                       ("Tue Jan  5 01:02:03 2027 UTC", "2027-01-05T01:02:03Z"),   # single-digit day, padded
                       ("NTTIME(0)", None), ("", None), ("garbage", None), ("Mon Foo 14 15:08:22 2026 UTC", None),
                       ("Mon Dec 14 25:08:22 2026 UTC", None), ("Mon Dec 14 15:08:22 2026 CET", None), (None, None), (5, None)):
        check("time " + repr(text), iso_from_samba(text), want)

    check("host A", parse_host_a("Using domain server:\nName: 127.0.0.1\n\nx.y has address 10.77.0.2\n"
                                  "x.y has address 10.0.0.9\nx.y has IPv6 address ::1\n"), ["10.77.0.2", "10.0.0.9"])
    check("host A none", parse_host_a("Host x.y not found: 3(NXDOMAIN)\n"), [])
    check("partner", partner_of("Default-First-Site-Name\\DC2"), "DC2")
    check("partner without site", partner_of("DC2"), "DC2")
    check("partner empty", partner_of(""), "")

    ntds = "CN=NTDS Settings,CN=DC,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=ad,DC=x,DC=y"
    check("ntds dn", ntds_server_and_site(ntds), ("DC", "Default-First-Site-Name"))
    check("not an ntds dn", ntds_server_and_site("CN=DC,CN=Servers,CN=S,CN=Sites,DC=x"), ("", ""))
    out = "\n".join(["SchemaMasterRole owner: " + ntds, "InfrastructureMasterRole owner: " + ntds.replace("CN=DC,", "CN=DC2,"),
                     "RidAllocationMasterRole owner: " + ntds, "PdcEmulationMasterRole owner: " + ntds,
                     "DomainNamingMasterRole owner: " + ntds, "DomainDnsZonesMasterRole owner: ",
                     "SomethingElse owner: " + ntds, "no colon here"])
    fsmo = parse_fsmo(out)
    check("fsmo keys", sorted(fsmo), sorted(ROLES))
    check("fsmo schema", fsmo["SchemaMasterRole"], "DC")
    check("fsmo infrastructure", fsmo["InfrastructureMasterRole"], "DC2")
    check("fsmo empty owner", fsmo["DomainDnsZonesMasterRole"], "")
    check("fsmo missing line", fsmo["ForestDnsZonesMasterRole"], "")

    nc = "DC=ad,DC=x,DC=y"
    ok = {"NC dn": nc, "DSA": "Default-First-Site-Name\\DC2", "last attempt time": "Mon Dec 14 15:08:22 2026 UTC",
          "last attempt message": "was successful", "consecutive failures": 0, "last success": "Mon Dec 14 15:08:22 2026 UTC",
          "is deleted": False}
    bad = {**ok, "DSA": "Default-First-Site-Name\\DC3", "last attempt message": "WERR_BAD_NETPATH", "consecutive failures": 3,
           "last success": "NTTIME(0)"}
    deleted = {**ok, "DSA": "Default-First-Site-Name\\DC4", "is deleted": True}
    rep = build_replication({"dsa": {}, "repsFrom": [ok, deleted, bad], "repsTo": [ok], "NTDSConnections": []})
    check("replication count", len(rep), 3)
    check("replication in", rep[0], {"direction": "in", "partner": "DC2", "naming_context": nc,
                                      "last_attempt": "2026-12-14T15:08:22Z", "last_success": "2026-12-14T15:08:22Z",
                                      "consecutive_failures": 0, "last_error": ""})
    check("replication failing", (rep[1]["partner"], rep[1]["consecutive_failures"], rep[1]["last_error"], rep[1]["last_success"]),
          ("DC3", 3, "WERR_BAD_NETPATH", None))
    check("replication out", (rep[2]["direction"], rep[2]["partner"]), ("out", "DC2"))
    check("replication on a single DC", build_replication({"dsa": {}, "repsFrom": [], "repsTo": [], "NTDSConnections": []}), [])
    check("replication of nothing", build_replication({}), [])

    print("selftest:", "ok" if not fails else f"{fails} FAILED")
    return 1 if fails else 0


def main(argv):
    cmd = argv[1] if len(argv) == 2 else ""
    if cmd == "serve":
        serve()
    elif cmd == "once":
        write_status()
    elif cmd == "selftest":
        return selftest()
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
