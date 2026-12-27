# The domain controller (`samba-dc`)

Directory sync is in [directory.md](directory.md), domain join in [domainjoin.md](domainjoin.md). Opt-in: nothing here runs unless the compose profile `domain` is enabled.

## What it is

`samba-dc` is a container that runs a Samba **Active Directory domain controller** for the school's Windows domain. It is one process tree (Samba's `samba` binary) that provides:

- Kerberos (88), password change (464),
- LDAP (389) and LDAPS (636), plus the global catalog (3268, 3269),
- SMB (445) for SYSVOL and NETLOGON (group policy, logon scripts),
- Windows RPC (135 and a pinned range, 49152 to 49200),
- DNS (53) for the AD zone only, and
- a time service for the PCs (UDP 123, `chrony`; see "Time").

Everything the domain needs is in **one Docker volume**, `sambadata`, mounted at `/var/lib/samba`: the databases, SYSVOL, `smb.conf`, `krb5.conf` and the TLS certificate. Back up that volume's content (see "Backups") and you have the domain.

Start it with `docker compose --profile domain up -d` (or `COMPOSE_PROFILES=...,domain` in `.env`; settings in `.env.example`, written by `install.sh`). The image is built from `samba-dc/` on first use.

Samba and Debian: the image is Debian 13 ("trixie") with Debian's own Samba packages, **Samba 4.22.11** (`4.22.11+dfsg-0+deb13u2`) when this was written. The base image is pinned by digest in `samba-dc/Dockerfile`, and so are the Samba packages (`samba-dc/apt-pins.txt`): a rebuild installs exactly those versions, a newer one only when the pins are refreshed on purpose (see "Upgrading Samba").

## Host requirements

- A **rootful Docker** engine, as for the rest of SMP. No privileged mode, no host network. The service needs these capabilities and nothing else: `NET_ADMIN` (its second address, the tunnel route and the nftables firewall), `CHOWN`, `DAC_OVERRIDE` and `FOWNER` (Samba sets owners and Windows permissions on SYSVOL and the databases), `SETUID` and `SETGID` (Samba and chrony switch users), `NET_BIND_SERVICE` (chrony refuses to start without it). All others are dropped and `no-new-privileges` is on. There is no `SYS_ADMIN`: see the trade-off below.
- The Docker host needs `nf_tables` (every current kernel has it) for the container's own firewall.
- **A file system with extended attributes** under `/var/lib/docker/volumes` (ext4, xfs, btrfs: all fine). SYSVOL stores its Windows permissions in extended attributes.
- **Time**: the host's clock is the reference. The container never sets its clock (`chronyd -x`). Keep the host synchronised (`timedatectl`).
- About 500 MB of disk for the image and the empty domain, plus the domain's growth (a few MB per thousand accounts).

### Why `user.NTACL` and no `SYS_ADMIN`

Samba keeps the Windows permissions of SYSVOL files in an extended attribute. By default that is `security.NTACL`, and writing `security.*` attributes needs `CAP_SYS_ADMIN` (without it provisioning fails with `ACCESS_DENIED`). `SYS_ADMIN` is a very broad capability, so the container uses Samba's documented alternative instead, `acl_xattr:security_acl_name = user.NTACL`, which an ordinary root process can write. The trade-off: a `user.*` attribute can be changed by whoever owns the file, with local file access. Nobody has a shell in this container and SMB access still goes through Samba's own permission checks, so this does not widen anything over the network. Two limits: the setting must never change for the life of a volume (the entrypoint writes it into every `smb.conf` it generates), and the volume's file system must support `user.*` attributes on files and directories (all common ones do; some network file systems do not).

## Settings (`.env`)

All are read by `install.sh` and passed through `docker-compose.yml`. The `Administrator`'s password is not a setting in `.env`: see "The Administrator password" below.

| Variable | Default | Meaning |
|---|---|---|
| `SMP_AD_DOMAIN` | none (required) | The AD domain's DNS name, like `ad.iskola.hu`. At least two labels, never `.local`. **It must differ from the SMP web hostname** (the PCs' resolver sends the whole AD zone to the DC, and the web hostname must keep resolving publicly). The realm is the same name in upper case; the DC is `dc.<domain>`. |
| `SMP_AD_NETBIOS` | none (required) | The NetBIOS domain name: at most 15 characters, `A-Z`, `0-9` and `-`. Not `DC`. |
| `SMP_DC_IP` | `10.77.0.2` | The one address PCs use for the DC. It is the A record of `dc.<domain>` and the target of every SRV record. In tunnel mode an address inside the tunnel subnet (`.2` to `.15`); in LAN mode a free LAN address of the Docker host. Never inside `SMP_DOCKER_SUBNET`, and not the tunnel gateway's own address. |
| `SMP_DC_LAN_ACCESS` | `off` | `off`, `allowlist` or `on`: who may reach the DC from the school LAN (below). |
| `SMP_DC_LAN_ALLOW` | empty | `allowlist` only: comma separated IPv4 addresses or networks (`192.168.1.50,192.168.2.0/24`), prefix 8 to 32, no host bits. |
| `SMP_AD_LOCKOUT_THRESHOLD` | `20` | Wrong passwords in a row before an account is locked. `0` = never lock. Whole number, 0 to 999. Applied at every start (below). |
| `SMP_AD_LOCKOUT_MINUTES` | `2` | How long a locked account stays locked, and after how long the count of wrong passwords restarts. Whole number of minutes, 1 to 99999 (never 0: that would lock until an administrator unlocks). |
| `SMP_GPO_STAFF_LOCK_MINUTES` | `10` | Baseline Group Policy: minutes of idle time before a **staff** user's Windows session locks. `0` = off. Whole number, 0 to 1440. See "Group Policy baseline". |
| `SMP_GPO_CACHED_LOGONS` | `50` | Baseline Group Policy: how many logons Windows remembers per PC (`CachedLogonsCount`). Whole number, 0 to 50 (Windows' maximum). |
| `SMP_GPO_PROFILE_MAX_AGE_DAYS` | `30` | Baseline Group Policy: a **student's** local profile unused for this many days is deleted at the PC's next start. `0` = the student rule is off (the script still clears leftover guest profiles). Whole number, 0 to 3650. |
| `SMP_PUBLIC_HOSTNAME` | empty | The SMP server's public name (the same variable as for the rest of the stack). The agent repair script downloads the agent from `https://<it>/downloads/smp-agent.exe`. Empty = no repair script. The Agent module's "Repair the agent at boot" setting (default on) can also leave it out: see "Group Policy baseline". |
| `SMP_DOCKER_SUBNET`, `SMP_WG_SUBNET` | `172.31.255.0/24`, `10.77.0.0/16` | The same values as for the rest of the stack; the firewall trusts these two networks. |
| `SMP_DC_PEERS` | empty | Only with a second DC: the other DC's host main LAN address and its `SMP_DC_IP`, comma separated. Those addresses may reach every port. See "Second domain controller". |
| `SMP_DC2_IP` | empty | SMP server only: the replicas' `SMP_DC_IP`, comma separated (at most 3), handed to LAN PCs after the first DC, in this order. |
| `SMP_DC_ROLE`, `SMP_DC_NAME`, `SMP_DC_PRIMARY_IP` | `primary`, `dc`, none | Only on the replica's host (`docker-compose.dc-replica.yml`): `replica`, its own name (for example `dc2`) and the first DC's `SMP_DC_IP`. |

### The Administrator password

The password of the domain's built-in `Administrator` is a **file**, not an environment variable: `secrets/ad_admin_password` in the install folder (next to `.env`; `install.sh` writes it when the domain is set up: one line, owner root, mode 600, and `upgrade.sh` never touches it). `docker-compose.yml` declares it as a compose secret, so the container sees it as `/run/secrets/ad_admin_password`. Consequences:

- **It is only read at the very first start**, when the domain is created, and must meet AD complexity: at least 8 characters and at least 3 of upper case, lower case, digits, symbols. One trailing newline is ignored. If the file is missing, empty or unreadable at that moment, or the password is too weak, the container prints `NOT STARTED: ...` naming the path; fix the file, then `docker compose --profile domain up -d`.
- After the domain exists the container does not need its content (a start where the file is empty works). **Compose still needs the file to exist** whenever the `domain` profile is active: without it `docker compose up` and `docker compose run samba-dc ...` (the restore) fail with `bind source path does not exist`. Stacks without the domain never look at it.
- `docker inspect` and `docker compose config` show the file's path but **not the password** (it is in no environment variable, argument or label of the container). The remaining known limit: **root on the Docker host can read the file**, and also the volume and the domain database (password hashes, Kerberos keys) behind it, so this hides the password from `docker inspect` and from non-root Docker users only. After the first start change the password inside the domain; the file is not used again.

A wrong setting is not a crash. The container prints `smp-dc: NOT STARTED: <what is wrong>` with the fix, reports unhealthy and waits. Fix `.env`, then `docker compose --profile domain up -d`.

### The domain cannot be renamed

The first start creates the domain from `SMP_AD_DOMAIN` and `SMP_AD_NETBIOS`. Later starts never create anything. If `.env` then names a different domain, the container refuses to start (`NOT STARTED: the domain in the volume is ...`) instead of creating a second one next to it or breaking the first. To really start a **new, empty** domain (every account and computer is lost): `docker compose --profile domain down`, remove the `sambadata` volume (`docker volume ls` shows its full name), start again.

## First start: provisioning

With no database in the volume, the entrypoint validates the settings and runs `samba-tool domain provision` (role `dc`, Samba's internal DNS, RFC 2307 attributes on, controller name `dc`). It takes about a minute (the health check allows three). It then writes `smb.conf` and `krb5.conf`, sets the `Administrator`'s password to never expire (it is the break-glass account; nobody logs in to this stack to change it), and starts Samba. If provisioning fails, the half-made state is deleted and the next start tries again. The same holds when the container is stopped **during** provisioning (or during a replica's join): the entrypoint writes `/var/lib/samba/.smp-setup-incomplete` before it starts and removes it when it has finished, and a start that finds the file deletes what that attempt left and provisions (or joins) again, instead of running a half-made domain. A volume without the file counts as finished (also one made by an older version).

The `Administrator` password is read from the secret file (see "The Administrator password") and reaches `samba-tool` through the environment of one short-lived process, never on a command line, and is never printed. After the domain exists, change the password inside the domain; the file is not used again.

## Addressing and firewall

No NAT. The design:

- The container has its Docker network address (say `172.31.255.x`) and a **second address, `SMP_DC_IP`**, which the entrypoint adds to its interface (`/32`, needs `NET_ADMIN`). Samba listens on every address (the SMP server will talk LDAPS to `samba-dc` by name) but **registers only `SMP_DC_IP`** in DNS: `dc.<domain>`, the domain's SRV records and the `DomainDnsZones` and `ForestDnsZones` names all point at it, never at the Docker address. (`samba_dnsupdate` ignores the `interfaces` setting, so `smb.conf` runs it as `samba_dnsupdate --current-ip=<SMP_DC_IP>`.) After `SMP_DC_IP` changes, the first start with the new value adds the new record and removes the old one within a minute.
- **Route to the tunnel.** The container routes the tunnel subnet through the `wg` gateway container (`ip route <SMP_WG_SUBNET> via <wg's address> src <SMP_DC_IP>`), so replies to the PCs go back through the tunnel with the right source address. The gateway's address comes from Docker's DNS (the service name `wg`) at start and **every 10 seconds** after, so a recreated gateway is picked up; when the gateway does not run, the route is removed and the DC keeps running (logged once per change). The gateway holds the reverse route, `SMP_DC_IP/32` via this container (see `docs/tunnel-gateway.md`).
- **The container's own firewall** (nftables, table `inet smp_dc`, input chain, default drop for everything new). It accepts: loopback; replies of established connections; sources in `SMP_DOCKER_SUBNET` (the SMP server) except the network's gateway, which is the Docker host itself and is where connections published on the host's ports seem to come from (it is treated like any LAN address below, so `off` drops it); sources in `SMP_WG_SUBNET` **but only when addressed to `SMP_DC_IP`** (the tunnel PCs; a packet from a spoofed tunnel address aimed at a published LAN port does not match); and, by `SMP_DC_LAN_ACCESS`:
  - `off`: nothing more. The DC is reachable through the tunnel and from the Docker network only. **No DC port is published on the host.**
  - `allowlist`: also the `SMP_DC_LAN_ALLOW` addresses and networks.
  - `on`: any source. Only right where the LAN is trusted (a fully local install): anyone on that LAN can reach Kerberos, LDAP and SMB, and can try passwords. Set the account lockout in the domain.

  A bad entry in `SMP_DC_LAN_ALLOW` stops the start (fewer rights on error, never more). If the firewall cannot be loaded the container does not start at all. Residual risk: the Docker-network rule trusts the source address; the host's reverse-path filtering and Docker's own rules stop foreign packets claiming a Docker address, but the DC does not check that itself.

### Who may add DNS names

Samba's zones let every signed-in account create new names in the AD zone (and `_msdcs`), as Windows does. A student account could then claim a free name, such as `wpad` (which browsers ask for a proxy), and point it at its own PC. So at every start the first DC removes that right from both zones (only administrators and the DC add names; PCs do not register themselves, dynamic DNS registration is off in the baseline). It also deletes a `wpad` or `isatap` name that an account under `OU=SMP` has created, and logs it. Both are no-ops once done. Existing domains get this at the first start after the upgrade.

### Who may add computers

AD lets every signed-in account add up to 10 computers to the domain (`ms-DS-MachineAccountQuota`), into `CN=Computers`: outside SMP's OUs, their Group Policy and SMP's view. SMP never needs that: its domain join makes each PC's account as `smp-sync`, with that account's own rights on `OU=SMP` ("The provisioning queue"). So the first DC sets the quota to **0** at every start (a replica gets it from the first DC). Domain administrators can still add computers. Existing domains get this at the first start after the upgrade; a PC that a user had joined by hand before stays in the domain.

### Connections without an account

`smb.conf` has `restrict anonymous = 2`: a connection over SMB/RPC without an account (a "null session") gets nothing, not even the domain's SID or its list of accounts. Anonymous LDAP is refused by Samba already. The PCs, the other DC and SMP always sign in, so nothing that works changes.

### Who can read the directory

Every signed-in account, a student's or a shared guest account included, can read the user and group objects of the domain over LDAP as AD allows by default: names, e-mail addresses, the class and role groups and their members. Writing is refused. SMP does not narrow this yet: AD's read rights come from the domain's default rights and from each object's own default security descriptor, and narrowing them (only the user's own object, the PCs, staff and `smp-sync` may read) has to be tested with Windows logons and Group Policy processing before it can be switched on for every school. Until then: keep the e-mail addresses in SMP empty where the domain does not need them, and treat the class lists in the domain as visible to every pupil.

### LAN mode

With `SMP_DC_LAN_ACCESS=on` or `allowlist`, `install.sh` adds `COMPOSE_FILE=docker-compose.yml:docker-compose.dc-lan.yml` to `.env`. That override **publishes the DC's ports on `SMP_DC_IP` of the Docker host** (never `0.0.0.0`): TCP and UDP 53, 88, 464 and 389; UDP 123; TCP 135, 389, 445, 636, 3268, 3269 and 49152 to 49200. UDP 389 is there because Windows finds a DC with a UDP "CLDAP ping". The RPC range is pinned to 49 ports in `smb.conf` (`rpc server dynamic port range`).

In LAN mode `SMP_DC_IP` must be a **free address of the host's LAN interface** (add it as a second address on the host, or use a reservation), not `10.77.0.2`. The tunnel keeps working: the gateway routes the same address to the container. Port 53 on `SMP_DC_IP` does not clash with the sinkhole, which binds only `SMP_SINKHOLE_IP:53`; keep the two addresses different.

Docker starts the DC even when `SMP_DC_IP` is **not** on the host (`install.sh` sets `net.ipv4.ip_nonlocal_bind=1`, so a late network at boot does not stop the DNS filter), but then nothing answers ARP for that address: the PCs get it from DNS, cannot reach the DC and every domain logon fails ("the domain isn't available"). A typo in `/etc/network/interfaces`, or an address that was never added, has the same effect. So every run of `install.sh` (which an upgrade does too; on a replica host `upgrade.sh` does it itself) checks `ip -o -4 addr` in LAN mode and prints a warning when `SMP_DC_IP` is missing. It is only a warning: nothing stops. Add the address to the interface permanently (`/etc/network/interfaces` or netplan) or correct `SMP_DC_IP` in `.env`, then `docker compose up -d samba-dc`.

## Time

Kerberos fails if a PC's clock is more than 5 minutes off. Windows domain members take their time from the DC through MS-SNTP, in which Samba signs the answers. The container runs `chronyd -x` next to Samba:

- `-x`: chrony never sets the container's clock (it cannot, and the Docker host keeps the time); it only serves it, as stratum 10 with no upstream (`local stratum 10`, `allow`; who may ask is the firewall's job).
- `ntpsigndsocket` points at Samba's `ntp_signd` directory (`ntp signd socket directory` in `smb.conf`), so a request from a domain member (a 68-byte packet with the machine's RID as key) is signed by Samba, and a plain NTP request is answered as usual.

PCs only use it once they are domain members; ask for it from a PC with `w32tm /stripchart /computer:<SMP_DC_IP>` once joined.

## LDAPS and the certificate

LDAPS (636) is for SMP's server (the directory sync); Windows PCs use Kerberos and signed LDAP on 389 and never look at this certificate.

**Samba's own certificate is not used.** Samba makes a "temporary autogenerated" certificate (`CN=DC.<domain>`, 3 years) with no `subjectAltName` and no `authorityKeyIdentifier`. Tested with Python 3.13: it is refused even with its CA pinned and the host name check off (`Missing Authority Key Identifier`), and modern Java and Go clients refuse it too. So at every start, before Samba starts, `samba-dc/tls-cert.py` makes (when missing or wrong) and renews:

| File in `/var/lib/samba/private/tls/` | Content |
|---|---|
| `smp-ca.key` | the private key of SMP's own CA (mode 600; only ever in this volume) |
| `ca.pem` | the CA certificate, `CN=SMP domain controller CA (<domain>)`, valid 15 years. **This is the file clients trust.** It is copied to `/dc-share/ca.pem` |
| `key.pem`, `cert.pem` | the server key and certificate: `CN=dc.<domain>` **and `subjectAltName` = `DNS:dc.<domain>`**, signed by that CA, valid 5 years |

These are the paths Samba reads by default, so `smb.conf` needs no `tls ...` lines. Only the name `dc.<domain>` is in the certificate.

- **How a client verifies it:** connect to `ldaps://dc.<domain>:636` (inside the compose network the alias resolves to the DC; see below), trust only `/dc-share/ca.pem`, and keep the host name check **on**. Tested with Python 3.13's `ssl` and with python-ldap (libldap, `OPT_X_TLS_REQUIRE_CERT = DEMAND`, `OPT_X_TLS_CACERTFILE=/dc-share/ca.pem`): it works with full verification, and fails (as it should) when connecting by IP address or without the CA file. Do not connect by IP address.
- **Renewal:** at every start the certificates are checked and replaced when they are missing, do not fit (another domain name, not signed by the CA, key mismatch, no `subjectAltName`) or have **less than 180 days** left. Only the server certificate is replaced when the CA is fine, so `ca.pem` stays the same for 15 years and clients need no update. A container that stays up for years re-checks once a day and restarts itself when a certificate has less than 30 days left (compose's `restart: unless-stopped` starts it again; this is skipped when the start could not make certificates at all). A client that reads `/dc-share/ca.pem` once and caches it must re-read it when the connection fails verification.
- **Backups and restore:** the files are part of the volume, so of the domain backups. A restored state that lacks them (an older backup) gets a new CA and certificate at its next start; `ca.pem` in `/dc-share` follows within the same start.
- If the certificate cannot be made (the start log says `could not set up the LDAPS certificate: ...`), Samba falls back to its own certificate: Windows and plain `ldapsearch` still work, a verifying client refuses it.
- To look at it: `docker compose --profile domain exec samba-dc python3 -I /smp/tls-cert.py check /var/lib/samba/private/tls <domain> 180` (exit 0 = fine, otherwise it says why); to force a new server certificate delete `cert.pem` in that directory and restart the container.
- **A second domain controller** (replica) makes **its own** pair the same way: its own CA (`CN=SMP domain controller CA <name> (<domain>)`, e.g. `dc2`) and a certificate for `<name>.<domain>`, in the same files of its own volume, renewed by the same rules. Its CA key stays on the replica and signs only that certificate; the first DC's CA key is never copied, and the first DC's CA does not verify the replica's certificate. The SMP server talks to the first DC only, so nothing needs the replica's CA today; a tool that wants to verify the replica's LDAPS copies its public CA once, on the replica's host: `docker compose exec samba-dc cat /var/lib/samba/private/tls/ca.pem` (the replica's start log names it). An older replica served Samba's own certificate; it gets its own at its next start (`./upgrade.sh` on that host restarts it). Its check command is the one above with the name at the end (`... <domain> 180 dc2`).

LDAP over plain 389 stays on (Windows needs it) but Samba requires signing there (`ldap server require strong auth = yes`): a simple bind on 389 is refused with `strongerAuthRequired: BindSimple: Transport encryption required` (tested). Also set by `smb.conf`: SMB signing mandatory, SMB1 off (minimum SMB2), NTLMv1 and LANMAN off.

## Service account and the share with the server

SMP's server manages the school's accounts in the domain (directory sync and passwords; see `docs/directory.md`) through one service account, **`smp-sync`**, made and kept by the DC's entrypoint. At every start (after the password policy, before Samba starts) it makes sure that this exists, so a restored backup, a changed `.env` or a lost share volume is put right by a restart. A failure here only logs a warning (`smp-dc: ... NOT ready`): the domain and the PCs' logons keep working.

**What `smp-sync` is.** A normal user in `CN=Users` (outside `OU=SMP` on purpose, so SMP's sync can never delete or move its own account), member of no privileged group, password never expires, not lockable (below). Rights, tested over LDAPS:

| Where | Rights |
|---|---|
| everything **below** `OU=SMP,<base DN>` (`(A;CIIO;GA;;;<SID>)`, inherited to all child objects at any depth, users and groups included) | full control: create, rename, move, delete OUs, users, groups and computers; write every attribute; the extended right **Reset password** (`unicodePwd`, `pwdLastSet=0`); group membership |
| `OU=SMP` itself (`(A;;CCDCLCRPLO;;;<SID>)`) | list, read, create and delete children only: it cannot delete, rename, move or re-permission `OU=SMP`, nor link a group policy to it |
| anything else (Administrator, `CN=Users`, the domain root, built-in groups) | nothing: every change is refused with `insufficientAccessRights` (tested: modify and reset the password of Administrator, create in `CN=Users`, add itself to `Domain Admins`, modify its own account) |

**The share `/dc-share`** (compose volume `dcshare`, **read-write in `samba-dc`, read-only in `server`**), rewritten at every DC start, written atomically (temporary file, then rename):

| File | Mode, owner | Content |
|---|---|---|
| `sync-password` | `600`, uid 10001 (the `server` container's user) | `smp-sync`'s password: 40 random letters and digits, no newline. Kept across restarts; **made again** when the file is missing, too short or too weak (then the AD account is set to the new password in the same start). At every start the AD account is set to the file's content, so a password changed in the domain behind its back is put right too |
| `ca.pem` | `644`, root | the CA certificate to trust for LDAPS (above) |
| `info.json` | `644`, root | `{"domain": "ad.example.hu", "base_dn": "DC=ad,DC=example,DC=hu", "netbios": "EXAMPLE", "sync_user": "smp-sync", "smp_ou": "OU=SMP,DC=ad,DC=example,DC=hu", "ldap_url": "ldaps://dc.ad.example.hu:636"}` |

The server gets the folder as `SMP_AD_SHARE_DIR=/dc-share`. **`ca.pem` and `info.json` are written before Samba starts** (about 10 seconds after the container starts on a fresh domain, measured), together with the password, so a client that waits for `info.json` finds all three. Re-read the files when a connection fails, not only once at startup (the password is replaced when the file was lost).

**How the server connects.** The service `samba-dc` has the network alias **`dc.${SMP_AD_DOMAIN}`** in the compose network, so the server resolves the name that is in the certificate. Connect to `ldaps://dc.<domain>:636`, bind as **`smp-sync@<domain>`** (the UPN; `TESTNB\smp-sync` works too) with simple authentication and the password from `sync-password`, trust only `ca.pem`, host name check on. Python with python-ldap:

```python
conn = ldap.initialize("ldaps://dc.ad.example.hu:636")
conn.set_option(ldap.OPT_X_TLS_CACERTFILE, "/dc-share/ca.pem")
conn.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_DEMAND)
conn.set_option(ldap.OPT_X_TLS_NEWCTX, 0)  # last: applies the TLS options to this connection
conn.simple_bind_s("smp-sync@ad.example.hu", open("/dc-share/sync-password").read().strip())
```

Setting a password: `unicodePwd` takes the password in double quotes, UTF-16LE, over LDAPS only; `userAccountControl` can be set in the same add (`512` = enabled). Both `modify_password` (the extended operation) and a replace of `unicodePwd` work; `pwdLastSet = 0` makes the user change it at the next logon.

**`dcshare` needs no backup.** Everything in it is derived from the domain volume and rewritten at every start; lose it (or restore the domain from a backup) and the next DC start makes a new password and sets it in the domain. Nothing else reads it besides the server.

### The status file

The primary also writes **`/dc-share/dc-status.json`** (mode `644`, atomically) for the SMP server's "Domain controllers" panel: which controllers the domain has, who holds the FSMO roles, and whether replication with each partner works. `samba-dc/dc-status.py` writes it once Samba answers, then every 5 minutes (a replica writes nothing). It runs as root inside the container against the local DC and needs no password.

```json
{"version": 1, "generated_at": "2026-12-14T15:08:22Z", "reporter": "DC",
 "dcs": [{"name": "DC", "dns_name": "dc.ad.example.org", "site": "Default-First-Site-Name", "ips": ["10.0.0.5"]}],
 "fsmo": {"SchemaMasterRole": "DC", "InfrastructureMasterRole": "DC", "RidAllocationMasterRole": "DC",
          "PdcEmulationMasterRole": "DC", "DomainNamingMasterRole": "DC",
          "DomainDnsZonesMasterRole": "DC", "ForestDnsZonesMasterRole": "DC"},
 "replication": [{"direction": "in", "partner": "DC2", "naming_context": "DC=ad,DC=example,DC=org",
                  "last_attempt": "2026-12-14T15:08:22Z", "last_success": "2026-12-14T15:08:22Z",
                  "consecutive_failures": 0, "last_error": ""}],
 "error": ""}
```

`dcs` are the servers of the directory that have an NTDS Settings object (`ips`: the name's A records in Samba's own DNS, what the PCs get; best effort, `[]` if the lookup fails). `fsmo` maps each role to its holder's server name (`""` = unknown). `replication` comes from `samba-tool drs showrepl --json`: `direction` is `in` (this DC pulls from the partner) or `out`; times are UTC, `null` for never; `last_error` is filled only while `consecutive_failures` is above 0; deleted links are left out; on a single DC it is `[]`. If one part fails (showrepl timing out, say), the rest is still written and `error` names the part and a short reason, never a secret. Inspect it with `docker compose --profile domain exec samba-dc cat /dc-share/dc-status.json`; the logs show a `smp-dc: status:` line per write. Tests: `python3 -I samba-dc/dc-status.py selftest` (offline) and the image tests (`samba-dc/tests/run.sh`, `replica.sh`).

### Password and lockout policy

Set at every start from `.env` (the table above), so the domain's values cannot drift: complexity **off** (SMP's own password rule is the one users meet; enforcing strong passwords on both sides is a later option), **at least 8 characters**, minimum and maximum password age 0 (**passwords never expire**: schools reset them through SMP; a one-time password that expired unused is taken away by SMP's directory sync, see `docs/directory.md`), history 0 (SMP sets one-time passwords; a history would refuse a reset to a password used before). **Lockout:** after `SMP_AD_LOCKOUT_THRESHOLD` (default 20) wrong passwords a user is locked for `SMP_AD_LOCKOUT_MINUTES` (default 2); the count restarts after the same time. The threshold is high and the time short on purpose: a whole class sharing one wrong password, or a student guessing at another's account, must not keep anyone locked out for a lesson. `0` turns lockout off. The SMP server reads the same two values (`docker-compose.yml` passes them to it): with the directory module it allows fewer failed portal logins per name than the threshold and locks a name for longer than the minutes, so its own lockout always comes first (`docs/security.md`, "Login throttling"). Verified with a threshold of 4: the fifth bind of a user was refused with `data 775` (locked) and the correct password then also failed until the time ran out or an administrator unlocked it.

**`smp-sync` cannot be locked out.** A fine-grained policy (`smp-sync-pso`, precedence 10, threshold 0) applies to it, so wrong passwords sent to the LDAP port by anyone cannot lock the directory sync out (tested: 10 wrong binds, then the right password works).

**Unlocking an account** (it is locked when a bind says `data 775`, or `lockoutTime` is not 0):

```sh
docker compose --profile domain exec samba-dc samba-tool user unlock <username>
```

(`samba-tool user show <username> --attributes=lockoutTime,badPwdCount` shows the state.)

## The provisioning queue (offline domain join)

To join a PC to the domain without any connection to the DC at join time, the SMP server needs a **computer account in the PC's room OU** and an **offline-join file** (the `djoin` blob). The server does not talk to Samba's RPC itself: it asks the DC through a small file queue on a second shared volume, like the gateway's `peers.json`. The worker is `samba-dc/dc-jobs.py`, started by the entrypoint next to Samba (in the background; restarted after a minute if it ever stops). It only runs when the volume is mounted.

A PC is only provisioned (and only offered its blob) while an Agent DNS policy applies to it: without the agent's resolver Windows asks the LAN sinkhole, which has no AD zone, so no domain user could log on. Until then the join shows `needs_agent_dns`, and it goes on by itself once the policy is assigned. A PC that is already joined is not touched. For the same reason the Agent DNS policy must keep applying once the PC is joined: while a Domain join policy is assigned (and the Domain feature is on), an Agent DNS assignment with a schedule or an end date is refused (`agentdns.timed_with_domain_join`), and so is assigning Domain join while such an Agent DNS assignment exists. Timed Agent DNS assignments made before this check stay as they are: delete them and assign Agent DNS without a schedule if the school's PCs are joined.

**The volume `dcjobs-tmpfs`** (in memory, see [domainjoin.md](domainjoin.md)) is mounted **read-write** at **`/dc-jobs`** in `samba-dc` and in `server` (`SMP_AD_JOBS_DIR=/dc-jobs`). The DC creates, at every start:

| Path | Owner, mode | Who writes | Content |
|---|---|---|---|
| `/dc-jobs` | root, `711` | (the DC) | only traversable: the server can neither list nor write here |
| `/dc-jobs/requests/` | uid 10001 (the server), `700` | the server | `<id>.json` request files |
| `/dc-jobs/results/` | uid 10001, `700` | the DC (the server deletes) | `<id>.json` result files |

**Request**, written by the server **atomically**: a temporary file whose name starts with `.` in `requests/`, then a rename to `requests/<id>.json`. The DC ignores dot files. `<id>` is 32 lower-case hex digits (`[a-f0-9]{32}`, e.g. `uuid4().hex`).

```json
{"machine_name": "WIN-10-TESTPC",
 "ou_dn": "OU=Room 101,OU=Main,OU=Computers,OU=SMP,DC=ad,DC=example,DC=hu",
 "reuse": false,
 "expect_sid": null,
 "owner": "<the device's id in SMP, a lower-case UUID>"}
```

`expect_sid` (a domain SID or `null`) is the SID of the account the server already gave this PC; `owner` is the asking device. Both decide whether an existing account may be reused (step 2), and `owner` is the tag the DC puts on every account it makes.

**Result**, written by the DC atomically (temporary dot file, then rename) to `results/<id>.json`, mode `600`, owner uid 10001:

```json
{"ok": true, "machine_name": "WIN-10-TESTPC",
 "dn": "CN=WIN-10-TESTPC,OU=Room 101,OU=Main,OU=Computers,OU=SMP,DC=ad,DC=example,DC=hu",
 "sid": "S-1-5-21-...-1104",
 "savefile_b64": "<base64 of the exact bytes of the offline-join file>",
 "warning": null}
{"ok": false, "error": "<one line, English, no secrets>", "code": "name_taken"}
```

`savefile_b64` is the file `net offlinejoin provision savefile=...` writes, **byte for byte**: UTF-16LE text with a byte-order mark (`FF FE`), and inside it the ODJ blob in base64. That is the file `djoin /requestodj /loadfile` takes. A caller that wants the raw blob (for `NetRequestOfflineDomainJoin`) decodes the UTF-16 text and then the base64 inside it. The server polls `results/<id>.json` (the DC answers within about 2 to 4 seconds), reads it, **deletes it**, and keeps the blob no longer than the join needs. `machine_name` is echoed as the request wrote it (AD compares names without regard to case; for a reused account the stored upper/lower case stays). `dn` and `sid` are read back from the domain, so they are the account's truth (after a reuse it may be another room than before: see below). `warning` is a one-line note when a step after the password reset failed (the account could not be moved, read back or tagged): the file is handed out all the same. `code` is only ever `name_taken`.

**What the DC does** (a request at a time, in file-name order, polling every 2 seconds; while Samba is not yet answering on port 389, requests wait):

1. Open the file safely (no symlinks, a regular file, at most 4 KiB) and **validate strictly**. Anything wrong gives `ok: false` with a one-line reason and **no account is touched**:
   - the file name is `<id>.json` with a valid id (a bad id still gets a result, under its own name, when that name is plain letters, digits, `-` and `_`; otherwise the file is only deleted);
   - JSON object, `machine_name` a **NetBIOS computer name**: 1 to 15 of `A-Z a-z 0-9 -`, not all digits, no leading or trailing `-`; `reuse` absent or a JSON boolean (absent = false); `expect_sid` absent, `null` or a domain SID (`S-1-5-21-...`); `owner` absent or a device id;
   - `ou_dn` parses as a distinguished name and lies **under `OU=Computers,OU=SMP,<base DN>`**, or is that OU itself (computers directly in it). It is compared RDN by RDN from the root, case-insensitive, every extra RDN must be `OU=` (at most 8 levels, values up to 64 characters). Only single-valued RDNs and RFC 4514 escapes are accepted (`\,` for a comma in a room name, `\2c`, ...); control characters, hex-string values, unescaped specials, leading or trailing spaces and bad UTF-8 are refused, so an escaping trick cannot move the account outside the tree. The DC passes Samba its own **canonical re-written form** of the DN, not the text it was sent;
   - the OU exists (`the organizational unit does not exist` otherwise).
2. Look the name up in the whole domain (`sAMAccountName=<NAME>$`):
   - nothing there: provision (a `reuse: true` for a name that does not exist is just a normal join);
   - **something there, and it is not a computer account below `OU=Computers,OU=SMP`** (the DC itself, an account of another kind, a PC in `CN=Computers`): error, never touched;
   - a computer account below `OU=Computers,OU=SMP` that is **not proven to be the requester's** (its SID is not `expect_sid`, and its `adminDescription` is not `smp-device:<owner>`): error with `code: name_taken`, nothing changed (`docs/domainjoin.md`, "One PC per account");
   - the account is the requester's and `reuse: false`: error (`the computer account already exists ...`);
   - the same and `reuse: true`: **move it into the requested OU** if it is in another one (a failure only adds a `warning`), then provision with Samba's `reuse` option (re-uses the account and sets a **new machine password**, so a PC that was joined with an older blob can no longer log on with its old secret). A new or reused account is tagged `smp-device:<owner>`.
3. Run `net offlinejoin provision domain=<REALM> machine_name=<name> machine_account_ou=<OU> dcname=dc.<domain> savefile=<tmp> [reuse] -U smp-sync@<domain>`. **The password is `smp-sync`'s, read from `/dc-share/sync-password`, and goes in through the `PASSWD` environment variable of that one process, never on a command line.** The account is therefore made with `smp-sync`'s rights, not Administrator's. A run longer than 2 minutes is stopped (`provisioning timed out`).
4. The savefile is written to a mode-700 directory on **tmpfs** (`/dev/shm/smp-dc-jobs`, so the machine password never reaches a disk), read, and **deleted at once**; at DC start leftovers of a crashed run are removed too.
5. Write the result, then delete the request file (**always**, also for invalid and failed ones).
6. Results the server never collected are deleted **after 15 minutes**, as are stale dot files in both folders.

**Logging.** One line per request: `smp-dc: jobs: <id> <machine name> ok` or `... error: <reason>` (`-` instead of the name when the request was not valid enough to have one). Never the savefile, the password or the request's content.

**Why this is safe**
- Only `samba-dc` and `server` mount `dcjobs-tmpfs`. A docker named volume is not reachable from the host network, the LAN or the tunnel; nothing else can place a request or read a result.
- A compromised server can at worst ask for computer accounts in OUs below `OU=Computers,OU=SMP`: the DC validates every request itself, and `smp-sync`'s rights (full control of `OU=SMP` below the OU itself, nothing elsewhere, see "Service account") limit it again at the domain, whatever the DC's code does. Tested: `net offlinejoin provision` as `smp-sync` into `CN=Computers` or `OU=Domain Controllers` is refused by the domain; into a room OU works.
- The DC (root) opens request files without following symlinks and only regular files, and writes results through directory file descriptors with exclusive creation, so a file or link the server places cannot make the DC read or write elsewhere.
- **The result holds a machine password until the server reads it**: the blob is as good as the account until the PC has joined with it or the password is reset again. Hence mode 600, 15-minute expiry, and the server deleting the file on read. The volume needs **no backup** and holds nothing worth keeping.
- If the DC stops between creating the account and writing the result, the request file is still there at the next start and runs again: the account then exists, and the answer is `the computer account already exists` unless the request asked for `reuse`. The server decides (it may simply ask again with `reuse: true`).

**Tests.** `python3 -I samba-dc/dc-jobs.py selftest` runs the validation offline (no Samba needed). By hand: write a request as the server would and watch the result:

```sh
docker compose --profile domain exec samba-dc samba-tool ou create "OU=Computers,OU=SMP,<base DN>"   # and the building/room OUs below
docker compose exec server python -c "
import json,os,uuid;i=uuid.uuid4().hex;d='/dc-jobs/requests/';open(d+'.'+i,'w').write(json.dumps({'machine_name':'TESTPC','ou_dn':'OU=Computers,OU=SMP,<base DN>','reuse':False}));os.rename(d+'.'+i,d+i+'.json');print(i)"
docker compose logs samba-dc | grep 'jobs:'
```

## Group Policy baseline

At every start the DC makes **four SMP-managed Group Policy objects (GPOs)** equal to SMP's baseline and links them to the OUs the SMP server's directory sync makes. The work is `samba-dc/gpo.py` (called by the entrypoint); the scripts the PCs run are `samba-dc/gpo/*.ps1`.

**Windows behaviour is not lab-tested yet.** What is verified (below) is the DC side: the GPOs, their files and permissions in SYSVOL, the links, and that Samba parses the policy files. That a Windows PC then applies them (and the two startup scripts do their job on one) is still to be tested in the lab.

| GPO | Linked to | What it sets |
|---|---|---|
| `SMP Baseline - Students` | `OU=Students,OU=Users,OU=SMP` (user policy) | **Only** Control Panel and Settings are blocked: `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer` `NoControlPanel` = 1. |
| `SMP Baseline - Guests` | `OU=Guests,OU=Users,OU=SMP` (user policy) | The students' setting (Control Panel and Settings blocked) plus `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System` `DisableChangePassword` = 1 (no "Change a password" on Ctrl+Alt+Del: a guest account's password is shared and fixed). |
| `SMP Baseline - Staff` | `OU=Staff,OU=Users,OU=SMP` (user policy) | The Windows session locks after `SMP_GPO_STAFF_LOCK_MINUTES` idle minutes: a password-protected screen saver (`HKCU\Software\Policies\Microsoft\Windows\Control Panel\Desktop`: `ScreenSaveActive` `1`, `ScreenSaverIsSecure` `1`, `ScreenSaveTimeOut` in seconds, `SCRNSAVE.EXE` `scrnsave.scr`, all `REG_SZ` as the ADMX says). With `0` the policy is empty. This is what protects a staff session left open on a shared PC (SMP's own lock does not apply to it). |
| `SMP Baseline - Computers` | `OU=Computers,OU=SMP` (computer policy; the room and building OUs below it inherit) | `CachedLogonsCount` = `SMP_GPO_CACHED_LOGONS` (`HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon`, `REG_SZ`); dynamic DNS registration off (`HKLM\Software\Policies\Microsoft\Windows NT\DNSClient` `RegistrationEnabled` = 0: PCs need not be resolvable by name, and the agent's resolver drops the updates anyway); `SyncForegroundPolicy` = 1 (wait for the network at startup and logon; the agent sets it at join too); `NegativeCachePeriod` = 5 (`HKLM\Software\Policies\Microsoft\Netlogon\Parameters`: a failed DC lookup, for example while the tunnel is still coming up, is remembered for 5 s instead of Windows' 45 s); the **local administrators** entry; and two **startup scripts**. |

Student restrictions are user policy on the student OU on purpose: on a shared PC a student is restricted and a teacher is not, whatever the computer.

**Local administrators.** `SMP-Admins` and `SMP-UnitManagers` (OU=Roles) become members of the PCs' local `Administrators` group (Restricted Groups, "this group is a member of": `GptTmpl.inf`, security extension). It is **additive**: nobody is removed from the local group, so the PC's own local administrator (break-glass) stays. Building managers and everyone else get no local rights. The groups are named **by SID** (like GPMC writes them), not by name: the PC then needs no name lookup, and the name cannot be ambiguous. The price: the groups must exist when the GPO is built, and they are the directory sync's, so they appear only after its first run. Until both exist the entry is left out and the DC retries in the background (below); if a role group is ever deleted and re-created (new SID), restart the DC to rebuild the entry. The lookup only looks below `OU=Roles,OU=SMP`, so a same-named group elsewhere cannot become a local administrator.

**Startup scripts** (computer GPO; they run as SYSTEM at every boot, one after the other, and write to `C:\Program Files\SMP\gpo\`, where only administrators can create folders; a folder there that is a link is not used. Older versions wrote to `C:\ProgramData\SMP\gpo\`: that folder is no longer used and can be deleted). Both are run as `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \\<domain>\SysVol\...` through `scripts.ini` (the Scripts client extension), not `psscripts.ini`: this way the arguments and the execution policy are explicit instead of whatever the PC's policy says. Both always exit 0 and only log, so a failure never blocks a boot.
- `smp-profile-cleanup.ps1` (`SMP_GPO_PROFILE_MAX_AGE_DAYS`; log `profile-cleanup.log`) deletes local profiles of students that were not used for that many days. A profile is deleted only if it is **not loaded**, not a system profile, its SID is a domain SID that the PC resolves **right then** (as the computer account, over ADSI) to an account **currently below `OU=Students,OU=Users,OU=SMP`**, and the newest sign of use (last use time, profile load and unload time) is older than the limit. Staff, disabled accounts (they are in `OU=Disabled`), local accounts, and every SID that cannot be resolved (no contact with the DC, an account purged already) are never touched. **Users deleted in SMP** are a rule of their own: their accounts stay, disabled, in `OU=Disabled,OU=Users,OU=SMP` with the description `deleted in SMP on <date>` until `deleted_retention_days` (default 30) ends, and a profile whose account is such a one is deleted at the next boot **whatever its age** (`-DisabledOu`; never while loaded). A PC that is not started in that time is handled after the purge: the server writes the SIDs of the users the directory sync purged in the last **180 days** (from the `directory.user.purge` audit entries, which keep the SID; at most the newest 2000; fewer when the audit log retention is shorter) to `/dc-jobs/settings/purged-sids.json` (`{"sids": [...]}`, next to `gpo.json`, same folder, written at the server's start and every minute while it differs). `gpo.py` reads it with the same rules as `gpo.json` (a plain file only, here of at most 256 KB; more than 2000 entries or a malformed file = none), keeps only entries in the form of a domain account's SID (`S-1-5-21-<a>-<b>-<c>-<RID>`, numbers within 32 bits, RID 1000 or more) **of this domain** (its domain SID), and puts them next to the script in the computer GPO (`Machine/Scripts/Startup/smp-purged-sids.txt`, one per line; the script gets `-PurgedSidsFile`; no SIDs = no file and no parameter). A change of the list raises the GPO's version like any other change. The script then deletes, **whatever its age** and never while loaded, a profile whose SID is on that list **and** for which a search of the computer's domain answers that no account has that SID any more; when the search fails (no contact with the DC) the profile is kept. `gpo.py sig` covers both files. Users who are only disabled in SMP, or have no role, are not touched. **Guests** are a further rule of the same script: a profile whose account resolves to `OU=Guests,OU=Users,OU=SMP` is deleted at the next boot **whatever its age** (a backstop for what the agent's wipe at logoff missed; still never while loaded). It runs even with `SMP_GPO_PROFILE_MAX_AGE_DAYS=0`, which only switches the student rule off (`-MaxAgeDays 0`).
- `smp-agent-repair.ps1` (needs `SMP_PUBLIC_HOSTNAME`; log `agent-repair.log`): if the `SMPAgent` service is missing, or it is stopped and its program file is gone (a power cut in the moment an agent update swaps the files), it downloads `https://<SMP_PUBLIC_HOSTNAME>/downloads/smp-agent.exe` (the public download of the SMP server; the TLS certificate is checked as usual, nothing is switched off; the file must be a Windows program of at least 1 MB) and runs `smp-agent.exe install --server https://<SMP_PUBLIC_HOSTNAME>`, which keeps the identity the PC already has when its state folder still exists, otherwise a new join request appears in SMP. If the service exists but is stopped (or disabled), it is set to automatic and started. So an agent that someone uninstalls on purpose comes back at the next boot: remove the PC from `OU=Computers` first if that is what you want.

  **Opt-out: "Repair the agent at boot".** A setting of the SMP server's `agent` module (Settings page, field `repair_agent_at_boot`, default **on**). Off: the DC leaves this script out of the computer GPO (the GPO's version is raised, the PCs drop it at their next policy refresh; the cleanup script stays). How the DC learns it: the server writes `{"repair_agent": false}` to `/dc-jobs/settings/gpo.json` of the queue volume (`settings/` is made by the primary DC at each start, owned by the server's user; the server writes it at its start, when the setting changes and again every minute while the file differs), `gpo.py` reads it at every `settle` (a plain file of at most 4 KB only: a link is not followed, a FIFO or a device is not read, so the server cannot make the DC's root wait or read something else; anything else counts as no file), and the entrypoint checks the file's checksum (`gpo.py sig`, with the same rules) every 30 seconds once the baseline is complete and runs `gpo.py settle` again when it changed, so a change reaches the GPO within about a minute. A missing, unreadable or malformed file means **on** (the old behaviour), so an older server or a DC without the queue volume is unaffected; with `SMP_PUBLIC_HOSTNAME` empty the script is left out whatever the setting says. **The DC answers:** after each complete `settle` (one that ends "baseline in place and linked") `gpo.py` writes `settings/gpo-applied.json` (`{"repair_agent": true|false}`: the value it applied; mode 0644, atomically, only when it changes; not in `results/`, which the server's queue sweep clears). The server reads it (`GET /api/v1/agent/dc-settings`, permission `core.settings.read`), and the Settings page shows "Not applied by the domain controller yet" under the Agent card while the file is missing or differs from the saved setting: a DC image older than 1.1.3 never writes it (rebuild the image), and a new one not before its first complete settle. The server never writes or removes this file.

### How it is kept equal

- The GPOs are **SMP-managed**: every start compares the files in SYSVOL byte for byte with what the baseline needs (Registry.pol, `GptTmpl.inf`, `scripts.ini`, the scripts) and the two extension lists in the directory. Different or extra files are replaced or removed, the part that changed (computer / user) gets its **version raised** (`GPT.INI` and `versionNumber`), so the PCs apply it again, and the SYSVOL permissions are rebuilt (`samba-tool ntacl sysvolreset`). **Nothing differs = nothing is written, no version changes**: a restart with unchanged settings is a no-op (verified). Changing a setting in `.env` and recreating the container raises the version and changes the value.
- **Do not edit these four GPOs**: an edit (also in GPMC) is overwritten at the next start. Put your own settings in **your own GPOs**. SMP only ever touches GPOs it made itself (they carry the marker `adminDisplayName` = `smp-baseline:<kind>`, so a rename in GPMC is fine; a GPO of someone else that already has one of the four names is left alone, the baseline of that kind is not applied and the log says so). The GPO's status flags and its links' options (disabled, enforced) are not touched.
- **Linking**: the GPO is added to the OU's `gPLink` when the OU exists and the GPO is not in the list yet; existing links (an admin's own) are never changed. A new link is placed at the **lowest** priority (the same place GPMC puts a new link). The OUs and role groups come from the directory sync, which may run long after the DC starts: the entrypoint retries in the background (30 seconds, five times, then every 2 minutes) until everything is in place (and, from then on, whenever the agent-repair setting's file changes); the log says what it waits for (`docker compose --profile domain logs samba-dc | grep 'gpo:'`). The link is only made once per container start: unlinking a baseline GPO lasts until the next start; to switch one off for good, set its link to "Link Enabled: No" in GPMC (kept as it is), or set its knob to the "off" value.
- The GPOs live in the `sambadata` volume (the directory and SYSVOL), so the domain backup holds them; after a restore the first start brings them back to the baseline.
- A wrong setting (`SMP_GPO_CACHED_LOGONS=99`) is not applied at all (the existing GPOs stay as they were) and the log says why. A failure in this step only warns: logons keep working.

### Adding your own policy

Install the Group Policy Management tools (RSAT) on a Windows PC in the domain and log on as the domain's `Administrator` (or a member of Domain Admins). In GPMC, create a GPO of your own and link it where it should apply: to `OU=Students` or `OU=Staff` for user settings, or, for a room or a building, to **that room's or building's computer OU** below `OU=Computers,OU=SMP` (a deeper OU always beats a parent, so it overrides the baseline there). Link order on the same OU: your GPO must be above the baseline in the Link Order list to win a conflict (GPMC adds new links at the bottom). SMP builds nothing more for per-room or per-building differences: they are your own GPOs. Without a Windows PC: `samba-tool gpo create "<name>" -U Administrator`, `samba-tool gpo load`, `samba-tool gpo setlink <container DN> <GPO GUID> -U Administrator` inside the container.

Note that `CachedLogonsCount` is not under a `Policies` key: when the GPO stops applying, Windows keeps the last value it wrote (the value does not revert by itself). The `Policies` ones (everything else here) are removed again by the PC when they stop applying.

### Inspecting it

```sh
docker compose --profile domain logs samba-dc | grep 'gpo:'
docker compose --profile domain exec samba-dc samba-tool gpo listall            # the GPOs, GUIDs, versions
docker compose --profile domain exec samba-dc samba-tool gpo show '{GUID}'      # the registry settings, parsed back from Registry.pol
docker compose --profile domain exec samba-dc samba-tool gpo getlink 'OU=Students,OU=Users,OU=SMP,DC=ad,DC=iskola,DC=hu' -U Administrator
docker compose --profile domain exec samba-dc find /var/lib/samba/sysvol -path '*Policies*' -type f
docker compose --profile domain exec samba-dc samba-tool gpo aclcheck -U Administrator
```

On a PC: `gpresult /r` (or `/h report.html`) shows which GPOs applied. `samba-tool ntacl sysvolcheck` reports `No data available` in this setup even on a fresh domain with no baseline GPO (it reads the extended attribute `security.NTACL`, this DC uses `user.NTACL`, see "Why `user.NTACL`"): use `gpo aclcheck`, or `smbcacls //127.0.0.1/sysvol ad.iskola.hu/Policies/{GUID}/Machine/Registry.pol -U Administrator`.

## Backups and restore

`upgrade.sh` makes a backup before an upgrade and can restore it with `--rollback`; the scripts it uses are in the image at `/smp/dc-backup` and `/smp/dc-restore`.

**Backup** of the running DC, as a tar stream on stdout (messages go to stderr; exit 0 only on success):

```sh
docker compose --profile domain exec -T samba-dc /smp/dc-backup > dc-backup.tar.bz2
```

It uses `samba-tool domain backup offline`, which is safe while Samba runs (it holds transactions on the databases), and checks the archive (every checksum) before a single byte leaves the container. **The archive contains every password hash and the Kerberos keys.** Treat it like the password database: encrypt it (`upgrade.sh` does) and keep it off the server.

`dc-backup` copies the databases into the container's `/tmp` first. A backup that is killed halfway leaves that copy behind; the next `dc-backup` removes every such copy whose process is gone (they are named after their process ID).

**Restore**, with the DC **stopped** (restoring under a running Samba would corrupt it; `dc-restore` refuses while a Samba answers on the volume's sockets, also from another container, except with `--check`), the stream on stdin:

```sh
docker compose --profile domain stop samba-dc
docker compose --profile domain run --rm --no-deps -T --entrypoint /smp/dc-restore samba-dc < dc-backup.tar.bz2
docker compose --profile domain up -d samba-dc
```

(The `samba-dc` service needs `secrets/ad_admin_password` to exist even for this one-off container, see "The Administrator password"; `install.sh` keeps it there.)

It replaces the content of the `sambadata` volume (also a fresh, empty volume). After it, the next normal start runs **the same domain**: same domain SID, same controller name `dc`, same Kerberos keys and machine secrets. The order is: read the stream, check that the volume has room, check every checksum and unpack into a staging directory, check the database opens, then swap (old files aside, new files in, SYSVOL's permissions rebuilt) and finally keep the old files as `.before-restore.sock` (below). Before it changes anything it also checks the free space of the container's `/tmp`: `--rebuild` unpacks the backup there once more as a plain tar next to a copy of the database, so it needs about twice the unpacked size plus 10% and 64 MB there; the normal restore needs only a small margin. If it is short it stops with the needed and available MB. Anything wrong **before the swap** (not a tar, truncated, a changed byte, missing parts, not enough free space) stops with `restore failed: ... the volume was not changed`; a failure during the swap puts the old files back.

### The replaced state is kept: `.before-restore.sock`

A restore does not delete what it replaces. The previous domain files are moved to the directory `/var/lib/samba/.before-restore.sock` inside the `sambadata` volume (the next restore replaces it; a restore into an empty volume leaves none). The name ends in `.sock` on purpose: `samba-tool domain backup offline` walks all of `/var/lib/samba` but skips directories named `*.sock`, which keeps this copy (and the restore's working directories `.restore-stage.sock` and `.restore-old.sock`) out of `dc-backup`'s output; Samba itself and `dbcheck` only look at the live files. `dc-backup` refuses an archive that contains such a directory, so a future Samba that stops skipping them is noticed.

- **It costs disk space until the next restore**: the volume then holds the live domain plus a full copy of the previous one (about twice the size of the domain; the check below asks for room for a third copy). Delete it when you do not need it: `docker compose --profile domain run --rm --no-deps --entrypoint rm samba-dc -rf /var/lib/samba/.before-restore.sock` (DC stopped).
- **Free space is checked first.** The restore needs about the unpacked size of the backup plus 10 percent and 64 MB free in the volume (the previous `.before-restore.sock` still counts as used until the new restore succeeded). If there is less, it stops with `not enough free space in the volume ... Nothing was changed` and names the previous copy as the thing to delete.
- **Putting the previous state back by hand** (the restore was a mistake): stop the DC, then swap the live files and `.before-restore.sock` in a one-off container. The state you undo is kept in `.before-restore.sock` again, so this can be repeated:

  ```sh
  docker compose --profile domain stop samba-dc
  docker compose --profile domain run --rm --no-deps -T --entrypoint sh samba-dc -c '
  set -eu
  cd /var/lib/samba
  [ -d .before-restore.sock ] || { echo "no .before-restore.sock: nothing to put back"; exit 1; }
  [ ! -e .swap.sock ] || { echo ".swap.sock exists: remove it first"; exit 1; }
  mkdir .swap.sock
  for f in * .[!.]*; do
    [ -e "$f" ] || continue
    case $f in .before-restore.sock | .swap.sock) ;; *) mv "$f" .swap.sock/ ;; esac
  done
  for f in .before-restore.sock/* .before-restore.sock/.[!.]*; do
    [ -e "$f" ] && mv "$f" .
  done
  rmdir .before-restore.sock
  mv .swap.sock .before-restore.sock
  '
  docker compose --profile domain up -d samba-dc
  ```

  (If the restore itself stopped half way, `.restore-old.sock` exists, and neither the domain controller nor the next restore starts: the old domain is in it, what was not moved yet is still in `/var/lib/samba`. Move its files back into `/var/lib/samba`, over the ones of the same name, and remove the empty directory; or, to run the restore again from the backup, delete it.)

How it works and why not `samba-tool domain backup restore`: that command always creates a **new** controller name (`--newservername`) and deletes the old one, which would change the DC's name, its DNS records and its machine account. An offline backup is a plain copy of the files, so the restore puts the files back: the databases, the TLS certificate, the SYSVOL tree, and it removes the markers that tell Samba "this database is a backup, do not start". `smb.conf` is regenerated at the next start from `.env`.

Limits to know:

- **Everything since the backup is lost**: accounts created, passwords changed, groups, join state. Windows PCs change their machine password about every 30 days; a PC whose password changed after the backup no longer matches ("trust relationship failed") and must be joined again. After a restore, let SMP re-sync the directory before anything else.
- **One controller only.** The restore keeps the DC's identity and does not reset the replication invocation ID, which is right for a single DC. With a second DC ("Second domain controller") `dc-restore` **refuses**, for the volume and for a backup that knew two DCs: the old copy would roll back the replication state and corrupt the domain. A lost replica is re-joined; a total loss is rebuilt with `dc-restore --rebuild` (see "Restore with two controllers").
- **SYSVOL's Windows permissions are rebuilt from the database** (`samba-tool ntacl sysvolreset`) rather than copied, so manual changes to SYSVOL permissions are not kept. The files themselves (group policy, scripts) are.
- The restore reads the stream into the container's temporary storage first: it needs free space about the size of the backup there, and room for the unpacked backup in the volume (see above).
- The archive's Samba version should not be newer than the image's (see below).

## Second domain controller

Optional. A **replica**: a second `samba-dc` on **another host of the school LAN**, in the same domain. Same image, started with `SMP_DC_ROLE=replica`. Samba replicates the domain database between the two (every account, group and password change goes both ways). SYSVOL is copied by SMP's own tool (below).

### What it is for

- **LAN PCs keep logging on when the first DC's host is down** (a power cut, a dead disk, a rebuild). Domain PCs find a DC through the SRV records in DNS, which list both.
- **Tunnel PCs keep the first DC only.** The replica has no tunnel. A PC that is away from the school behaves as before. This is on purpose: the tunnel gateway runs on the first DC's host, so the replica would help a tunnel PC only while the first DC's container alone is down, and the PC's cached logons already cover that. Letting tunnel traffic through to the replica would also give it the replica's peer rights (it would arrive from the first host's address, which `SMP_DC_PEERS` trusts on every port).
- **SMP keeps writing to the first DC only.** The directory sync, the offline joins and the baseline Group Policy all go to `dc`. Nothing in SMP depends on the replica. While `dc` is down: no new SMP accounts, no new joins, no new SMP changes, and no sign-in to the SMP web page with a domain password (it checks the password on `dc`). PCs that are already joined keep logging on through the replica.

Not for load sharing, and not a backup: a deleted account is deleted on both (see "Backups and restore").

### Names and roles

| | First DC (primary) | Replica |
|---|---|---|
| `SMP_DC_ROLE` | `primary` (default) | `replica` |
| `SMP_DC_NAME` | always `dc` | its own, for example `dc2` (at most 15 characters) |
| Compose files | `docker-compose.yml` (+ `docker-compose.dc-lan.yml`) | `docker-compose.dc-replica.yml` alone |
| `SMP_DC_IP` | tunnel address, or a LAN address of its host | a free LAN address of the **replica's** host |

A volume keeps its controller name for life. A primary volume cannot be started as a replica, nor the other way round: the container refuses (`NOT STARTED: the volume holds the domain controller ...`).

### Setup

You need: the first DC running **in LAN mode** (`SMP_DC_LAN_ACCESS=on` or `allowlist`, so that its ports are published on the school LAN: see "LAN mode"), a second host with Docker, and the domain Administrator's **current** password.

1. **On the first DC's host: tell it about the replica.** In `.env` set `SMP_DC_PEERS` to the replica host's **main LAN address and the replica's `SMP_DC_IP`**, comma separated, for example `SMP_DC_PEERS=192.168.1.20,192.168.1.60`. Then recreate the DC: `docker compose --profile domain up -d samba-dc`. Do this **first**: the replica's join fails when the first DC does not let it in. The listed addresses may reach every port, whatever `SMP_DC_LAN_ACCESS` says. The same recreate also starts the SYSVOL stamp (below).
2. **On the second host: install.** `./install.sh --replica-dc` is the way: it asks for the values below and the Administrator's password, writes `.env` and `secrets/ad_admin_password` and starts the replica. By hand, it is these keys in `.env` next to `docker-compose.dc-replica.yml`:

   ```
   COMPOSE_FILE=docker-compose.dc-replica.yml
   SMP_AD_DOMAIN=<same as the first DC>
   SMP_AD_NETBIOS=<same as the first DC>
   SMP_DC_ROLE=replica
   SMP_DC_NAME=dc2
   SMP_DC_IP=<a free LAN address of THIS host>
   SMP_DC_PRIMARY_IP=<the first DC's SMP_DC_IP>
   SMP_DC_PEERS=<the first DC's host main LAN address>,<the first DC's SMP_DC_IP>
   ```

   and the file `secrets/ad_admin_password` (one line, owner root, mode 600) with the domain Administrator's **current** password. Unlike the first DC, the replica really uses it: at its first start it joins the domain with it. It is not read again. `SMP_DC_LAN_ACCESS` defaults to `on` here (a replica serves nobody else). `SMP_DOCKER_SUBNET` must not clash with the school's network; `SMP_DC_IP` and `SMP_DC_PRIMARY_IP` must be outside it. Start: `docker compose up -d`.
3. **Wait.** The first start joins the domain and copies the database: a few minutes. `docker compose logs samba-dc` shows `joined <REALM> as dc2 (replica)`. A wrong setting is `NOT STARTED: <what is wrong>` as for the first DC; a failed join deletes what it made, and the next start tries again.
4. **Check** (inside the replica, `docker compose exec samba-dc ...`):
   - `samba-tool drs showrepl`: every partition `was successful`, `0 consecutive failure(s)`;
   - `samba-tool fsmo show`: all roles still belong to `DC`;
   - `samba-tool user list`: the same accounts as the first DC;
   - `kinit Administrator@<REALM>`.
5. **Give the PCs both DCs.** Set `SMP_DC2_IP` in the **SMP server's** `.env` (the replica's `SMP_DC_IP`). LAN PCs then get both DCs as their domain DNS servers; tunnel PCs keep the first one only.

**A third or fourth DC** is set up the same way, on its own host with its own name (`dc3`). Then add its addresses to every other DC's `SMP_DC_PEERS` (the replicas replicate with each other too, and each one's firewall lets only its peers in) and recreate their `samba-dc`, and append its `SMP_DC_IP` to `SMP_DC2_IP` after a comma (`SMP_DC2_IP=<dc2>,<dc3>`). PCs get at most 4 DCs (the agent's limit): DC1 and 3 replicas. The "Domain controllers" page (menu entry and Dashboard card; `GET /api/v1/domain-controllers`, fed by `dc-status.json`, see "The status file") shows every DC the domain has, whether the PCs get it, and replication with each partner.

Check the two clocks as well: both hosts must keep the right time (`timedatectl`), or Kerberos fails.

### Behind Docker's NAT

Docker publishes the ports with NAT. A packet from the other DC does **not** arrive from its `SMP_DC_IP`: it arrives from the other **host's main LAN address**. So `SMP_DC_PEERS` on each DC lists the other host's main address **and** its `SMP_DC_IP`. (The replica adds the first DC's `SMP_DC_IP` by itself, from `SMP_DC_PRIMARY_IP`, but not its host's address.) With only the `SMP_DC_IP` in the list, the other DC's firewall drops the packets and the join or the replication times out. A replica that cannot reach the first DC says `NOT STARTED: the primary domain controller at SMP_DC_PRIMARY_IP ... does not answer LDAP`; check `SMP_DC_PEERS` on the first DC.

Each DC's DNS uses **itself first**: the compose files set `dns: 127.0.0.1`, and the replica's entrypoint writes its own `resolv.conf` (itself, then the first DC).

### What the replica does differently

It never makes anything that SMP owns:

- **No provisioning.** It joins; it never creates a domain of its own (a wrong password or no route to the first DC is `NOT STARTED`, not a new domain).
- **No SMP service account, no share, no provisioning queue, no tunnel route.** These are in the domain or only on the first DC.
- **No password or lockout policy, no Group Policy.** They are part of the domain and arrive by replication; the baseline GPOs are made by the first DC.
- **Not the first DC's CA.** The replica makes its own CA and LDAPS certificate (see "LDAPS and the certificate" above); the first DC's CA key stays on the first DC (a second copy would be a second place to lose it), and the SMP server only talks to the first DC.
- **SYSVOL is pulled** from the first DC every 60 seconds (`samba-dc/sysvol_sync.py`). Samba does not replicate SYSVOL by itself. The first DC writes a stamp file (a checksum of SYSVOL) once its content has been still for 30 seconds, and after every Group Policy change. The replica copies SYSVOL as its own machine account, accepts the copy only if it matches the stamp (before and after), waits until the GPOs it needs are in its own database, replaces its files and rebuilds the Windows permissions (`samba-tool ntacl sysvolreset`). On any failure it changes nothing and logs it once per change. The stamp only runs when `SMP_DC_PEERS` is set on the first DC.
- **Administer Group Policy on the first DC only.** A change made on the replica is overwritten by the next pull.

### Failover and its limits

- **First DC down:** LAN PCs log on through the replica (Kerberos, LDAP, DNS, time, SMB). **SYSVOL is frozen** at the last pull: PCs keep the policy they had. No new SMP writes (accounts, joins, password resets from SMP). A password changed on the replica during the outage is replicated to the first DC when it returns.
- **Tunnel PCs** do not use the replica. The tunnel normally runs on the first DC's host, so it is down too: those PCs rely on cached logons (`SMP_GPO_CACHED_LOGONS`).
- **Replica down:** nothing changes for the SMP side; LAN PCs use the first DC.
- **The first DC returns:** nothing to do; Samba replicates what each side missed. Do not restore the first DC from an old backup meanwhile (see "Restore with two controllers").
- Not tested: Windows clients (the failover was tested with Samba's own tools), a real two-host LAN, a lockout counter across the two DCs (it is per DC), and a one-time password used on one DC before replication reaches the other.

### The first DC is gone for good: seize and clean up

Only when the first DC will **never come back** (its host and volume are lost). If it may return, start it again instead: two DCs that both believe they hold the roles corrupt the domain.

On the replica (`docker compose exec samba-dc ...`):

```sh
samba-tool fsmo seize --role=all         # takes the seven roles; each first tries a transfer, so it waits a bit
samba-tool fsmo show                     # all seven now say CN=DC2
samba-tool domain demote --remove-other-dead-server=DC    # removes the dead DC's objects, DNS records and SYSVOL entries
samba-tool drs kcc                       # drops the dead DC from the replication partners
samba-tool dbcheck --cross-ncs --fix --yes    # cleans the last references to it
samba-tool drs showrepl                  # no inbound neighbours left
samba-tool dbcheck --cross-ncs           # 0 errors
```

Tested on two containers: after the sequence `fsmo show` lists only DC2, `drs showrepl` has no neighbours, `dbcheck` says `0 errors` (it shows 2 errors about the dead DC before the `--fix`), the dead DC's DNS records are gone and `kinit` works for the Administrator and for a user created before.

What this leaves:

- **The domain works on the replica alone** (LAN PCs log on). The replica is now the only DC; do not start a second container with the old name.
- **SMP's side is down.** The SMP server reaches `dc.<domain>`, which is gone: no directory sync, joins or baseline GPO changes. A new first DC cannot be joined (a joined DC is always a replica with its own name). Two ways:
  - **Add more replicas** for redundancy: new empty volume, a new name (`dc3`), the setup above with `SMP_DC_PRIMARY_IP` pointing at the surviving DC. This does not bring SMP's side back.
  - **Rebuild a DC called `dc`** from a backup with `dc-restore --rebuild` (below). It replaces the domain with the backup's: take the replica down for good first (delete its volume), and everything changed since the backup is lost.
- **Re-adding the same name** (`dc2` again after losing it): first remove the old one from the survivor (`samba-tool domain demote --remove-other-dead-server=DC2`), then start the new replica on an **empty volume**.

### Restore with two controllers

`dc-restore` **refuses** when the volume's database or the backup's database has more than one DC (`nTDSDSA`). Putting an old copy of one DC back while the other holds newer changes is a "USN rollback": the two disagree for good. `upgrade.sh --rollback` and `tools/backup.sh --restore` stop at this guard in a two-DC domain, by design, but before they stop or change anything: they first run `dc-restore --check` (the same checks, nothing changed, the DC may be running) and then ask whether to go back without the domain controller (with `--yes` they stop). A failed upgrade that goes back by itself leaves such a DC as it is.

- **A broken replica:** do not restore it. Stop it, delete its volume, then on the first DC remove its old objects (`samba-tool domain demote --remove-other-dead-server=DC2`) and start a new replica on an empty volume. It copies everything again.
- **The first DC's volume is lost, the replica lives:** seize (above); the domain works on the replica. Rebuilding `dc` from a backup (`--rebuild`, below) replaces the domain by the backup's, so it needs the replica gone for good first, and everything since the backup is lost.
- **Total loss** (every controller and every volume): rebuild with `dc-restore --rebuild` from the latest backup. `dc-backup` works on either DC.
  - A backup that knew **one** DC restores with `dc-restore`, as in "Backups and restore" (`--rebuild` refuses it and says so).
  - A backup that knew **more than one** DC (the two-DC domain):

    ```sh
    docker compose --profile domain down
    docker volume rm <project>_sambadata      # a NEW volume; this is the confirmation that nothing of the domain lives
    docker compose --profile domain run --rm --no-deps -T --entrypoint /smp/dc-restore samba-dc --rebuild < dc-backup.tar.bz2
    docker compose --profile domain up -d samba-dc
    ```

    `--rebuild` **refuses a volume that holds a database**, so a controller that still lives is never overwritten. It checks the backup like the normal restore, then uses Samba's own `samba-tool domain backup restore --newservername=dc` on a copy of it (your backup file is never changed): the archive's `etc/smb.conf` is a link that points outside the archive, which the tool stops on, so the copy gets a plain file there, and the old controller called `dc` is removed from the copy's database first (the tool stops at its account). The result is one **new** controller `dc` with a new identity: the old controllers are removed from the database, the FSMO and DNS roles are taken over, and the `krbtgt` password is changed twice (Kerberos tickets from before are void). Accounts, groups, Group Policy and users' passwords are those of the backup. It is laid out like a normal restore (SYSVOL's permissions rebuilt), and the container starts it as the single DC `dc`.

    **No old controller may ever run again.** The rebuilt `dc` is a new, separate copy of the domain: a replica or a restored volume that comes back would replicate with a database that does not know it, or overwrite what was rebuilt. Delete the old volumes (or demote the old controllers) before the rebuilt `dc` goes on the network. A new replica is started like any other, on an empty volume ("Second domain controller").
- Either way the PCs must trust the rebuilt DC: machine passwords changed since the backup do not match ("trust relationship failed", see "Backups and restore"): those PCs must be joined again.

### Upgrading

Upgrade the **first DC** first (`upgrade.sh`, see "Upgrading Samba"). Check `samba-tool dbcheck --cross-ncs` there (`0 errors`). Then upgrade the replica: run `./upgrade.sh` in the replica's folder (see below). `upgrade.sh` works on the host it runs on; the first DC's backup is the one to keep.

`upgrade.sh` guides this order. On the first DC's host (`SMP_DC_PEERS` set in `.env`) it runs `samba-tool dbcheck --cross-ncs` in `samba-dc` when the upgrade is done, reports clean or not, and on a clean result tells you to run `./upgrade.sh` on the replica host(s) next. A `dbcheck` with errors only gets a warning (nothing is rolled back, the exit status stays 0): fix it before touching the replica.

**On the replica's host** (`SMP_DC_ROLE=replica`, a folder with only `docker-compose.dc-replica.yml`'s domain controller) `./upgrade.sh` does a shorter job and **never runs `install.sh --local`** (that would set up an SMP server there): it downloads and compares like on any host and asks (it reminds you to upgrade the first DC first), keeps the files it replaces in `backups/<time>-from-<version>/`, replaces the files, then `docker compose build samba-dc` (the old replica keeps serving the LAN while it builds) and `docker compose up -d samba-dc`, waits until the replica is healthy (up to 10 minutes: a newer Samba may convert its database on that start), and runs `samba-tool dbcheck --cross-ncs` and `samba-tool drs showrepl` (reported only: nothing is rolled back for them). It needs no `SMP_BACKUP_KEY` and checks no package registries. There is **no database or domain backup**: a replica is never restored from one (`dc-restore` refuses; see "Restore with two controllers"), so a Samba that has already converted the volume cannot be undone by `--rollback`. If the build or start fails, the old files are put back and the old image is built and started again; `./upgrade.sh --rollback` does the same later (files and image only). If the old image cannot open a volume the newer Samba converted, re-join the replica as for a broken one. A replica folder installed with SMP 1.1.1 C or older still has the `upgrade.sh` that refuses on a replica: upgrade it **once** by hand (update the files, `docker compose build samba-dc && docker compose up -d samba-dc`); from then on `./upgrade.sh` does it.

### Security

- **The replica holds every password hash and Kerberos key** of the domain, just as the first DC does. Anyone with root on its host (or its volume, or a backup) owns the whole domain. Put it on a **trusted host on the school LAN**.
- Its ports are open to the school LAN (`SMP_DC_LAN_ACCESS=on` by default there); use `allowlist` and `SMP_DC_LAN_ALLOW` to narrow them, and set the account lockout (see "Password and lockout policy").
- `SMP_DC_PEERS` entries may reach **every** port of the DC. List only the other DC's addresses.
- The Administrator's password sits in `secrets/ad_admin_password` on the second host. After the first start the file is not used again: empty it, or keep it as protected as the first DC's.
- The SMP server's trust is in the first DC's CA only. A replica never gets the CA key.

## Upgrading Samba

The Samba version is whatever the image was built with. It changes when the base image digest in `samba-dc/Dockerfile` changes, or when the pinned package versions in `samba-dc/apt-pins.txt` change. A plain rebuild (`docker compose build samba-dc`, which `upgrade.sh` runs) installs exactly the pinned versions, so a Samba upgrade is a decision, not a side effect of the day the image was built.

**The pins.** `samba-dc/apt-pins.txt` lists `package=version` for `samba`, `samba-ad-dc`, `samba-ad-provision`, `winbind`, `smbclient`, `ldb-tools` and `tdb-tools` (the packages installed by name: their libraries from the same source package follow at the same version; krb5, chrony and the rest are not pinned, so their security fixes arrive with a rebuild). `samba-dc/apt-install.sh` installs them during the build, and checks the installed versions at the end. Debian removes the old versions of a point release when it publishes the next one (about every two months), so a pinned version can vanish from the mirror; then the build uses `snapshot.debian.org` at the `snapshot` date of the file (an archive of the Debian mirrors on that day, kept for good; a warning says so) and the same versions install. Only when that fails too (snapshot.debian.org down: try again later), the build stops with `apt-install: refresh the pins ...`.

**Refreshing the pins** (maintainers, on a machine with docker and internet, when Debian published a Samba security or point release): `tools/samba-pins.sh` asks a throwaway container of the Dockerfile's own base image for the newest versions, checks that the newest snapshot has them too, and rewrites `apt-pins.txt` (`tools/samba-pins.sh --check` only reports whether Debian has newer ones). Then run `samba-dc/tests/run.sh` and `replica.sh`, read the next list, and release the new pins with the next SMP release; installs pick them up with their next `./upgrade.sh`. The pins pair with the base image's digest (Debian 13): a new Debian means a new digest and new pins together.

What happens when the version changes:

- On its next start the new Samba opens the same volume. A newer Samba can **change the database format** on its first start and apply domain updates (Samba has done this between releases before). That is one-way: an older Samba may not be able to open the converted database.
- **There is no downgrade of the volume.** The rollback is the backup `upgrade.sh` made *before* the upgrade: rebuild the old image, stop the DC, restore the backup (above) into the volume, start. `upgrade.sh --rollback` does this together with the database and the code. Never restore a backup taken with a newer Samba into an older image.
- After a Samba upgrade, check the databases: `docker compose --profile domain exec samba-dc samba-tool dbcheck --cross-ncs` (it reports `0 errors` when clean).

Major Samba changes (a new Debian release) deserve a test on a copy first: restore the latest backup into a throwaway project (`docker compose -p test ...` with another `SMP_DOCKER_SUBNET`), start it with the new image and run `dbcheck` and `kinit`.

## Inspecting it

```sh
docker compose --profile domain ps samba-dc                 # healthy?
docker compose --profile domain logs samba-dc               # start-up, firewall, gateway route, Samba
docker compose --profile domain exec samba-dc samba-tool domain info 127.0.0.1
docker compose --profile domain exec samba-dc samba-tool user list
docker compose --profile domain exec samba-dc host -t SRV _ldap._tcp.<domain> 127.0.0.1
docker compose --profile domain exec samba-dc host -t A dc.<domain> 127.0.0.1    # one address: SMP_DC_IP
docker compose --profile domain exec samba-dc smbclient -L //127.0.0.1 -N         # sysvol, netlogon
docker compose --profile domain exec samba-dc samba-tool dbcheck --cross-ncs
docker compose --profile domain exec samba-dc nft list table inet smp_dc          # the firewall
docker compose --profile domain exec samba-dc ip route                           # route to the tunnel
docker compose --profile domain exec samba-dc chronyc -h /run/chrony/chronyd.sock serverstats
```

A Kerberos test from inside: `kinit Administrator@<REALM>` (the container's `krb5.conf` points at its own KDC).

## External domain controller

The installer can also connect SMP to a domain controller the school already has (Windows Server AD or compatible), instead of running `samba-dc`. Choose option 2 in the installer's domain question. It is offered for the `local` and `hybrid` access modes only, never for `online`.

What SMP does with it:

- It reads users and groups over LDAP with a read-only account. Which groups are students and which are staff is set in Settings, Directory.
- Each sync that changes users writes one audit entry (`directory.external_sync`): the users created, disabled and enabled, and for each updated user what changed (roles added or removed, old and new user name, display name, e-mail). An SMP user is found again by its directory object (objectGUID). By its user name only while it is a domain user bound to no object yet: one bound to another object is never moved to a new account of the same name (a deleted teacher's logon name given to a new student must not get the teacher's SMP roles). That new account is skipped, and audited once (`directory.external_rebind_refused`, with both objectGUIDs and the roles the SMP user had); if it really is the same person, rename or delete the old SMP user and the next sync makes one for the new account. A user whom SMP-given roles (admin, school manager, building or room roles) kept enabled after leaving both groups is looked up by objectGUID at each sync: once the object is gone from the directory, the user is disabled and logged out like one who left the groups (an object that cannot be read changes nothing). Older versions moved the SMP user to the new account instead (`directory.external_rebind` entries).
- The PCs use the DC's address (`SMP_DC_IP`) as the DNS server for the AD zone. If they must use the DC's DNS for more, set the DNS upstream in Settings.

What SMP does not do: it never changes that domain (no accounts, no passwords, no policies), and the baseline GPOs are not available. Domain join is not available either, unless the school opts in (see "Joining PCs to the external domain" below: then SMP touches computer accounts in one OU, nothing else). No `samba-dc` container runs, so no `domain` profile and no `ad_admin_password`.

An existing domain may end in `.local`: the installer accepts it here (it still refuses it for SMP's own DC) and warns, because `.local` clashes with mDNS. The PCs then need the DC's DNS.

Prepare on the DC:

- A read-only account, for example `smp-read@school.lan`. It only needs to read users and groups.
- A certificate for LDAPS (port 636) or for StartTLS (port 389). The name in it must be the DC's DNS host name, for example `dc1.school.lan`, the name you give the installer. The DC's IP address in the certificate is not enough. If a private CA signed it, keep the CA certificate (PEM) ready.
- The two groups for students and staff.

The installer asks for the domain, the DC's IPv4 address, `ldaps` or `starttls`, the DC's host name, the CA file (empty means the system's CAs), the account and its password, then the student group and the staff group (a group's sAMAccountName or full DN; empty means map it later in Settings, Directory), then "Let SMP join PCs to this domain?" (default no, see below). It writes these `.env` keys: `SMP_DC_MODE=external`, `SMP_AD_DOMAIN`, `SMP_DC_IP`, `SMP_EXT_DC_URL` (`ldaps://<ip>` or `ldap://<ip>` for StartTLS, default ports), `SMP_EXT_DC_TLS_NAME`, `SMP_EXT_DC_CA_FILE`, `SMP_EXT_DC_BIND_USER`, `SMP_EXT_DC_BIND_PASSWORD_FILE`, and `SMP_EXT_DC_STUDENT_GROUP` / `SMP_EXT_DC_STAFF_GROUP` when given, and `SMP_EXT_DC_JOIN` (`on` or `off`) with `SMP_EXT_DC_COMPUTERS_OU` when joining is on. These two apply to the directory sync while the same fields in Settings, Directory are empty; a value set there wins (change `.env` and `docker compose up -d` to change the default). `SMP_EXT_DC_BASE_DN` is optional (empty: derived from the domain). A different port goes into `SMP_EXT_DC_URL` (`ldaps://10.0.0.5:3269`). The server checks `SMP_EXT_DC_URL` when it starts, and `smp preflight` runs the same check: it must be `ldaps://host[:port]` or `ldap://host[:port]`. A URL that has no host once the spaces around it are removed, such as `ldaps:// ` (only a space after `//`), is refused with the reason, and the directory stays not configured. The password and the CA go into `secrets/ext_dc/` (`bind_password`, `ca.pem`), which `docker-compose.ext-dc.yml` mounts read-only into the server at `/run/ext_dc`. The installer adds that file to `COMPOSE_FILE` in `.env` (`docker-compose.yml:docker-compose.ext-dc.yml`), like `docker-compose.dc-lan.yml`. It also empties `SMP_DC_IP` for the tunnel gateway, which would otherwise route that address to a `samba-dc` container that does not exist. `upgrade.sh` never touches `secrets/`; back that folder up yourself.

**How the certificate is checked.** It must chain to `SMP_EXT_DC_CA_FILE` (the system's CAs when empty) and carry `SMP_EXT_DC_TLS_NAME`; when that is empty, the host in `SMP_EXT_DC_URL`. The address in the URL is only where to connect: a certificate that names the address but not `SMP_EXT_DC_TLS_NAME` is refused, and `*` is a name like any other (it does not turn the check off). libldap can only check the name it connects to, so with StartTLS the server opens the connection to the address itself and hands it to libldap under the name. With `ldaps` it checks the certificate with Python's `ssl` first, and binds only if the DC then presents libldap exactly the same certificate. That takes two connections to the URL, one after the other, so both must reach a DC with the same certificate. Behind a load balancer or a round-robin DNS name whose DCs have certificates of their own, the binds then fail now and then. In that case use StartTLS (one connection), or put the DC's own name in `SMP_EXT_DC_URL` (`ldaps://dc1.school.lan`; when it equals `SMP_EXT_DC_TLS_NAME`, one connection). Nothing is sent before TLS is up: a refused StartTLS or a certificate that does not verify fails the connection (`directory.unavailable`).

**Upgrading from server 1.1.1 B or earlier.** Up to 1.1.1 B (ldap3), a certificate was also accepted when it carried only the host in `SMP_EXT_DC_URL`, usually the DC's IP address, and not `SMP_EXT_DC_TLS_NAME`; `SMP_EXT_DC_TLS_NAME=*` turned the name check off. From 1.1.1 C both are refused (see above), and the directory sync stops with `directory.unavailable` until the certificate or `.env` is fixed. Before upgrading, check from the install folder on the server that the certificate carries the name (for StartTLS add `-starttls ldap`, with port 389):

```sh
openssl s_client -connect 192.168.1.10:636 -CAfile secrets/ext_dc/ca.pem -verify_hostname dc1.school.lan -brief </dev/null
```

`Verification: OK` is fine. `hostname mismatch` means the certificate lacks the name: give the DC a certificate that carries it, or set `SMP_EXT_DC_TLS_NAME` to a DNS name the certificate does carry (the installer refuses an IP address there). Without a CA file (the system's CAs), leave out `-CAfile`. A `*` in `SMP_EXT_DC_TLS_NAME` must be replaced by the DC's name. Installs made with the installer have the DC's name there, and a certificate made for that name keeps working.

Unattended: `SMP_DC_MODE=external` in the `--answers` file, with `SMP_AD_DOMAIN`, `SMP_DC_IP`, `SMP_EXT_DC_TLS_NAME`, `SMP_EXT_DC_BIND_USER` and `SMP_EXT_DC_BIND_PASSWORD` (and optionally `SMP_EXT_DC_ENCRYPTION`, `SMP_EXT_DC_CA_FILE`, `SMP_EXT_DC_STUDENT_GROUP`, `SMP_EXT_DC_STAFF_GROUP`, and `SMP_EXT_DC_JOIN=yes` with `SMP_EXT_DC_COMPUTERS_OU`, which is then required).

### Joining PCs to the external domain (optional)

**Built and tested against a Samba DC, not yet against a Windows DC.** The delegation snippet below was never run on Windows; it is a draft. Test it on a lab domain first.

By default SMP does not join PCs to an external domain: its own admins join them by hand. A school can opt in so that SMP joins them, with the same Domain join policy and offline-join flow as with SMP's own DC (`docs/domainjoin.md`); the agents need no change. The installer asks "Let SMP join PCs to this domain?" (default no) and then for the full DN of the computers OU, e.g. `OU=SMP Computers,DC=school,DC=lan`. Yes writes `SMP_EXT_DC_JOIN=on` and `SMP_EXT_DC_COMPUTERS_OU` into `.env`, and adds `docker-compose.ext-join.yml` to `COMPOSE_FILE`; no writes `SMP_EXT_DC_JOIN=off` and leaves that file out (switching to no removes it again). Without it no join container exists and the external DC stays read-only, exactly as before.

How it works: a small helper container `ext-join` (the `samba-dc` image, run as `/smp/dc-jobs.py serve-external`, no Samba daemon, no published port, read-only, all capabilities dropped but three) answers the same `/dc-jobs` queue as `samba-dc`. It creates or resets the computer account in the OU and builds the offline-join blob with Samba's `net` against the school's DC, with the bind account's password from `secrets/ext_dc/bind_password`. The server never runs `net`; it only holds the account name and password file as before.

The decisions:

- **One account.** The read account (`smp-read`) gets the join rights too; there is no second join account. So the server container, which reads the same password file, holds a credential that can create, delete and reset the passwords of computer accounts in that one OU (nothing on users, groups or other OUs): see `docs/security.md`.
- **Protected Users is required** for that account (Kerberos with AES only, no NTLM, 4-hour tickets). The reason: with it the stolen password alone is useless over NTLM and the account cannot be delegated.
- **One flat OU.** SMP puts every computer in `SMP_EXT_DC_COMPUTERS_OU` and creates no OUs and holds no rights on OUs.
- **PCs joined by hand are never adopted, and never unjoined.** An account of the same name outside the OU (or one SMP did not create) is refused as "name taken"; delete it in AD and retry. A PC that is already in the domain and that SMP never joined (no join file was ever delivered for it) stays `joined`:
  - Domain off, a retire and a delete's leave step skip it, so it stays in the domain. Devices shows "Not joined by SMP (external domain controller)".
  - **Repair trust** is refused for it (409 `domainjoin.not_repairable`): fix it by hand.
  - It is not counted in `will_leave` on the Modules page.
  - A PC whose device row was deleted and enrolled again counts as joined by hand too.
  - Exception: uninstalling a 1.1.x agent by hand on that PC still makes it leave the domain (the agent does it, the server cannot stop it).
- **Retire and delete leave the account enabled.** SMP's sync is read-only here, so the AD admin disables or deletes the computer account of a retired PC. The PC itself leaves the domain without credentials, as with SMP's own DC.
- **The helper is opt-in** (see above).

**Delegation (run once as a Domain Admin).** The OU must exist. This gives `smp-read` exactly: create and delete `computer` objects in the OU, and on those computers reset password, the validated writes to DNS host name and SPN, and write on `userAccountControl`, `description` and `adminDescription` (SMP's ownership tag). Nothing on users, groups, other OUs, and never "write all properties" or "full control". Adjust the names; this is a draft, check the inheritance with `Get-Acl` and a test join:

```powershell
Import-Module ActiveDirectory
$domain  = (Get-ADDomain).NetBIOSName
$ou      = 'OU=SMP Computers,DC=school,DC=lan'
$join    = New-Object System.Security.Principal.NTAccount("$domain\smp-read")
$sid     = $join.Translate([System.Security.Principal.SecurityIdentifier])
$computer = [Guid]'bf967a86-0de6-11d0-a285-00aa003049e2'   # class: computer
$resetPw  = [Guid]'00299570-246d-11d0-a768-00aa006e0529'   # Reset password
$vDns     = [Guid]'72e39547-7b18-11d1-adef-00c04fd8d5cd'   # Validated write to DNS host name
$vSpn     = [Guid]'f3a64788-5306-11d1-a9c5-0000f80367c1'   # Validated write to SPN
$attrs = @{ userAccountControl='bf967a68-0de6-11d0-a285-00aa003049e2'; description='bf967950-0de6-11d0-a285-00aa003049e2'; adminDescription='bf967919-0de6-11d0-a285-00aa003049e2' }
$acl = Get-Acl "AD:\$ou"
$desc = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents
$allow = [System.Security.AccessControl.AccessControlType]::Allow
$R = [System.DirectoryServices.ActiveDirectoryRights]
# create / delete computer objects in the OU (and below)
$acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule $sid, ($R::CreateChild -bor $R::DeleteChild), $allow, $computer, ([System.DirectoryServices.ActiveDirectorySecurityInheritance]::All)))
# on the computer objects below
$acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule $sid, $R::ExtendedRight, $allow, $resetPw, $desc, $computer))
$acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule $sid, $R::Self,          $allow, $vDns,    $desc, $computer))
$acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule $sid, $R::Self,          $allow, $vSpn,    $desc, $computer))
foreach ($g in $attrs.Values) {
  $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule $sid, $R::WriteProperty, $allow, ([Guid]$g), $desc, $computer))
}
Set-Acl "AD:\$ou" $acl
# hardening, independent of SMP
Set-ADDomain -Identity (Get-ADDomain) -Replace @{'ms-DS-MachineAccountQuota'=0}
Add-ADGroupMember 'Protected Users' smp-read    # required
```

`ms-DS-MachineAccountQuota=0` is recommended: the delegated create right works without the quota, and with 0 no ordinary user (and no leaked read account without this delegation) can create computers. Against a Samba DC (`samba-dc/tests/run.sh`) the offline join worked with exactly these seven rights and nothing more. Whether `net offlinejoin provision` needs more on a real Windows DC is not yet known; add only what a test shows is denied. Also not tested: whether the account's simple LDAPS bind for the sync and the sign-in lookups still works as a Protected Users member (it should: Protected Users blocks NTLM and RC4, not simple binds over TLS). If it does not, tell the maintainers before relying on this.

**Ports to open** on the DC's firewall, from the SMP server's address only (Docker cannot filter the container's egress): 636 (LDAPS), 88 (Kerberos, TCP and UDP) and 464 (password change). `net` may also need 445 (SMB) and 135 (RPC endpoint mapper, plus the dynamic RPC range); this is not yet known. Kerberos needs the clocks within 5 minutes: keep the SMP host on NTP. The helper finds the DC by name through the compose `extra_hosts` entry (`SMP_EXT_DC_TLS_NAME` at `SMP_DC_IP`), so the DC's certificate name is also its Kerberos host name.

**Rotation.** Change the account's password in AD, write the new one into `secrets/ext_dc/bind_password` (mode 644, as the installer writes it, the server runs as uid 10001), and the sync, the sign-in lookups and the join helper use it from their next use: the helper rereads the file for every job. If something still fails, `docker compose restart server ext-join`. Rotating changes reading, sign-in and joining at once. Rotate after any suspected leak of the server, the `secrets/` folder or a backup of it.

## Troubleshooting

- **`NOT STARTED: ...`**: the message says what is wrong and the fix; then `docker compose --profile domain up -d` recreates the container.
  - *the domain in the volume is X but .env says Y*: see "The domain cannot be renamed".
  - *the Administrator's password file /run/secrets/ad_admin_password is missing, empty or unreadable* or *the password in ... does not meet the AD password rules*: write a (stronger) password into `secrets/ad_admin_password` in the install folder; it is only needed for the first start.
  - *`bind source path does not exist ... secrets/ad_admin_password`* (from `docker compose up` or `run`, no container started): the file must exist whenever the `domain` profile is active, even though a later start does not read it; create it (it may be empty once the domain exists).
  - *cannot add ... (the service needs the NET_ADMIN capability)*: the service was started without its compose settings.
  - *the firewall rules are not accepted by nftables*: `sudo modprobe nf_tables` on the host.
  - *SMP_DC_IP ... is inside SMP_DOCKER_SUBNET*: give the DC an address of its own (tunnel mode: `10.77.0.2`).
  - *chronyd did not start*: the log lines above it say why (usually a missing capability).
  - *provisioning the domain failed*: the lines above show Samba's error; nothing was kept.
- **Unhealthy right after the first start**: provisioning takes about a minute; the health check waits 3 minutes. After that: `docker compose ... logs samba-dc`.
- **A tunnel PC cannot reach the DC**: check, in order, `ip route` in the DC (a route to the tunnel subnet via the gateway; the log says `tunnel gateway 'wg' does not resolve` when the gateway is not running), the gateway's `dc_route` in `/shared/status.json` (`docs/tunnel-gateway.md`), and `nft list table inet smp_dc` for the rule `ip saddr <tunnel subnet> ip daddr <SMP_DC_IP> accept`.
- **LAN PCs cannot reach the DC** (LAN mode): `docker port <container>` must list the ports on `SMP_DC_IP`; `SMP_DC_IP` must be an address of the host; the firewall mode must be `on` or the PC listed in `SMP_DC_LAN_ALLOW`.
- **`host -t A dc.<domain>` shows two addresses**: an old `SMP_DC_IP` left after a change. The next start's DNS update removes it; run `samba_dnsupdate --verbose --current-ip=<SMP_DC_IP>` inside the container to do it at once.
- **The log shows `samba_dnsupdate ... Failed`**: Samba's DNS self-update. The service sets `dns: 127.0.0.1` in `docker-compose.yml` so that the container asks Samba's DNS for the AD zone and Docker's DNS for everything else; check that line if the entries `Record already exists` flood the log.
- **Windows says the time is wrong or Kerberos fails**: check the PC's clock against the server; check the host's own time.
- **External DC: the directory says `directory.unavailable` with `Hostname mismatch` (ldaps) or `hostname does not match name in peer certificate` (StartTLS)** (often right after an upgrade): the DC's certificate does not carry `SMP_EXT_DC_TLS_NAME`. See "Upgrading from server 1.1.1 B or earlier" in "External domain controller". `presented a certificate other than the one checked`: the two `ldaps` connections reached DCs with different certificates (a load balancer); see "How the certificate is checked".
- **External DC: `ext-join` logs "the bind account is not in Protected Users (docs/domain-controller.md requires it)"** (`docker compose logs ext-join`): add the account to Protected Users. The helper checks after each NetBIOS refresh and logs once per change; joins still work meanwhile. "cannot check Protected Users membership: ..." means the check itself failed (the reason follows); it changes nothing. Nothing of this shows in the UI.
- **`samba-tool domain backup restore` instead of `dc-restore`**: do not; see "Backups and restore".

## Not covered here

SMP's side of the offline join (the `domainjoin` module and the agent, `docs/domainjoin.md`; only the DC's queue is here), SMP's side of the directory sync (the `directory` module, `docs/directory.md`; only the account and its share are here), passwords through LDAP, the agent resolver sending the AD zone to the DC, and Windows clients in general (the DC has been tested with Samba's own tools, not with a Windows PC).
