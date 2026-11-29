# The domain controller (`samba-dc`)

Phase 6 of `docs/plans/domain-tunnel-roadmap.md`. Opt-in: nothing here runs unless the compose profile `domain` is enabled.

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

Samba and Debian: the image is Debian 13 ("trixie") with Debian's own Samba packages, **Samba 4.22.11** (`4.22.11+dfsg-0+deb13u1`) when this was written. The base image is pinned by digest in `samba-dc/Dockerfile`; the Samba packages are installed from Debian's archive at build time, so a rebuild later can bring a newer point release (see "Upgrading Samba").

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
| `SMP_DOCKER_SUBNET`, `SMP_WG_SUBNET` | `172.31.255.0/24`, `10.77.0.0/16` | The same values as for the rest of the stack; the firewall trusts these two networks. |

### The Administrator password

The password of the domain's built-in `Administrator` is a **file**, not an environment variable: `secrets/ad_admin_password` in the install folder (next to `.env`; `install.sh` writes it when the domain is set up: one line, owner root, mode 600, and `upgrade.sh` never touches it). `docker-compose.yml` declares it as a compose secret, so the container sees it as `/run/secrets/ad_admin_password`. Consequences:

- **It is only read at the very first start**, when the domain is created, and must meet AD complexity: at least 8 characters and at least 3 of upper case, lower case, digits, symbols. One trailing newline is ignored. If the file is missing, empty or unreadable at that moment, or the password is too weak, the container prints `NOT STARTED: ...` naming the path; fix the file, then `docker compose --profile domain up -d`.
- After the domain exists the container does not need its content (a start where the file is empty works). **Compose still needs the file to exist** whenever the `domain` profile is active: without it `docker compose up` and `docker compose run samba-dc ...` (the restore) fail with `bind source path does not exist`. Stacks without the domain never look at it.
- `docker inspect` and `docker compose config` show the file's path but **not the password** (it is in no environment variable, argument or label of the container). The remaining known limit: **root on the Docker host can read the file**, and also the volume and the domain database (password hashes, Kerberos keys) behind it, so this hides the password from `docker inspect` and from non-root Docker users only. After the first start change the password inside the domain; the file is not used again.

A wrong setting is not a crash. The container prints `smp-dc: NOT STARTED: <what is wrong>` with the fix, reports unhealthy and waits. Fix `.env`, then `docker compose --profile domain up -d`.

### The domain cannot be renamed

The first start creates the domain from `SMP_AD_DOMAIN` and `SMP_AD_NETBIOS`. Later starts never create anything. If `.env` then names a different domain, the container refuses to start (`NOT STARTED: the domain in the volume is ...`) instead of creating a second one next to it or breaking the first. To really start a **new, empty** domain (every account and computer is lost): `docker compose --profile domain down`, remove the `sambadata` volume (`docker volume ls` shows its full name), start again.

## First start: provisioning

With no database in the volume, the entrypoint validates the settings and runs `samba-tool domain provision` (role `dc`, Samba's internal DNS, RFC 2307 attributes on, controller name `dc`). It takes about a minute (the health check allows three). It then writes `smb.conf` and `krb5.conf`, sets the `Administrator`'s password to never expire (it is the break-glass account; nobody logs in to this stack to change it), and starts Samba. If provisioning fails, the half-made state is deleted and the next start tries again.

The `Administrator` password is read from the secret file (see "The Administrator password") and reaches `samba-tool` through the environment of one short-lived process, never on a command line, and is never printed. After the domain exists, change the password inside the domain; the file is not used again.

## Addressing and firewall

No NAT. The design:

- The container has its Docker network address (say `172.31.255.x`) and a **second address, `SMP_DC_IP`**, which the entrypoint adds to its interface (`/32`, needs `NET_ADMIN`). Samba listens on every address (the SMP server will talk LDAPS to `samba-dc` by name) but **registers only `SMP_DC_IP`** in DNS: `dc.<domain>`, the domain's SRV records and the `DomainDnsZones` and `ForestDnsZones` names all point at it, never at the Docker address. (`samba_dnsupdate` ignores the `interfaces` setting, so `smb.conf` runs it as `samba_dnsupdate --current-ip=<SMP_DC_IP>`.) After `SMP_DC_IP` changes, the first start with the new value adds the new record and removes the old one within a minute.
- **Route to the tunnel.** The container routes the tunnel subnet through the `wg` gateway container (`ip route <SMP_WG_SUBNET> via <wg's address> src <SMP_DC_IP>`), so replies to the PCs go back through the tunnel with the right source address. The gateway's address comes from Docker's DNS (the service name `wg`) at start and **every 10 seconds** after, so a recreated gateway is picked up; when the gateway does not run, the route is removed and the DC keeps running (logged once per change). The gateway holds the reverse route, `SMP_DC_IP/32` via this container (see `docs/tunnel-gateway.md`).
- **The container's own firewall** (nftables, table `inet smp_dc`, input chain, default drop for everything new). It accepts: loopback; replies of established connections; sources in `SMP_DOCKER_SUBNET` (the SMP server); sources in `SMP_WG_SUBNET` **but only when addressed to `SMP_DC_IP`** (the tunnel PCs; a packet from a spoofed tunnel address aimed at a published LAN port does not match); and, by `SMP_DC_LAN_ACCESS`:
  - `off`: nothing more. The DC is reachable through the tunnel and from the Docker network only. **No DC port is published on the host.**
  - `allowlist`: also the `SMP_DC_LAN_ALLOW` addresses and networks.
  - `on`: any source. Only right where the LAN is trusted (a fully local install): anyone on that LAN can reach Kerberos, LDAP and SMB, and can try passwords. Set the account lockout in the domain.

  A bad entry in `SMP_DC_LAN_ALLOW` stops the start (fewer rights on error, never more). If the firewall cannot be loaded the container does not start at all. Residual risk: the Docker-network rule trusts the source address; the host's reverse-path filtering and Docker's own rules stop foreign packets claiming a Docker address, but the DC does not check that itself.

### LAN mode

With `SMP_DC_LAN_ACCESS=on` or `allowlist`, `install.sh` adds `COMPOSE_FILE=docker-compose.yml:docker-compose.dc-lan.yml` to `.env`. That override **publishes the DC's ports on `SMP_DC_IP` of the Docker host** (never `0.0.0.0`): TCP and UDP 53, 88, 464 and 389; UDP 123; TCP 135, 389, 445, 636, 3268, 3269 and 49152 to 49200. UDP 389 is there because Windows finds a DC with a UDP "CLDAP ping". The RPC range is pinned to 49 ports in `smb.conf` (`rpc server dynamic port range`).

In LAN mode `SMP_DC_IP` must be a **free address of the host's LAN interface** (add it as a second address on the host, or use a reservation), not `10.77.0.2`. The tunnel keeps working: the gateway routes the same address to the container. Port 53 on `SMP_DC_IP` does not clash with the sinkhole, which binds only `SMP_SINKHOLE_IP:53`; keep the two addresses different.

## Time

Kerberos fails if a PC's clock is more than 5 minutes off. Windows domain members take their time from the DC through MS-SNTP, in which Samba signs the answers. The container runs `chronyd -x` next to Samba:

- `-x`: chrony never sets the container's clock (it cannot, and the Docker host keeps the time); it only serves it, as stratum 10 with no upstream (`local stratum 10`, `allow`; who may ask is the firewall's job).
- `ntpsigndsocket` points at Samba's `ntp_signd` directory (`ntp signd socket directory` in `smb.conf`), so a request from a domain member (a 68-byte packet with the machine's RID as key) is signed by Samba, and a plain NTP request is answered as usual.

PCs only use it once they are domain members; ask for it from a PC with `w32tm /stripchart /computer:<SMP_DC_IP>` once joined.

## LDAPS and the certificate

Samba generates a CA and a certificate for `dc.<domain>` on its first start, in `/var/lib/samba/private/tls/` (`ca.pem`, `cert.pem`, `key.pem`). LDAPS (636) uses it. A client that must verify the server (the SMP server, Phase 7) trusts `ca.pem`:

```sh
docker compose --profile domain exec samba-dc cat /var/lib/samba/private/tls/ca.pem
```

The certificate names `dc.<domain>` only; connect with that name (resolve it to the DC's Docker address inside the stack), not with an IP address. It is part of the volume and of every backup. LDAP over plain 389 stays on (Windows needs it) but Samba requires signing there (`ldap server require strong auth = yes`). Also set by `smb.conf`: SMB signing mandatory, SMB1 off (minimum SMB2), NTLMv1 and LANMAN off.

## Backups and restore

`upgrade.sh` makes a backup before an upgrade and can restore it with `--rollback`; the scripts it uses are in the image at `/smp/dc-backup` and `/smp/dc-restore`.

**Backup** of the running DC, as a tar stream on stdout (messages go to stderr; exit 0 only on success):

```sh
docker compose --profile domain exec -T samba-dc /smp/dc-backup > dc-backup.tar.bz2
```

It uses `samba-tool domain backup offline`, which is safe while Samba runs (it holds transactions on the databases), and checks the archive (every checksum) before a single byte leaves the container. **The archive contains every password hash and the Kerberos keys.** Treat it like the password database: encrypt it (`upgrade.sh` does) and keep it off the server.

**Restore**, with the DC **stopped** (restoring under a running Samba would corrupt it), the stream on stdin:

```sh
docker compose --profile domain stop samba-dc
docker compose --profile domain run --rm --no-deps -T --entrypoint /smp/dc-restore samba-dc < dc-backup.tar.bz2
docker compose --profile domain up -d samba-dc
```

(The `samba-dc` service needs `secrets/ad_admin_password` to exist even for this one-off container, see "The Administrator password"; `install.sh` keeps it there.)

It replaces the content of the `sambadata` volume (also a fresh, empty volume). After it, the next normal start runs **the same domain**: same domain SID, same controller name `dc`, same Kerberos keys and machine secrets. The order is: read the stream, check that the volume has room, check every checksum and unpack into a staging directory, check the database opens, then swap (old files aside, new files in, SYSVOL's permissions rebuilt) and finally keep the old files as `.before-restore.sock` (below). Anything wrong **before the swap** (not a tar, truncated, a changed byte, missing parts, not enough free space) stops with `restore failed: ... the volume was not changed`; a failure during the swap puts the old files back.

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

  (If the restore itself stopped half way, `.restore-old.sock` exists and the next restore refuses to run: the old domain is in it; move its files back into `/var/lib/samba` or delete it.)

How it works and why not `samba-tool domain backup restore`: that command always creates a **new** controller name (`--newservername`) and deletes the old one, which would change the DC's name, its DNS records and its machine account. An offline backup is a plain copy of the files, so the restore puts the files back: the databases, the TLS certificate, the SYSVOL tree, and it removes the markers that tell Samba "this database is a backup, do not start". `smb.conf` is regenerated at the next start from `.env`.

Limits to know:

- **Everything since the backup is lost**: accounts created, passwords changed, groups, join state. Windows PCs change their machine password about every 30 days; a PC whose password changed after the backup no longer matches ("trust relationship failed") and must be joined again. After a restore, let SMP re-sync the directory (Phase 7) before anything else.
- **One controller only.** The restore keeps the DC's identity and does not reset the replication invocation ID, which is right for a single DC. If a second DC were ever added, a restore would need Samba's own procedure.
- **SYSVOL's Windows permissions are rebuilt from the database** (`samba-tool ntacl sysvolreset`) rather than copied, so manual changes to SYSVOL permissions are not kept. The files themselves (group policy, scripts) are.
- The restore reads the stream into the container's temporary storage first: it needs free space about the size of the backup there, and room for the unpacked backup in the volume (see above).
- The archive's Samba version should not be newer than the image's (see below).

## Upgrading Samba

The Samba version is whatever the image was built with. It changes when the base image digest in `samba-dc/Dockerfile` changes, or when the image is rebuilt after Debian published a newer point release of the packages (`docker compose build samba-dc`, which `upgrade.sh` runs).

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
- **`samba-tool domain backup restore` instead of `dc-restore`**: do not; see "Backups and restore".

## Not covered here

Joining PCs (offline join, Phase 9), the directory sync and SMP's service account (Phase 7), passwords through LDAP (Phase 8), group policy (Phase 10), the agent resolver sending the AD zone to the DC, and Windows clients in general (the DC has been tested with Samba's own tools, not with a Windows PC).
