# Hosting schools (the runbook for the maintainers)

This page is for the people who **run SMP for other schools** (goal 3 of the roadmap: "hosted by the maintainers over the internet"): many schools, each with its own SMP stack on a host you run, all reaching the internet through one small public server (the VPS). A school that runs SMP itself needs none of this; see the [startup guide](../guides/startup-guide.md).

```
 school's PCs ──https 443 / udp <port>──▶ VPS (frps) ◀──frpc (outbound)── hosting host
                                                                         ├─ /opt/smp-iskola   one SMP stack
                                                                         ├─ /opt/smp-gimi     one SMP stack
                                                                         └─ ...
```

- **One school = one SMP stack** (decision D9): its own folder, compose project, volumes (database, domain controller, tunnel key), `.env`, secrets and backups. Nothing is shared between schools except the host's kernel and docker daemon, and the VPS.
- **The VPS** runs only `frps`. HTTPS (443) is shared by name (SNI, TLS passed through: the VPS can't read it). Each school needs **its own public UDP port** for the WireGuard device tunnel. Set it up once: [frps-vps.md](frps-vps.md).
- **The hosting host** runs the stacks. Their `frpc` containers connect out to the VPS, so the host opens no inbound port.
- A school whose public address reaches its stack itself (a public address of its own, or a router that forwards ports to the host) doesn't use the VPS at all: `new-school.sh --route direct` (section 2).

## 1. Once: the VPS and the host

1. VPS: follow [frps-vps.md](frps-vps.md) (pinned `frps`, token, firewall, systemd). Note the token (`/etc/frp/token`) and which UDP ports you will allow, e.g. `7002-7099` (`allowPorts = [ { single = 7001 }, { start = 7002, end = 7099 } ]`). Open the same range as UDP in both firewalls (the provider's and the instance's).
2. Host: Docker with the compose plugin, run as root (or a user in the `docker` group; the backup timer needs root), the `wireguard` kernel module ([tunnel-gateway.md](tunnel-gateway.md)). A copy of SMP to run the tools from, e.g. `/opt/smp-tools` (a normal install, or just the files: `new-school.sh` downloads the stack's own files).
3. DNS: the schools' hostnames live in one zone you control at Cloudflare (e.g. `smp.tools`; hostname `<slug>.smp.tools`). See "Known limits" about the Let's Encrypt token before you decide how certificates are issued.
4. Keep the frps token and (for Let's Encrypt) the Cloudflare token in files only root can read, e.g. `/root/hosting/frps-token`, never on a command line.

## 2. Adding a school

```sh
cd /opt/smp-tools        # any SMP folder: the tools run from it
tools/new-school.sh iskola \
    --base-domain smp.tools \
    --frp-server vps.example.org --frp-token-file /root/hosting/frps-token \
    --cloudflare-token-file /root/hosting/cf-token --acme-email ops@example.org \
    --school-name "Iskola Gimnázium" --dry-run          # look first, then run without --dry-run
```

What it decides and does (all of it is printed first):

| What | How |
|---|---|
| folder, compose project | `/opt/smp-<slug>` (`--dir` to change), project `smp-<slug>`. The folder must be new or empty and not named `smp`. |
| public hostname | `<slug>.<base domain>` (or `--hostname`) |
| AD domain, NetBIOS | `ad.<public hostname>` (decision O4), NetBIOS derived from the slug (up to 15 characters, checked) |
| docker subnet | the first free `172.31.N.0/24` (N from 254 down), checked against the other stacks' `.env`, docker's networks and the host's routes |
| public UDP port on the VPS | the first free port of `--udp-range` (default `7002-7099`), or `--udp-port`; checked against the other stacks on this host |
| host ports | a free block of five from 21000 up (web, web TLS, DNS, WireGuard, database), checked against the other stacks and what listens |
| access mode, certificate | `online`; Let's Encrypt when a Cloudflare token file is given, else `manual` (put `fullchain.pem` + `privkey.pem` into `<folder>/nginx/certs/`) |
| the install | writes the answers to a private temporary file and runs `install.sh --answers` (nothing is read from stdin), including the generated secrets, the first administrator (printed once at the end: **write down the one-time password**) and the scheduled backups |

It **refuses** when the slug is not valid, or the folder, compose project, public hostname, UDP port or subnet is already taken (it says by what), or when docker already holds containers/volumes of that project name. `--ref`, `--download-url`, `--sha256` choose what is installed (default: the newest `main`; pass the same `--ref` for every school if they should run the same version).

If the install stops half way, the folder stays: fix the cause and run `./install.sh --local` in it (the `.env` is kept), or remove it again (see "Removing a school") and re-run.

### What the VPS operator does for a new school

`new-school.sh` ends with exactly this list; do it, then check from **outside** (a machine that is neither the VPS nor the host):

1. `frps.toml`: the school's UDP port is in `allowPorts` (nothing to do if it is inside the reserved range); `systemctl restart frps` only if you changed the file.
2. Firewall: that port as **UDP**, in the provider's and the instance's firewall (nothing to do inside the reserved range).
3. DNS: `<hostname>  A  <VPS public IPv4>`, **DNS only** (not proxied: a proxy would end TLS at Cloudflare). Nothing is needed for the `ad.` name.
4. `curl -sS --resolve <hostname>:443:<VPS IP> https://<hostname>/healthz` answers `{"status":"ok",...}` once the certificate is there (Let's Encrypt: a minute or two after the start, `docker compose logs -f acme`). More checks: [frps-vps.md](frps-vps.md) "Verify it end to end".
5. Add the school to the monitoring (section 4).

### A school without the VPS (`--route direct`)

```sh
tools/new-school.sh iskola --route direct --base-domain smp.tools --bind-addr 203.0.113.7 --dry-run
```

`--route direct` (`SMP_PUBLIC_ROUTE=direct`, the same as `./install.sh` asks) is for a school whose public name reaches this host without frp: no `frpc`, no frps entry, no token, no public UDP port on a VPS (`--frp-server`, `--frp-token-file`, `--frp-ca-file`, `--frp-tls-name`, `--udp-port` and `--udp-range` are refused with it). Differences from the frp route:

- The stack's HTTP, HTTPS and WireGuard ports bind to `--bind-addr` (default every address), not to `127.0.0.1`: give the school's public address when the host has several. The database stays on `127.0.0.1`, the DNS sinkhole on `--sinkhole-ip`. Never forward 53 or 80 from the internet (the block page is on the HTTP port).
- The script ends with a different list: DNS `<hostname> A <the school's public IPv4>` (DNS only), forward TCP 443 (or the `--public-port`) to the stack's HTTPS port, and the WireGuard UDP port. The device tunnel's endpoint is the public name with the stack's own WireGuard port (printed in the plan); change it under Settings -> Device tunnel if the router maps it to another public port.
- Several direct stacks on one host need an address (or router mapping) each for TCP 443; the script gives them different host ports, but the public side is yours to arrange. Not tested here with a real router.

`--public-port N` (`SMP_PUBLIC_PORT`, either route) is for a public HTTPS port other than 443: PCs then use `<hostname>:N`. With frp that is the VPS's port (`frps.toml` `vhostHTTPSPort`, one port for all the schools on that frps, and its firewalls); with `direct` the port the school's address forwards. `frpc` doesn't use it.

If **several hosting hosts share one VPS**, give each host its own disjoint `--udp-range` (or `SMP_HOSTING_UDP_RANGE`): the script only sees its own host, and the UDP port is unique per VPS.

## 3. Several stacks on one host: what is published

An online-mode stack publishes these on the host (from `docker-compose.yml`):

| Port | Compose service | Needed in online mode? |
|---|---|---|
| `SMP_HTTP_PORT` / `SMP_HTTPS_PORT` (80/443) | `nginx` | **No**: frpc reaches nginx inside the docker network (`nginx:8443`). Only for the LAN and for debugging. |
| `SMP_SINKHOLE_IP:SMP_DNS_PORT` (53, TCP+UDP) | `dns-sinkhole` | No (the school's LAN is not here) |
| `SMP_WG_PORT` (51820/udp) | `wg` (profile `tunnel`) | **No**: frpc reaches `wg:51820` inside the docker network; the VPS's UDP port is the public one |
| `127.0.0.1:SMP_DB_PORT` (5432) | `db` | No: not published at all, except with the development overlay `docker-compose.dev-db.yml` |

Defaults collide between stacks, so `new-school.sh` gives every stack its own ports and binds them to `127.0.0.1` (`SMP_BIND_ADDR`, `SMP_DB_PORT`, `SMP_HTTP_PORT`, `SMP_HTTPS_PORT`, `SMP_DNS_PORT`, `SMP_WG_PORT` in `.env`, all in the answers). Compose project names, volumes, networks and secrets already differ per folder. Check any two stacks with `docker compose config` in each folder (the published `ports:` must differ and be on `127.0.0.1`), and see what is listening with `ss -tulpn`.

## 4. Monitoring and alerts

`tools/monitor.sh` runs the checks you list in a small config file and alerts **on a change only** (a failure once, the recovery once; a state file keeps track), by webhook (ntfy, Slack, Discord: `webhook_field`) and/or e-mail through `sendmail`.

```sh
cp tools/monitor.conf.example /etc/smp-monitor.conf   # then edit: keep what applies to this machine
tools/monitor.sh --test-alert                         # does the channel work?
tools/monitor.sh -v                                   # run once, show every result
tools/monitor.sh --install-timer                      # every `interval` minutes (systemd timer; cron fallback). root.
tools/monitor.sh --status                             # the state as of the last run
```

Run it in two places, so each can see the other fail:

- **On the VPS**: `service frps`, the `tcp` check of its control port, `disk`, and for each school `url https://<host>/readyz` (through frp, from outside the school's host; `/readyz` also fails while the school's database is down, `/healthz` only checks that the server runs) and `cert <host> 443 14` (certificate days left).
- **On the hosting host**: for each school `stack <folder>` (every container running and healthy), `backup <folder> 36` (the newest scheduled backup is at most 36 hours old for daily backups, not dated in the future, and the last run neither failed, nor failed to copy it off the server, nor left out a domain controller), `disk /` and `disk /var/lib/docker`.

The monitor can't tell you when the machine it runs on is dead: use a third, independent watcher for that (any external uptime service that hits `https://<host>/readyz`). The `udp` check only notices an ICMP "port unreachable"; it is a hint, not proof that WireGuard works.

## 5. Upgrades of many stacks

Each stack upgrades itself, with the same backup and automatic rollback as a single install ([operations reference](operations.md#updating)). For many: a loop, one school at a time, and stop at the first failure.

```sh
for d in /opt/smp-*/; do
    echo "== $d"
    ( cd "$d" && ./upgrade.sh --yes </dev/null ) || { echo "STOPPED at $d"; break; }
done
```

Upgrade one school first, check it (`tools/monitor.sh -v`, sign in), then the rest. A stack that was upgraded and failed went back by itself (`./upgrade.sh --rollback` goes back later). PCs update their agents within minutes of each upgrade, so don't upgrade every school at the same minute of a school day.

## 6. Backups per stack

Every stack schedules its own encrypted backups (`tools/backup.sh`, `SMP_BACKUP_INTERVAL`, into `<folder>/backups/scheduled/`; its systemd timer is named after the folder, so stacks don't clash). Restore: `tools/backup.sh --restore backups/scheduled/<time>` in that folder.

- The backups are **on the same host**: copy them off it (rsync/restic of `/opt/smp-*/backups/` to another machine), together with each stack's **`.env` and `secrets/`** (with `secrets/units/`): a backup only opens with its `SMP_BACKUP_KEY`, and the domain's Administrator password is in `secrets/ad_admin_password`. Keep those copies away from the host.
- Each backup holds the stack's `nginx/certs/` (encrypted: the certificate its PCs trust) and, with several schools, `docker-compose.units.yml`; a restore puts both back, so a stack rebuilt from them keeps its PCs and its schools' domains (`docs/operations.md`, "Backups").
- The users' files (volume `filesdata`, My files) are in the scheduled backups (`backups/scheduled/files/`), encrypted with the stack's `SMP_BACKUP_KEY`: one stack's backups hold all its schools' files.
- Uploaded software installers (volume `softwaredata`) are not in the backups. After a restore onto a new machine, packages whose file is gone are marked "file missing" in Software (their computers report the install as failed): upload the installers again. With several schools on one volume, `SMP_SOFTWARE_UNIT_QUOTA_BYTES` (default 0: no limit) caps what each school's installers may take.
- The VPS has no state but `/etc/frp`.

## 7. Removing a school

1. In the school's folder: `tools/backup.sh run` (a last backup), copy `backups/`, `.env` and `secrets/` away if the data may be needed.
2. `./uninstall.sh` (type `DELETE`): removes its containers (also a stack's units), images, networks, **all its data** and its backup timer. Then `rm -rf /opt/smp-<slug>`.
3. Remove its checks from `/etc/smp-monitor.conf` (here and on the VPS).
4. VPS: delete the DNS record `<hostname>`; if the UDP port is outside the reserved range, remove it from `allowPorts` and from both firewalls. The port may be handed to the next school.

## 8. Several schools on one stack

> **Multi-unit (several schools on one instance) is still being tested and is not stable yet.** Use a single-unit install for production.

The default is one stack per school (above). Several schools ("units") can also share ONE stack: one server, one database, one gateway (`wg0`), one public name per school (`a.smp.tools`, `b.smp.tools`). They are **hosted only**: tunnel and DNS over HTTPS, no school LAN (decision D-M6).

```sh
cd /opt/smp-multi
# 0. once, before the second school: the first school's own host name (`smp unit list` shows its slug)
docker compose exec server smp unit set-hostname --slug <first> --hostname a.smp.tools
# 1. the school: its own host name, domain, NetBIOS name and tunnel network (one /24 per school, none overlapping)
docker compose exec server smp unit add --slug b --name "School B" --hostname b.smp.tools \
    --ad-domain ad.b.smp.tools --netbios BSCHOOL --tunnel-subnet 10.77.1.0/24     # the DC gets .2
docker compose exec server smp bootstrap --org-slug b --org-name "School B" --otp  # its first admin
# 2. its DNS sinkhole and domain controller
tools/units.sh                                                                    # run it after every `unit add`
docker compose exec server smp unit list                                          # slug, host, domain, DC, tunnel subnet, name
```

With several schools each one answers **only on its own host name** (any other name gets 404), so `smp unit add` refuses while a unit has none yet; `smp unit set-hostname` gives it one (or changes it; `--clear` only while there is one unit, which then answers on any name again). `smp unit add` also refuses a domain (`--ad-domain`, else `SMP_AD_DOMAIN`) that another unit has already: every school needs a domain of its own. A new unit's slug (`smp unit add --slug`, and `smp bootstrap --org-slug` when it makes the school) is 1 to 32 lower-case letters, digits and `-`, not at the start or the end: the one rule the server, the generated compose file, `tools/units.sh` and the tunnel gateway all take. (A unit made before with a longer slug keeps it: its compose services still work up to 50 characters, but the gateway leaves a unit over 32 out of the tunnel.)

What `tools/units.sh` does: creates `secrets/units/<slug>/ad_admin_password` and `dns-sync-token` (random, mode 600, never overwritten), has the server print `docker-compose.units.yml` (`smp unit compose`), checks it with `docker compose config -q`, adds it to `COMPOSE_FILE` in `.env`, and runs `docker compose up -d`. Per school it makes a DNS sinkhole `dns-sinkhole-<slug>` and, when the school has a domain, a NetBIOS name and a tunnel subnet, a domain controller `samba-dc-<slug>`, each on its own docker network `unit-<slug>` (volumes `sambadata-`, `dcshare-`, `dnsdata-<slug>`, and `dcjobs-tmpfs-<slug>` in memory). The unit the install's own settings describe (the oldest one with no `--ad-domain`: the first school, before it became several) keeps the main file's `samba-dc`. Back up the new volumes and `secrets/units/` like the main ones.

### Backups and upgrades with several schools

- **Backups** (`tools/backup.sh`, and the one `./upgrade.sh` makes first): besides `domain.smpbackup` (the main `samba-dc`), each **running** `samba-dc-<slug>` is saved to its own `domain-<slug>.smpbackup`, encrypted with `SMP_BACKUP_KEY` like the rest and subject to the same retention. A unit's domain controller that is not running is warned about (in the journal / on screen) and left out of that backup. The units' sinkholes get their lists from the server (`smp dns-sync`); `dcshare-<slug>` is rebuilt by the controller and `dcjobs-tmpfs-<slug>` is in memory. **`secrets/units/` is not in any backup** (neither is `secrets/`): copy it away with the stack's `.env`.
- **Restore** (`tools/backup.sh --restore`, `./upgrade.sh --rollback`): every `domain-<slug>.smpbackup` goes back into its own `samba-dc-<slug>` only (that service is stopped meanwhile). A unit whose domain has a second domain controller (replica) is **refused** by the restore, as for the main one: it is reported, left running as it was, and the other units go on. Re-join a lost replica instead ([domain-controller.md](domain-controller.md), "Second domain controller").
- **Upgrades**: `docker-compose.units.yml` is made by the server, not shipped in the release, so `./upgrade.sh` runs `tools/units.sh` once more after the new version is up (a failure there is only a warning: run it by hand). A rollback does not regenerate it.
- **Removing** the stack (`./uninstall.sh`) removes every unit's containers, volumes and networks with the rest; `secrets/units/` and `docker-compose.units.yml` stay in the folder (it says so).
- **Removing one school** (any but the install's own, the oldest one with no `--ad-domain`, and the last one): `smp unit remove --slug <slug> --confirm <slug>` erases it from the database (users, devices, policies, settings, its audit log) and its uploaded installers, then prints the rest (its containers, `tools/units.sh`, a server restart, its volumes and `secrets/units/<slug>/`). The other schools keep their docker networks and containers as they are: each school's network has a number of its own (`unit_net_index`), and the next school added takes the lowest free one. Backups made before keep its data until they are pruned.

Before the first run:

- `.env`: `SMP_WG_DNS_UPSTREAM` must be empty or absent (the script refuses otherwise); give the first school an explicit tunnel subnet in its tunnel settings and, if it has a domain controller, set `SMP_WG_SUBNET` to that subnet (the default `10.77.0.0/16` would cover the others).
- Names: `SMP_SERVER_NAMES`, `SMP_CERT_NAMES` and `SMP_FRP_DOMAINS` need the wildcard and the bare name (`*.smp.tools,smp.tools`); the wildcard certificate needs the Cloudflare DNS challenge.
- The docker networks of the schools are /28s of `172.30.0.0/16` (`SMP_UNIT_NETWORK_BASE` in `.env` to change it); they must not overlap `SMP_DOCKER_SUBNET`, the tunnel subnets or the host's networks. A school keeps its network when others are added or removed: the network is the school's numbered /28 (fixed when the school is added, the lowest free number; an upgrade numbers the existing schools in the order they were added, so nothing moves).
- The generated file mounts each unit's share read-only at its own path in the `server` service (`dcshare-<slug>:/dc-share-<slug>:ro`, next to the main `/dc-share`), and its join queue at `/dc-jobs-<slug>`; the server only reads the share.

## Known limits

**Stacks from 1.1.1 or earlier can't share one frps.** Their `frpc` named every school's proxy `smp-https` (and `smp-wireguard`), and frps accepts each proxy name once: the second school logs in but gets `proxy [smp-https] already exists` and is unreachable. Later versions name the proxies after the school's hostname (`smp-https-<hostname>`). Upgrade such stacks (section 5), or fix one in place as in [frps-vps.md](frps-vps.md), "Verify it end to end", step 2.

**One shared frps token: can a school's frpc claim another school's hostname or UDP port?** Tested here with frp v0.72.0 (`frps` with one token and `allowPorts = [ { start = 7002, end = 7010 } ]`, three clients with the same token):

- While school A is connected, a second client that asks for A's hostname gets `router config conflict` and for A's UDP port `port already used`. First come, first served.
- **When A is not connected** (its frpc restarted, its host is down, it is being upgraded), any client that knows the token takes A's hostname and A's UDP port at once, and `frps` sends A's traffic to it. It can't read the HTTPS traffic or show a valid certificate for A (TLS passes through to the SMP server; it has no key), nor decrypt the WireGuard tunnel, but it can make A unreachable, and A can't get back in while the intruder stays connected.
- `allowPorts` **is** enforced for UDP proxies (a port outside it: `port not allowed`), but it is one list for the whole `frps`: it limits the range, it can't say which school may use which port. Hostnames (the `https` proxy's `customDomains`) have no such list at all: any token holder may register any name.
- So the token is a "may use this VPS" key, not a per-school identity. Only the maintainers hold the stacks' `.env` files, so today this is a risk of a compromised host or a leaked `.env`, not of a school's own staff. Don't give a school's `.env` (or its token) to anyone outside your team, and rotate the token ([frps-vps.md](frps-vps.md)) if one leaks; that needs every school's `.env` to be updated, so it is slow.

*Mitigations, not built:* (a) **one `frps` per school** on the VPS: its own token, `bindPort`, `vhostHTTPSPort` on a private port and `allowPorts = [ { single = <its port> } ]`, with the public 443 handled by nginx `stream` + `ssl_preread` that picks the `frps` by server name (TLS still passes through). This needs no change in SMP, only generated VPS config; (b) an frps **server plugin** (`httpPlugins`, the `Login` and `NewProxy` operations) that checks a per-school secret (frpc's `user` and `metadatas`; SMP's `frpc/entrypoint.sh` sets neither yet) and allows each school only its own hostname and port: more moving parts on the VPS; (c) wide `allowPorts` stays as the minimum either way. The plugin protocol was not tested here.

**The Let's Encrypt Cloudflare token.** With `--cloudflare-token-file`, every stack's `.env` holds the same Cloudflare API token (the `acme` container receives it as the file `secrets/cloudflare_api_token`, a Compose secret). Cloudflare scopes tokens per **zone**, not per record name, as far as the dashboard shows (not tested here): with all schools in one zone (`smp.tools`), each stack holds a token that can edit **every other school's DNS records**. That is more than certificates: whoever has the token can repoint any school's record, and can answer DNS-01 challenges for any school's name, i.e. get a trusted certificate for it. The token sits in the stack's `.env` (mode 600), in `secrets/cloudflare_api_token` next to it and in the `acme` container, not in the `server` container, so it is exposed to the host's root and to a breakout of the `acme` container, not to a school's users. On a host that holds all stacks, one host compromise exposes the token anyway; the extra exposure is a stack's `.env` leaking (backups, a copy "for the colleague") and, later, schools hosted on different machines.

*Mitigations, not built:* (a) **delegate `_acme-challenge`**: in the main zone, `_acme-challenge.<host>  CNAME  <host>.<challenge-zone>`, with the token limited to a separate challenge zone that holds nothing else (lego follows the CNAME by default). One challenge zone per school gives full isolation; one shared challenge zone only protects the main records. (b) **CAA** records on each hostname with `accounturi=` of that school's ACME account (and `validationmethods=dns-01`): a certificate request from another school's account is then refused by the CA, even if it can answer the challenge; the CAA lives in the main zone, which the challenge token can't edit. (c) a small **acme-dns** (self-hosted) so that each school's credential can write one TXT name only. (d) one central issuer that holds all the keys: simple, but then the private keys are no longer only on the school's server, which is the point of the design (decision D6), so not recommended. Until one of these is done, keep the hosted schools' tokens as narrow as the zone allows (`Zone:Read` + `DNS:Edit`, one zone) and the `.env` files out of any copy that leaves the host.

**Other limits.**

- **Ports of the host:** several stacks per host work. `docker-compose.yml` reads `SMP_BIND_ADDR` and the other port settings (section 3) and doesn't publish the database, and `new-school.sh` gives each stack its own block of five ports on `127.0.0.1` and its own docker subnet. Checked by rendering two stacks' `docker compose config` with those settings: no shared host port, no fixed container name, separate networks and volumes; the backup timers are named per folder (`smp-backup-<folder>-<hash>`). Not yet checked by running two full stacks side by side. Only an older release installed with `--ref`, whose `docker-compose.yml` still publishes a fixed `127.0.0.1:5432`, is limited to one stack per host: `new-school.sh` detects that and refuses when 5432 is already in use.
- **DNS sinkhole of a hosted school:** `SMP_SINKHOLE_IP` is `127.0.0.1` for a hosted stack (there is no school LAN on the host): blocked names resolve to an address the PCs can't use for the block page. Filtering for hosted PCs relies on the agent's resolver (the DNS-over-HTTPS route through frp, decision D8), not on the LAN sinkhole.
- **One VPS, one bandwidth:** all schools' online PCs share the VPS's internet bandwidth ([frps-vps.md](frps-vps.md), "Oracle Cloud notes" for what the free shapes give). Watch it; more VPSes are future work (phase 11).
- **Blast radius:** schools on one host share the kernel and the docker daemon. A container breakout reaches every school on that host.
- **frp's UDP path** (the WireGuard route) carries datagrams inside frp's TCP/TLS link: behaviour under load and with loss is not tested.
- **Monitoring** checks from where it runs: a dead monitor host sends no alert (use a second watcher), and `udp` is a hint only.
- **Backups** stay on the host unless you copy them off (section 6); `tools/new-school.sh` does not do that for you.
- **Not tested here:** the whole path with a real VPS and a real Let's Encrypt certificate (the lab host had neither); the stacks were started with a placeholder frps address, so frpc could not log in.
