# SMP – School Management Project

One platform for managing school computers: DNS-based site blocking with automatic classification, user directory, classroom screen monitoring, locking and remote control, software deployment for Windows 10/11, and a link shortener.

- `server/`: control plane (Python, FastAPI): core + modules. See [server/README.md](server/README.md)
- `WEBUI/`: web interface (Vue 3 + TypeScript). See [WEBUI/readme.md](WEBUI/readme.md)
- `agent/`: the program on the school's Windows 10/11 computers (Rust): screen monitoring, screen lock, software installation. See [agent/README.md](agent/README.md)
- `docs/architecture.md`: design decisions, domain model, policy resolution, permissions
- `docs/writing-a-module.md`: how to add a service module (backend + UI page)
- `docs/security.md`: operator checklist (secret key, reverse proxy, rate limits) and security review decisions
- `docs/frps-vps.md`: setting up the VPS for the optional public route (hybrid / online access)
- `docs/hosting.md`: running many schools for others (one stack per school behind one VPS): `tools/new-school.sh`, monitoring and alerts, upgrades, backups, known limits

Quick start (needs Docker with the compose plugin, and curl or wget):

```sh
mkdir -p /opt/smp && cd /opt/smp
curl -fsSLO https://raw.githubusercontent.com/ticksparancsnok/SMP/main/install.sh
bash install.sh
```

The installer downloads the newest SMP (the `main` branch on GitHub; `--ref` picks a
branch or tag, `--download-url` a modified SMP from your own server, `--help` lists
the options) into its folder, creates `.env` with random secrets, works out SMP's
addresses (it asks for extra names such as `smp.iskola.hu`), builds and starts the
containers, waits until everything is up, and on first setup asks for the school name
and the administrator's username. It ends by printing the administrator's **one-time
password**: sign in at https://localhost (or the LAN address it lists) with it, and
SMP asks you to choose your own. Keep a backup of `.env`; without it the database can't
be opened.

**SMP 1.1.0 can't be installed over 1.0.x.** It adds a Windows domain (Samba Active
Directory) that owns the users' passwords and changes how computers connect, and there is
no migration between the two (`./upgrade.sh` of any version refuses it and changes nothing). Set 1.1.0 up as a new installation, then move the computers
(re-enrol their agents) and the users over by hand. Within 1.1.x, `./upgrade.sh` works as
below.

**Updating:** `./upgrade.sh` in the same folder. It downloads the newest version and, if
it's newer than the installed one (`[release]` in `Version.toml`), shows what changes,
backs up the database (encrypted with `SMP_BACKUP_KEY` from `.env`) and the files it
replaces into `backups/`, replaces the files and rebuilds. Your data, `.env` and the HTTPS
certificate are kept, and SMP keeps running while the new version builds.
If the new version doesn't build or start, it goes back to the previous one by itself;
`./upgrade.sh --rollback` goes back later, files and database. Only the newest backup is
kept. It compares `[release]`; a newer build of the same release (e.g. its components
went from `1.0.3 B` to `1.0.3 C`) is installed with `./upgrade.sh --force-components`,
which upgrades when any component's version differs (`./upgrade.sh` alone points this
out). `--force` reinstalls or downgrades whatever the versions say. Before changing
anything it checks that Docker can reach the package registries the rebuild downloads
from (PyPI, npm, Rust crates, Go modules); without internet access it stops there.
`./install.sh` again first asks GitHub whether a newer version exists. If one does, it
**stops without rebuilding** (exit status 3) and points to `./upgrade.sh`, so upgrading
stays a deliberate step; otherwise it checks the configuration and rebuilds what's
installed. In scripts (or without internet access) use `./install.sh --local`: it
rebuilds what's installed and never checks for or downloads anything. In a git
checkout (development) `./install.sh` uses the checkout's files as they are, and
`./upgrade.sh` refuses: update with git.

**Backups.** Besides the backup before each upgrade, SMP backs itself up on a schedule: the
database and, if you set one up, the Windows domain controller, encrypted with `SMP_BACKUP_KEY`
and checked by reading them back, into `backups/scheduled/<date-time>/` in the install folder.
`./install.sh` asks how often on a new install; `SMP_BACKUP_INTERVAL` in `.env` is `off`,
`hourly`, `daily` (the default, also for an `.env` without the line) or `weekly`, and
`SMP_BACKUP_KEEP_DAYS` how many days they are kept (default 14; the newest one is always kept,
and upgrade backups are never removed). After editing them run `./install.sh` again (or, as root,
`tools/backup.sh --install-timer`). The schedule is a systemd timer (a cron file where there is no
systemd) installed by `./install.sh` and removed by `./uninstall.sh`; a run that failed shows in
`journalctl -u smp-backup-*` and `systemctl status`. A backup is skipped while an upgrade runs.
`tools/backup.sh --list` shows them; `tools/backup.sh --restore backups/scheduled/<date-time>`
puts one back (the database, and the domain controller when the backup has it, each extra school's in its own `domain-<slug>.smpbackup`; everything done
since is lost, the replaced database is kept as `smp_before_restore`). It only restores a backup
made by the version that is installed now: for an older version use `./upgrade.sh --rollback`.
A backup only opens with the `SMP_BACKUP_KEY` in `.env`: keep `.env` and `secrets/` (the domain
Administrator's password) safe **away from this server**, or the backups are no use after a disk
failure. The backups themselves stay on this server too: copying them somewhere else
is not automated yet, copy `backups/scheduled/` yourself (e.g. rsync to a NAS).

If the server doesn't come up, `docker compose logs server` starts with a plain
explanation (e.g. a database password that no longer matches the existing database).

API docs: https://localhost/api/docs (administrators only).

All web traffic goes through **nginx** (ports 80 and 443; change them with
`SMP_HTTP_PORT` / `SMP_HTTPS_PORT` in `.env`):

- requests for SMP's own names (`SMP_SERVER_NAMES`) get the portal, always over HTTPS;
- any other name is a site the DNS filter blocked, and gets the block page.

HTTPS starts with a self-signed certificate (browsers warn once). For a real one, put
`fullchain.pem` and `privkey.pem` into `nginx/certs/` and run
`docker compose restart nginx`; SMP never overwrites a certificate you provide.

**Access modes** (`SMP_ACCESS_MODE` in `.env`; `./install.sh` asks on a fresh install, existing installs stay `local`):

- `local` (default): SMP is reachable on the school network only. Nothing else is started or opened; this is how SMP has always run.
- `hybrid` and `online`: SMP is also reachable from the internet through a small public server (a VPS) that runs `frps`, frp's server. `frpc`, a container of the compose profile `frp`, connects out from the school to it, so the school opens no inbound port, and the traffic arrives at a separate internal HTTPS listener of nginx (`SMP_PROXY_PORT`, default 8443, never published) that is used only by `frpc`; SMP then sees the real client addresses. The LAN listener on 443 is unchanged. TLS ends in the school's own nginx, so the VPS can't read or change the traffic. `./install.sh` sets up the same route for both modes; what makes an install hybrid is **Settings → Device agents → Server address on the school network**: with it, each PC tries that LAN address first and falls back to the public route by itself (this needs a certificate the PCs' Windows trusts for the public name, e.g. Let's Encrypt). Left empty, PCs always use the public route (online). Features that work outside the school need this route; without it everything keeps working inside the school only.
- Settings: `SMP_PUBLIC_HOSTNAME` (the public name, e.g. `smp.iskola.hu`, with a DNS record, "DNS only", pointing at the VPS), `SMP_FRP_SERVER_ADDR`, `SMP_FRP_SERVER_PORT` (default 7000) and `SMP_FRP_TOKEN` (the shared secret configured in `frps`). Setting up the VPS: [docs/frps-vps.md](docs/frps-vps.md).
- **Without frp** (`SMP_PUBLIC_ROUTE=direct`; `./install.sh` asks, default `frp`): for a server that the internet can reach itself (a public address of its own, or the router forwards ports to it). `frpc` is not started (leave `frp` out of `COMPOSE_PROFILES`), there is no PROXY-protocol listener, and the public traffic arrives at nginx's 443 like the LAN's. Point `SMP_PUBLIC_HOSTNAME`'s DNS record at that public address and forward **only** TCP 443 to this host's HTTPS port and, for the device tunnel, the WireGuard UDP port (`SMP_WG_PORT`, default 51820; set the tunnel's public endpoint in SMP to the public name). Never forward 53 or 80: the DNS filter and the block page are for the school network only. The `SMP_FRP_*` settings are not used.

The public name needs a certificate that browsers and the PCs already trust (a self-signed one is refused there); `SMP_CERT_MODE` picks how you get it:

- `manual` (default): `fullchain.pem` and `privkey.pem` in `nginx/certs/`, as above, and you renew them.
- `letsencrypt-cloudflare`: the compose profile `acme` gets a Let's Encrypt certificate by DNS validation through Cloudflare (the domain's DNS must be at Cloudflare) and writes it to `nginx/certs/fullchain.pem` and `privkey.pem`; its working files stay in `nginx/certs/` too. It needs `SMP_ACME_EMAIL` and `CLOUDFLARE_API_TOKEN`, a token that may edit DNS records of that one zone and nothing else (`.env`, mode 600). Certificates last 90 days; the `acme` container renews them before they expire, and with `SMP_CERT_RELOAD=1` (set by the installer) nginx notices the new file within a minute and reloads without a restart. `SMP_ACME_STAGING=1` is a dry run against Let's Encrypt's test service: it checks the token and the DNS challenge, but never installs the (untrusted) test certificate; set it to `0` for the real one.

**Several units on one stack** (hosted setups, e.g. `a.smp.tools` and `b.smp.tools` on one server): the server picks the unit from the host name of the request, and nginx, `frpc` and the certificate only have to accept every unit's name. Give the names with one wildcard: `SMP_SERVER_NAMES` includes `*.smp.tools,smp.tools` (the wildcard does not cover the bare name); `SMP_FRP_DOMAINS=*.smp.tools,smp.tools` (the names `frpc` registers at the VPS; empty = `SMP_PUBLIC_HOSTNAME` only); `SMP_CERT_NAMES=*.smp.tools,smp.tools` (the names on the Let's Encrypt certificate; a wildcard needs `letsencrypt-cloudflare`, DNS validation, or your own wildcard certificate; empty = `SMP_PUBLIC_HOSTNAME` only). `SMP_PUBLIC_HOSTNAME` stays one unit's name, DNS needs a `*.smp.tools` record at the VPS (`docs/frps-vps.md`), and there is still one WireGuard UDP port for all units. Such a stack serves its PCs through the tunnel and DNS over HTTPS only: blocked names answer `0.0.0.0` off the LAN, so the block page works on the LAN only. Single-name installs are unchanged. `./install.sh` sets the names up when you answer that the install is the base of several schools (online mode). Add a school with `docker compose exec server smp unit add ...`, then run `tools/units.sh`: it gives each extra school its own DNS sinkhole and, when it has a domain, its own domain controller (`docker-compose.units.yml`). See [docs/hosting.md](docs/hosting.md), "Several schools on one stack".

**Second domain controller.** A replica of the school's domain controller on another host of the school network keeps LAN PCs logging on when the first one's host fails: `./install.sh --replica-dc` in a fresh SMP folder on that host. PCs over the tunnel keep using the first one. See [docs/domain-controller.md](docs/domain-controller.md), "Second domain controller".

The stack also runs the Go DNS sinkhole on **port 53 (UDP/TCP) of this server's LAN
address** (`SMP_SINKHOLE_IP`): give that address to the school's computers as their
only DNS server, ideally through the school's DHCP (DNS server option) rather than on
each PC, and don't add a public DNS as a secondary one (clients would use it to get
around the filter). Give the server a fixed address. Windows can't use a DNS server on
any other port; on a test machine whose port 53 is taken, `SMP_DNS_PORT=1053` in `.env`.

Blocked names resolve to the same address, where nginx shows the block page. Blocklist
changes made in the web UI or API are stored in PostgreSQL and synchronized to the
sinkhole, which keeps the last synced lists on a volume and keeps filtering while the
server is down; `./install.sh` re-syncs on every run (`smp dns-sync`). Only nginx and
the DNS port are published.

**Computers (agent).** `./install.sh` also builds the Windows agent, and SMP offers it at
`https://<smp address>/downloads/smp-agent.exe` (and under **Devices → Agent for
Windows**, with its checksum): everything stays on your own server. On each PC run, as
administrator, `smp-agent.exe install` (it asks for SMP's address). The
PC then shows up in **Devices → Waiting for approval** with a fingerprint; approve it
if the fingerprint matches what the PC printed, and put it in a room (fixed, or
"by network" for laptops that move between rooms/VLANs). Teachers then see the room's
screens on the **Monitoring** page, while the page is open; the PCs show an SMP tray
icon all the time, in colour while their screen is being viewed. After that first
install the agents update themselves to the version SMP offers (it comes with every SMP
update; **Settings → Device agents** can switch it off), and reconnect by themselves
when SMP was away. See [agent/README.md](agent/README.md).

**Software.** In **Software deployment**, admins upload a program's installer (`.msi` or
`.exe`, kept on the server's `softwaredata` volume) with its silent-install arguments,
how to recognise it as installed, how to remove it and whether to restart afterwards,
then assign it to the whole school, a room or one computer. The PCs install it by
themselves (a few download at once, so a 100 Mbps network isn't flooded) and SMP shows
each computer's state; teachers see their rooms'. Only a "remove" assignment uninstalls.

## License

 SMP - School Management Project, https://github.com/ticksparancsnok/SMP
Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever"

SMP is free software under the **GNU Affero General Public License v3 or later**
([LICENSE](LICENSE)). Anyone may use, study, change and share it, also commercially.
Modified versions must stay under the same license and publish their source code,
also when they're only offered as a service over the network (e.g. hosting SMP for
schools).

One additional term ([NOTICE](NOTICE), AGPL section 7(b)): modified versions keep the
attribution "Based on  SMP - School Management Project" with the address above, in their
documentation and in the web interface (the small notice on the sign-in page and in
the side bar). Everything else, including the name of your system, is yours to change.

Third-party components and their licenses are listed in [NOTICE](NOTICE). Every source
file carries a copyright and license header. Contributions are accepted under the
same license.
