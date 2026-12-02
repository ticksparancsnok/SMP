# 2. Hybrid mode

*Part of the [SMP software chart](README.md). Words like **LAN**, **VPS**, **public route**
and **tunnel** are explained there.*

**Hybrid mode** means SMP runs at the school and also has a door to the internet. A PC
**in school** talks to the server over the school network, and never leaves it. A PC
**away from school**, for example a teacher's laptop at home, reaches the same server
through a small rented server on the internet (the **VPS**).

Choose hybrid when:

- the school's PCs should keep working with SMP at home as well as in school (filtering,
  monitoring, software, Windows domain logons);
- you do not want to open any port on the school's internet connection;
- you are happy to rent and look after one small VPS.

If every PC stays in the building, use [local mode](1-local-mode.md). If there is no
server at the school at all, use [online mode](3-online-mode.md).

## The whole picture

![Hybrid mode: one school, a VPS, a PC in school and a PC at home](../images/hybrid-single-unit.svg)

Two paths lead to the same SMP server:

- **LAN route** (left): the PC in school talks to the server directly. Nothing leaves
  the building.
- **Public route** (right, numbers 1 to 4): the PC at home goes through the VPS. The
  school's own `frpc` opened the link to the VPS from the inside, so the school
  firewall needs no open port.

## What runs where

On the **SMP server** (one Linux host with Docker Compose), hybrid mode runs everything
local mode runs, plus the parts for the public route:

| Container | Built by | Runs | Why in hybrid mode |
|---|---|---|---|
| **nginx** | ⚠️ **Third-party** (nginx), SMP's configuration | always | Port 443 for the school network, and a second listener (default 8443, never published) used only by `frpc`. |
| **server** | SMP | always | The brain and the web UI. It does not care which route a request came in on. |
| **db** | ⚠️ **Third-party** (PostgreSQL) | always | All of SMP's data. |
| **dns-sinkhole** | SMP plugin on ⚠️ **third-party CoreDNS** | always | The school's DNS. PCs in school ask it directly. |
| **frpc** | ⚠️ **Third-party** (frp client) | with the frp route, the default (Compose profile `frp`) | Dials out to the VPS and carries public traffic back in. Not used with the [direct route](#without-a-vps-the-direct-route). |
| **acme** | ⚠️ **Third-party** (lego) | only with Let's Encrypt | Gets and renews the certificate for the public name. |
| **wg** | SMP scripts around ⚠️ **third-party kernel WireGuard** | only if the tunnel is used | The tunnel gateway. Needed when PCs away from school must reach the Windows domain. |
| **samba-dc** | ⚠️ **Third-party** (Samba AD), SMP's setup scripts | only if the domain is set up | The Windows domain controller. |

On the **VPS**:

| Program | Built by | Why |
|---|---|---|
| **frps** | ⚠️ **Third-party** (frp server) | The public front door. It takes connections from the internet and hands them to the school's `frpc`, still encrypted. It is the only thing SMP needs on the VPS. |

On every **PC**, the same `smp-agent.exe` as in the other modes (with ⚠️ **third-party**
boringtun and Wintun for the tunnel).

### Is hybrid different from online at install time?

`install.sh` asks "Access mode (local, hybrid or online)". For **hybrid and online it asks
the same questions and sets up the same things**: the public route, the certificate, `frpc`.
What makes hybrid "school network first" is one setting in the web UI, described under
[How a PC chooses](#how-a-pc-chooses-the-lan-or-the-internet). Leave it empty and a hybrid
install behaves like an online one.

The installer asks for:

1. **Public hostname**, for example `smp.iskola.hu`. Its DNS record must point at the
   VPS and be **DNS only**. Never turn on Cloudflare's proxy (the orange cloud): that
   would end the encryption at Cloudflare and break the route.
2. **frp server address** (the VPS) and **port** (default 7000).
3. **frp token**: the `auth.token` you set in `frps.toml` on the VPS.
4. Whether to **verify frps's certificate** (optional, recommended once frps has one).
5. **Certificate**: `manual` (you put your files in `nginx/certs/`) or `letsencrypt`
   (see [Certificates](#certificates)).

The VPS itself is set up by hand first: see [`docs/frps-vps.md`](../../docs/frps-vps.md).
Its firewall allows exactly three things: SSH (22, only from you), **7000/tcp** for
`frpc`, and **443/tcp** for visitors, plus one UDP port if the tunnel is offered
outside. Port 80 is not needed.

## The public route, step by step

This is what happens when a PC or a browser outside the school opens `https://smp.iskola.hu`.
The numbers match the picture above.

1. **The visitor connects to the VPS** on TCP 443. `frps` looks only at the name the
   visitor asked for (the TLS server name, SNI) to know which school it is for. It does
   not open the encryption.
2. **`frps` passes the connection into the link `frpc` already holds.** That link was
   opened from the school to the VPS on TCP 7000, with the shared token, and is
   encrypted. Traffic flows back through the same link.
3. **`frpc` hands the connection to nginx** on its separate internal listener (default
   port 8443). `frpc` adds a small header (PROXY protocol) with the visitor's real
   address, so SMP's login throttle and audit log see the real person and not the VPS.
4. **nginx ends the encryption and passes the request to the server.** The certificate
   and key are on the school's own server.

The last point is the important one for trust: **the VPS only ever sees encrypted
traffic.** Someone who takes over the VPS can switch the route off, but cannot read or
change what passes through.

### Without a VPS: the direct route

frp is not required. If the SMP server can be reached from the internet by itself (a
public IP address of its own, or the school's router forwards ports to it), answer
`direct` to the installer's "Public route" question (`SMP_PUBLIC_ROUTE=direct`). Then:

1. The public hostname's DNS record points at the school's public address, not at a VPS.
2. The router forwards **only** TCP 443 to the server's HTTPS port and, for the device
   tunnel, the WireGuard UDP port (51820 by default). **Never ports 53 or 80**: the DNS
   filter and the block page are for the school network only.
3. A visitor's connection arrives at nginx's normal port 443, just like a connection
   from the school network. `frpc` doesn't run, there is no separate 8443 listener, and
   the `SMP_FRP_*` settings are ignored.

Everything else on this page stays the same: the certificate requirement, how a PC
chooses the LAN or the internet, and the tunnel (its public endpoint is the public
hostname with the forwarded UDP port). The VPS rows of the tables below simply don't
apply; in their place, the school's internet connection is the single way in.

## How a PC chooses the LAN or the internet

![Decision flow of the agent: LAN address set, reachable, LAN route, otherwise public route](../images/hybrid-route-choice.svg)

Every PC is enrolled with the **public hostname**, so it works from anywhere. To make PCs in
school stay in school, an administrator fills in
**Settings → Device agents → "Server address on the school network"**: the server's IPv4
address on the school LAN (for example `192.168.1.10`; the port defaults to 443). The
server then puts that address into every PC's configuration.

On each PC the agent then:

1. Tries a TCP connection to that LAN address. If it answers within 1.5 seconds, the
   agent uses the **LAN route**.
2. Otherwise it uses the **public route**.
3. Connects to the LAN address but still checks the certificate **for the public hostname**.
   So one certificate covers both routes and you do not need a second, internal DNS name.
4. Checks again when the PC changes network, after a failed request, and every 5 minutes
   while on the public route. A failed LAN request switches the PC to the public route
   and keeps it off the LAN for 5 minutes, so a broken LAN is not retried on every error.

⚠️ **One condition:** over the LAN the agent accepts only a certificate that Windows already
trusts for the public name, never the self-signed one. In hybrid mode, use a **trusted
certificate** (Let's Encrypt or your own). With a self-signed certificate the PCs quietly
stay on the public route.

## Day to day: what is different from local mode

Most things work exactly as in [local mode](1-local-mode.md); only the path changes. The
table shows the two paths, and the sections below spell out the flows that differ.

| What | PC in school | PC away from school |
|---|---|---|
| Server requests (heartbeat, config, commands) | LAN route to nginx 443 | Public route through the VPS |
| DNS filtering | Plain DNS to the sinkhole | Tunnel DNS, or DNS over HTTPS through the public route |
| Windows domain | Kerberos, LDAP and SMB to the DC, through the tunnel (or directly if the DC has a LAN address) | Through the tunnel |
| Heavy traffic (screens, downloads) | Stays in the school | Goes through the VPS and its internet bandwidth |

⚠️ **The VPS's bandwidth is the limit for every PC away from school.** Screen watching,
software installs and remote control from outside all pass through it. Check the VPS
provider's internet bandwidth, not only its CPU.

### Opening the web UI from home

1. The teacher opens `https://smp.iskola.hu` in a normal browser. The DNS name points at
   the VPS.
2. The request follows the public route (steps 1 to 4 above).
3. The login page and the web UI load as usual. Rights and rooms are the same as in school.

The LAN-first choice below is made by the **agent**, not by browsers: a browser simply
follows whatever address DNS gives for the name.

### Enrolling a PC

1. On the **Devices** page the administrator copies the install command, which uses the
   public hostname (`smp-agent.exe install --server smp.iskola.hu`).
2. It runs on the PC with administrator rights. This works in school **and** from home.
3. The PC makes its own key and sends a join request. A request waits until someone
   approves it on the Devices page.

There is no enrollment password to leak: each PC proves itself with its own key.

### Heartbeat and settings

The agent keeps a long request open to the server (25 seconds), so changes arrive almost
at once. It uses the route it chose; both routes reach the same server. The heartbeat
tells the server which route the PC is using.

### DNS filtering

The agent runs a small DNS resolver on the PC itself (`127.0.0.1`). It tries these routes
in this order and uses the first one that works:

1. **LAN**: plain DNS to the sinkhole's address on the school network.
2. **Tunnel**: DNS to the tunnel gateway (if the tunnel is on).
3. **DNS over HTTPS**: signed DNS requests sent to the server through the public route;
   the server asks the sinkhole inside Docker.

Names in the Windows domain always go to the domain controller. If no route works, an
administrator's setting decides: **fail open** (keep an unfiltered fallback so the
internet works) or **fail closed** (no internet until a route works, for exams).

Away from school a blocked name cannot show the "this site is blocked" page through DNS
alone. So the agent also pushes the school's block list into the **browsers' own
policies** (Chrome and Edge).

### Changing the block list

1. An administrator edits the block list in **Site blocker**.
2. The server sends it to the **dns-sinkhole**, which filters PCs in school at once.
3. PCs away from school get the change too: their DNS-over-HTTPS lookups end at the same
   sinkhole, and the agent keeps the browsers' block list up to date.

### Monitoring, locking and remote control

These work the same on both routes; only the path differs.

1. **Monitoring:** the agent sends screenshots only while a teacher is watching. They live
   in the server's memory and are not saved.
2. **Lock:** the teacher's lock reaches the PC as a change in its configuration. If the
   server cannot be reached, the PC is **not** locked (the lock fails open).
3. **Remote control:** the teacher's browser keeps a live connection to the server. The
   agent sends the screen to the server with signed requests and polls for mouse and
   keyboard input.

From home, all of this goes through the VPS.

### Software deployment

1. An administrator uploads an installer and assigns it to computers.
2. The PC downloads the package from the server (at most 5 downloads at once) and
   installs it.

⚠️ Off-site downloads go through the VPS, so a big installer on many PCs at home uses
the VPS's bandwidth. In school they stay on the LAN.

### Agent updates

The server offers each PC the agent version that comes with SMP. PCs wait a random time
before downloading, so the whole school does not download at once. After installing, a
watcher waits 3 minutes: if the new agent does not work, the PC rolls back to the old
one. This is the same on both routes.

### Windows domain

The domain controller (**samba-dc**) works as in local mode: SMP fills it with users,
groups and computers, and nobody edits it by hand. What differs is how PCs reach it.

- **Directory sync** (server to DC) stays inside the Docker network on the server.
- **Domain join:** the PC downloads a join file from the server over its signed
  connection and joins the domain by itself. It works from either route.
- **Logons and group policy** use Kerberos, LDAP and SMB. A PC away from school reaches
  the DC through the **tunnel**: the agent opens a WireGuard connection to the school's
  `wg` gateway. Inside school, the tunnel is reached on the server's LAN address.
- **Time** for the PCs (UDP 123) comes from the DC the same way.

When the installer sets up the domain on a hybrid install, **LAN access to the DC
defaults to "off"**: the DC is reachable only through the tunnel and from the Docker
network. Choose "allowlist" or "on" if PCs in school should reach the DC directly; the
tunnel keeps working for PCs away from school either way.

The **tunnel** is switched on by a tunnel policy (for a whole school, a building, a room or single PCs). To reach outside school through the VPS, set `SMP_WG_PUBLIC_UDP_PORT` (for
example 7002) in `.env`. `frpc` then registers a UDP route, and that port must also be
allowed in `frps`'s `allowPorts` and opened as **UDP** in both VPS firewalls (the cloud
provider's and the VPS's own). The tunnel carries only what is allowed (the DC and DNS);
PCs cannot reach each other through it.

The domain's own name (default `ad.<public hostname>`) must differ from the web address.

### Certificates

The public name needs a certificate that browsers and agents already trust. A
self-signed certificate is refused there.

- **manual:** you put `fullchain.pem` and `privkey.pem` in `nginx/certs/` yourself.
- **letsencrypt:** the **acme** container (⚠️ **Third-party**, lego) gets and renews it
  by proving the name through **Cloudflare's DNS**. It needs a contact e-mail and a
  Cloudflare API token limited to editing DNS in the one zone. Certificates are renewed
  before their 90 days run out and nginx picks up the new one within a minute.

### Backups

The `tools/backup.sh` timer works exactly as in local mode (database and domain
controller, encrypted). The VPS holds no SMP data. Keep your own note of its
`frps.toml` and token so a lost VPS can be rebuilt.

## Several units

*A unit is one school in SMP.* In hybrid mode, "several units" means one of two setups.

### One school with several sites

Keep **one unit** and use **Buildings**: managers are limited to their own building. A
site with no network link to the server simply uses the public route, because its PCs
cannot reach the LAN address.

### Several schools

**Each school runs its own SMP stack in hybrid mode.** They can share **one VPS**.

![Hybrid mode for two schools: each with its own server and LAN, sharing one VPS](../images/hybrid-several-schools.svg)

What is shared and what is not:

| Shared | Separate for each school |
|---|---|
| The VPS and its one `frps` | The SMP server, database, users, rooms and rules |
| The VPS's TCP 443 and 7000 | Its own public hostname (for example `smp.school-a.hu`) |
| | Its own certificate |
| | Its own UDP port for the tunnel, if used (for example 7002 and 7003) |

`frps` shows each visitor to the right school by the **name** they ask for.

⚠️ **One token for the whole VPS.** Any school with the token could take over another
school's name while that school is offline. It could not read the traffic, but it could
break that school's public route. Share a VPS only between schools run by the same
people.

**Why not several units on one stack?** SMP can serve several schools from a single stack,
but `install.sh` offers that only in **online** mode, and those stacks have no school
network. Hybrid's "LAN first" route needs SMP running at the school itself. If you want
that hosted design, see [3. Online mode](3-online-mode.md).

## When something is down

| What is down | PCs in school | PCs away from school |
|---|---|---|
| **The VPS** (or its address) | Keep working over the LAN, if the LAN address is set | Lose SMP: no web UI, no new rules, no tunnel |
| **The school's internet** | Keep working over the LAN | Lose SMP |
| **The SMP server** | DNS filtering keeps going (the sinkhole keeps its own copy of the block list); agents keep retrying | Lose SMP |

After a server outage, agents retry with growing waits (up to 30 seconds); if an agent has
had no contact for 15 minutes, its watchdog restarts it. The lock is **fail open**: a
PC that cannot reach the server is not stuck locked.

Without the LAN address set, a PC in school also uses the public route, so a VPS outage
stops it as well. That is the one setting to check after installing hybrid mode.

## Go deeper

- [Component overview and glossary](README.md)
- [1. Local mode](1-local-mode.md) and [3. Online mode](3-online-mode.md)
- [`docs/frps-vps.md`](../../docs/frps-vps.md): setting up the VPS, its firewall, and sharing it
- [`docs/hosting.md`](../../docs/hosting.md): running several schools, and the shared-token limits
- [`docs/tunnel-gateway.md`](../../docs/tunnel-gateway.md): the WireGuard tunnel
- [`docs/domain-controller.md`](../../docs/domain-controller.md): the Windows domain
- [`docs/security.md`](../../docs/security.md): what the public route exposes
- [`docs/architecture.md`](../../docs/architecture.md): how the server is built
