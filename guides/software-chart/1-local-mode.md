# 1. Local mode

Local mode is the simplest way to run SMP: **everything stays inside the school
network**. The SMP server is reachable from the school's PCs and nowhere else. There is
no rented server on the internet (no VPS), no public name, and the school opens no port
to the outside.

Choose it when the PCs you manage are on the school's own network and you do not need
to reach SMP from home or manage PCs that leave the building. If you do, look at
[hybrid mode](2-hybrid-mode.md) or [online mode](3-online-mode.md) instead.

This page covers one school (a *single unit*) and then explains what to do when you
have several sites or several schools. For the list of components and a glossary, see
the [software chart](README.md).

![Local mode, single unit: the PCs, the router, and the containers on the SMP server](../images/local-single-unit.svg)

## What runs

Local mode is selected with `SMP_ACCESS_MODE=local`, which is the default. These
containers run on the one Linux host:

| Container | Runs | Why |
|---|---|---|
| **nginx** | always | The only web entry (ports 80 and 443). ⚠️ **Third-party** (nginx), SMP's configuration. |
| **server** | always | The brain: rules, users, devices, audit log, and the web UI. Built by SMP. |
| **db** | always | PostgreSQL 17 holds all of SMP's data. ⚠️ **Third-party**. |
| **dns-sinkhole** | always | The school's DNS server and the block page. SMP's Go plugin on ⚠️ **third-party** CoreDNS. |
| **samba-dc** | optional | The Windows domain. Starts only if you choose it at install time. ⚠️ **Third-party** (Samba AD, chrony), SMP's setup scripts. |
| **wg** | only if the domain controller's LAN access is "off" | The tunnel gateway. With the local-mode default (LAN access "on") it does not run. |
| frpc, acme, frps | never | These belong to hybrid and online mode. |

Which ports does a PC actually use?

| What | Address | Port |
|---|---|---|
| The SMP web UI and the agent | the server's name or address | 443 (80 redirects to it) |
| DNS | the server's LAN address (`SMP_SINKHOLE_IP`) | 53, UDP and TCP |
| Windows domain, if used | the domain controller's **own** LAN address (`SMP_DC_IP`) | see [the domain section](#the-windows-domain-optional) |

The server (port 8000) and the block page (port 8080) are only reachable inside Docker.
The database is published on `127.0.0.1` only, for development and tests.

## What happens, step by step

### Using the web UI

1. You open `https://<smp-name>/` in a browser.
2. The browser connects to **nginx** on port 443. If the name is one of SMP's own names
   (`SMP_SERVER_NAMES`), nginx hands the request to the **server**. Port 80 redirects to
   HTTPS.
3. The server checks your login (a session cookie that scripts on the page cannot read),
   applies your permissions, reads or writes the **db**, and answers.

The web UI and the API come from the same address, so there is nothing else to open.
Any other name that reaches nginx is shown the block page, and a name nginx has never
heard of gets a short "unknown address" page.

### Enrolling a PC

1. During installation each PC creates its own secret key. The key's fingerprint is the
   PC's identity.
2. On the PC, an administrator downloads `https://<smp>/downloads/smp-agent.exe` (SMP
   serves it itself) and runs `smp-agent.exe install --server <address>` as
   administrator. `--building` can name the building.
3. The agent sends a **join request** to the server.
4. In the web UI, under **Devices > Waiting for approval**, an administrator (or the
   building's manager) compares the fingerprint shown there with the one on the PC,
   approves it, and puts it in a room. The room can be fixed, or chosen "by network"
   from the room's subnets.

### The agent's heartbeat

1. The agent asks the server "is there anything new for me?" and states which version of
   its configuration it holds. The request is signed with the PC's key.
2. The server holds the request open. It answers as soon as that PC's configuration
   changes, or after about 25 seconds.
3. Each heartbeat also tells the server the PC's IP address, the logged-in user and the
   operating system.
4. If a request fails, the agent retries with a growing pause (up to 30 seconds). A
   watchdog restarts the agent if it has not reached the server for 15 minutes.

Everything below (lock, monitoring, software, updates) is delivered through this
configuration or through further signed requests to the same server.

### DNS filtering and the block page

![Local mode: a DNS lookup, the block page, and a change to the block list](../images/local-dns-and-blockpage.svg)

The school's DNS server is the **dns-sinkhole**. It listens on port 53 of the server's
LAN address. Every PC should get that address as its **only** DNS server, ideally from
the school's router or DHCP server.

When someone opens a website:

1. The router (DHCP) has told the PC to use the sinkhole as its DNS.
2. The PC's browser asks the sinkhole for the site's address (port 53).
3. If the name is **allowed**, the sinkhole asks an upstream DNS server and returns the
   real answer. By default it forwards to Cloudflare's `1.1.1.1`; the site then opens
   normally.
4. If the name is **blocked**, the sinkhole answers with its own address, which is the
   SMP server. The browser connects to nginx on port 80 or 443 and asks for the
   blocked name.
5. nginx does not recognise the name as one of SMP's, so it asks the sinkhole for the
   block page (port 8080 inside Docker) and shows it.

The sinkhole decides in a fixed order: the allowlist first, then SMP's built-in blocklist
(public DNS-over-HTTPS servers and iCloud Private Relay, which would let a PC dodge the
filter), then the school's blocklist, and otherwise the name is allowed.

**Optional: agent DNS.** With the *Agent DNS* policy, the agent also runs a small DNS
resolver on the PC itself (`127.0.0.1`) and forwards lookups to the sinkhole. In local
mode the route that matters is the school's LAN. A *fail open* setting keeps an
unfiltered fallback if the sinkhole cannot be reached; *fail closed* (meant for exams)
does not. The Windows domain's own names always go to the domain controller.

### Changing the block list

Steps 6 to 9 in the picture above:

6. An administrator edits the list in the web UI (**Site blocker**). The request goes
   to nginx over HTTPS.
7. nginx passes it to the server.
8. The server saves the change in the database.
9. The server pushes the **complete** current lists to the sinkhole, with a secret token.

The sinkhole keeps the lists it last received on its own disk. The DNS hot path never
calls the server or the database. `install.sh` pushes the lists again on every run.

### Screen monitoring

1. A teacher opens the room's **Monitoring** page. While the page is open, the browser
   tells the server every few seconds (at least every 5 s) that someone is watching. If
   it stops, the server stops asking after 20 seconds.
2. The server lets that room's PCs know that someone is watching, and they start sending pictures.
3. Each agent sends a small JPEG screenshot over its signed HTTPS connection: by default
   480 pixels wide, every 5 seconds. A PC the teacher has enlarged sends 1600 pixels wide
   every 2 seconds.
4. The server keeps the newest frame **in memory only**. Nothing is written to disk or
   to the database, and watching is recorded in the audit log.

When nobody is watching, the PCs send nothing.

### Screen lock

1. A teacher locks the room (or some of its PCs) in the web UI.
2. The server stores the lock in the database, so it survives a server restart.
3. The lock reaches each PC through its configuration on the next heartbeat. The PC
   fetches the lock-screen logo once, with a signed request.
4. The lock lifts when the teacher unlocks it, **and whenever the agent stops** (it
   fails open, so a PC is never stuck locked).

### Remote control

1. The teacher starts remote control on one PC. The browser opens a WebSocket to the
   server through nginx.
2. The browser sends mouse and keyboard input, batched every 40 ms.
3. The agent fetches that input from the server by long-polling (signed) and applies it
   to the PC.
4. The agent sends pictures of its screen back to the server (signed), and the server
   forwards them to the browser.

Sessions live in the server's memory and last exactly as long as the WebSocket. Keystrokes
are never stored. The start and end of every session are audited.

### Software deployment

1. An administrator uploads an `.msi` or `.exe` file (up to 8 GiB) in the web UI. nginx
   passes it to the server, which stores it once per unique file on its `softwaredata`
   volume.
2. The administrator assigns it to the school, a building, a room or a single PC.
3. Each affected PC learns about it in its configuration.
4. The agent downloads the file from the server with a signed request. The download can
   resume if it is interrupted. At most 5 PCs download at the same time (the server's
   `max_parallel_downloads` setting); the others are told to come back a little later.
5. The agent installs it silently (as the Windows SYSTEM account), and reports progress and the result
   to the server.

### Agent self-update

1. When a newer agent is available on the server, each PC's configuration says which
   version it should run, with its size and checksum.
2. The agent downloads the new `smp-agent.exe` from the server and checks it.
3. It swaps itself for the new version. A watcher then waits for the new version to
   reach the server. If that does not happen within 3 minutes, it puts the old version
   back.

### The Windows domain (optional)

This part exists only if you chose the domain at install time. The container is
⚠️ **third-party** Samba AD with chrony for time, configured by SMP's scripts. Nobody
edits it by hand: SMP fills it.

The installer asks how the LAN may reach the domain controller (DC). In local mode the
default is **on**: everything on the LAN can reach it, so the LAN must be one you trust.
**allowlist** limits it to listed addresses. **off** means the PCs can reach it only
through the tunnel, and then the `wg` gateway starts too.

With "on" or "allowlist", the DC needs **its own extra IPv4 address** on the server's
LAN interface (`SMP_DC_IP`), different from the sinkhole's. Docker publishes the DC's
ports on that address only: 53, 88, 464 and 389 (TCP and UDP); 123 (UDP, time); and 135,
445, 636, 3268, 3269 and 49152 to 49200 (TCP). The DC's DNS answers only for the
school's Windows domain (for example `ad.iskola.hu`).

**Directory sync** (users, classes and rooms into the domain):

1. When something changes in SMP (after a 2-second pause), and also every 15 minutes,
   the server connects to the DC over LDAPS (`dc.<domain>`, port 636, on the Docker
   network) as the account `smp-sync`.
2. It writes users, classes, roles, buildings and rooms under `OU=SMP`. That account has
   rights there and nowhere else. A change made by hand in that part of the domain is
   overwritten.
3. The DC leaves its own information, its certificate and the sync account's password
   in a shared Docker volume (`dcshare`) for the server to read.

**Domain join** (the PC joins the domain by itself). It needs the *Domain join* policy,
and the PC also needs the *Agent DNS* policy:

1. The server asks the DC, through a queue of files in a shared in-memory volume (`dcjobs-tmpfs`), to
   create the PC's computer account in its room's OU and to prepare an offline-join file.
2. The server keeps that file encrypted.
3. The agent fetches it over its signed connection and joins the PC to the domain in
   memory. It reports the result and restarts the PC according to the policy.

**Logons and time.** A domain-joined PC talks to the DC **directly** on `SMP_DC_IP`:
Kerberos, LDAP and file shares for logons and Group Policy, and UDP 123 for the clock.
The server is not involved, so logons work even when the SMP server is stopped, as long
as the DC is running.

**Passwords.** Samba holds the passwords of domain users. When one of them logs in to
the SMP web UI, the server checks the password by trying to log in to the DC with it.
The first administrator is a *local only* account, a break-glass login that works even
when the DC is down.

You can add a second DC (a replica) on another host in the school
(`./install.sh --replica-dc`). It helps LAN PCs only.

### Certificates

- nginx creates a **self-signed** certificate for SMP's names the first time it starts.
  Browsers warn about it once.
- You can instead put your own `fullchain.pem` and `privkey.pem` into `nginx/certs/`.
- The agent remembers (*pins*) the certificate it sees on its first contact, or trusts
  one that Windows already trusts. A different, untrusted certificate is refused.
  That is why upgrades never touch `nginx/certs/`: replacing it would lock out every
  installed agent.

### Backups

A systemd timer (or cron) runs `tools/backup.sh`. It copies the database and the domain
controller, **encrypted** with the key `SMP_BACKUP_KEY`, into
`backups/scheduled/<date-time>/`. The default is once a day, keeping 14 days. Nothing
leaves the server by itself: copying the backups somewhere safe is up to you.

## Several units

> **In short:** local mode serves **one school per SMP install.** One stack serving
> several schools is a hosted feature that exists only in online mode.

An SMP stack that serves several units (schools) is offered only in online mode with a
Let's Encrypt wildcard certificate. Those stacks work through the tunnel and DNS over
HTTPS only, with no school LAN. Local mode stays single-unit on purpose.

![Two ways to cover several sites: one unit with buildings, or one SMP per school](../images/local-several-schools.svg)

Pick the option that fits your situation.

**Option A: one school with several buildings or sites.** Stay one unit and use
**Buildings**. SMP organises places as *Organization > Building > Room > Device*, and
a manager can be limited to one building: they administer only that building's users,
rooms, devices, groups, policies and audit log.

- The DNS block lists stay school-wide.
- In local mode the sites' networks must form **one routed network** that reaches the
  SMP server. PCs need to reach the server on port 443 and its sinkhole on port 53. If
  the sites cannot reach each other, use option B.

**Option B: several separate schools.** Install SMP once per school, each with its own
server, database, domain controller and DNS. The installs do not talk to each other.
Each has its own administrators, updates, certificate and backups.

## When something is down

| What stops | What happens |
|---|---|
| **The SMP server restarts** (for example during an upgrade) | DNS filtering keeps working, because the sinkhole has its own copy of the lists. Agents keep retrying, pausing up to 30 seconds. Screen locks stored in the database come back. A lock on a PC lifts if its agent stops. Upgrades interrupt DNS and the agents for seconds only, because new images are built before the old containers are swapped. |
| **The sinkhole stops** | PCs lose DNS until it is back (it is their only resolver), so websites stop opening. PCs with *Agent DNS* may have a fallback, depending on the fail open or fail closed setting. SMP itself keeps running. |
| **The domain controller stops** | New domain logons fail, and PCs cannot refresh Group Policy. Users who logged in before can still log in: Windows caches up to 50 logons (`SMP_GPO_CACHED_LOGONS`). The SMP web UI still works, but domain users cannot log in to it; the first administrator (a local account) still can. A second DC keeps logons working. |
| **The database stops** | The SMP server cannot do its work until the database is back. DNS filtering is not affected. |
| **A PC leaves the school** | In local mode it has no contact with SMP at all: no monitoring, no lock, no updates, no software. With *Agent DNS*, the *fail open* or *fail closed* setting decides whether sites are filtered (see above). Domain logons still work from the cached credentials. |

## Where to read more

- [Architecture](../../docs/architecture.md): how the server, agents, modules and access
  modes fit together.
- [Domain controller](../../docs/domain-controller.md): the Windows domain, its ports and
  its LAN access setting.
- [Directory sync](../../docs/directory.md): what SMP writes into the domain.
- [Domain join](../../docs/domainjoin.md): how PCs join by themselves.
- [Security](../../docs/security.md): certificates, backups and how the agent proves who it is.
- [Operations reference](../../docs/operations.md): installing, updating and running SMP.
- [Software chart](README.md): every component and a glossary.
