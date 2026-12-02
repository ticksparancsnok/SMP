# 3. Online mode

In online mode, **every PC and every person reaches SMP over the internet**, through a
small public server (the VPS). Nothing depends on the school's own network. This page
shows what runs, how a request travels, and what happens day to day.

Read the [component overview](README.md) first if a name below is new. The other modes:
[1. Local](1-local-mode.md) and [2. Hybrid](2-hybrid-mode.md).

## When to choose online mode

- SMP runs **away from the school**: for example, the maintainers host SMP for several
  schools on their own machine.
- The PCs are **mostly off-site** (home, other buildings), so a school network is not
  the place they usually are.
- You do not want SMP to depend on anything at the school: no server room, no router
  settings.

If most PCs sit on the school network, [hybrid mode](2-hybrid-mode.md) keeps them on
the fast local path and uses the internet only as a fallback.

## The picture: one school

![Online mode with one school: PCs and browsers anywhere, the VPS, and the SMP host](../images/online-single-unit.svg)

The numbered circles match the steps in [The public route](#the-public-route-step-by-step).

## What runs

| Where | What | Role in online mode |
|---|---|---|
| Each PC | **smp-agent.exe** (SMP), with ⚠️ **Third-party** boringtun and Wintun | Reaches SMP by its public name. Signs every request with the PC's own key. Filters DNS itself. Opens the tunnel when it needs the domain. |
| VPS | ⚠️ **Third-party** `frps` | The public front door. Takes connections on the internet and hands them to the SMP host **without opening them**. |
| SMP host | ⚠️ **Third-party** `frpc` | Dials **out** to the VPS and carries the public traffic back in. Not used with the [direct route](#without-a-vps-the-direct-route). |
| SMP host | ⚠️ **Third-party** `nginx` (SMP's configuration) | Ends HTTPS with your certificate. Only web entry. |
| SMP host | **server** (SMP) | Rules, users, devices, audit log, web UI. |
| SMP host | ⚠️ **Third-party** `db` (PostgreSQL) | All of SMP's data. |
| SMP host | **dns-sinkhole** (SMP plugin on ⚠️ **third-party** CoreDNS) | Holds the block lists. In online mode it is reached by the tunnel and DNS over HTTPS, not from a school network. |
| SMP host | **wg** (SMP scripts around ⚠️ **third-party** kernel WireGuard) | Ends the PCs' tunnels. Lets a PC reach only the domain controller and DNS. |
| SMP host | ⚠️ **Third-party** `samba-dc` (Samba AD, chrony), SMP's setup scripts | The Windows domain, if the school uses one. |
| SMP host | ⚠️ **Third-party** `acme` (lego) | Gets and renews the Let's Encrypt certificate (if you chose it). |
| Internet | ⚠️ **Third-party** Let's Encrypt and Cloudflare DNS | Issue the certificate and hold your DNS names. |

## The public route, step by step

This is the way every request takes, from a browser or a PC to the server.

1. **The VPS accepts the connection.** The PC or browser connects to the VPS on port 443.
   `frps` looks at the name it asked for (the "SNI") and picks the right school.
2. **`frps` passes it on.** It sends the still-encrypted bytes down the link that `frpc`
   opened from the SMP host to the VPS (port 7000, protected by a shared token).
3. **`frpc` hands it to nginx.** It uses an internal port (8443) that is never published
   outside the host. It adds the client's real address, so SMP's login limits and audit
   log see the real person, not the VPS.
4. **nginx ends HTTPS** with your certificate and gives the plain request to the server
   (port 8000, also internal).

The VPS firewall opens only: 22 (your admin address), 7000/tcp, 443/tcp, and one UDP port
per school for the tunnel. There is no port 80.

### Without a VPS: the direct route

frp is not required. If the SMP host can be reached from the internet by itself (a
public IP address of its own, or a router forwarding ports to it), answer `direct` to
the installer's "Public route" question (`SMP_PUBLIC_ROUTE=direct`):

1. The public hostname's DNS record points at the host's own public address.
2. Only TCP 443 and, for the tunnel, the WireGuard UDP port (51820 by default) are
   forwarded or opened. **Never ports 53 or 80.**
3. Connections arrive at nginx's normal port 443. `frpc` doesn't run, there is no
   separate 8443 listener, and the `SMP_FRP_*` settings are ignored.

Steps 1 to 3 above then collapse into one: the client connects straight to nginx. The
rest of this page is unchanged, except that wherever it says "the VPS", read "the host's
internet connection". The several-schools setups below describe the frp route, where
many stacks share one VPS.

## Setting it up (the short version)

`install.sh` asks "Access mode" and you answer **online**. It then asks for:

| Question | What to give |
|---|---|
| Public hostname | The name people and PCs will use. Its DNS record must be **"DNS only"** and point at the VPS. Never put it behind Cloudflare's proxy (the orange cloud): that would end HTTPS at Cloudflare. |
| frp server address and port | The VPS and its port (default 7000). |
| frp token | The `auth.token` you set on the VPS. |
| Verify frps's certificate | Optional; turn it on once the VPS has a certificate. |
| Certificate | **manual** (you provide the files), or **Let's Encrypt through Cloudflare**: needs an e-mail address and a Cloudflare token that may only edit DNS on the one zone. |

The certificate must be one that browsers and agents trust. A self-signed certificate is
refused on the public name. Setting up the VPS side is in
[frps-vps.md](../../docs/frps-vps.md).

## How everyday things work

### Opening the web UI

1. A teacher opens the school's public name in a browser.
2. The request takes the public route above and reaches the server.
3. The server checks the login and the permissions and answers over the same route.

### Enrolling a PC

1. On the PC, an administrator runs `smp-agent.exe install --server <public hostname>`.
2. The agent creates its own key and asks to join. Every later request is **signed with
   that key**: there are no passwords or tokens on the PC.
3. An administrator approves it on the Devices page.

In **Settings → Device agents** leave "Server address on the school network" empty. With
only the public route set, the PCs always use the internet: that is what makes the
install *online* rather than *hybrid*.

### Staying in touch (heartbeat)

Each agent keeps one request open to the server (a "long poll", about 25 seconds). When
there is news (a lock, a setting change, a software job) the server answers at once. If
the request fails, the agent retries and backs off.

### Filtering DNS

In online mode the PCs are not on the SMP host's network, so they can't use the sinkhole
as their normal DNS server.
Filtering is done **on the PC**, by the agent:

1. The agent runs a small resolver on the PC itself (127.0.0.1).
2. For each lookup it tries the routes in order: through the **tunnel** to the gateway
   (which forwards to the sinkhole), and if that is not available, **DNS over HTTPS** to
   the server through the public route (the server forwards it to the sinkhole).
3. Names of the Windows domain go to the domain controller.
4. If neither route works, the policy decides: **fail open** (names still resolve) or
   **fail closed** (they do not).

Two limits to know:

- A blocked name away from the school **cannot show the "this site is blocked" page**. The
  browser just sees a failure. The block page works on a school network only.
- To help, the agent also gives Chrome and Edge the school's blocked domains as a browser
  policy.

### Changing the block list

1. An administrator edits the list in the web UI.
2. The server saves it in the database and pushes the full list to the sinkhole.
3. From then on the sinkhole answers with the new list, whichever way the PC reaches it.

### Watching, locking and remote control

All of it goes through the VPS:

- **Watching screens:** pictures are sent only while a teacher is watching (small and
  frequent, larger when a single screen is enlarged), and kept in the server's memory only.
- **Lock:** set on the server and delivered through the heartbeat. If SMP cannot be
  reached, the lock ends (it is built to fail open, so an outage can never leave a room
  unusable).
- **Remote control:** the teacher's browser talks to the server; the agent sends screen
  pictures and fetches input over signed requests.

### Software deployment

1. An administrator uploads an installer to the server.
2. Each PC downloads it from the server over a signed request. Downloads resume if they
   break, and by default only a few run at the same time.

**The VPS's bandwidth is the limit.** Every installer, screen picture and update goes
through it. Check the internet speed of the shape you rent, not only its CPU. (For
example, Oracle's free shape is listed at up to 50 Mbps.)

### Updating the agents

The server offers each PC the current agent version. The PC downloads it, swaps itself
and checks it started. If the new version does not come up within a few minutes, it
rolls back to the old one.

### Windows domain over the tunnel

When the school uses a Windows domain, the PCs reach the domain controller through the
tunnel, because they are not on its network.

- **The tunnel.** `SMP_WG_PUBLIC_UDP_PORT` in `.env` (for example 7002) makes `frpc`
  register that UDP port on the VPS, so traffic flows from the VPS to `frpc`, then to the
  `wg` gateway. Enter the same port as **Public port (UDP)** under **Settings → Device
  tunnel**. The
  port must be allowed in `frps` and opened as **UDP** in both VPS firewalls (the
  provider's and the instance's). frp carries these packets inside its TCP link, so
  behaviour under heavy load or loss is not tested.
- **PCs join the tunnel themselves.** Each PC creates its own WireGuard key and registers
  it with the server (a signed request). It gets its own address in the tunnel network
  (default 10.77.0.0/16; the gateway is `.1`, the domain controller `.2`). When a PC is
  removed, it is cut off within about 5 seconds. The tunnel reaches only the domain
  controller and DNS; PC-to-PC traffic is dropped.
- **Directory sync.** The server copies users, classes and rooms to the domain controller
  inside the Docker network, after changes and every 15 minutes. It can only write to
  SMP's own part of the domain.
- **Domain join.** The server asks the domain controller to create the computer account.
  The PC then fetches its join data over a signed HTTPS request, through the public
  route, and joins. A joined PC also needs the Agent DNS policy.
- **Logons.** Kerberos, LDAP and file traffic go over the tunnel; the domain controller
  also supplies the time. Windows remembers up to 50 logons per PC, so someone who has
  signed in before can still sign in without the tunnel.
- By default the domain controller is **not reachable from any LAN**: only through the
  tunnel and from the Docker network. The domain name (default `ad.<public hostname>`)
  must differ from the web name.

### Certificates

With Let's Encrypt, `acme` gets a certificate through Cloudflare DNS and renews it before
the 90 days end. nginx picks up the new one within a minute. With the manual option, you
replace the files before they expire.

### Backups

A timer runs `tools/backup.sh`. It saves the database and the domain controller (and every
unit's domain controller), encrypted with the key in `.env`, into `backups/scheduled/`.
The copies **stay on the SMP host**. Copying them somewhere else is up to you.

## Several schools

There are two ways to host several schools. The first is the default for hosting.

### One stack per school

![Online mode with one stack per school: two stacks on one host, one VPS](../images/online-several-stacks.svg)

`tools/new-school.sh <name>` makes a complete, separate stack in `/opt/smp-<name>`: its own
containers, database, domain controller, tunnel key, `.env` and backups. The school's name
is `<name>.<base domain>`, and it gets its own UDP port on the VPS (default range
7002 to 7099). Let's Encrypt is used if you give it a Cloudflare token file.

All stacks share one VPS: `frps` picks the stack by name. Nothing else is shared except
the host's kernel and Docker. Plan for these limits:

- **Several stacks fit on one host.** `new-school.sh` gives each stack its own block of
  five host ports on `127.0.0.1` and its own Docker network, so stacks don't collide.
  Their configurations have been checked side by side; two full stacks running at once
  have not been tested yet. See [hosting.md](../../docs/hosting.md), section 3 and
  "Other limits".
- All schools share the VPS's bandwidth.
- A container breakout would reach every school on that host.

### Several units on one stack

![Online mode with several units on one stack: a shared server, database, gateway and frpc, and one DNS sinkhole plus domain controller per unit](../images/online-several-units.svg)

Here one stack serves several schools ("units"). It is chosen at install time: in online
mode, `install.sh` asks "Is this install the base of several schools?". It needs Let's
Encrypt through Cloudflare, because it uses one **wildcard certificate** (for example
`*.smp.tools`).

- **Shared:** one server, one database (every row says which unit it belongs to), one
  nginx, one gateway with one UDP port, one `frpc`. One DNS record (`*.smp.tools` pointing
  at the VPS, "DNS only") covers every unit; the VPS needs nothing per unit.
- **Per unit:** its own `dns-sinkhole-<name>`, its own `samba-dc-<name>` (if it has a
  domain), each on its own Docker network, plus its own tunnel subnet and software folder.
- **Which unit a request belongs to** comes from the hostname. An unknown hostname gets a
  404, never a default unit. A login or token from one unit does not work on another's
  name, and a PC talks only on its own unit's name.
- **Separation in the tunnel.** The gateway keeps a separate list of PCs per unit and drops
  traffic from one unit's PCs to every other unit's addresses.
- **Administration is on the command line, by the operator.** There is no web role above a
  unit's administrator:

  1. Add the unit: `docker compose exec server smp unit add --slug b --name "School B" --hostname b.smp.tools --ad-domain ad.b.smp.tools --netbios BSCHOOL --tunnel-subnet 10.77.1.0/24`
  2. Create its first administrator: `docker compose exec server smp bootstrap --org-slug b --org-name "School B" --otp`
  3. Run `tools/units.sh` to create its secrets and containers.

Limits: units work through the tunnel and DNS over HTTPS only (no school LAN), the block
page cannot be shown (blocked names answer 0.0.0.0), and a second domain controller is not
for hosted units.

## When something is down

| What is down | What people notice |
|---|---|
| **The VPS** | Nobody can reach SMP: no web UI, no new requests from any PC. Blocking falls back to the DNS policy (fail open or fail closed). Users who signed in to Windows before can still sign in on cached logons. |
| **The SMP host** | The same as the VPS being down. The VPS stays up but has nothing to forward to. |
| **A school's internet** | Its PCs lose SMP, other schools are unaffected. Locks end, because they are built to fail open. |
| **The server restarts** | A short break. Agents retry with growing delays and reconnect. Locks are stored on the server and come back. The DNS sinkhole keeps its own copy of the block lists, so filtering through it keeps working during the restart. |

An agent that cannot reach SMP for 15 minutes is restarted by a watchdog on the PC. The
restarted agent starts unlocked and locks again once the server tells it to.

## Security notes

- **HTTPS ends on the SMP host, never on the VPS.** The VPS sees only encrypted bytes, the
  name asked for, the client's address and how much traffic there is. It holds no
  certificate. Someone who takes over the VPS can stop the route, but cannot read or
  change what travels over it.
- **One shared token** (`auth.token`) lets `frpc` use the VPS. Keep it private and put
  it only in `.env` (file permissions `600`). With frps's own certificate and verification
  turned on, `frpc` only sends the token to the real VPS.
- **The Cloudflare token** should be allowed to edit DNS on **one zone only**.
- **Every PC has its own key.** There is no shared secret on the PCs.

More: [security.md](../../docs/security.md).

## Where to read more

- [Software chart](README.md): the components and the words used here
- [1. Local mode](1-local-mode.md) and [2. Hybrid mode](2-hybrid-mode.md)
- [frps-vps.md](../../docs/frps-vps.md): setting up the VPS
- [hosting.md](../../docs/hosting.md): running several schools
- [tunnel-gateway.md](../../docs/tunnel-gateway.md): the WireGuard tunnel
- [domain-controller.md](../../docs/domain-controller.md): the Windows domain
- [architecture.md](../../docs/architecture.md): "Several units on one install"
- [security.md](../../docs/security.md)
