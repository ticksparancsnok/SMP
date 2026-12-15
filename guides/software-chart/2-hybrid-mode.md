# 2. Hybrid mode

*Part of the [SMP software chart](README.md). Words like **LAN**, **VPS**, **public route**
and **tunnel** are explained there.*

Hybrid mode: SMP runs at the school and also has a door to the internet.

- A PC **in school** talks to the server over the school network (the LAN).
- A PC **away from school** (a teacher's laptop at home) reaches the same server through a
  small rented server on the internet (the **VPS**).

## When to choose it

- PCs must keep working with SMP at home as well as in school.
- You do not want to open any port on the school's internet connection.
- You are happy to rent and look after one small VPS.

All PCs stay in the building? Use [local mode](1-local-mode.md). No server at the school?
Use [online mode](3-online-mode.md).

## The whole picture

![Hybrid mode: one school, a VPS, a PC in school and a PC at home](../images/hybrid-single-unit.svg)

- **LAN route** (left): the PC in school talks to the server directly.
- **Public route** (right, steps 1 to 4): the PC at home goes through the VPS. The school's
  own `frpc` opened the link to the VPS from the inside, so the school firewall stays closed.

## What runs where

Hybrid runs everything [local mode](1-local-mode.md) runs, plus the parts for the public route.

On the **SMP server** (one Linux host with Docker Compose):

| Container | Third-party | When | Job |
|---|---|---|---|
| **nginx** | ✓ nginx | always | Port 443 for the school network, plus an internal listener (8443) for `frpc`. |
| **server** | ✗ | always | The brain and the web UI. |
| **db** | ✓ PostgreSQL | always | All of SMP's data. |
| **dns-sinkhole** | ✓ CoreDNS + SMP plugin | always | The school's DNS. |
| **frpc** | ✓ frp | frp route (default) | Dials out to the VPS and carries public traffic back in. |
| **acme** | ✓ lego | Let's Encrypt only | Gets and renews the certificate. |
| **wg** | ✓ WireGuard + SMP scripts | if the tunnel is used | Lets PCs away from school reach the Windows domain. |
| **samba-dc** | ✓ Samba AD + SMP scripts | if the domain is set up | The Windows domain controller. |

On the **VPS**: only **frps** (third-party frp server). It takes connections from the
internet and hands them to the school's `frpc`, still encrypted.

On every **PC**: `smp-agent.exe`, as in the other modes.

## Setting it up

Set up the VPS first: [docs/frps-vps.md](../../docs/frps-vps.md).

1. **Access mode:** `hybrid`. (Hybrid and online ask the same questions. The only difference
   is the LAN address, see [below](#how-a-pc-chooses-the-lan-or-the-internet).)
2. **Public hostname**, for example `smp.iskola.hu`. Its DNS record points at the VPS and
   must be **DNS only**. Never turn on Cloudflare's proxy (the orange cloud): it would end
   the encryption at Cloudflare and break the route.
3. **frp server address** and **port** (default 7000).
4. **frp token**: the `auth.token` from `frps.toml` on the VPS.
5. **Certificate:** `manual` (your files in `nginx/certs/`) or `letsencrypt`.

The certificate must be one browsers and agents already trust. A self-signed one is refused
on the public name.

VPS firewall: SSH (22, only from you), 7000/tcp, 443/tcp, and one UDP port if the tunnel
is offered outside. No port 80.

## The public route, step by step

A request from a PC or browser outside the school. The numbers match the picture.

1. **The visitor connects to the VPS** on TCP 443. `frps` only reads the name asked for
   and does not open the encryption.
2. **`frps` passes it into the link `frpc` already holds** (opened from the school, port
   7000, shared token, encrypted).
3. **`frpc` hands it to nginx** on the internal listener. The visitor's real address is
   kept, so login limits and the audit log see the real person.
4. **nginx ends the encryption** and passes the request to the server. The certificate and
   key stay on the school's own server.

**The VPS only sees encrypted traffic.** Someone who takes it over can switch the route off,
but cannot read or change what passes through.

Details: [docs/frps-vps.md](../../docs/frps-vps.md) and [docs/security.md](../../docs/security.md).

### Without a VPS: the direct route

Skip this if you use a VPS. It is for a server reachable from the internet by itself (its own public
IP, or a router that forwards ports to it).

1. Answer `direct` to the installer's "Public route" question.
2. Point the public hostname's DNS record at the school's public address.
3. Forward **only** TCP 443 (and UDP 51820 for the tunnel). **Never port 53 or 80.**

`frpc` does not run. Everything else on this page stays the same. Where it says "the VPS",
read "the school's internet connection".

## How a PC chooses the LAN or the internet

![Decision flow of the agent: LAN address set, reachable, LAN route, otherwise public route](../images/hybrid-route-choice.svg)

Every PC is enrolled with the public hostname, so it works from anywhere. To keep PCs in
school on the LAN, set **one setting**:

- **Settings → Device agents → "Server address on the school network"**: the server's
  IPv4 address on the school LAN, for example `192.168.1.10`.

Then each PC:

1. Tries that address. If it answers within 1.5 seconds, it uses the **LAN route**.
2. If not, it uses the **public route**.
3. Checks again when the network changes, after an error, and every 5 minutes.

The PC still checks the certificate for the public name, so one certificate covers both
routes.

Over the LAN the agent accepts only a certificate Windows already trusts. Use a
**trusted certificate** (Let's Encrypt or your own). With a self-signed one, PCs quietly
stay on the public route.

**If the setting is empty**, PCs in school also use the public route, and a VPS outage stops
them too.

## Day to day: what differs from local mode

Only what is different from [local mode](1-local-mode.md) is listed. Everything else works the same.

| What | PC in school | PC away from school |
|---|---|---|
| Server requests | LAN route | Public route through the VPS |
| DNS filtering | Plain DNS to the sinkhole | Tunnel DNS, or DNS over HTTPS |
| Windows domain | Through the tunnel, or direct if allowed | Through the tunnel |
| Heavy traffic (screens, downloads) | Stays in school | Goes through the VPS |

**The VPS's internet bandwidth limits every PC away from school.** Screens, installers
and remote control all pass through it. Check the provider's bandwidth, not only its CPU.

- **Web UI, enrolling, heartbeat, monitoring, lock, remote control, software, agent
  updates, backups:** the same as local mode. From home they use the public route. Enroll
  with the public hostname (`smp-agent.exe install --server smp.iskola.hu`); it works in
  school and at home.
- **DNS filtering:** the agent tries the LAN sinkhole, then the tunnel, then DNS over HTTPS.
  If nothing works, a setting decides: fail open or fail closed.
- **Block page:** away from school DNS alone cannot show "this site is blocked". The agent
  also puts the block list into Chrome and Edge as a browser policy.
- **Windows domain:** PCs away from school reach the domain controller through the tunnel.
  In a hybrid install, LAN access to the DC defaults to **off**. Choose "allowlist" or "on"
  if PCs in school should reach it directly.
- **Tunnel outside school:** needs `SMP_WG_PUBLIC_UDP_PORT` in `.env` and that port open as
  **UDP** in `frps` and both VPS firewalls. It carries only the DC and DNS.
- **Certificates:** `letsencrypt` renews itself through Cloudflare DNS. It needs a contact
  e-mail and a Cloudflare token that can edit DNS on **one zone only**. With `manual`, you
  replace the files before they expire.
- **Backups:** the VPS holds no SMP data. Keep a note of its `frps.toml` and token so you
  can rebuild it.

Details: [docs/tunnel-gateway.md](../../docs/tunnel-gateway.md) and
[docs/domain-controller.md](../../docs/domain-controller.md).

## Several sites

Keep **one install** and use **Buildings**. A site with no link to the server uses the public route.

## When something is down

| What is down | PCs in school | PCs away from school |
|---|---|---|
| **The VPS** | Keep working over the LAN (if the LAN address is set) | Lose SMP |
| **The school's internet** | Keep working over the LAN | Lose SMP |
| **The SMP server** | DNS filtering keeps going (the sinkhole keeps its own block list) | Lose SMP |

"Lose SMP" means no web UI, no new rules, no tunnel. Agents retry on their own. The lock
**fails open**: a PC that cannot reach the server is never stuck locked.

## Security notes

- **The VPS cannot read traffic.** HTTPS ends on the SMP host.
- **The frp token** (`auth.token`) lets `frpc` use the VPS. Keep it only in `.env`.
- **The Cloudflare token** should edit DNS on one zone only.
- **Every PC has its own key.** There is no shared secret on the PCs.

## Where to read more

- [Software chart](README.md), [1. Local mode](1-local-mode.md), [3. Online mode](3-online-mode.md)
- [docs/frps-vps.md](../../docs/frps-vps.md): the VPS and its firewall
- [docs/tunnel-gateway.md](../../docs/tunnel-gateway.md): the WireGuard tunnel
- [docs/domain-controller.md](../../docs/domain-controller.md): the Windows domain
- [docs/security.md](../../docs/security.md): what the public route exposes
- [docs/architecture.md](../../docs/architecture.md): how the server is built
