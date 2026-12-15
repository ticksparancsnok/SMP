# 3. Online mode

*Part of the [SMP software chart](README.md). Words like **VPS**, **public route** and
**tunnel** are explained there.*

In online mode, **every PC and every person reaches SMP over the internet**, through a small
public server (the **VPS**). Nothing depends on the school's own network.

## When to choose it

- SMP runs **away from the school**, for example on a server in a data centre.
- The PCs are **mostly off-site** (home, other buildings).
- You want nothing at the school: no server room, no router settings.

Most PCs on the school network? Use [hybrid mode](2-hybrid-mode.md). Everything in the
building? Use [local mode](1-local-mode.md).

## The picture

The numbers match the steps in
[The public route](#the-public-route-step-by-step).

![Online mode with one school: PCs and browsers anywhere, the VPS, and the SMP host](../images/online-single-unit.svg)

## What runs

| Where | What | Third-party | Job |
|---|---|---|---|
| Each PC | **smp-agent.exe** | ✗ | Reaches SMP by its public name, signs every request with its own key, filters DNS itself. |
| VPS | `frps` | ✓ frp | The public front door. Hands connections to the SMP host without opening them. |
| SMP host | `frpc` | ✓ frp | Dials **out** to the VPS and carries public traffic back in. |
| SMP host | `nginx` | ✓ nginx | Ends HTTPS with your certificate. The only web entry. |
| SMP host | **server** | ✗ | Rules, users, devices, audit log, web UI. |
| SMP host | `db` | ✓ PostgreSQL | All of SMP's data. |
| SMP host | **dns-sinkhole** | ✓ CoreDNS + SMP plugin | Holds the block lists. PCs reach it by tunnel or DNS over HTTPS. |
| SMP host | **wg** | ✓ WireGuard + SMP scripts | Ends the PCs' tunnels. PCs reach only the domain controller and DNS. |
| SMP host | `samba-dc` | ✓ Samba AD + SMP scripts | The Windows domain, if you use one. |
| SMP host | `acme` | ✓ lego | Gets and renews the Let's Encrypt certificate, if chosen. |

## The public route, step by step

1. **The VPS accepts the connection** on port 443. `frps` reads only the name asked for.
2. **`frps` passes it on**, still encrypted, down the link `frpc` opened from the SMP host
   (port 7000, shared token).
3. **`frpc` hands it to nginx** on an internal port that is never published. The visitor's
   real address is kept for login limits and the audit log.
4. **nginx ends HTTPS** with your certificate and passes the request to the server.

VPS firewall: SSH (22, only from you), 7000/tcp, 443/tcp, and one UDP port for the tunnel.
No port 80.

### Without a VPS: the direct route

Skip this if you use a VPS. It is for a host reachable from the internet by itself (its own public
IP, or a router that forwards ports to it).

1. Answer `direct` to the installer's "Public route" question.
2. Point the public hostname's DNS record at the host's public address.
3. Open or forward **only** TCP 443 (and UDP 51820 for the tunnel). **Never port 53 or 80.**

`frpc` does not run. Everything else stays the same. Where it says "the VPS", read "the
host's internet connection".

## Setting it up

Answer **online** to "Access mode". Set up the VPS first: [docs/frps-vps.md](../../docs/frps-vps.md).

| Question | What to give |
|---|---|
| Public hostname | The name people and PCs use. Its DNS record points at the VPS and must be **DNS only**. Never use Cloudflare's proxy (the orange cloud): it would end HTTPS at Cloudflare. |
| frp server address and port | The VPS and its port (default 7000). |
| frp token | The `auth.token` from the VPS. |
| Verify frps's certificate | Optional. Turn it on once the VPS has a certificate. |
| Certificate | **manual** (your files) or **Let's Encrypt through Cloudflare** (needs an e-mail and a Cloudflare token for one zone). |

The certificate must be one browsers and agents already trust. A self-signed one is refused
on the public name.

## Day to day: what differs from local mode

Only what is different from [local mode](1-local-mode.md) is listed. Everything else works the same, over the public route.

- **Web UI, heartbeat, monitoring, lock, remote control, agent updates:** the same as local
  mode. The lock **fails open**: if SMP cannot be reached, the lock ends.
- **Enrolling:** run `smp-agent.exe install --server <public hostname>`. Leave **Settings →
  Device agents → "Server address on the school network"** empty. That is what makes the
  install *online* instead of *hybrid*.
- **DNS filtering:** PCs are not on the SMP host's network, so the agent filters on the PC.
  It tries the tunnel first, then DNS over HTTPS. If neither works, a setting decides: fail
  open or fail closed.
- **Block page:** away from school a blocked name just fails; the "this site is blocked"
  page works on a school network only. The agent also puts the block list into Chrome and
  Edge as a browser policy.
- **Software:** installers go through the VPS. **The VPS's internet bandwidth is the limit**
  for installers, screens and updates. Check it, not only the CPU.
- **Windows domain:** PCs reach the domain controller through the tunnel. The DC is not
  reachable from any LAN. See below.
- **Certificates:** with Let's Encrypt, `acme` renews through Cloudflare DNS. With `manual`,
  you replace the files before they expire.
- **Backups:** `tools/backup.sh` saves the database and the DC, encrypted, into
  `backups/scheduled/` on the SMP host. Copy them somewhere else yourself.

### Windows domain over the tunnel

1. Set `SMP_WG_PUBLIC_UDP_PORT` in `.env` (for example 7002).
2. Enter the same port under **Settings → Device tunnel → "Public port (UDP)"**.
3. Allow it in `frps` and open it as **UDP** in both VPS firewalls (the provider's and the
   instance's).

Each PC makes its own tunnel key, so nothing is shared. The tunnel reaches only the domain
controller and DNS. The domain name (default `ad.<public hostname>`) must differ from the
web name. UDP through frp is not tested under heavy load or packet loss.

Details: [docs/tunnel-gateway.md](../../docs/tunnel-gateway.md) and
[docs/domain-controller.md](../../docs/domain-controller.md).

## Several sites

Keep **one install** and use
**Buildings**. Every site uses the public route.

## When something is down

| What is down | What people notice |
|---|---|
| **The VPS** | Nobody reaches SMP. Blocking follows the DNS policy (fail open or closed). Windows cached logons still work. |
| **The SMP host** | The same. The VPS has nothing to forward to. |
| **A PC's internet** | That PC loses SMP. Locks end. |
| **The server restarts** | A short break. Agents reconnect. Locks come back. The sinkhole keeps filtering. |

An agent with no contact for 15 minutes is restarted by its watchdog.

## Security notes

- **The VPS cannot read traffic.** HTTPS ends on the SMP host. The VPS holds no certificate.
  Someone who takes it over can stop the route, but not read or change what passes.
- **The frp token** (`auth.token`) lets `frpc` use the VPS. Keep it only in `.env`
  (permissions `600`). Turn on verification of frps's certificate when you can.
- **The Cloudflare token** should edit DNS on **one zone only**.
- **Every PC has its own key.** There is no shared secret on the PCs.

## Where to read more

- [Software chart](README.md), [1. Local mode](1-local-mode.md), [2. Hybrid mode](2-hybrid-mode.md)
- [docs/frps-vps.md](../../docs/frps-vps.md): setting up the VPS
- [docs/tunnel-gateway.md](../../docs/tunnel-gateway.md): the WireGuard tunnel
- [docs/domain-controller.md](../../docs/domain-controller.md): the Windows domain
- [docs/security.md](../../docs/security.md): what the public route exposes
- [docs/architecture.md](../../docs/architecture.md): how the server is built
