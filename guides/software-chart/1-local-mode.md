# 1. Local mode

Local mode keeps **everything inside the school network**. The SMP server is reachable
from the school's PCs and nowhere else. There is no VPS, no public name, and no open
port to the outside.

Choose it when all managed PCs stay on the school network. If PCs also work from home,
use [hybrid](2-hybrid-mode.md) or [online](3-online-mode.md) mode. Components and words:
[software chart](README.md).

![Local mode, one school: the PCs, the router, and the containers on the SMP server](../images/local-single-unit.svg)

## What runs

Local mode is the default (`SMP_ACCESS_MODE=local`).

| Container | Third-party | Runs | Note |
|---|---|---|---|
| **nginx** | ✓ nginx | always | The only web entry. |
| **server** | ✗ | always | Rules, users, devices, audit log, web UI. |
| **db** | ✓ PostgreSQL | always | Stores all of SMP's data. |
| **dns-sinkhole** | ✓ CoreDNS + SMP plugin | always | DNS and the block page. |
| **samba-dc** | ✓ Samba AD + SMP scripts | optional | The Windows domain. Chosen at install. |
| **wg** | ✓ WireGuard + SMP scripts | only if the DC's LAN access is "off" | The tunnel gateway. |
| frpc, acme, frps | ✓ frp, lego | never | Hybrid and online mode only. |

## Ports a PC uses

| What | Address | Port |
|---|---|---|
| SMP web UI and agent | the server's name or address | 443 (80 redirects) |
| DNS | the server's LAN address (`SMP_SINKHOLE_IP`) | 53, UDP and TCP |
| Windows domain, if used | the domain controller's **own** LAN address (`SMP_DC_IP`) | see [the domain](#the-windows-domain-optional) |

## Using the web UI

1. You open `https://<smp-name>/`.
2. **nginx** takes the request on port 443 and hands it to the **server**.
3. The server checks your login and permissions, uses the **db**, and answers.

Any other name that reaches nginx gets the block page.

## Enrolling a PC

1. On the PC, an administrator downloads `https://<smp>/downloads/smp-agent.exe`.
2. They run `smp-agent.exe install --server <address>` as administrator. `--building` names the building.
3. The agent sends a **join request**. Its identity is its key's fingerprint.
4. In the web UI, under **Devices > Waiting for approval**, an administrator (or the building's manager) compares the fingerprint with the PC's, approves it and picks a room.

## The agent's heartbeat

1. The agent asks the server "anything new?" with a signed request.
2. The server answers when the PC's configuration changes, or after a short wait.
3. The agent also reports its IP address, user and operating system.
4. If the server is unreachable, the agent keeps retrying.

Lock, monitoring, software and updates all arrive this way.

## DNS filtering and the block page

![Local mode: a DNS lookup, the block page, and a change to the block list](../images/local-dns-and-blockpage.svg)

Every PC should use the sinkhole (port 53 of the server's LAN address) as its **only**
DNS server, ideally set by the router or DHCP.

1. The PC asks the sinkhole for the site's address.
2. **Allowed:** the sinkhole asks an upstream DNS server (default Cloudflare `1.1.1.1`) and returns the real answer.
3. **Blocked:** the sinkhole answers with the SMP server's address.
4. The browser connects to nginx, which does not know the name, and shows the block page.

The sinkhole checks the allowlist, then SMP's built-in blocklist, then the school's
blocklist. Everything else is allowed.

**Agent DNS** (optional policy): the agent also filters on the PC itself. *Fail open*
keeps an unfiltered fallback if the sinkhole is unreachable. *Fail closed* (for exams)
does not.

## Changing the block list

Steps 6 to 9 in the picture above.

1. An administrator edits the list under **Site blocker** (step 6).
2. nginx passes it to the server (7).
3. The server saves it in the database (8).
4. The server pushes the complete lists to the sinkhole (9).

The sinkhole keeps its own copy, so DNS never waits for the server.

## Screen monitoring

1. A teacher opens the room's **Monitoring** page.
2. The room's PCs start sending small screenshots.
3. The server keeps only the newest picture, in memory. Watching is audited.
4. Nobody watching means no pictures.

## Screen lock

1. A teacher locks the room or some PCs.
2. The server stores the lock and sends it with the next heartbeat.
3. The lock lifts on unlock, and also when the agent stops, so a PC never stays stuck.

## Remote control

1. The teacher starts remote control on one PC.
2. The browser sends mouse and keyboard input to the server.
3. The agent fetches the input and applies it, and sends its screen back.

Nothing is stored. Start and end are audited.

## Software deployment

1. An administrator uploads an `.msi` or `.exe` file.
2. They assign it to the school, a building, a room or one PC.
3. Each PC downloads it from the server and installs it silently.
4. Only a few PCs download at the same time. The rest wait a little.
5. The PC reports the result.

## Agent self-update

1. The server tells each PC which version to run.
2. The agent downloads and checks the new `smp-agent.exe`, then swaps itself.
3. If the new version does not report in within 3 minutes, the old one comes back.

## The Windows domain (optional)

The domain controller (DC) exists only if you chose it at install. It is Samba AD with chrony (both third-party), set up by SMP's scripts.

**LAN access to the DC** is chosen at install:

| Setting | Meaning |
|---|---|
| **on** (local-mode default) | Everything on the LAN can reach the DC. Use only on a trusted LAN. |
| **allowlist** | Only listed addresses can reach it. |
| **off** | PCs reach it only through the tunnel. The `wg` container starts. |

With "on" or "allowlist", the DC needs **its own extra IPv4 address** on the server's
LAN (`SMP_DC_IP`), different from the sinkhole's.

- **Directory sync:** SMP writes users, classes and rooms into the domain, and a
  hand edit there is overwritten.
- **Domain join:** needs the *Domain join* and *Agent DNS* policies. The PC joins by itself.
- **Logons and time:** a joined PC talks to the DC **directly** on `SMP_DC_IP`.
  Logons work even if the SMP server is stopped.
- **Passwords:** the SMP web UI checks domain users' passwords against the DC. The first
  administrator is a local account that works even when the DC is down.
- **Second DC:** `./install.sh --replica-dc` adds a replica on another host. It helps LAN PCs only.

Details: [domain controller](../../docs/domain-controller.md),
[directory sync](../../docs/directory.md), [domain join](../../docs/domainjoin.md).

## Certificates

- nginx makes a **self-signed** certificate on first start. Browsers warn once.
- Or put your own `fullchain.pem` and `privkey.pem` in `nginx/certs/`.
- Agents remember the certificate they saw at install. Switching to a publicly trusted
  certificate is fine. **Switching to a different self-signed one locks the agents out.**

## Backups

- `tools/backup.sh` runs on a timer. It saves the database and the DC, encrypted, to `backups/scheduled/`.
- The default is daily, kept 14 days.
- Copy the backups somewhere safe yourself. Nothing leaves the server by itself.

## Several sites

- Use **one install** and **Buildings**. A manager can be limited to one building.
- All sites must reach the server over **one routed network** (port 443, and port 53 for the sinkhole).
- If a site cannot reach the server that way, use [hybrid mode](2-hybrid-mode.md).

## When something is down

| What stops | What happens |
|---|---|
| **SMP server restarts** | DNS filtering keeps working. Agents retry. Stored locks come back. |
| **Sinkhole** | PCs lose DNS, so sites stop opening. Agent DNS may have a fallback. SMP keeps running. |
| **Domain controller** | New logons and Group Policy refresh fail. Cached logons (up to 50) still work. A second DC avoids this. |
| **Database** | The server cannot work. DNS filtering is not affected. |
| **A PC leaves school** | No contact with SMP: no monitoring, lock, updates or software. Domain logons still work from cache. |

## Where to read more

- [Architecture](../../docs/architecture.md): how it fits together, with timings and internals.
- [Domain controller](../../docs/domain-controller.md): ports and LAN access.
- [Security](../../docs/security.md): certificates, backups, agent identity.
- [Operations](../../docs/operations.md): install, update, run.
- [Software chart](README.md): components and words.
