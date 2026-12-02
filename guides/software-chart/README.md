# SMP software chart

This chart explains what SMP is made of and how the parts talk to each other. It is
for people who install, run or troubleshoot SMP and want the big picture before they
open the detailed docs in [`docs/`](../../docs).

- **This page:** every component, what it does, and who built it.
- **One page per access mode:** how the components talk during everyday operations.
  - [1. Local mode](1-local-mode.md): SMP works inside the school network only.
  - [2. Hybrid mode](2-hybrid-mode.md): the school network first, the internet as the fallback.
  - [3. Online mode](3-online-mode.md): everything goes through the internet.

Each mode page covers a **single unit** (one school) and **several units** (several
schools, or one school with several sites). A *unit* is one school in SMP: its own
users, rooms, devices, rules and Windows domain.

![SMP components: what runs on the PCs, on the SMP server, on the VPS and on the internet](../images/components-map.svg)

## The components

**Built by SMP** means the SMP project wrote it. **Third-party** means SMP uses a
finished product from someone else: SMP configures it and ships it in a container, but
does not write it. When something third-party misbehaves, its own documentation is
often the best help.

### On the school's PCs

| Component | Built by | What it does |
|---|---|---|
| **smp-agent.exe** | SMP (Rust) | The program on every Windows 10/11 PC. It runs as a Windows service with a small helper in each user session. It sends screenshots while a teacher watches, shows the screen lock, lets a teacher take remote control, installs software, joins the PC to the Windows domain, filters DNS wherever the PC is, and opens the tunnel back to school. It updates itself to the version the server offers. |
| boringtun | ⚠️ **Third-party** (Cloudflare) | The WireGuard engine compiled into the agent. It encrypts the tunnel. |
| Wintun | ⚠️ **Third-party** (WireGuard project) | The virtual network adapter the agent loads for the tunnel. |

### On the SMP server (one Linux host running Docker Compose)

Each row is one container. "Always" means it starts with every install. The others start
only when a feature needs them (Docker Compose calls these *profiles*).

| Container | Built by | Starts | What it does |
|---|---|---|---|
| **server** | SMP (Python, FastAPI) | always | The brain. It holds the rules, users, rooms and devices, checks every permission, writes the audit log, and serves the API. The **web UI** (Vue 3) is built into the same image. Every other part takes its orders from here. |
| **nginx** | ⚠️ **Third-party** (nginx), SMP's configuration | always | The only web entry point (ports 80 and 443). It handles HTTPS and rate limits, and sends each request to the right place: SMP's own names go to the server, any other name gets the "this site is blocked" page. |
| **db** | ⚠️ **Third-party** (PostgreSQL 17) | always | Stores all of SMP's data. Only the server talks to it. |
| **dns-sinkhole** | SMP plugin (Go) on ⚠️ **third-party CoreDNS** | always | The school's DNS server. It answers normal lookups and points blocked sites at the block page. It keeps its own copy of the block lists, so filtering keeps working while the server restarts. |
| **frpc** | ⚠️ **Third-party** (frp client) | hybrid and online | Connects **out** from the school to the VPS and carries public traffic back in. The school opens no port to the internet. |
| **acme** | ⚠️ **Third-party** (lego) | when you choose Let's Encrypt | Gets and renews a trusted HTTPS certificate from Let's Encrypt, proving the name through Cloudflare DNS. |
| **wg** | SMP scripts around ⚠️ **third-party kernel WireGuard** | with the tunnel | The tunnel gateway. It ends each PC's encrypted tunnel and lets the PC reach only what the server allows (the domain controller and DNS). |
| **samba-dc** | ⚠️ **Third-party** (Samba AD, chrony), SMP's setup scripts | with the Windows domain | The school's Windows domain controller: domain logons, Group Policy, time for the PCs. SMP fills it with users, groups and computers; nobody edits it by hand. |
| dns-sinkhole-*school*, samba-dc-*school* | as above | several units on one stack | One DNS sinkhole and one domain controller per extra school. The rest stays shared. |

### Outside the SMP server

| Component | Built by | What it does |
|---|---|---|
| **frps** on the VPS | ⚠️ **Third-party** (frp server) | The public front door for hybrid and online mode. It takes connections from the internet and passes them to the school's `frpc` **still encrypted**: the VPS cannot read them. |
| **samba-dc replica** | ⚠️ **Third-party** (Samba AD), SMP's setup scripts | Optional. A second domain controller on another host in the school, so logons keep working if the first host fails. |
| Let's Encrypt, Cloudflare DNS | ⚠️ **Third-party** services | Only with the Let's Encrypt certificate option: Cloudflare holds the DNS name, Let's Encrypt issues the certificate. |
| GitHub, PyPI, npm, crates.io, Go modules | ⚠️ **Third-party** services | Where `install.sh` and `upgrade.sh` download SMP and the libraries it builds with. Needed during installs and upgrades only. |

### SMP's tools on the host

| Tool | What it does |
|---|---|
| `install.sh` | Downloads SMP, asks the setup questions, writes `.env`, builds and starts the containers, and creates the first administrator. |
| `upgrade.sh` | Updates SMP after a backup, and rolls back by itself if the new version fails. |
| `tools/backup.sh` | The scheduled, encrypted backups (database and domain controller). |
| `tools/units.sh` | Adds the containers for each extra school when one stack serves several units. |

## The server's modules

Inside the `server` container, each feature is a **module**. They all share one
database and one login, and the web UI builds its menu from them.

| Module | Menu entry | What it does |
|---|---|---|
| core | Users, Groups, Buildings, Rooms, Devices, Policies, Audit log, Settings | People, classes, places, rules and the audit trail. |
| dns | Site blocker | The block list and allow list, pushed to the DNS sinkhole. |
| classroom | Monitoring | Watching screens, the screen lock and remote control. |
| software | Software deployment | Uploading installers and assigning them to computers. |
| agent | Devices | Enrolling PCs, agent settings and agent updates. |
| agentdns | (policy and settings) | DNS filtering on the PC itself, so it works outside the school too. |
| tunnel | (policy and settings) | The WireGuard tunnel from each PC back to school. |
| directory | (settings) | Copies users, classes and rooms into the Windows domain. |
| domainjoin | (policy, Devices page) | Joins PCs to the Windows domain by themselves. |
| shortlinks | Short links | A link shortener for teachers. |

## Words used on the mode pages

| Word | Meaning |
|---|---|
| **LAN** | The school's own network. |
| **VPS** | A small rented server on the internet with a public address. Only hybrid and online mode need one. |
| **Public route** | How anything outside the school reaches SMP. Usually internet → VPS (`frps`) → school's `frpc` → `nginx`, which is what the mode pages draw. A server the internet can reach by itself (its own public IP, or a router forwarding TCP 443 and the WireGuard UDP port) can use the **direct** route instead: no VPS, no `frpc`, and traffic arrives at `nginx` on 443 like the school's own. |
| **Tunnel** | An encrypted WireGuard connection from one PC to the `wg` gateway. It carries domain logons and DNS when the PC is away from school. |
| **DoH** | DNS over HTTPS: the agent asks the server for DNS answers over HTTPS, when plain DNS can't reach the sinkhole. |
| **Signed request** | How the agent talks to the server. Each PC has its own key, and every request is signed with it. There are no passwords or tokens on the PC. |
