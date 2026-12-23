# SMP software chart

This page lists what SMP is made of, so you have the big picture before the detailed
docs in [`docs/`](../../docs).

- **This page:** every component, what it does, and whether it is third-party.
- **One page per access mode:** how the parts talk in daily use.
  - [1. Local mode](1-local-mode.md): inside the school network only.
  - [2. Hybrid mode](2-hybrid-mode.md): school network first, internet as the fallback.
  - [3. Online mode](3-online-mode.md): everything goes through the internet.

![SMP components: what runs on the PCs, on the SMP server, on the VPS and on the internet](../images/components-map.svg)

## The Third-party column

Each component table has a **Third-party** column. **✓** means a finished product from
someone else (named in the cell). SMP configures it and ships it in a container; when it
misbehaves, its own documentation often helps most. **✗** means the SMP project wrote it.

## On the school's PCs

| Component | Third-party | What it does |
|---|---|---|
| **smp-agent.exe** | ✗ | The SMP program on the PC (written in Rust). It talks to the server and does what the server asks. It updates itself. |
| boringtun | ✓ Cloudflare | The WireGuard engine inside the agent. It encrypts the tunnel. |
| Wintun | ✓ WireGuard project | The virtual network adapter for the tunnel. |

The agent sends screenshots while a teacher watches, shows the screen lock, allows
remote control, shuts down or restarts the PC when asked, installs software, sets
registry values, joins the PC to the Windows domain, and filters DNS.

## On the SMP server

One Linux host runs these containers with Docker Compose. "Always" means every install
starts it. The others start only when a feature needs them.

| Container | Third-party | Starts | What it does |
|---|---|---|---|
| **server** | ✗ | always | The brain (Python, FastAPI). It holds the rules and checks every permission. The web UI (Vue 3) is inside it. |
| **nginx** | ✓ nginx | always | The only web entry (ports 80 and 443). It sends each request to the right place. |
| **db** | ✓ PostgreSQL | always | Stores all of SMP's data. |
| **dns-sinkhole** | ✓ CoreDNS + SMP plugin | always | The school's DNS server. It points blocked sites at the block page. |
| **frpc** | ✓ frp | hybrid and online | Connects out to the VPS and carries public traffic back in. It updates itself every night. |
| **acme** | ✓ lego | with Let's Encrypt | Gets and renews the HTTPS certificate. |
| **wg** | ✓ WireGuard + SMP scripts | with the tunnel | The tunnel gateway. PCs reach only the domain controller and DNS through it. |
| **samba-dc** | ✓ Samba AD + SMP scripts | with the Windows domain | The Windows domain controller. SMP fills it; nobody edits it by hand. |

## Outside the SMP server

| Component | Third-party | What it does |
|---|---|---|
| **frps** on the VPS | ✓ frp | The public front door. It passes traffic to the school still encrypted. |
| **samba-dc replica** | ✓ Samba AD + SMP scripts | Optional second domain controller on another host. Logons survive a host failure. |
| Let's Encrypt, Cloudflare DNS | ✓ services | Only with the Let's Encrypt option: they issue the certificate. |
| GitHub, PyPI, npm, crates.io, Go modules | ✓ services | Where install and upgrade download from. Needed only then. |

## SMP's tools on the host

| Tool | What it does |
|---|---|
| `install.sh` | Installs SMP and creates the first administrator. |
| `upgrade.sh` | Updates SMP after a backup. It rolls back if the new version fails. |
| `tools/backup.sh` | Scheduled, encrypted backups. |
| `tools/files-storage.sh` | Moves the users' files to a file server. |
| `tools/monitor.sh` | Optional alerts when something fails. |

## The server's modules

Each feature inside the `server` container is a module. They share one database and
one login. The web UI builds its menu from them.

| Module | Menu entry | What it does |
|---|---|---|
| core | Users, Groups, Buildings, Rooms, Devices, Policies, Audit log, Settings | People, places, rules and the audit trail. |
| dns | Site blocker | Block and allow lists for the DNS sinkhole. |
| classroom | Monitoring | Screen watching, screen lock, remote control, power menu (shut down, restart, sign out, open a link, wake). |
| software | Software deployment | Installers assigned to PCs. |
| agent | Devices | Enrolling PCs, agent settings and updates. |
| agentdns | (policy and settings) | DNS filtering on the PC, also away from school. |
| tunnel | (policy and settings) | The WireGuard tunnel from a PC back to school. |
| directory | (settings) | Copies users, classes and rooms into the Windows domain. |
| domainjoin | (policy, Devices page) | Joins PCs to the Windows domain by themselves. |
| files | My files | A folder for every user, also on domain PCs. |
| registry | (policy) | Windows registry values on the PCs. |
| shortlinks | Short links | A link shortener for teachers. |
| timetable | Timetable | Which class is where, when and with whom. Policies can follow it. |

## Words used on the mode pages

| Word | Meaning |
|---|---|
| **LAN** | The school's own network. |
| **VPS** | A small rented server on the internet. Only hybrid and online mode need one. |
| **Public route** | How the outside world reaches SMP. |
| **Via VPS** | Internet, then VPS (`frps`), then the school's `frpc`, then `nginx`. |
| **Direct** | No VPS and no `frpc`. The server is reachable by itself (own public IP, or a router forwarding TCP 443 and the WireGuard UDP port). |
| **Tunnel** | An encrypted WireGuard link from one PC to `wg`. It carries domain logons and DNS away from school. |
| **DoH** | DNS over HTTPS. The agent uses it when plain DNS cannot reach the sinkhole. |
| **Signed request** | How the agent talks to the server. Each PC has its own key. There are no passwords on the PC. |
