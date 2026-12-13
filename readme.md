<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="WEBUI/Assets/SMP-logo-dark.png">
  <img src="WEBUI/Assets/SMP-logo.png" alt="SMP logo" width="140">
</picture>

# SMP – School Management Project

**One self-hosted platform for managing a school's computers.**
Site blocking, users and classes, classroom screens, software deployment and a Windows
domain, all from one web page, running on your own server.

[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.1.2-informational)](Version.toml)
[![Server: Docker Compose](https://img.shields.io/badge/server-Docker%20Compose-2496ED)](docker-compose.yml)
[![Agent: Windows 10/11](https://img.shields.io/badge/agent-Windows%2010%2F11-0078D6)](agent/README.md)

[**Startup guide**](guides/startup-guide.md) ·
[**Software chart**](guides/software-chart/README.md) ·
[**Operations reference**](docs/operations.md) ·
[**All docs**](#-documentation)

</div>

---

## ✨ What SMP does

| | Feature | In short |
|---|---|---|
| 🚫 | **Site blocking** | The school's DNS filter, with a block page. With the agent it keeps filtering when a laptop goes home. |
| 👥 | **Users and classes** | Import students from Excel, hand out one-time passwords, and give staff roles for the whole school, a building or a room. |
| 🖥️ | **Classroom monitoring** | Teachers see their room's screens live, lock them with a message, or take remote control of one PC. |
| 📦 | **Software deployment** | Upload an `.msi` or `.exe` once; the PCs of a school, building or room install it by themselves. |
| 🪟 | **Windows domain** | A built-in domain controller (Samba AD). PCs join it by themselves, and SMP keeps its accounts and groups in step. |
| 🌍 | **Works away from school** | PCs and staff reach SMP from home through a small VPS, or through the school's own public IP. |
| 💾 | **Safe upgrades and backups** | Encrypted scheduled backups (with an optional copy to B2, S3, SFTP, Google Drive, ... via rclone), and upgrades that roll back by themselves if something fails. |
| 🔗 | **Link shortener** | Short links for teachers. |

Everything runs on a server you control. The Windows agent is built by that server
and downloaded from it, so nothing about your school passes through anyone else.

## 🚀 Quick start

**You need:** a Linux server with a fixed address on the school network, Docker with the
Compose plugin (and buildx, for faster builds), `curl` or `wget`, 4 GB RAM and 32 GB of free disk.

```sh
mkdir -p /opt/smp && cd /opt/smp
curl -fsSLO https://raw.githubusercontent.com/ticksparancsnok/SMP/main/install.sh
bash install.sh
```

**On Windows** (Docker Desktop, Linux containers): install [Git for Windows](https://git-scm.com/download/win)
(its bash runs the same scripts), make an empty folder such as `C:\smp`, save
[install.cmd](https://raw.githubusercontent.com/ticksparancsnok/SMP/main/install.cmd) into it and
double-click it. `upgrade.cmd` and `uninstall.cmd` in that folder do the same for `./upgrade.sh`
and `./uninstall.sh`. Each run limits the folder (it holds `.env` with the passwords and keys) to
your account, the administrators and SYSTEM; if Windows refuses that, run it once as administrator.
Not on Windows: scheduled backups (no systemd or cron; run
`tools/backup.sh` yourself) and the domain controller on the LAN (Windows itself holds its ports).

The installer asks a few questions, builds and starts SMP, and ends by printing the
administrator's **one-time password**. Sign in with it at the address it shows.

👉 **First time?** Follow the [**startup guide**](guides/startup-guide.md). It covers
the prerequisites, every installer question, and setting up your school step by step.

> [!WARNING]
> Keep a copy of `.env` and `secrets/` **away from the server**. Without `.env` the
> database and every backup are unreadable.

## 🧭 Choose how people reach SMP

| Mode | Who reaches SMP | Needs |
|---|---|---|
| **local** | Devices on the school network only | Nothing extra. The default. |
| **hybrid** | The school network first; the internet when away | A public route: a VPS running frp, or a public IP at the school |
| **online** | Everyone over the internet | A public route, as above |

Not sure? Start with **local**: everything inside the school works the same in every
mode. The [software chart](guides/software-chart/README.md) shows each mode in pictures.

## 📚 Documentation

**Guides**: start here.

| Guide | What it covers |
|---|---|
| [Startup guide](guides/startup-guide.md) | From an empty server to a working school: prerequisites, install, first configuration. |
| [Software chart](guides/software-chart/README.md) | Every component, which ones are third-party, and how they talk to each other. |
| [Local](guides/software-chart/1-local-mode.md) · [Hybrid](guides/software-chart/2-hybrid-mode.md) · [Online](guides/software-chart/3-online-mode.md) | Each access mode, operation by operation, for one school and for several. |

**Reference**: the details.

| Document | What it covers |
|---|---|
| [Operations](docs/operations.md) | Installing, updating, backups, access modes, certificates, DNS, agents, software. |
| [Security](docs/security.md) | The operator checklist and the security review decisions. |
| [VPS for the public route](docs/frps-vps.md) | Setting up `frps` on the VPS for hybrid and online mode. |
| [Hosting schools](docs/hosting.md) | Running many schools for others: `tools/new-school.sh` (through frp or direct), monitoring, upgrades, limits. |
| [Domain controller](docs/domain-controller.md) | The Windows domain: settings, backups, a second controller. |
| [Directory sync](docs/directory.md) · [Domain join](docs/domainjoin.md) | How SMP fills the domain and how PCs join it. |
| [Tunnel gateway](docs/tunnel-gateway.md) | The WireGuard tunnel that brings PCs back to school. |
| [Architecture](docs/architecture.md) | Design decisions, data model, policies and permissions. |
| [Writing a module](docs/writing-a-module.md) | Adding a feature: backend module and UI page. |

> **Multi-unit (several schools on one instance) is still being tested and is not stable yet.** Use a single-unit install for production.

## 🛠️ Everyday commands

Run these in the install folder (e.g. `/opt/smp`):

| Task | Command |
|---|---|
| Upgrade to the newest version | `./upgrade.sh` |
| Go back to the previous version | `./upgrade.sh --rollback` |
| Rebuild what's installed, without downloading | `./install.sh --local` |
| List the backups | `tools/backup.sh --list` |
| Restore a backup | `tools/backup.sh --restore backups/scheduled/<date-time>` |
| See why a container misbehaves | `docker compose logs <container>` (e.g. `server`) |

More in the [operations reference](docs/operations.md).

## 🗂️ Repository layout

| Folder | What's inside |
|---|---|
| [`server/`](server/README.md) | The control plane (Python, FastAPI): core and modules. |
| [`WEBUI/`](WEBUI/readme.md) | The web interface (Vue 3, TypeScript). |
| [`agent/`](agent/README.md) | The program on the school's Windows 10/11 PCs (Rust). |
| `Site-blocker/` | The DNS sinkhole: SMP's plugin for CoreDNS (Go). |
| `nginx/`, `frpc/`, `acme/`, `wg/`, `samba-dc/` | The other containers: web entry, public route, certificates, tunnel gateway, domain controller. |
| `tools/` | Backups, version handling, hosting and multi-unit scripts. |
| [`guides/`](guides/README.md) · [`docs/`](docs/operations.md) | Readable guides, and the reference docs. |

## 📄 License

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
file carries a copyright and license header.

## 🤝 Contributing

Contributions are welcome under the [Contributor License Agreement](CLA.md) (CLA): you sign
it once, with a comment on your first pull request. You keep the authorship of your work
and are credited for it here and in the git history, but you hold no rights over the
project as a whole. The CLA also lets the maintainer license contributions under other
terms, including proprietary ones (for example for a commercial hosted service built in
part on SMP code). SMP itself stays under the AGPL-3.0.

### Contributors

[![Contributors](https://contrib.rocks/image?repo=ticksparancsnok/SMP)](https://github.com/ticksparancsnok/SMP/graphs/contributors)
