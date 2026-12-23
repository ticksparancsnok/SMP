<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="WEBUI/Assets/SMP-logo-dark.png">
  <img src="WEBUI/Assets/SMP-logo.png" alt="SMP logo" width="140">
</picture>

# SMP – School Management Project

**One self-hosted platform for managing a school's computers.**
Site blocking, users and classes, classroom screens, software deployment and a Windows
domain, all from one web page, on your own server.

[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.1.6-informational)](Version.toml)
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
| 🚫 | **Site blocking** | The school's DNS filter, with a block page. The agent keeps it on when a laptop goes home. |
| 👥 | **Users and classes** | Import students from Excel, hand out one-time passwords, give staff roles for the school, a building or a room. |
| 🖥️ | **Classroom monitoring** | Teachers see their room's screens live, lock them with a message, control one PC, or shut down, restart and wake PCs. |
| 🗓️ | **Timetable** | Lessons for each class, with a bell plan. Rules can apply only during lessons. |
| 📋 | **Policies** | Rules for PCs, set for the school, a building, a room or a class, on a schedule. They can also set Windows registry values. |
| 📦 | **Software deployment** | Upload an `.msi` or `.exe` once. The PCs install it by themselves. |
| 🪟 | **Windows domain** | A built-in domain controller (Samba AD). PCs join it by themselves. |
| 🌍 | **Works away from school** | PCs and staff reach SMP from home through a small VPS or the school's public IP. |
| 💾 | **Safe upgrades and backups** | Encrypted scheduled backups, optional copy to B2, S3, SFTP, Google Drive (rclone). Upgrades roll back by themselves on failure. |
| 📁 | **My files** | Every user has a folder in the browser. On domain PCs it also appears in `Documents\SMP`. It can live on a file server. |
| 🔗 | **Link shortener** | Short links for teachers. |

Everything runs on your own server. It builds the Windows agent, and the PCs download it from there.

## 🚀 Quick start

**You need:** a Linux server with a fixed address on the school network, Docker with the
Compose plugin (and buildx, for faster builds), `curl` or `wget`, 4 GB RAM, 32 GB free disk.

```sh
mkdir -p /opt/smp && cd /opt/smp
curl -fsSLO https://raw.githubusercontent.com/ticksparancsnok/SMP/main/install.sh
bash install.sh
```

The installer asks a few questions, builds and starts SMP, then prints the
administrator's **one-time password**. Sign in with it at the address it shows.

**First time?** Follow the [startup guide](guides/startup-guide.md): prerequisites, every question, first setup.

**On Windows** (Docker Desktop, Linux containers):

1. Install [Git for Windows](https://git-scm.com/download/win). Its bash runs the same scripts.
2. Make an empty folder, for example `C:\smp`.
3. Save [install.cmd](https://raw.githubusercontent.com/ticksparancsnok/SMP/main/install.cmd) into it and double-click it.

`upgrade.cmd` and `uninstall.cmd` in that folder replace `./upgrade.sh` and `./uninstall.sh`.
The folder holds `.env`, so each run limits it to your account, the administrators and SYSTEM
(if Windows refuses, run once as administrator).
Not on Windows: scheduled backups (run `tools/backup.sh` yourself) and the domain controller on the LAN.

> [!WARNING]
> Keep a copy of `.env` and `secrets/` **away from the server**. Without `.env` the
> database and every backup are unreadable.

## 🧭 Choose how people reach SMP

| Mode | Who reaches SMP | Needs |
|---|---|---|
| [**local**](guides/software-chart/1-local-mode.md) | Devices on the school network only | Nothing extra. The default. |
| [**hybrid**](guides/software-chart/2-hybrid-mode.md) | School network first, internet when away | A public route: a VPS running frp, or a public IP |
| [**online**](guides/software-chart/3-online-mode.md) | Everyone, over the internet | A public route, as above |

Not sure? Start with **local**. Everything inside the school works the same in every mode.

## 📚 Documentation

**Guides**

- [Startup guide](guides/startup-guide.md): from an empty server to a working school.
- [Software chart](guides/software-chart/README.md): every component and how they talk.

**Reference**

- [Operations](docs/operations.md): install, update, backups, access modes, certificates, DNS, agents, software.
- [Security](docs/security.md): operator checklist and review decisions.
- [Release notes](docs/releases/v1.1.6.md): the current release and its upgrade notes.
- [VPS for the public route](docs/frps-vps.md): `frps` for hybrid and online mode.
- [Domain controller](docs/domain-controller.md), [directory sync](docs/directory.md), [domain join](docs/domainjoin.md): the Windows domain.
- [Tunnel gateway](docs/tunnel-gateway.md): the WireGuard tunnel that brings PCs back to school.
- [Agent](docs/agent.md) and [DNS sinkhole](docs/dns-sinkhole.md): the two programs outside the server.
- [Architecture](docs/architecture.md) and [writing a module](docs/writing-a-module.md): for developers.

## 🛠️ Everyday commands

Run these in the install folder (for example `/opt/smp`).

| Task | Command |
|---|---|
| Upgrade | `./upgrade.sh` |
| Go back one version | `./upgrade.sh --rollback` |
| Rebuild, no download | `./install.sh --local` |
| List backups | `tools/backup.sh --list` |
| Restore a backup | `tools/backup.sh --restore backups/scheduled/<date-time>` |
| Read a container's log | `docker compose logs <container>` (for example `server`) |

More in the [operations reference](docs/operations.md).

## 🗂️ Repository layout

| Folder | What's inside |
|---|---|
| [`server/`](server/README.md) | Control plane (Python, FastAPI) |
| [`WEBUI/`](WEBUI/readme.md) | Web interface (Vue 3, TypeScript) |
| [`agent/`](agent/README.md) | Program on the Windows PCs (Rust) |
| `Site-blocker/` | DNS sinkhole, a CoreDNS plugin (Go) |
| `nginx/`, `frpc/`, `acme/`, `wg/`, `samba-dc/` | Web entry, public route, certificates, tunnel gateway, domain controller |
| `tools/` | Backups, monitoring, versions |
| [`guides/`](guides/README.md), [`docs/`](docs/operations.md) | Guides and reference docs |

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
