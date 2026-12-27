# SMP startup guide

This guide takes you from an empty server to a working SMP: PCs enrolled, users
signed in, and (if you want it) a Windows domain the PCs join by themselves. It is
for the school's IT person. You need to be comfortable with a Linux command line.

Plan for an afternoon. The install takes 15–30 minutes, mostly the first build.

![The eight steps from an empty server to a working SMP](images/startup-roadmap.svg)

**Contents**

1. [Choose how people will reach SMP](#1-choose-how-people-will-reach-smp)
2. [Prerequisites](#2-prerequisites)
3. [Install](#3-install)
4. [Initial configuration](#4-initial-configuration)
5. [After setup: upgrades and backups](#5-after-setup-upgrades-and-backups)
6. [Troubleshooting](#6-troubleshooting)

For how the parts fit together, see the [software chart](software-chart/README.md).

---

## 1. Choose how people will reach SMP

SMP has three **access modes**. The installer asks for one. Choose before you start.

| Mode | Who can reach SMP | Needs a public route? | Choose it when |
|---|---|---|---|
| **local** | Only devices on the school network | No | All PCs stay in the school. The simplest setup. |
| **hybrid** | The school network first; the internet when away | Yes | Laptops go home, or staff use SMP from home. |
| **online** | Everyone over the internet | Yes | SMP is hosted away from the school. |

A **public route** is a way in from the internet. There are two kinds:

- **frp through a VPS** (the default). A VPS is a small rented server with a fixed
  public IP. SMP connects **out** to it. The school needs **no public IP and no
  port forwarding**.
- **Direct.** The SMP server is reachable from the internet itself: a public IP, or
  router port forwarding. No VPS.

> [!TIP]
> Not sure? Start with **local**. Inside the school, every mode works the same.

This is what you end up with (example addresses):

![A finished install: the school network, the SMP server with its containers and two IP addresses, and the optional VPS for hybrid and online mode](images/startup-overview.svg)

---

## 2. Prerequisites

### 2.1 Hardware

- **RAM:** 4 GB (more with the Windows domain controller and many PCs).
- **Processor:** 64-bit, 2+ cores. The first install compiles SMP.
- **Disk:** 32 GB free. Backups stay on this disk too.
- **Uptime:** always on. SMP becomes the school's **DNS server**: if it is off, PCs
  can't look up websites.
- **Internet:** needed to install and upgrade; in hybrid and online mode, always.

A virtual machine is fine if it gets its own address on the school network.

### 2.2 Network (all modes)

- **A fixed IP address for the server**, e.g. `192.168.1.10` (static, or a DHCP
  reservation). The PCs use it as their DNS server, so it must never change.
- **Access to the school's DHCP settings** (section 4.2).
- **A second free IP address**, only for SMP's own domain controller with LAN access
  (section 4.5), e.g. `192.168.1.11`.
- **Free ports on the server's LAN address:** 80, 443 and 53. A local resolver on
  `127.0.0.53` (Ubuntu's systemd-resolved) is fine.

### 2.3 Hybrid and online mode: the public route

Skip this for local mode. Both kinds need **a domain name you control**, e.g.
`smp.iskola.hu`, and a certificate browsers trust (the installer can get one from
Let's Encrypt).

#### Option A: direct (a public IP at the school)

1. Point the name at your public IP: `smp.iskola.hu  A  <public IP>`.
2. On the router, forward **only** TCP 443 to the SMP server. For the device tunnel
   (section 4.6), also forward UDP 51820.
3. **Never forward ports 53 or 80.** DNS filtering and the block page are for the
   school network only.

In the installer, answer `direct` to "Public route".

#### Option B: frp through a VPS

You need a VPS with a fixed public IPv4 address, a domain whose DNS is at
**Cloudflare** (for automatic certificates), and **frps** on the VPS. frps is the
server half of [frp](https://github.com/fatedier/frp). SMP runs the client half.

1. Install frps on the VPS with SMP's `tools/frps-update.sh`, and make a non-root
   system user for it ([how](../docs/frps-vps.md#1-install-frps)).
2. Make the token, the shared secret you paste into the installer:
   ```sh
   openssl rand -hex 32 > /etc/frp/token
   ```
3. Write `/etc/frp/frps.toml` and run frps with systemd.
4. Open **exactly these ports**, in the provider's firewall and the VPS's own:

   | Port | From | For |
   |---|---|---|
   | 22/tcp | your own address only | SSH |
   | 7000/tcp | anywhere (or the school's public IP) | SMP's `frpc` |
   | 443/tcp | anywhere | the public HTTPS route |

5. Create the record `smp.iskola.hu  A  <VPS public IP>`. At Cloudflare set it to
   **"DNS only"** (grey cloud), never "Proxied". A proxy would decrypt the traffic.
6. For Let's Encrypt, make a Cloudflare API token with **Zone, Zone, Read** and
   **Zone, DNS, Edit**, for that one zone only.

Details (the full `frps.toml`, systemd unit, TLS check): [docs/frps-vps.md](../docs/frps-vps.md).

#### Option B, when someone else runs the VPS

Skip the VPS steps. Ask the administrator for:

| Ask for | Installer question (section 3.3) |
|---|---|
| Your public hostname, already pointing at the VPS ("DNS only") | Public hostname |
| The VPS address, and the frps port if not 7000 | frp server address, port |
| The frps token | frp auth token |
| A Cloudflare API token that may edit DNS in that zone | Cloudflare API token |

Answer `hybrid` or `online`, `frp`, and `letsencrypt`.

### 2.4 Software on the SMP server

- **Linux** with a current kernel, **Docker Engine** (rootful) with the **Compose
  plugin** (`docker compose version`), and **curl** or **wget**.
- **systemd** (or cron) for scheduled backups.
- A **synchronised clock** (`timedatectl`), or the Windows domain fails.
- For the Windows domain: a file system with extended attributes (ext4, xfs, btrfs).
- For the device tunnel: the WireGuard kernel module, Linux 5.6+
  (`sudo modprobe wireguard && lsmod | grep wireguard`).

Run the installer as root, or as a user in the `docker` group (the backup timer needs root).

---

## 3. Install

### 3.1 Run the installer

Pick a folder. It becomes SMP's home: configuration, secrets and backups live there.

```sh
mkdir -p /opt/smp && cd /opt/smp
curl -fsSLO https://raw.githubusercontent.com/ticksparancsnok/SMP/main/install.sh
bash install.sh
```

It downloads SMP, asks its questions, writes `.env` with fresh random secrets, builds
and starts the containers, creates your school and its first administrator, and prints
a summary with the administrator's **one-time password**.

### 3.2 Installer options

Most installs need none. `bash install.sh --help` lists all.

- `--answers FILE`: unattended install (section 3.4).
- `--local`: download nothing, rebuild the SMP files already in the folder.
- `--replica-dc`: second domain controller on another host (section 4.5).

### 3.3 The questions it asks

The installer asks these, in this order, **only on a fresh install**. Later runs keep
what is in `.env`. **Must answer** means no default.

Typed a wrong answer? Type `<` and press Enter to go back.

**How people reach SMP**

| Question | What to answer |
|---|---|
| Access mode | `local` (default), `hybrid` or `online`. |
| Public hostname | hybrid/online, **must answer**: e.g. `smp.iskola.hu`, no `https://`. |
| Public route | hybrid/online: `frp` (default) or `direct`. With `direct` the frp questions are skipped. |
| frp server address, port | frp only: the VPS's IP or name (**must answer**), and `7000` unless you changed it. |
| frp auth token | frp only, **must answer**: the token from the VPS. |
| Verify the frps certificate? | frp only: `n` for now ([docs/frps-vps.md](../docs/frps-vps.md), section 3). |
| Certificate | hybrid/online: `letsencrypt` (automatic, needs Cloudflare) or `manual` (put the files in `nginx/certs/`). Self-signed won't work on the public name. |
| E-mail for Let's Encrypt, Cloudflare API token | with `letsencrypt`, **must answer**. |

**The Windows domain (optional)**

| Question | What to answer |
|---|---|
| Windows domain controller (1, 2 or 3) | `1`: SMP's own domain controller (Samba AD). `2`: connect to a domain controller the school already has (local and hybrid only). `3` (default): none. |
| AD domain name | with `1`, **must answer**: a name under a domain the school owns, like `ad.iskola.hu`. Never `.local`. It **can't be renamed** later. |
| LAN access to the DC | `on`: the school network may reach it (default in local mode). `allowlist`: only addresses you list. `off`: only through the device tunnel (default in hybrid and online). |
| The DC's own LAN address | with `on` or `allowlist`, **must answer**: the second free address from section 2.2. |

With `2`, the installer asks for the existing domain's name, the DC's IPv4 address,
`ldaps` or `starttls`, the DC's host name, its CA file, a read-only bind account and
its password, and the AD groups of students and staff. Then it asks **"Let SMP join PCs
to this domain?"** (default no). With yes, SMP creates the PCs' computer accounts in
one OU you name (its full DN). SMP changes nothing else in that domain. Group policies
are not available with an external DC. Details and the rights the bind account needs:
[docs/domain-controller.md](../docs/domain-controller.md) ("External domain controller").

> [!IMPORTANT]
> Decide about the domain now. The installer asks only once. Adding a domain later
> means editing `.env` by hand ([docs/domain-controller.md](../docs/domain-controller.md), "Settings").

**Backups.** "Scheduled backups": `daily` (default), `hourly`, `weekly` or `off`.
"Keep for how many days": `14` by default.

**The users' files**

| Question | What to answer |
|---|---|
| Users' files | `local` (default): kept on this server. `nfs`, `smb` or `path`: kept on a file server. |
| The address, and for `smb` the account and password | Only for a file server: `HOST:/EXPORT` (nfs), `//HOST/SHARE` (smb) or a folder this server mounts (path). |

You can move the files later with `tools/files-storage.sh`. Details:
[docs/operations.md](../docs/operations.md#users-files-on-a-file-server).

**Addresses**

| Question | What to answer |
|---|---|
| Other names people type to reach SMP | Extra names, comma separated, or Enter. **Any name not listed is treated as a blocked site**, so list every name people really use. |
| This server's LAN IPv4 address | **Must be right:** the fixed address from section 2.2. The PCs use it as their DNS server. |

**First-time setup**

| Question | What to answer |
|---|---|
| School name | **Must answer.** Shown in the portal. Change it later under **Settings → Core**. |
| Administrator username | Default `admin`. Letters, digits and `. _ @ -` only. |
| Join the PCs to the domain automatically? | Only with SMP's own DC. Default **yes**: the installer creates the **Agent DNS** and **Domain join** policies for the whole school (and **Tunnel** when the DC has no LAN access). `n`: create them yourself (section 4.5). |

### 3.4 Unattended install

Put the answers into a file (the keys are the same as in `.env`; `bash install.sh --help`
lists them all) and run:

```sh
chmod 600 answers.env    # it holds secrets: delete it after the install
bash install.sh --answers answers.env
```

A missing or invalid answer stops the installer and names the key.

### 3.5 When it finishes

The summary lists what you need next. Copy it somewhere safe:

- the addresses where SMP answers,
- the agent download link and install command,
- the **DNS server address** for the PCs,
- the **administrator username and one-time password**, shown only once.

> [!WARNING]
> Copy **`.env`**, the **`secrets/`** folder and **`nginx/certs/`** somewhere away from
> this server (an encrypted USB stick or a password manager). Without `.env` the
> database and every backup are unreadable. `secrets/` holds the domain
> Administrator's password. The PCs trust exactly the certificate in `nginx/certs/`.

### 3.6 Check that it works

```sh
cd /opt/smp
docker compose ps                    # every container "running" or "healthy"
curl -k https://localhost/healthz    # {"status":"ok",...}
```

In hybrid and online mode the installer also checks the public route at the end. To
check it again:

```sh
docker compose logs frpc             # "login to server success", then "start proxy success"
docker compose logs acme             # with letsencrypt: the certificate was issued
curl -sS https://smp.iskola.hu/healthz    # from a machine outside the school
```

If SMP's own domain controller is still starting, wait a few minutes.

---

## 4. Initial configuration

Everything here happens in the web interface unless a step says otherwise.

### 4.1 First sign-in

1. Open the address from the summary, e.g. `https://192.168.1.10`.
2. **Local mode:** the browser warns about the certificate once. Accept it. To remove
   the warning, put `fullchain.pem` and `privkey.pem` into `nginx/certs/` and run
   `docker compose restart nginx`.
3. Sign in with the administrator username and the one-time password.
4. Choose your own password: at least 8 characters, letters and digits, at least 5
   different characters, and not containing the username.

This first administrator is a **local emergency account**. It keeps working when the
domain controller is down. For daily work, make personal accounts (section 4.3).

### 4.2 Describe your school

**Buildings (optional).** Under **Buildings**, add one per building or site if
different people manage them. A building **manager** administers only that building.
Several buildings or sites still mean **one install**: use Buildings.

**Rooms.** Under **Rooms**, add the rooms that have computers. Put each room in its
building. If the room has its own network range, enter it as its **subnet** (e.g.
`192.168.20.0/24`): SMP then knows a computer's room from its address.

**DNS for the PCs.** This turns on website filtering. In the school's router or DHCP
server, set the **DNS server option** to the SMP server (`192.168.1.10`).

- Give **only** this address. A second public DNS server (like `8.8.8.8`) lets PCs
  get around the filter.
- Test from a PC: `nslookup example.com 192.168.1.10` should answer.
- Block a test site under **Site blocker** and open it: you should see SMP's block page.

**Settings.** Each feature has its own section under **Settings**. The defaults are
sensible; come back later.

### 4.3 Add users

SMP has six roles, from most to least powerful:

| Role | Can do |
|---|---|
| **Administrator** | Everything, including settings. |
| **School manager** | Runs the whole school: users, buildings, rooms, computers, software. |
| **Building manager** | Runs one building (or several). |
| **Teacher** | Sees and controls the computers in their rooms. |
| **Student** | Signs in, nothing else. With the domain: logs on to the PCs. |
| **Guest** | A shared account with a fixed password. Logs on to the domain PCs only, no web sign-in. |

**Staff, one at a time.** Under **Users**, create the user and give them a role. Limit
a manager to a building, or a teacher to a room, with the role's scope. Each new user
gets a **one-time password** and chooses their own at first sign-in.

**Students, in bulk.** Prepare an `.xlsx` with the columns **Name | Username | Class**
(samples: [docs/samples/](../docs/samples/)). Then **Users → Import**: preview first (one
bad row rejects the file), then import. Each student gets a one-time password; missing
classes become groups. A group name can be up to 32 characters; put longer details in its
description. Print login slips with **Users → Export → Login details**.

Under **Groups**, a class teacher can issue a new one-time password to a student.

### 4.4 Add computers

Each Windows 10/11 PC gets the SMP agent, built by your own server.

1. In SMP, open **Devices → Agent for Windows** for the download and install command.
2. On the PC, download `https://<SMP address>/downloads/smp-agent.exe`.
3. Run it, accept the administrator prompt, click **Install**. Or, from a command
   prompt **as administrator**: `smp-agent.exe install` (`--server <address>`,
   `--building <name>` are optional).
4. The PC shows a **fingerprint**. Under **Devices → Waiting for approval**, compare
   it and approve.
5. Choose the room: **fixed**, or **by network** for laptops that move (uses the
   subnets from section 4.2).

Open **Monitoring**, pick the room: you should see the PC's screen.

- Agents **update themselves** on every SMP upgrade (**Settings → Device agents**).
- To remove a PC: `smp-agent.exe uninstall`, or **Delete** on its row in **Devices**.
- To enrol many PCs, run the install command with your deployment tool. Each PC still
  needs approving once.

### 4.5 The Windows domain

Skip this unless you answered `1` (SMP's own domain controller).

#### Give the domain controller its own IP address

With LAN access `on` or `allowlist`, the domain controller needs a **second IP address
on the SMP server**:

![Why the domain controller needs its own address: the DNS sinkhole and the domain controller both answer on port 53](images/startup-dc-address.svg)

Add the address (`192.168.1.11`) to the server's network card **permanently**.

*Ubuntu (netplan), e.g. `/etc/netplan/01-netcfg.yaml`, then `sudo netplan apply`:*

```yaml
network:
  version: 2
  ethernets:
    eth0:
      addresses: [192.168.1.10/24, 192.168.1.11/24]
```

On Debian, add `address 192.168.1.11/24` to a second `iface eth0 inet static` block
in `/etc/network/interfaces`.

Then:

1. **Reserve the address** in the DHCP server.
2. Check: `ip -4 addr show` lists both addresses.
3. Start it: `cd /opt/smp && docker compose up -d`. It turns *healthy* after a minute or two
   (`docker compose ps samba-dc`).

With LAN access `off`, skip this. PCs reach the DC only through the device tunnel (section 4.6).

#### Let the PCs join

SMP copies your users, classes and rooms into the domain by itself. If you said yes to
"Join the PCs to the domain automatically?", the policies **Agent DNS** and **Domain
join** already exist for the whole school (plus **Tunnel** with LAN access `off`).
Otherwise create two **policies** under **Policies** and assign them to the whole
school, or to buildings or rooms:

1. **Agent DNS**: sends the domain's names to the domain controller. Without it, no
   domain user can log on.
2. **Domain join**: turns the automatic join on and sets the nightly restart time.

Each approved PC then joins and restarts by itself. **Devices** shows "In the domain".
Users can then log on with their SMP username and password.

- **PC names** must be 1–15 characters: letters, digits, hyphens. SMP never renames a
  PC; a longer name shows "Rename the PC".
- The domain **Administrator** password is in `secrets/ad_admin_password`. It is an
  emergency account.

**A second domain controller (optional).** So logons survive the SMP server failing:
run `./install.sh --replica-dc` in a fresh folder on another host of the school network.
Details: [docs/domain-controller.md](../docs/domain-controller.md), "Second domain controller".

### 4.6 Extra steps for hybrid and online mode

Skip this for local mode.

1. **Hybrid only:** under **Settings → Device agents**, set **Server address on the
   school network** to the server's LAN address. PCs try it first. This needs a
   trusted certificate (Let's Encrypt or your own), not a self-signed one.
2. **DNS filtering outside the school:** assign the **Agent DNS** policy to the PCs that
   leave the school.
3. **Device tunnel** (domain logons outside the school). With the **direct** route,
   forward UDP 51820 on the router. With **frp**:
   1. Pick a free UDP port on the VPS, e.g. `7002`. Add it to `allowPorts` in
      `frps.toml`, restart frps, open it **as UDP** in both VPS firewalls.
   2. In `.env`, set `SMP_WG_PUBLIC_UDP_PORT=7002`.
4. For both routes, `COMPOSE_PROFILES` in `.env` must contain `tunnel`, e.g.
   `COMPOSE_PROFILES=frp,acme,tunnel`. Then run `./install.sh --local`.
5. Create a **Device tunnel** policy and assign it to the PCs that need it.

**Settings → Device tunnel** needs no input: empty fields use automatic values.

Details: [docs/tunnel-gateway.md](../docs/tunnel-gateway.md).

---

## 5. After setup: upgrades and backups

**Upgrading.** In the install folder run `./upgrade.sh`. It backs up the database,
rebuilds while SMP keeps running, and goes back by itself if the new version fails.
`./upgrade.sh --rollback` goes back later. `./install.sh` **never upgrades**.

**Backups.** SMP backs up the database (and the domain controller) on your schedule,
encrypted, into `backups/scheduled/`.

```sh
tools/backup.sh --list                                    # what backups exist
tools/backup.sh --restore backups/scheduled/<date-time>   # put one back
```

They stay on the same server: **copy `backups/scheduled/` somewhere else** yourself.
A backup opens only with the key in `.env`.

**Logs.** `docker compose logs <container>`, e.g. `docker compose logs server`.

---

## 6. Troubleshooting

| What you see | Likely cause and fix |
|---|---|
| The installer stops: port 53 is taken | Another DNS program listens on all addresses (dnsmasq, or a resolver on `0.0.0.0`). Stop it, or bind it to `127.0.0.1`. |
| The installer stops with exit status 3 | A newer SMP exists. Run `./upgrade.sh`, or `./install.sh --local`. |
| `server` keeps restarting | `docker compose logs server`. Usually a lost or replaced `.env`: restore your copy. |
| The domain controller is unhealthy | `docker compose logs samba-dc`. Often its extra IP address isn't on the network card yet (section 4.5). |
| frpc doesn't connect (hybrid/online) | `docker compose logs frpc`. Check the token, the VPS address and port 7000 in both VPS firewalls. More: [docs/frps-vps.md](../docs/frps-vps.md). |
| The public address shows a certificate error | Let's Encrypt: `docker compose logs -f acme`, wait a minute or two. Manual: put trusted files into `nginx/certs/`. |
| A PC can't reach SMP after a certificate change | Agents remember the first certificate. A publicly trusted one is fine; a **different self-signed** one cuts them off. |
| PCs aren't filtered | Their DNS server isn't the SMP server, or a second one is set. Check `ipconfig /all`. |
| Domain users can't log on | The PC needs the **Agent DNS** and **Domain join** policies and a name of 15 characters max. |

More: [docs/operations.md](../docs/operations.md), [docs/security.md](../docs/security.md),
[software chart](software-chart/README.md).
