# SMP startup guide

This guide takes you from an empty server to a working SMP: computers enrolled,
users signed in, and (if you want it) a Windows domain that the PCs join by
themselves. It is written for the school's IT person or whoever installs SMP. You
need to be comfortable with a Linux command line, but you don't need to know SMP.

Plan for an afternoon. The install itself takes 15–30 minutes, most of it the first
build. The rest is setting up your school in the web interface.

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

SMP has three **access modes**. The installer asks for one, and the choice decides
what you need to prepare. Choose before you start.

| Mode | Who can reach SMP | Needs a public route? | Choose it when |
|---|---|---|---|
| **local** | Only devices on the school network | No | All PCs stay in the school. The simplest setup. |
| **hybrid** | The school network first; the internet when away | Yes | SMP runs at the school, but laptops also go home, or staff use SMP from home. |
| **online** | Everyone over the internet | Yes | SMP is hosted away from the school, or most PCs are not on the school network. |

Hybrid and online need a **public route**: a way in from the internet. There are two
kinds:

- **frp through a VPS** (the default). A VPS is a small rented server on the internet
  with a fixed public IP address. The SMP server connects **out** to it, and traffic
  from the internet comes back through that connection. The school needs **no public
  IP address and no port forwarding**.
- **Direct.** The SMP server can be reached from the internet itself: it has a public
  IP address of its own, or the school's router forwards ports to it. No VPS needed.

> [!TIP]
> Not sure? Start with **local**. Everything inside the school works the same in every
> mode. The modes differ only in how devices outside the school get in.

This is what you will end up with (single school, example addresses):

![A finished install: the school network, the SMP server with its containers and two IP addresses, and the optional VPS for hybrid and online mode](images/startup-overview.svg)

---

## 2. Prerequisites

### 2.1 Hardware

| | Minimum | Notes |
|---|---|---|
| **Memory (RAM)** | 4 GB | More if you run the Windows domain controller and many PCs. |
| **Processor** | 64-bit, 2 cores or more | The first install compiles SMP (including the Windows agent), which is slow on one core. |
| **Disk** | 32 GB free | The builds alone take several GB. Backups stay on this disk too, both the scheduled ones and the one made before every upgrade, so they grow over time. Add room for the software installers you plan to deploy. An SSD helps. |
| **Internet** | A stable connection | Needed while installing and upgrading (SMP downloads its parts). In hybrid and online mode it is needed all the time. |
| **Power and uptime** | Always on | The SMP server becomes the school's **DNS server**. If it is off, the PCs can't look up websites. A UPS is a good idea. |

A virtual machine is fine, as long as it gets its own address on the school network.

### 2.2 Network (all modes)

- **A fixed IP address for the server** on the school network, for example
  `192.168.1.10`. Set a DHCP reservation or a static address. The PCs will use this
  address as their DNS server, so it must never change.
- **Access to the school's DHCP settings.** You will hand out the SMP server as the
  only DNS server (section 4.2).
- **A second free IP address**, only if you want the Windows domain and the PCs on
  the school network should reach it directly. For example `192.168.1.11`. Section 4.5
  explains why.
- **Free ports on the server:** 80 and 443 (web), and 53 (DNS) on the server's LAN
  address. A local resolver on `127.0.0.53`, like Ubuntu's systemd-resolved, is fine.

### 2.3 For hybrid and online mode: the public route

Skip this section for local mode.

Both kinds of public route need **a domain name you control**, for example
`smp.iskola.hu`, and a certificate that browsers already trust (the installer can get
one from Let's Encrypt; see below).

#### Option A: direct (a public IP at the school)

Use this when the school has a public IP address that reaches the SMP server:

1. Point the name's DNS record at that public address (`smp.iskola.hu  A  <public IP>`).
2. On the router, forward **only** TCP 443 to the SMP server's HTTPS port. For the device
   tunnel (section 4.6), also forward the WireGuard UDP port, 51820 by default.
3. **Never forward ports 53 or 80.** DNS filtering and the block page are for the school
   network only.

That's all. The installer's "Public route" question takes `direct`, and no frp is
involved.

#### Option B: frp through a VPS

Use this when the school has no public IP, or you don't want to open ports there.
You need three things:

1. **A VPS** with a fixed public IPv4 address and a Linux that receives security
   updates. A small one is enough, but check its **internet bandwidth**: every PC
   outside the school (screen monitoring, software installs, remote control) goes
   through it.
2. **A domain name you control**, for example `smp.iskola.hu`. If you want SMP to get
   and renew its certificate automatically (recommended), the domain's DNS must be
   hosted at **Cloudflare**.
3. **frps** running on the VPS. It is the server half of
   [frp](https://github.com/fatedier/frp), a third-party tunnel program. SMP runs the
   client half (`frpc`) for you.

Setting up the VPS, in short (full instructions in
[docs/frps-vps.md](../docs/frps-vps.md)):

1. **Install frps** version 0.72.0 from the official GitHub release page, as a
   non-root system user.
2. **Make a token**, the shared secret between frps and SMP:
   ```sh
   openssl rand -hex 32 > /etc/frp/token
   ```
   You will paste it into the SMP installer.
3. **Write `/etc/frp/frps.toml`.** The important lines are `bindPort = 7000` (where
   SMP connects), `vhostHTTPSPort = 443` (the public HTTPS port), the token file, and
   `transport.tls.force = true`. The full, commented file is in the doc.
4. **Run it with systemd** (`systemctl enable --now frps`).
5. **Open exactly three ports** on the VPS, in both the provider's firewall and the
   VPS's own:

   | Port | From | For |
   |---|---|---|
   | 22/tcp | your own address only | SSH |
   | 7000/tcp | anywhere (or the school's public IP) | SMP's `frpc` |
   | 443/tcp | anywhere | the public HTTPS route |

   For the device tunnel to PCs outside the school, you will later add one UDP port
   (section 4.6).
6. **Create the DNS record:** `smp.iskola.hu  A  <VPS public IP>`. At Cloudflare, set
   it to **"DNS only"** (grey cloud), never "Proxied". A proxy would decrypt the
   traffic at Cloudflare, and SMP is built so that only the school's server can.
7. **For Let's Encrypt:** create a Cloudflare API token (My Profile → API Tokens) with
   two permissions, **Zone → Zone → Read** and **Zone → DNS → Edit**, limited to that
   one zone. The installer asks for it.

> [!NOTE]
> The VPS never sees your data. HTTPS is decrypted only on the school's SMP server.
> Whoever controls the VPS could cut the route, but could not read or change the
> traffic.

#### Option B, when someone else runs the VPS

Often an administrator already runs frps for several schools and only gives you a few
values. You then skip the VPS steps above. Ask them for:

| Ask the administrator for | Often called | Installer question (section 3.3) |
|---|---|---|
| Your public hostname, e.g. `school.smp.tools`, with its DNS record already pointing at the VPS ("DNS only") | domain | Public hostname |
| The VPS's address | frp IP, frp server | frp server address |
| The frps port, if it isn't 7000 | frp port | frp server port |
| The frps token | frp key, frp token | frp auth token |
| A Cloudflare API token that may edit DNS in that domain's zone | cloudflare token | Cloudflare API token (answer `letsencrypt` to "Certificate") |
| The public HTTPS port, if it isn't 443 | | none: set `SMP_PUBLIC_PORT` in `.env` |
| Whether frps has a certificate you can verify | | Verify the frps certificate? (`n` if they don't know) |

Answer `hybrid` or `online` to "Access mode" and `frp` to "Public route". The e-mail
for Let's Encrypt is your own. Then check the route (section 3.6). Other schools on the
same frps are normal: each one registers its own hostname.

### 2.4 Software on the SMP server

| What | Why | Check with |
|---|---|---|
| **Linux** with a current kernel | Everything runs in containers on it. | `uname -r` |
| **Docker Engine** (rootful) with the **Compose plugin** | SMP is a set of containers. | `docker compose version` |
| **curl** or **wget** | The installer downloads SMP. | `curl --version` |
| **systemd** (or cron) | Runs the scheduled backups. | `systemctl --version` |
| **WireGuard kernel module**, Linux 5.6+ | Only for the device tunnel. | `sudo modprobe wireguard && lsmod \| grep wireguard` |
| **Synchronised clock** | The Windows domain fails if clocks drift. | `timedatectl` |
| A file system with extended attributes (ext4, xfs, btrfs) | Only for the Windows domain. | `df -T /var/lib/docker` |

Run the installer as root (or as a user in the `docker` group; the backup timer
needs root).

---

## 3. Install

### 3.1 Run the installer

Pick a folder. It becomes SMP's home: configuration, secrets and backups all live
there.

```sh
mkdir -p /opt/smp && cd /opt/smp
curl -fsSLO https://raw.githubusercontent.com/ticksparancsnok/SMP/main/install.sh
bash install.sh
```

The installer then:

1. downloads the newest SMP into the folder,
2. asks its questions (section 3.3),
3. writes `.env`, the configuration file, with fresh random secrets,
4. builds and starts the containers and waits until they are healthy,
5. creates your school and its first administrator,
6. prints a summary that includes the administrator's **one-time password**.

### 3.2 Installer options

Most installs need no options. These are the ones you might use:

| Option | What it does |
|---|---|
| `--dir DIR` | Install into `DIR` instead of the folder the script is in. |
| `--ref REF` | Install a branch or tag of the SMP repository instead of `main`. |
| `--download-url URL` | Install a `.tar.gz` of SMP from your own server, for example a modified SMP. |
| `--sha256 HASH` | Refuse the download unless its SHA-256 matches. Use it with `--download-url`. |
| `--local` | Don't download anything: rebuild the SMP files already in the folder. For scripts, or with no internet. |
| `--answers FILE` | Unattended install: take every answer from a file (section 3.4). |
| `--replica-dc` | Set up a **second domain controller** on another host of the school network (section 4.5). |
| `--fetch DIR` | Only download and unpack SMP. `upgrade.sh` uses it. |
| `-h`, `--help` | Show all options and every answer key. |

### 3.3 The questions it asks

The installer asks the questions below, in this order, **only on a fresh install**.
Later runs keep what is in `.env`. Answers marked **must answer** have no default.

**How people reach SMP**

| Question | What to answer |
|---|---|
| Access mode | `local`, `hybrid` or `online` (section 1). Default `local`. |
| Public hostname | hybrid/online, **must answer**: the name from section 2.3, e.g. `smp.iskola.hu`. No `https://`. |
| Public route | hybrid/online: `frp` (through a VPS, the default) or `direct` (section 2.3). With `direct`, the four frp questions below are skipped. |
| frp server address | frp only, **must answer**: the VPS's IP address or name. |
| frp server port | frp only: `7000` unless you changed `bindPort`. |
| frp auth token | frp only, **must answer**: paste the token from the VPS. It isn't shown as you type. |
| Verify the frps certificate? | frp only: `n` for now. Switch it on once frps has its own certificate ([docs/frps-vps.md](../docs/frps-vps.md), section 3). |
| Certificate | hybrid/online: `letsencrypt` (automatic, needs Cloudflare) or `manual` (you put the files in `nginx/certs/`). The public name needs a certificate browsers already trust; self-signed won't work there. |
| E-mail for Let's Encrypt, Cloudflare API token | with `letsencrypt`, **must answer**: expiry notices go to the e-mail; the token is the one from section 2.3. |
| Is this install the base of several schools? | online only: `n`, unless you host several schools on this one server (section 4.7). |

**The Windows domain (optional)**

| Question | What to answer |
|---|---|
| Windows domain controller (1, 2 or 3) | `1`: SMP runs its own domain controller (Samba AD), for domain logons and PCs that join the domain by themselves. `2`: SMP connects to a domain controller the school already has (Windows Server AD or compatible; local and hybrid only, not online or several schools), questions below. `3` (default): no domain controller. |
| AD domain name | with `1`, **must answer** in local mode: a name under a domain the school owns, like `ad.iskola.hu`. Never `.local`, and not the name people use to open SMP. It **can't be renamed** later. |
| NetBIOS name | The short domain name, up to 15 characters. The suggestion is usually fine. |
| LAN access to the DC | `on`: everything on the school network may reach it (default in local mode; the LAN must be trusted). `allowlist`: only addresses you list. `off`: only through the device tunnel (default in hybrid and online). |
| The domain controller's own LAN address | with `on` or `allowlist`, **must answer**: the second free address from section 2.2, e.g. `192.168.1.11`. If it isn't on the server's network card yet, the installer warns you; add it as described in section 4.5. |

With `2` (an external domain controller) the installer asks instead:

| Question | What to answer |
|---|---|
| AD domain name of that domain | The existing domain's name, e.g. `school.lan` (`.local` is accepted, with a warning). |
| The external domain controller's IPv4 address | Its LAN address; not this server's own. The PCs use it as the DNS server of the domain. |
| Encryption of the LDAP connection | `ldaps` (port 636, default) or `starttls` (port 389). |
| The DC's DNS host name | The name in the DC's certificate, e.g. `dc1.school.lan` (not an IP address). |
| CA certificate file | The PEM file of the CA that signed the DC's certificate, or Enter for the system's trusted CAs. |
| Read-only bind account, its password | An account that may only read the directory, e.g. `smp-read@school.lan`. The password is kept in `secrets/ext_dc/bind_password`. |

SMP never changes that domain: its users come from the AD groups you choose in
**Settings → Directory**. Domain join and group policies are not available with it.

> [!IMPORTANT]
> Decide about the domain now. The installer asks these questions only once, and
> adding a domain to an existing install means editing `.env` by hand
> ([docs/domain-controller.md](../docs/domain-controller.md), "Settings").

**Backups**

| Question | What to answer |
|---|---|
| Scheduled backups | `daily` (default), `hourly`, `weekly` or `off`. |
| Keep for how many days | `14` by default. The newest backup is always kept. |

**Addresses**

| Question | What to answer |
|---|---|
| Other names people type to reach SMP | Extra names, comma separated, or Enter for none. The installer already adds the server's own names, its LAN address and the public hostname. **Any name not on this list is treated as a blocked site**, so list every name people really use. |
| This server's LAN IPv4 address | **Must be right:** the fixed address from section 2.2. The school's PCs will use it as their DNS server. The installer suggests what it detects. |

**First-time setup** (after the containers are up)

| Question | What to answer |
|---|---|
| School name | **Must answer.** Shown in the portal. This creates your first *unit*. You can change it later under **Settings → Core**. |
| Administrator username | Default `admin`. Letters, digits and `. _ @ -` only. |
| Join the PCs to the domain automatically? | Only asked when SMP runs its own domain controller. Default **yes**: the installer creates the **Agent DNS** and **Domain join** policies for the whole school once the domain controller is healthy (and a **Tunnel** policy too, when the domain controller has no LAN access). Answer `n` to create them yourself later (section 4.5). |

### 3.4 Unattended install

To install without questions, for example from a script, write the answers into a
file. The keys are the same as in `.env`; `bash install.sh --help` lists them all.

```ini
# answers.env: delete it after the install, it holds secrets
SMP_ACCESS_MODE=hybrid
SMP_PUBLIC_HOSTNAME=smp.iskola.hu
SMP_FRP_SERVER_ADDR=203.0.113.10
SMP_FRP_TOKEN=<the token from the VPS>
SMP_CERT_MODE=letsencrypt
SMP_ACME_EMAIL=it@iskola.hu
CLOUDFLARE_API_TOKEN=<the Cloudflare token>
SMP_AD_DOMAIN=ad.iskola.hu
SMP_DC_LAN_ACCESS=on
SMP_DC_IP=192.168.1.11
SMP_SINKHOLE_IP=192.168.1.10
SMP_SCHOOL_NAME=Example School
SMP_ADMIN_USERNAME=admin
```

```sh
chmod 600 answers.env
bash install.sh --answers answers.env
```

A missing or invalid answer stops the installer and names the key. The domain
controller is set up when `SMP_AD_DOMAIN` is present.

### 3.5 When it finishes

The summary lists everything you need next. Copy it somewhere safe:

- the addresses where SMP answers (`https://...`),
- the agent download link and install command for the PCs,
- the **DNS server address** to give the PCs,
- the domain and where the domain Administrator's password is stored,
- the **administrator username and one-time password**, shown only this once.

> [!WARNING]
> Copy **`.env`** and the **`secrets/`** folder somewhere away from this server, for
> example an encrypted USB stick or a password manager. Without `.env` the database
> and every backup are unreadable. `secrets/` holds the domain Administrator's
> password. The PCs trust exactly the HTTPS certificate in **`nginx/certs/`** (the
> folder is created when SMP first starts): keep a copy of it with them. The scheduled
> backups hold it too, encrypted, and a restore puts it back.

### 3.6 Check that it works

```sh
cd /opt/smp
docker compose ps                    # every container "running" or "healthy"
curl -k https://localhost/healthz    # {"status":"ok",...}
```

In hybrid or online mode, the installer checks the route through the VPS by itself at
the end ("Checking the public route") and says what is wrong if it doesn't work. To
check it again later:

```sh
docker compose logs frpc             # "login to server success", then "start proxy success"
docker compose logs acme             # with letsencrypt: the certificate was issued and installed
# from a machine outside the school:
curl -sS https://smp.iskola.hu/healthz
```

What `frpc`'s warnings mean (it repeats them every few seconds while the problem lasts):

- `start error: proxy [smp-https] already exists`: another SMP on the same frps
  registered the same proxy name. SMP up to 1.1.1 named every school's proxy
  `smp-https`, so on a shared frps only the first school got through. Upgrade (later
  versions name it after the hostname, e.g. `smp-https-smp.iskola.hu`), or fix it in
  place:
  ```sh
  cd /opt/smp
  sed -i 's/^name = "smp-https"$/name = "smp-https-smp.iskola.hu"/' frpc/entrypoint.sh
  docker compose up -d --force-recreate frpc
  ```
  (use your own hostname). The next upgrade replaces the file with the fixed one.
- `start error: proxy [smp-https-<your hostname>] already exists`: another install
  with **your hostname** is connected to that frps (an older or a test install of the
  same school). Stop it, or ask the frps administrator which one it is.
- `router config conflict`: a client with another proxy name (e.g. an SMP 1.1.1)
  already registered your hostname. Only one client can hold a name.
- `connect to server error: token in login doesn't match ...`: the token
  (`SMP_FRP_TOKEN` in `.env`) is wrong. Other `connect to server error` messages mean
  `frpc` can't reach frps: check the address, the port and the VPS's firewalls.

If the domain controller is still starting, give it a few minutes: its first start
creates the domain.

---

## 4. Initial configuration

Everything in this section happens in the web interface, unless a step says
otherwise.

### 4.1 First sign-in

1. Open the address from the summary, e.g. `https://192.168.1.10`.
2. **Local mode:** the browser warns about the certificate once. SMP starts with a
   self-signed certificate; accept it to continue. To get rid of the warning, put a
   real certificate (`fullchain.pem` and `privkey.pem`) into `nginx/certs/` and run
   `docker compose restart nginx`.
3. Sign in with the administrator username and the one-time password.
4. SMP asks you to choose your own password. It needs at least 8 characters, letters
   and digits, at least 5 different characters, and must not contain the username.

This first administrator is a **local account**. It keeps working even when the
Windows domain controller is down, so treat it as the emergency key. For daily work,
consider making personal accounts (section 4.3).

### 4.2 Set up the unit (your school)

The installer already created the unit with the school's name. Now describe the
school.

**Buildings (optional).** Under **Buildings**, add one per building or site, if the
school has more than one and you want different people to manage them. A building
**manager** administers only that building's users, rooms, computers and rules.
One building, or one team for everything? Skip this.

**Rooms.** Under **Rooms**, add the rooms that have computers: labs, classrooms,
the staff room. Put each room in its building. If the room has its own network range,
enter it as its **subnet** (e.g. `192.168.20.0/24`). SMP then knows which room a
computer is in from its address. That matters for laptops that move between rooms,
and for DNS rules per room.

**DNS for the PCs.** This is what turns on website filtering. In the school's
router or DHCP server, set the **DNS server option** to the SMP server's address
(`192.168.1.10` in the example):

- Give **only** this address. Don't add a public DNS server (like `8.8.8.8`) as a
  second one: PCs would use it to get around the filter.
- Test from any PC: `nslookup example.com 192.168.1.10` should answer.
- Then block a test site under **Site blocker** and open it: you should see SMP's
  block page.

**Settings.** Under **Settings**, each feature has its own section: the screen
monitoring defaults, the lock screen text and logo, how many PCs may download
software at once, agent updates, and so on. The defaults are sensible; come back
later.

### 4.3 Add users

SMP has five roles, from most to least powerful:

| Role | Can do |
|---|---|
| **Admin** | Everything, including settings. |
| **Unit manager** | Runs the whole school: users, buildings, rooms, computers, software. |
| **Manager** | Runs one building (or several): its users, rooms, computers and rules. |
| **Teacher** | Sees and controls the computers in their rooms (one room, a building, or the whole school). |
| **Student** | Signs in, nothing else. With the domain: logs on to the PCs. |

**Staff, one at a time.** Under **Users**, create the user and give them a role. To
limit a manager to a building, or a teacher to a room, choose it as the role's scope.
Each new user gets their **own one-time password**; they choose their own password at
first sign-in.

**Students, in bulk.** Prepare an `.xlsx` file with the columns **Name | Username |
Class** (several classes separated by commas). There are sample files in
[docs/samples/](../docs/samples/), and the Users page offers the same sample. Then
**Users → Import**:

1. Try it with the preview first. A file with any bad row is rejected as a whole, with
   the reason per row.
2. Import it. Each student gets their own one-time password, and missing classes are
   created as groups.
3. Print the login slips: **Users → Export → Login details**. They stay available until
   each student signs in for the first time.

**Classes and class teachers.** Under **Groups**, each class lists its students and
its class teachers. A class teacher can issue a new one-time password to their
students when one forgets theirs.

### 4.4 Add computers

Each Windows 10/11 PC gets the SMP agent. The agent is built by your own server, so
nothing is downloaded from outside the school.

1. In SMP, open **Devices → Agent for Windows**. It shows the download, its checksum
   and the exact install command.
2. On the PC, download `smp-agent.exe` from
   `https://<SMP address>/downloads/smp-agent.exe`.
3. Double-click `smp-agent.exe` and accept the administrator prompt. The **Server**
   field already holds your SMP address (the agent is built for it); pick a
   **Building** if you want that building's manager to get the request, then click
   **Install**. From a command prompt **as administrator** the same is:
   ```bat
   smp-agent.exe install
   ```
   Add `--server <address>` to use another address, and `--building <name>` to send
   the request to that building's manager.
4. The PC prints a **fingerprint**. In SMP, under **Devices → Waiting for approval**,
   find the PC and compare the fingerprint. If it matches, approve it.
5. Choose its room: **fixed**, or **by network** for laptops that move (this uses the
   room subnets from section 4.2).

The PC now shows an SMP icon in the tray, in colour while a teacher is watching its
screen. Open **Monitoring**, pick the room and you should see its screen.

From now on the agents **update themselves** whenever you upgrade SMP. Switch that off
under **Settings → Device agents** if you want to control it.

To see the agent's state and log on a PC, open **SMP Agent** from the Start menu (as
administrator). Its **Uninstall** button, `smp-agent.exe uninstall`, and **Delete** on
the PC's row in **Devices** all do the same: the PC leaves SMP's domain, gets its own
DNS back, the agent and all its files go, and SMP removes the device. Use **Retire**
instead to keep the agent on the PC.

> [!TIP]
> To enrol many PCs, run the same install command through your usual software
> deployment tool, or a startup script. Every PC still needs approving once.

### 4.5 The Windows domain

Skip this section unless you answered `1` (SMP's own domain controller).

#### Give the domain controller its own IP address

With LAN access `on` or `allowlist`, the domain controller needs a **second IP address
on the SMP server**:

![Why the domain controller needs its own address: the DNS sinkhole and the domain controller both answer on port 53](images/startup-dc-address.svg)

Add the address (`192.168.1.11` in the example) to the server's network card
**permanently**. Which file depends on the Linux distribution:

*Ubuntu (netplan), e.g. `/etc/netplan/01-netcfg.yaml`:* add the second address next
to the first one, then run `sudo netplan apply`.

```yaml
network:
  version: 2
  ethernets:
    eth0:
      addresses: [192.168.1.10/24, 192.168.1.11/24]
```

*Debian (`/etc/network/interfaces`):* add a second block for the same card, then
restart networking or reboot.

```text
iface eth0 inet static
    address 192.168.1.11/24
```

Then:

1. **Reserve the address** in the school's DHCP server, so no other device ever gets it.
2. Check it is there: `ip -4 addr show` lists both addresses.
3. Start the domain controller: `cd /opt/smp && docker compose up -d`. It turns
   *healthy* after a minute or two (`docker compose ps samba-dc`).

With LAN access `off`, skip this. The domain controller then lives inside the device
tunnel's network, and PCs reach it only through the tunnel (section 4.6).

#### Let the PCs join

SMP copies your users, classes and rooms into the domain by itself. If you answered
yes to "Join the PCs to the domain automatically?" during the install, the two
policies below already exist ("Whole school: Agent DNS" and "Whole school: Domain
join", assigned to the whole school), and there is nothing to do. With LAN access `off`
the installer also makes "Whole school: Tunnel", whatever you answered. The installer only makes them at the first-time setup,
and never a kind you already have. If you answered no, or want other targets, create
two **policies** under **Policies** and assign both to the whole school (or to the
buildings or rooms you want):

1. **Agent DNS**: the agent then sends the domain's names to the domain controller.
   Without it, no domain user can log on.
2. **Domain join**: turns the automatic join on, and sets the nightly restart time.

To make the same policies later from the command line (they are skipped for a kind
that already exists): `docker compose exec server smp policies-seed --domain-join`
(add `--tunnel` when the domain controller has no LAN access).

Each approved PC then joins by itself and restarts at that time. **Devices** shows the
state of each one; after the restart it says "In the domain". Students and staff can
then log on to the PCs with their SMP username and password.

Two things to know:

- **PC names must be valid Windows domain names:** 1 to 15 characters, letters, digits
  and hyphens. SMP never renames a PC. A PC with a longer name shows "Rename the PC".
- The domain's built-in **Administrator** password is in `secrets/ad_admin_password`.
  It is an emergency account, not for daily use.

**A second domain controller (optional).** If logons must survive the SMP server
failing, run a copy of the domain controller on **another host** of the school
network: `./install.sh --replica-dc` in a fresh folder there. It helps PCs on the
school network only. See [docs/domain-controller.md](../docs/domain-controller.md),
"Second domain controller".

### 4.6 Extra steps for hybrid and online mode

**Hybrid only: let PCs use the school network when they're in school.** Under
**Settings → Device agents**, enter the server's LAN address (`192.168.1.10`) as the
**Server address on the school network**. PCs then try that first and use the internet route only when it
can't be reached. This needs a certificate the PCs trust for the public name (the
Let's Encrypt option, or your own trusted one). It won't work with a self-signed one.

**DNS filtering outside the school.** Assign the **Agent DNS** policy to the PCs that
leave the school. Their agent then filters DNS wherever they are: over the school
network, through the tunnel, or as DNS over HTTPS through the public route.

**The device tunnel (for domain logons outside the school).** A PC at home reaches
the domain controller only through the tunnel. With the **direct** route, forward the
WireGuard UDP port (51820) on the router, put `tunnel` into `COMPOSE_PROFILES` as in
step 2 below; **Settings → Device tunnel** needs nothing (step 3).
Through **frp**, to offer it:

1. Pick a free UDP port on the VPS, e.g. `7002`. Add it to `allowPorts` in
   `frps.toml`, restart frps, and open it **as UDP** in both VPS firewalls.
2. In SMP's `.env`, set `SMP_WG_PUBLIC_UDP_PORT=7002`, and make sure the
   `COMPOSE_PROFILES` line contains `tunnel` (e.g. `COMPOSE_PROFILES=frp,acme,tunnel`).
   The installer adds `tunnel` by itself only when the domain controller's LAN access
   is `off`. Then run `./install.sh --local` (it keeps your settings and rebuilds).
3. **Settings → Device tunnel** needs nothing: with its fields empty, the gateway
   address on the school network is the server's LAN address (`SMP_SINKHOLE_IP`),
   the public host name is the public hostname, and the ports are the ones the
   gateway reports (`SMP_WG_PORT`, and `SMP_WG_PUBLIC_UDP_PORT` through frp). Each
   field shows its automatic value; fill one in only to override it. The page warns
   when a value can't work (for example a port the gateway isn't published on).
4. Create a **Device tunnel** policy and assign it to the PCs that need it.

Details and the server's requirements are in
[docs/tunnel-gateway.md](../docs/tunnel-gateway.md).

### 4.7 More than one unit (optional)

A *unit* is one school in SMP: its own users, computers, rules and domain. Before
adding units, check that you really need one:

| Your situation | What to do |
|---|---|
| One school with several buildings or sites | **Stay with one unit** and use **Buildings** (section 4.2). Managers can be limited to their building. |
| Several schools, each with SMP at the school | **One SMP install per school**, set up with this guide. In hybrid mode they can share one VPS: each school gets its own public hostname and its own UDP port. |
| You host many schools, each fully separate | Use `tools/new-school.sh`, which creates one complete SMP stack per school. Several stacks can share one host and one VPS. See [docs/hosting.md](../docs/hosting.md). |
| You host several schools **on one server** | **Several units on one stack**, described below. Online mode only. |

**Several units on one stack** shares one server, database, web front and tunnel
gateway between schools. Each school gets its own name under a common domain
(`a.smp.tools`, `b.smp.tools`), its own DNS filter and its own domain controller.
Limits to accept first:

- **Online mode only, no school network.** PCs reach it through the tunnel and DNS
  over HTTPS. The block page works only on a LAN.
- **A wildcard certificate**, which only the Let's Encrypt + Cloudflare option can
  produce.
- **Units are added on the command line** by whoever runs the server. There is no web
  page for it, and no role above a unit's admin.

To set it up:

1. At install, choose `online`, `letsencrypt`, and answer **yes** to "Is this install
   the base of several schools?". Give the base domain, e.g. `smp.tools`.
2. At your DNS provider, add `*.smp.tools  A  <VPS IP>` (DNS only), plus `smp.tools`
   itself if you use it.
3. Once, before the first extra school, give the first school its own host name (with
   several schools each one answers only on its own name; `smp unit list` shows its slug):
   `docker compose exec server smp unit set-hostname --slug <first> --hostname a.smp.tools`.
   Then for each extra school, in the install folder (every school needs a domain of its own):
   ```sh
   # the school: its name, host name, domain and tunnel network (one /24 each, never overlapping)
   docker compose exec server smp unit add --slug b --name "School B" --hostname b.smp.tools \
       --ad-domain ad.b.smp.tools --netbios BSCHOOL --tunnel-subnet 10.77.1.0/24
   # its first administrator (prints a one-time password)
   docker compose exec server smp bootstrap --org-slug b --org-name "School B" --otp
   # its own DNS filter and domain controller
   tools/units.sh
   ```
4. The school's admin signs in at `https://b.smp.tools` and continues from section 4.1.

`docker compose exec server smp unit list` shows every unit. Back up
`secrets/units/` together with `.env`. The full procedure is in
[docs/hosting.md](../docs/hosting.md), section 8.

---

## 5. After setup: upgrades and backups

**Upgrading.** In the install folder, run `./upgrade.sh`. It shows what changes, backs
up the database, replaces the files and rebuilds while SMP keeps running. If the new
version fails, it goes back by itself; `./upgrade.sh --rollback` goes back later.
Running `./install.sh` again **never upgrades**: when a newer version exists it stops
and points you to `./upgrade.sh`.

**Backups.** SMP backs up the database (and the domain controller) on the schedule
you chose, encrypted, into `backups/scheduled/`. Two commands to know:

```sh
tools/backup.sh --list                                    # what backups exist
tools/backup.sh --restore backups/scheduled/<date-time>   # put one back
```

The backups stay on the same server. **Copy `backups/scheduled/` somewhere else**
yourself, e.g. with rsync to a NAS. A backup opens only with the key in `.env`.

**Logs.** `docker compose logs <container>`, e.g. `docker compose logs server`.

---

## 6. Troubleshooting

| What you see | Likely cause and fix |
|---|---|
| The installer stops: port 53 is taken | Another DNS program listens on all addresses (e.g. dnsmasq, or a resolver bound to `0.0.0.0`). Stop it, or bind it to `127.0.0.1` only. |
| The installer stops with exit status 3 | A newer SMP exists. Run `./upgrade.sh`, or `./install.sh --local` to rebuild what is installed. |
| `server` keeps restarting | `docker compose logs server` starts with a plain explanation, e.g. a database password that no longer matches. Usually a lost or replaced `.env`: restore your copy. |
| The domain controller is unhealthy | `docker compose logs samba-dc`. Most often its extra IP address isn't on the network card yet (section 4.5). |
| frpc doesn't connect (hybrid/online) | `docker compose logs frpc`. Check the token, the VPS address and port, and that port 7000 is open in both VPS firewalls. |
| The public address shows a certificate error | Let's Encrypt: `docker compose logs -f acme`, it needs a minute or two after the start. Manual: put trusted files into `nginx/certs/`. |
| A PC can't reach SMP after a certificate change | Agents remember the certificate they first saw. Switching to a publicly trusted certificate is fine; replacing it with a **different self-signed** one cuts the agents off. |
| PCs aren't filtered | Their DNS server isn't the SMP server, or a second DNS server is configured. Check with `ipconfig /all` on the PC. |
| Domain users can't log on | The PC needs both the **Agent DNS** and **Domain join** policies, and a valid name (15 characters max). |

Deeper reading: [docs/operations.md](../docs/operations.md) for operations,
[docs/security.md](../docs/security.md) for the security checklist, and the
[software chart](software-chart/README.md) for how the parts talk to each other.
