# The VPS side of SMP's public route (`frps`)

This page is for the person who sets up the small public server (the VPS) that makes an SMP server reachable from the internet. You need it only for the **hybrid** and **online** access modes (see "Access modes" in the [operations reference](operations.md#access-modes)); a school that runs SMP in **local** mode needs nothing here.

SMP's `frpc` container (compose profile `frp`) connects out from the school to a program called `frps` on the VPS. People and PCs on the internet connect to the VPS, and `frps` hands each connection through to the school. The VPS has a public address and nothing else of yours on it.

Everything on this page was written against **frp v0.72.0** (released 2026-11-04; <https://github.com/fatedier/frp/releases/tag/v0.72.0>). Option names come from that project's `frps_full_example.toml` / `frpc_full_example.toml` and its documentation (<https://gofrp.org>). Statements that could not be checked against them are marked **unverified**; they are collected at the end.

## Security model

- **TLS ends on the SMP server, never on the VPS.** `frpc` forwards each HTTPS connection to SMP's own nginx without opening it. The VPS only sees encrypted bytes, the server name the browser asked for (SNI), the client's address and the amount of traffic. It has no certificate or key for your site and cannot read or change a request, a password or a session cookie. Someone who takes over the VPS can stop the route (and see who connects when), not read or alter the traffic.
- **Nothing in this route is proxied by a third party.** In particular, do not put the hostname behind Cloudflare's proxy ("orange cloud"): that would end TLS at Cloudflare. The record for the public hostname is **DNS only**, pointing at the VPS.
- **Who may use the VPS:** `frps` accepts only a `frpc` that knows the shared token (`auth.token`). The link between the two is TLS-encrypted by default (see below for what that does and does not prove).
- **What the VPS must not run:** the dashboard, the other transports (KCP, QUIC), plain HTTP vhosts, anything else listening. Its firewall allows three ports and nothing more.
- **Real client addresses** reach SMP in a PROXY protocol header that `frpc` adds, so SMP's login throttle and audit log see the real address and not the VPS's. SMP trusts that header only on its separate internal listener (see [security.md](security.md)).

## What you need

- A VPS with a fixed public IPv4 address and a Linux distribution that gets security updates. A small one is enough: it carries encrypted web traffic, not the school's file serving. Check the provider's **internet bandwidth for the shape you pick**, not only the CPU: it is the limit for every online PC (monitoring, software installs, remote control all go through it).
- A DNS name for the school's SMP (e.g. `smp.iskola.hu`) in a zone you control, which SMP's Let's Encrypt option (see the [operations reference](operations.md#access-modes)) can edit through the Cloudflare API. The record points at the VPS IP, **DNS only**.
- SSH access to the VPS for you, ideally from a fixed address.

## 1. Install `frps`

SMP's `tools/frps-update.sh` installs `frps` and later keeps it up to date (see "Automatic updates" below). It is one file and needs nothing else of SMP. Copy it from the school's server, from the SMP folder there:

```sh
scp tools/frps-update.sh root@<VPS address>:/root/
```

Then, on the VPS as root:

```sh
bash /root/frps-update.sh             # downloads the newest frp release that is at least 3 days old, checks it, installs frps
/usr/local/bin/frps --version

useradd --system --no-create-home --shell /usr/sbin/nologin frps
install -d -m 0750 -o root -g frps /etc/frp
```

The script takes the archive for the VPS's processor (amd64 or arm64) from frp's release page on GitHub and compares it with the SHA-256 list published there (`frp_sha256_checksums.txt`). For a certain version, add `--version X.Y.Z`.

## 2. The token and the configuration

One long random token, stored in a file only `frps` can read (`auth.tokenSource` exists since frp v0.64.0). Put the same value into SMP's `.env` as `SMP_FRP_TOKEN`.

```sh
openssl rand -hex 32 > /etc/frp/token
chown frps:frps /etc/frp/token && chmod 600 /etc/frp/token
cat /etc/frp/token          # copy into SMP_FRP_TOKEN on the school's server
```

`/etc/frp/frps.toml` (TOML):

```toml
# frps for SMP's public route. Leave out what is not listed here
# (no dashboard, no kcp/quic, no vhostHTTPPort).
bindAddr = "0.0.0.0"
bindPort = 7000                # frpc connects here

# One public HTTPS port, shared by name (SNI). TLS is passed through untouched.
vhostHTTPSPort = 443

# Only accept TLS from frpc (on by default in frpc; this refuses plain clients).
transport.tls.force = true
# For a server certificate frpc can verify, add (section 3):
# transport.tls.certFile = "/etc/frp/server.crt"
# transport.tls.keyFile  = "/etc/frp/server.key"

auth.method = "token"
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "/etc/frp/token"

# Remote TCP/UDP ports a client may open. The HTTPS route needs none, so only a
# port the firewall does not open is listed (whether an empty list would mean
# "none" is unverified). For the device tunnel's WireGuard port, see "The device tunnel's UDP port".
allowPorts = [
  { single = 7001 },
]

detailedErrorsToClient = false # don't send debug detail to whoever connects
log.to = "console"             # systemd keeps it (journalctl -u frps)
log.level = "info"

# NOT set on purpose, so they stay off:
#   webServer.*          (the dashboard; it is available only if webServer.port is set)
#   metricsServer.port   (0 = off, the default)
#   kcpBindPort, quicBindPort, vhostHTTPPort, tcpmuxHTTPConnectPort,
#   sshTunnelGateway.*, httpPlugins, subDomainHost
```

Do not use `enablePrometheus` or the `webServer` block: v0.72.0 lists them as deprecated, and the dashboard is exactly what must stay off.

## 3. The link between `frpc` and `frps`: TLS and what it proves

Since frp 0.50 `frpc` uses TLS by default. With no certificate configured on `frps`, it makes a random one, and `frpc` **does not check the certificate it is shown unless it is told to** (SMP's default, `SMP_FRP_TLS_VERIFY=false`): the link is encrypted, but `frpc` can't tell the real `frps` from someone who intercepted the connection. (Source: <https://gofrp.org/en/docs/features/common/network/network-tls/>.) Because SMP's traffic is TLS inside this link, an intercepting party still can't read or change it; what it could do is learn the token and cut the route. Two measures, which you can combine:

- Treat the token as a secret and rotate it if it may have leaked (section "Rotating the token").
- Let `frpc` check `frps`'s certificate (`SMP_FRP_TLS_VERIFY=true`). Then only the real `frps` can receive the token and the route. Verification is off by default because it needs a certificate on `frps` first; switch it on after that.

### Switching verification on

1. **Give `frps` a certificate** that `frpc` can verify. Either a publicly trusted one for the VPS's name (then no CA is needed on the school's side, see "system CAs" below), or one signed by a private CA you make once:

   ```sh
   # anywhere safe, not necessarily on the VPS; keep ca.key off the VPS
   openssl ecparam -name prime256v1 -genkey -noout -out ca.key
   openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=SMP frp CA" -out ca.crt
   openssl ecparam -name prime256v1 -genkey -noout -out server.key
   openssl req -new -key server.key -subj "/CN=frps.iskola.hu" -out server.csr
   printf 'subjectAltName=DNS:frps.iskola.hu\nextendedKeyUsage=serverAuth\n' > san.ext
   openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 825 -sha256 -extfile san.ext -out server.crt
   ```

   If `SMP_FRP_SERVER_ADDR` is an **IP address**, add it to the certificate: `subjectAltName=DNS:frps.iskola.hu,IP:203.0.113.10`. `server.crt` and `server.key` go to `/etc/frp/` (owner `frps`, `server.key` mode 600) and into the two `transport.tls.certFile/keyFile` lines of `frps.toml` above; restart `frps`. Server certificates are valid for 825 days here: put the renewal date in your notes, because after it expires a verifying `frpc` cannot connect (re-sign `server.csr` with the same CA, no change on the school's side).

2. **Tell SMP**, in the school's `.env` (`install.sh` asks for these when you choose hybrid or online on a fresh install; a certificate you can name makes the answer "yes"):

   ```
   SMP_FRP_TLS_VERIFY=true
   SMP_FRP_CA_B64=<base64 of ca.crt, one line>        # base64 -w0 ca.crt
   SMP_FRP_TLS_SERVER_NAME=frps.iskola.hu             # optional
   ```

   - `SMP_FRP_CA_B64` is the CA **certificate** (public data; never the key). `frpc` then trusts only that CA. Left empty, `frpc` uses the **system's trusted CAs** in its image (for a certificate a public CA issued to `frps`).
   - `SMP_FRP_TLS_SERVER_NAME` is the name in `frps`'s certificate. Left empty, `frpc` checks the certificate against `SMP_FRP_SERVER_ADDR`, so it works when that is the certificate's DNS name, or an IP address the certificate lists. Set it when the address is an IP and the certificate has only a DNS name.
   - It needs `SMP_FRP_TLS=true` (the default).

3. **Switch it on for an existing install:** edit `.env` as above, then `docker compose --profile frp up -d` (recreates `frpc`; the route is down for a few seconds). Then check `docker compose --profile frp logs frpc`: it must say `login to server success`, and the first line from the entrypoint says `frps certificate checked against ...`. To switch it off again set `SMP_FRP_TLS_VERIFY=false` (or remove the line) and run the same command.

### What a failure looks like

A certificate that does not verify **stops the connection**: `frpc` never falls back to an unchecked link. It retries every few seconds and never logs in, so the route stays down until you fix it. `docker compose --profile frp logs frpc` shows one of (as seen with v0.72.0):

- `connect to server error: tls: failed to verify certificate: x509: certificate signed by unknown authority`: the CA in `SMP_FRP_CA_B64` did not sign `frps`'s certificate (or, with no CA, a public CA did not).
- `connect to server error: tls: failed to verify certificate: x509: certificate is valid for frps.iskola.hu, not other.example`: the name does not match; fix `SMP_FRP_TLS_SERVER_NAME` or `SMP_FRP_SERVER_ADDR`, or the certificate's SAN.
- `failed to parse CA certificate from file ...: no valid PEM certificates found`: `SMP_FRP_CA_B64` holds something that is not a certificate.
- `smp-frpc: NOT STARTED: ...`: a setting is invalid (not base64, not a PEM certificate, `SMP_FRP_TLS_VERIFY=true` with `SMP_FRP_TLS=false`, a bad name); the message says which. `frpc` is not running then, and `docker compose ps` shows it unhealthy.

`docker compose ps` shows `frpc` unhealthy too while it isn't logged in to `frps` (its health check looks for a connection to `frps`'s port: a refused token, a failed certificate check, an unreachable VPS); whether `frps` accepted the route is only in the log (`start proxy success`).

If it is the school's side that is wrong, you can always set `SMP_FRP_TLS_VERIFY=false` to get the route back (encrypted, token-authenticated, certificate unchecked) while you fix it.


## 4. Run it as a non-root service

`/etc/systemd/system/frps.service`:

```ini
[Unit]
Description=frp server (SMP public route)
After=network-online.target
Wants=network-online.target

[Service]
User=frps
Group=frps
ExecStart=/usr/local/bin/frps -c /etc/frp/frps.toml
Restart=on-failure
RestartSec=5
LimitNOFILE=65535

# Port 443 is below 1024: allow exactly that one capability, nothing else.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictNamespaces=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=true
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
```

```sh
systemctl daemon-reload && systemctl enable --now frps
systemctl status frps          # active (running)
ss -tlnp | grep frps           # only :7000 and :443 (nothing on :7500)
systemd-analyze security frps  # optional: shows what is still open
```

Run `frps` with the `-c` flag as shown (documented in the frp README). If the service doesn't start after you add or remove a hardening line, `journalctl -u frps` says why; the systemd lines are generic hardening, not tested against every frp version.

**Docker instead of systemd** also works, but only with a minimal image: build one `FROM scratch` that holds just the checked `frps` binary, run it as a numeric non-root user, read-only, with `--cap-drop ALL --security-opt no-new-privileges`, and mount `/etc/frp` read-only. (The release's `frps` is a static binary, checked with v0.72.0 for amd64, so it runs in `scratch`.) The automatic updates below are only for the systemd service; with Docker, rebuild the image yourself. A published Docker port bypasses `ufw` and similar host firewalls (Docker writes its own rules), so with Docker the allow-list below must be enforced in the provider's firewall (security list / NSG) or in Docker's `DOCKER-USER` chain. Because of that, systemd is the recommended way.

### Automatic updates

`frps` on the VPS and `frpc` at the school should run the same frp version. Each side can follow frp's releases by itself, every night: the VPS at about 3:00, the school at about 4:20 (each in its own local time).

**On the VPS**, when `frps` runs as the service above, switch it on once:

```sh
bash /root/frps-update.sh --install-timer
smp-frps-update --check               # what a run would do now; changes nothing
```

This copies the script to `/usr/local/sbin/smp-frps-update` and starts the systemd timer `smp-frps-update.timer`. **At the school** it is on by default with the frp route: `./install.sh` and `./upgrade.sh` set up the timer for `tools/frpc-update.sh`.

What a run does:

- It takes the newest release that is at least **3 days** old, so a release that is withdrawn or fixed right away is skipped. It never takes a pre-release and never goes back to an older version. A new **major** version (0.x to 1.x) is only reported in the log; install it on both sides with `--version X.Y.Z` after reading its release notes.
- On the VPS, the new `frps` first checks `/etc/frp/frps.toml` itself. If it refuses the file, nothing is changed.
- The route is down for a few seconds. The new version must then work within 2 minutes: `frps` must run, listen, and have its `frpc` back; `frpc` must log in and get the route. Otherwise the old version comes back, the run fails, and that version is not tried again by itself.

| | VPS (`frps`) | School (`frpc`) |
|---|---|---|
| The wait in days (default 3, `0`: none) | `SMP_FRPS_UPDATE_MIN_AGE_DAYS` in `/etc/frp/update.env` | `SMP_FRPC_UPDATE_MIN_AGE_DAYS` in `.env` |
| What a run would do | `smp-frps-update --check` | `tools/frpc-update.sh --check` |
| Update now, without the wait | `smp-frps-update --now` | `tools/frpc-update.sh --now` |
| Switch it off | `smp-frps-update --remove-timer` | `SMP_FRPC_UPDATE=off` in `.env` |
| The log | `journalctl -u smp-frps-update` | `journalctl -u 'smp-frpc-update-*'` |

At the school the running version is pinned in `SMP_FRPC_IMAGE` in `.env`, which the script writes (`install.sh` drops it again when SMP itself brings a newer frpc). A changed wait counts from the next run on. After switching `SMP_FRPC_UPDATE` back on, run `tools/frpc-update.sh --install-timer` (or `./install.sh`). **Change it on both sides together:** they don't know each other's setting, and different waits leave the two on different versions for that time. Run the commands as root.

The timer runs the copy of the script that is on the VPS; SMP's upgrades don't reach it. When a release of SMP changes `tools/frps-update.sh`, copy it over and run `--install-timer` again (`/etc/frp/update.env` is kept).

## 5. Firewall: three ports and nothing else

| Port | From | For |
|---|---|---|
| 22/tcp | your admin address only | SSH |
| 7000/tcp | anywhere (or only the school's fixed public IP, if it has one) | `frpc` |
| 443/tcp | anywhere | the public HTTPS route |

Port 80 is **not** needed (certificates are issued by DNS validation on the SMP server, not on the VPS). Allow nothing else, in both layers, the provider's and the instance's. With `ufw`, as an example (adjust to your tools):

```sh
ufw default deny incoming
ufw default allow outgoing
ufw allow from 198.51.100.7 to any port 22 proto tcp   # your admin address
ufw allow 7000/tcp
ufw allow 443/tcp
ufw enable
```

Also: SSH with keys only (`PasswordAuthentication no`), automatic security updates, and nothing else installed that listens.

## Oracle Cloud notes

- **Two firewalls must both allow the ports.** The cloud one (the VCN's security list, or a network security group (NSG) on the instance) and the firewall inside the instance. Opening only the first is the usual reason a port "doesn't work". Oracle's Ubuntu images are commonly reported to ship `iptables` rules that allow little besides SSH (**unverified** here): check with `iptables -L INPUT -n --line-numbers` and make the instance's rules match the table above (and persist them, e.g. with `netfilter-persistent`).
- **Reserve the public IP,** so it survives re-creating the instance (whether it is part of Always Free: **unverified**). The DNS record points at it.
- **Idle reclaim.** Oracle's Always Free page (read 2026-11-28) says idle Always Free compute instances may be reclaimed: idle means, over 7 days, 95th-percentile CPU below 20%, network utilization below 20%, and (A1 shapes only) memory below 20%. A relay for one school will often look like that. The page does not say whether a reclaimed instance is stopped or deleted. Check Oracle's current policy before relying on a free instance for a school: when it goes, **online PCs lose SMP** (PCs on the school LAN keep working in hybrid mode). Whether a paid-up (pay-as-you-go) account is exempt: **unverified**.
- **Bandwidth.** The same page lists "up to 50 Mbps" over the internet for `VM.Standard.E2.1.Micro` (the 480 Mbps it names applies to private addresses and traffic inside the same region), and 10 TB per month of outbound data. Check the shape you actually use; do not plan around 0.48 Gbit/s without confirming it.

## Names and the HTTPS port

`vhostHTTPSPort = 443` lets `frps` pick the route by the server name in the browser's TLS hello, passing the bytes through. `frps` owns port 443 on that VPS; don't run a web server on it. SMP's `frpc` registers an `https` proxy with `customDomains` and names its proxies after the route's first hostname (`smp-https-smp.iskola.hu`, `smp-wireguard-smp.iskola.hu`; a wildcard as `smp-https-wildcard.smp.tools`). `frps` refuses a second proxy with the same proxy **name** (`proxy [...] already exists`) and a proxy of another name for a hostname already taken (`router config conflict`), e.g. a second install with the same hostname while the first is connected. That port is also the one PCs must use: with anything but 443 in `vhostHTTPSPort` (and in the VPS's firewalls), set `SMP_PUBLIC_PORT` to it in `.env` so the address handed to PCs carries it (`smp.iskola.hu:8443`); `frpc` itself doesn't use the setting.

`auth.token` is the only key to the VPS: a client holding it can register any hostname while the school's own `frpc` is not connected (it still could not read the traffic or present a valid certificate, but it could break the route). Keep the token in `.env` and `/etc/frp/token` only and rotate it if it leaks (see "Operating it").

## The device tunnel's UDP port (optional)

The device tunnel (WireGuard; see `docs/tunnel-gateway.md`) needs one public **UDP** port, and only for PCs outside the school's network. It is optional: leave it out and the tunnel works inside the school only. To offer it:

- Pick one UDP port (for example 7002; any free port you allow) and put it into the school's `.env` as `SMP_WG_PUBLIC_UDP_PORT=7002`. With the compose profiles `frp` and `tunnel` enabled, `frpc` then registers a second proxy (`type = "udp"`, `remotePort` = that value) that forwards the VPS's UDP port to the `wg` gateway. Empty (the default) registers nothing.
- On the VPS add exactly that port to `allowPorts` (`{ single = 7002 }`, or a small range), restart `frps`, and allow it **as UDP** in both firewalls (the provider's and the instance's), e.g. `ufw allow 7002/udp`. Nothing else changes: do not open a wider range than you use.
- The agents' tunnel endpoint is then `<SMP_PUBLIC_HOSTNAME or the VPS address>:7002` (set by SMP; see the gateway page).

Tested with v0.72.0: `allowPorts` **is** enforced for `udp` proxies (a port outside it: `port not allowed`; a port already held by another client: `port already used`). What is **unverified** here: what an empty list means, and how the frp UDP path behaves under load: frp carries the datagrams inside its TCP/TLS control link, so a lossy or slow link to the VPS adds latency to the tunnel, and what source address and port the gateway sees for each PC (the `frpc` container's, not the PC's) was not checked. Test the tunnel from a machine outside the school before relying on it.

## SMP's side

On the school's server (`.env`, mode `600`), with the compose profile `frp` enabled:

```
SMP_ACCESS_MODE=online              # or hybrid
SMP_PUBLIC_HOSTNAME=smp.iskola.hu
SMP_FRP_SERVER_ADDR=<VPS address or name>
SMP_FRP_SERVER_PORT=7000
SMP_FRP_TOKEN=<the contents of /etc/frp/token>
# optional, after frps has a certificate (section 3):
SMP_FRP_TLS_VERIFY=true
SMP_FRP_CA_B64=<base64 -w0 ca.crt>   # empty: the system's CAs
SMP_FRP_TLS_SERVER_NAME=             # empty: SMP_FRP_SERVER_ADDR
```

The certificate for the public hostname is described in the [operations reference](operations.md#access-modes) (own certificate, or Let's Encrypt through Cloudflare DNS). The public route needs a certificate that browsers and the PC agents already trust; a self-signed one is not suitable for it.

## Verify it end to end

Do this from a machine **outside the school and not the VPS**, before you change the DNS record of a name people already use.

1. **On the VPS:** `ss -tlnp` shows `frps` on 7000 and 443 and nothing on 7500. From outside, a port scan of the VPS shows 7000 and 443 (and 22 only from your admin address).
2. **`frpc` is connected:** on the school's server, `docker compose --profile frp logs frpc` shows a successful login and that the HTTPS proxy started (v0.72.0: `login to server success`, then `[smp-https-<hostname>] start proxy success`). A wrong token is refused: this is how to test it. A login followed by a warning every ~30 seconds means the proxy was refused:
   - `start error: proxy [smp-https-<hostname>] already exists`: another install with this hostname is connected (an older or a test install of the same school).
   - `router config conflict`: another client with a different proxy name holds this hostname.
   - `connect to server error: token in login doesn't match token from configuration` (before any login): the token is wrong.

   `./install.sh` runs this check (and step 3, from the school's server) by itself at the end of an install in hybrid or online mode with frp.
3. **The real hostname against the VPS address,** without touching DNS:

   ```sh
   curl -sS --resolve smp.iskola.hu:443:203.0.113.10 https://smp.iskola.hu/healthz
   # {"status":"ok","version":"..."}
   ```

   `curl` verifies the certificate; it must work **without** `-k`. If it complains about the certificate, the SMP server isn't serving the right one for that name.
4. **The certificate** is the one SMP's nginx serves, issued to the hostname and not expired:

   ```sh
   echo | openssl s_client -connect 203.0.113.10:443 -servername smp.iskola.hu 2>/dev/null \
     | openssl x509 -noout -issuer -subject -dates
   ```

   For Let's Encrypt the issuer is Let's Encrypt (`SMP_ACME_STAGING=1` is only a dry run and never installs a certificate: with it the site keeps whatever certificate it had). The VPS has no certificate of its own for this name.
5. **The real client address reaches SMP.** From that outside machine, make one failed sign-in on the portal (`--resolve` as above, or the browser). In SMP, open the audit log as an administrator and find the `core.auth.login_failed` entry: its address (the `ip` of the entry) must be the outside machine's public address, not the VPS's and not a `172.x` docker address. If you see the VPS or docker address, the PROXY-protocol path is not working: don't switch real users.
6. **From inside the school** the same sign-in appears with the PC's LAN address (the LAN listener on 443 is separate and never trusts a PROXY header).

Only after these pass, point the public hostname's DNS record (DNS only) at the VPS. If the PCs already reach SMP under this hostname another way (for example a Cloudflare tunnel), don't move the record from this page: the agents pinned that route's certificate. Never serve a self-signed certificate on a hostname that PC agents already pinned.

## Operating it

- **Rotating the token:** write a new value into `/etc/frp/token`, `systemctl restart frps`, then update `SMP_FRP_TOKEN` in the school's `.env` and run `./install.sh --local` there (it writes the token's file, `secrets/frp_token`, again and restarts `frpc`; a plain `docker compose up -d frpc` would keep the old token). The route is down between the two steps; do it outside lessons.
- **Updating `frps`:** by itself every night, or by hand with `smp-frps-update --now` (see "Automatic updates"). The version before is kept as `/usr/local/bin/frps.previous`; to go back to it, remove the timer first (`smp-frps-update --remove-timer`), then `cp -p /usr/local/bin/frps.previous /usr/local/bin/frps.old && mv /usr/local/bin/frps.old /usr/local/bin/frps && systemctl restart frps`. A restart drops the tunnels for a few seconds; `frpc` reconnects by itself (`loginFailExit` concerns only the first login).
- **Logs:** `journalctl -u frps`. They contain client addresses; keep them as long as you need for incidents and no longer.
- **Backups:** `/etc/frp` (token, certificates) is all the state there is. If the VPS is lost, rebuild it from this page, point DNS at the new address and restore the token.

## Verified in a lab (frp v0.72.0, `frpc` through SMP's entrypoint, `frps` with a certificate from a throwaway CA)

- `frpc` checks `frps`'s certificate against `transport.tls.serverName`, or against `serverAddr` when that is unset (also against an `IP:` SAN when `serverAddr` is an IP address).
- `useSystemCa` reads the image's CA bundle (`/etc/ssl/certs/ca-certificates.crt`).
- A wrong CA, a wrong name, a CA file with no valid certificate and (with system CAs) a certificate from a CA not in the bundle all make the connection fail with the log lines in section 3, repeatedly, without ever logging in; a right CA and name log in and start the proxy.
- `frpc verify` (strict) accepts `trustedCaFile`, `serverName` and `useSystemCa` and rejects unknown `transport.tls` options.

## Not verified against the frp documentation

- Whether `allowPorts` restricts `https` (vhost) proxies, and whether an empty `allowPorts` list means "no ports". The configuration avoids depending on either.
- The behavior of frp's UDP forwarding in practice (that `allowPorts` is enforced for `udp` proxies was tested with v0.72.0, see "The device tunnel's UDP port").
- `transport.tls.useSystemCa` against a real, publicly trusted certificate on `frps` (it was tested only with a lab CA added to the image's CA bundle).
- Behavior with an unregistered name; per-client tokens through `httpPlugins`. (A name two clients claim: tested, the second is refused while the first is connected, and succeeds once the first is gone.)
- The exact wording of `frpc`'s success lines in its log.
- Oracle: instance-level firewall defaults, reserved IP in Always Free, the effect of a paid account on idle reclaim, A1 internet bandwidth.
- The systemd hardening lines are standard systemd options, not tested against every frp release.
