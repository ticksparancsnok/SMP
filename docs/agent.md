# SMP agent: reference

The program that runs on the school's computers. It asks the SMP server to manage
the computer (an admin approves it), keeps a heartbeat, and runs **capabilities**:
screen monitoring, the screen lock, remote control, power actions (shut down, restart,
sign out, open a link, Wake-on-LAN), software installation, registry values, the
My files sync, guest profile clean-up, and (when the server turns it on) a WireGuard
tunnel to the school's gateway, a local DNS resolver that sends every lookup to the
school's sinkhole, and the join to the school's domain.

One `smp-agent.exe` (about 4 MB, no runtime or DLLs to install) does everything; what
it does depends on the command it's started with.

## Getting the exe

Every SMP server offers its own matching agent: `./install.sh` builds it into the
server's Docker image (`server/Dockerfile`, stage `agent`), and SMP serves it at

```
https://<smp address>/downloads/smp-agent.exe
```

No sign-in is needed, so you can download it right on the PC (the exe holds no
secrets; a PC does nothing until an admin approves it). In SMP, **Devices -> Agent for
Windows** shows the same link, the version, the SHA-256 checksum and the install
command with this server's address filled in. That's needed once per PC: after that the
agent updates itself (below), also when SMP is updated with `./upgrade.sh` (the upgrade
keeps the database with the PCs' approved keys and the HTTPS certificate they pinned).

## Installing on a PC (Windows 10/11)

As administrator (right click -> Run as administrator, or an admin command prompt):

```
smp-agent.exe install                       uses the server this agent was built for
smp-agent.exe install --server 192.168.1.10  or give one (https:// is added; it always wins)
smp-agent.exe install --server 192.168.1.10 --building <id or name>
```

The agent that SMP serves (`/downloads/smp-agent.exe`) is built for the address `./install.sh` wrote
as `SMP_AGENT_SERVER` in `.env`: the public name (with its port) on a hybrid/online install, else the
server's LAN address. `smp-agent.exe status` shows it ("built for server"). An agent built without one
(a development build) asks for the address. The repair GPO's script passes `--server` itself.

`--building` says which building the PC is in (the id or name SMP shows; the SMP web UI
can generate the whole command). It is only a hint sent with the join request, so that
building's manager sees the PC under **Waiting for approval**; whoever approves it still
chooses the room. Left out, `install` asks for it (Enter skips) while the PC isn't approved
yet. `smp-agent join` takes `--building` too, and `status` shows it.

This copies the exe to `C:\Program Files\SMP`, creates the PC's key in
`C:\ProgramData\SMP`, sends the join request, prints the fingerprint of its own key, such as
`DBF0-7132-FE3D-8381-6739`, pins the server's HTTPS certificate and prints its SHA-256
(`Server certificate (SHA-256): AB:CD:...`, as a browser or `openssl x509 -fingerprint
-sha256` shows it, to compare), and installs + starts the **SMP Agent** service. In SMP:
**Devices -> Waiting for approval**, compare the fingerprint, **Approve**, choose the room
(or "by network"). Within a few seconds the PC appears as online. If SMP's answer is about
another key than the PC's own, the PC says so, shows no fingerprint to approve and doesn't join.

Only `install` and `join` (an admin at the PC) may pin a certificate nobody vouches for (SMP's
self-signed one) on first contact. The service never does: if SMP wasn't reachable during
`install`, it accepts only a certificate a trusted CA issued for the server's name (Windows'
store or the Mozilla list built into the agent, so Let's Encrypt works even on a PC whose
store lacks its root) until `install` is run again while SMP is reachable. `status` shows
the pinned certificate.

- Running `install` again with a new exe upgrades it (same identity, no new approval).
- `smp-agent.exe uninstall` (as administrator) removes **everything**, in this order: if SMP's
  own domain (Domain module) is the PC's domain it **leaves the domain** (it unjoins the PC
  locally, the computer account stays, tells SMP `left_pending_reboot`, best effort, and
  prints "This PC left the domain ...; restart it to finish."; it never restarts the PC), the
  Start-menu entry goes, the DNS settings and policies are put back, the service is stopped and
  removed, SMP is told (a signed `POST /api/v1/agent/uninstalled`, 8 s at most, best effort: it
  prints whether SMP was told, and an older SMP that doesn't know the call, or no connection,
  never stops the uninstall; SMP then removes the device and its domain account), and finally the identity
  and logs (`C:\ProgramData\SMP`) and the program folder (`C:\Program Files\SMP`) are deleted.
  Run from `C:\Program Files\SMP` it starts a copy of itself there
  (`smp-agent.uninstall.exe`, deleted with the folder), waits for it and shows its output.
  `--purge` and `--remove-files` are still accepted and change nothing (older docs and servers
  pass them). A PC in another (external) domain stays in its domain (the output says so). SMP's
  own domain is recognised from the server's domain settings, so a PC joined by an older agent
  counts once the service has run with them (if it hasn't, use Devices -> Delete in SMP, or leave
  it by hand). A join that still waits for the PC's restart is not unjoined: the output says to
  leave the domain by hand after the restart. If leaving fails the error is printed and the
  uninstall goes on. Reinstalling afterwards makes a new device that asks for approval again.
- Remote uninstall: when an admin deletes a device in SMP (Retire keeps the agent), SMP puts
  `"uninstall": true` in the heartbeat config's `agent` section (only offered
  for agents that report the `uninstall` capability). The service copies its exe to
  `C:\Program Files\SMP\smp-agent.uninstall.exe` and starts `uninstall` from it,
  detached (a running service can't delete its own exe); that does the same as the manual
  command, and finally deletes `C:\Program Files\SMP` once it has ended itself. A PC that SMP
  joined to its domain leaves the domain first: SMP sends `uninstall` only after the PC has
  reported `left`. The screen/lock helpers end with the service. If SMP can't be told,
  the device stays "uninstalling" in SMP and an admin can remove it. If the uninstall can't
  be started (e.g. an earlier copy is still running), the service tries again every 10
  minutes for as long as SMP asks.
- Without the command line: start `smp-agent.exe` **with no arguments** (double-click it, or
  use the **SMP Agent** entry that `install` puts in the Start menu for all users). It asks
  for administrator rights (the Windows prompt; refuse it and nothing opens). Not installed:
  a small form (SMP's address, already filled in with the server this agent was built for,
  and still editable; the building if you like) and **Install**, which does what
  `install --server` does. Installed: the service state, the server and the version, the end
  of `agent.log` (the last 500 lines, **Refresh** reads it again) and **Uninstall**, which
  asks first and then removes everything as above (in the background; the window closes).
  Any argument at all keeps the command line exactly as it was: `install --server X` stays
  silent (the repair GPO's boot script relies on it), and `install --silent` is accepted as an
  explicit "no window" (a no-op). The exe and its window carry SMP's logo as their icon (so does the
  Start-menu entry); the window has visual styles and scales with the system's display scaling
  (it sets that itself, at the start of the window only: the same exe is the session helper).
- Logs: `C:\ProgramData\SMP\logs\agent.log` (service) and `helper.log` (screen/tray),
  `update.log` (update watcher). Each moves to `<name>.old` whenever it reaches 5 MB, also
  while the service runs; a config change logs which sections changed (the whole config
  only with `RUST_LOG=debug`).
- `smp-agent.exe status` (as administrator) shows the server, fingerprint, device id and
  the pinned server certificate.
- The folder is `C:\ProgramData\SMP` unless someone else had made a folder with that
  name before the install (anyone can create folders in ProgramData, and its creator
  owns it): then `SMP-1` (or the next free name), and `agent.log` says why. At every start
  the agent first looks for the folder of its own (owned by SYSTEM/Administrators) that
  holds `agent.json`, so it finds it again even if the other folder is deleted later.
- A rejected computer isn't listed again (also not after an IP change or a reinstall):
  SMP -> Devices -> Rejected computers -> Allow again.
- A computer whose device was **retired** gets the join answer `retired` (from `join` and
  `join/status`; servers before 1.1.1 said `approved`, which sent the agent into a
  join/heartbeat-401 loop). The agent then stays suspended and asks again every 10 minutes;
  **Reactivate** in SMP brings it back within that (a reset of the device's identity makes it
  ask to join as a new request instead). While it waits, the agent sends no state reports (they
  would only get a 401); they resume with the first answer that isn't `retired`. Older agents take `retired` as "not
  approved yet" and ask again every few seconds without a join request being created.

What the user sees: an SMP icon in the tray, always while the agent runs. **Grey** =
the agent runs, nobody views the screen; **colour** = a teacher is viewing it right
now. Hovering shows the same in words (Hungarian or English, by the Windows display
language). This is the GDPR notice; it can't be turned off, and it stays on the
taskbar instead of the hidden "^" area:

- **Windows 11:** the helper marks the icon "always shown" in the user's taskbar
  settings (`IsPromoted` under `HKCU\Control Panel\NotifyIconSettings`) within a few
  seconds of logon, and puts it back if someone hides it. It looks up the session's user
  again every time, so a helper started at the login screen (boot, logoff) follows the
  user who logs on.
- **Windows 10:** the service sets the machine policy "Turn off notification area
  cleanup" (`NoAutoTrayNotify`), so the taskbar shows all tray icons, from the next
  logon. If the school's own policy already sets it, SMP leaves it alone; `uninstall`
  removes it only if SMP set it.

**Screen lock:** a teacher can lock the computers of their room (all or some) on the
Monitoring page. A locked computer shows the teacher's message under the school's logo
(Settings -> Monitoring; without one, the SMP logo) on every monitor, and keyboard and
mouse do nothing until the teacher unlocks it. With an empty message it says "This
computer was locked by the teacher" (Hungarian or English: the language of SMP's block
page, set in SMP's DNS settings, so a PC with English Windows in a Hungarian school
still shows Hungarian). Windows lets no program stop Ctrl+Alt+Del itself, so the lock limits
what that screen offers (`platform/win/cad_lock.rs`), in two ways that add up:

- **Every edition:** while locked, the Ctrl+Alt+Del screen loses Task Manager, lock, change
  password, sign out (the logged-in user's policies `DisableTaskMgr`, `DisableLockWorkstation`,
  `DisableChangePassword`, `NoLogoff`) and user switching (`HideFastUserSwitching`, machine-wide).
  Only values that weren't set are touched (a school's own policy stays), and only those come
  out again. The power button stays.
- **Education, Enterprise, IoT Enterprise:** the Windows Keyboard Filter blocks Ctrl+Alt+Del and
  Win+L while locked (predefined keys, WMI). The agent switches the optional feature
  `Client-KeyboardFilter` on by itself where Windows has it (`dism.exe`, once per agent
  version, at service start, so updated PCs get it too) and switches it off again on uninstall
  if it was SMP that turned it on. It works after the next restart; until then, and on Pro and
  Home, only the trimmed screen protects. The filter exempts administrator accounts by default
  (students use standard accounts); SMP leaves that as it is.

Unlocking, the start of the service and of the helper, and stopping the service all remove
both again (fail-open: nothing stays after a crash). If a student logs off while locked, the
values in their registry are removed the next time their session is up (the marks are under
`HKLM\SOFTWARE\SMP\CadLockMarks`). The lock goes away whenever the agent stops (service
stopped, uninstalled, or 15 minutes without the server: the watchdog restarts it
unlocked), so a server outage can never leave a room unusable; logging off and on again
doesn't unlock (the new session gets the lock too).

**Remote control:** a teacher can open one computer of their room on the Monitoring page
(🖱) and use it from there: they see its screen live (with the mouse pointer) and their
mouse and keyboard work on it, while the student can keep using it too. The tray icon is
in colour and its text says "remote control" for as long as it lasts; it ends when the
teacher closes the view (or their connection drops), and any key or button still held
is let go then. The teacher can also block the student's own keyboard and mouse for the
session: then only the teacher's input works (Ctrl+Alt+Del gets the same limits as in the
screen lock above; afterwards the block holds again), and if the agent loses SMP for 30 s it lets the student's input
through again by itself. A locked computer can't be controlled, and locking it ends control.
Windows' own security screens (UAC prompts, Ctrl+Alt+Del) can't be shown or controlled.

## Updates

Installed agents update themselves to the version their SMP server offers: `[agent]` in
SMP's `Version.toml`, built into the server image with every SMP update. Nobody has to
visit the PCs again after the first `install`.

- **When:** the heartbeat config tells the agent which version the server has for its
  platform (with size and SHA-256). If that differs from its own version (newer, or older
  after SMP itself went back a version: the server decides), the agent waits a random
  time up to *update_spread_s* (default 5 minutes, so a whole school doesn't download at
  once), then updates. Admins can switch updates off: **Settings -> Device agents**.
- **Checks before anything changes:** downloaded from the same server over the same
  pinned TLS connection; size and SHA-256 must match the offer; the new exe must start
  and answer `--version` with exactly the offered version.
- **Windows:** the running exe can't be overwritten, but it can be renamed. The agent
  moves itself to `smp-agent.old.exe`, puts the new exe in its place and starts a
  watcher (`smp-agent.old.exe update-watch`) outside the service, which restarts the
  service with the new exe (tray icon and helper included). The new version confirms
  once it reached the server; if it doesn't within 3 minutes (or the service can't be
  restarted with it), the watcher puts a copy of the old exe back, starts it again, and
  that version isn't tried for 6 hours, then 12, 24 and at most 48 hours each time it
  fails again (or until the server offers another version, or another build of it: the
  pause is for that build's SHA-256, so a fixed build published under the same version
  number is tried at once). After the **5th failure in a row** of the same build it isn't
  tried again at all, until the server offers another build or version, or withdraws its
  offer and makes it again (an admin's rollout change: automatic updates off and on, the
  PC out of the pilots and back); the watcher logs it as an error. Whatever fails on the way, an
  `smp-agent.exe` stays in place and the watcher ends by starting the service; the
  domain's repair script reinstalls an agent whose program is missing. These pauses and
  the boot an update belongs to don't depend on the PC's clock being right. A restart of the PC during those 3 minutes ends the
  watcher: the new version, started by the next boot, finds its update still unconfirmed
  from an earlier boot and starts the watcher again (one more service restart, then 3
  more minutes). `C:\ProgramData\SMP\logs\update.log` has the watcher's
  side. Each service start also re-applies the service settings (recovery actions), so
  a newer agent brings its own service configuration along.
- **Devices page:** shows each PC's agent version, with "-> version" while it differs
  from the offered one (its tooltip names the failures so far while the PC waits to try
  again). A PC that **gave up** on the offered build shows **Update stopped** instead,
  with the version, the number of failures and the last reason in the tooltip: each
  heartbeat reports the failure recorded in `update.json` (`update_failed`), and the
  server keeps it only while it still offers that build. It clears by itself once the
  server offers another build or version, or the offer is withdrawn and made again (the
  same rollout changes as above): the PC then tries again and its next heartbeat reports
  nothing, or a new failure.
- **Linux** (development, test PCs): the agent replaces its binary and restarts itself in
  the same process, without a watcher.

## Staying connected

The agent retries every failed request (after a random time up to 1, 2, 4, ... 30 s, plus up
to 5 s after a network error, so that PCs that lost SMP together don't all return in the same
second), gives up on a
heartbeat that doesn't answer within 60 s instead of waiting for it, drops pooled
connections after network errors (a restarted server leaves them dead), and looks up
the server's name at most every 30 s while it doesn't resolve (often SMP itself is the
school's DNS), and falls back to the addresses that name had the last time it did resolve
(`public_ips` in `agent.json`, updated after every successful lookup): once the agent's own
DNS resolver (below) is the PC's DNS server, the name would otherwise be looked up through
the very resolver that needs the server to answer. On top of that, a watchdog restarts the agent if nothing reached the
server for 15 minutes (`SMP_AGENT_WATCHDOG_SECONDS` changes it, e.g. for tests); on
Windows the service manager starts it again 5 s later. Only time the PC is awake counts:
after a sleep or hibernation (or a change of the clock) the server gets the full 15
minutes again from the wake-up.

## Hybrid HTTPS (LAN first, public fallback)

The agent always talks to the server's public hostname (the one in `agent.json`'s
`server`). When the server's config names its LAN address (`agent.routes.lan`:
`{"host": "192.168.1.10", "port": 443}`, an IP address) the agent tries the LAN first:
it connects to that address but still presents the public hostname to TLS (SNI and
the certificate's name check), so one certificate serves both routes and no split DNS
is needed. Without `routes` in the config (local or online installs), or when `server`
is an IP address, nothing changes: the public route only.

- **Needs an OS-trusted certificate** (Let's Encrypt). On the
  LAN route the agent accepts only a certificate a trusted CA (Windows' store or the
  agent's built-in Mozilla list) issued *for the public hostname*: never the pinned (self-signed) certificate and never trust on first
  use, so whatever answers at a private address has to prove it is the server. A
  server with only a self-signed certificate is simply never used over the LAN.
- **Choosing:** a TCP connect to the LAN address (1.5 s at most) decides; the choice is
  cached. It is re-checked when the LAN address becomes known (config, or the copy in
  `agent.json`: `lan_host`/`lan_port`, tried at startup before the first config), when
  the network address changes, after a transport error, and every 5 minutes while on
  the public route. Requests never wait for a check.
- **Falling back:** a LAN request that fails (connection refused or timed out, or the
  certificate not trusted) switches to the public route at once (the failed request is
  repeated there when nothing had been sent yet) and the LAN isn't tried again for 5
  minutes, or until the network changes or the server names another LAN address. A
  config without `routes` clears the remembered address.
- **Reported:** every heartbeat carries `route` (`"lan"` or `"public"`; left out when the
  server named no LAN address). The `address` it reports follows the route: on the LAN
  route it is the local address used to reach the LAN address. A certificate seen on
  the LAN route is never pinned.

## Device tunnel (WireGuard)

Off unless the server's config has a `tunnel` section with `"enabled": true` (the
server decides per room/building/device; the gateway is [tunnel-gateway.md](tunnel-gateway.md)). Then
the PC, once approved, keeps a WireGuard tunnel to the school's `wg` gateway, from inside
the school or from anywhere, and reaches only what the gateway's `allow` list says
(the domain controller, DNS and the block page in the later phases). The capability is
called `tunnel` and is listed in the heartbeat's `capabilities`.

```json
"tunnel": {"enabled": true, "gateway_public_key": "<base64, 32 bytes>",
           "endpoints": [{"kind": "lan", "host": "192.168.1.10", "port": 51820},
                         {"kind": "public", "host": "smp.example.org", "port": 51820}],
           "address": "10.77.0.20",
           "allowed_ips": ["10.77.0.1/32", "172.31.255.10/32"], "keepalive": 25}
```

- **Off by default and strict.** No section, `enabled` not `true`, or anything doubtful
  (a key that isn't 32 bytes of base64, an endpoint without a usable host or port, no
  IPv4 network in `allowed_ips`, a `/0` route) means: tunnel stopped, adapter removed,
  nothing running but a thread that waits for a config. Unknown keys are ignored; one of
  the two endpoints may be missing; IPv6 entries in `allowed_ips` are skipped (IPv4
  only). `address` is absent until this PC registered its key. `peer_public_key` (base64 of
  the 32-byte key the server holds for this PC; sent together with `address`, absent from
  servers before 1.1.1) is optional: a malformed or missing one counts as not given.
- **Its own key.** An X25519 key made at the first enable (never derived from the
  device's P-256 identity key), kept in `tunnel.json` in the state folder, wrapped with
  DPAPI on Windows exactly like the identity key and readable only by SYSTEM and
  administrators. The file names the device identity it belongs to: a copied state
  folder or a reset identity gets a new key.
- **Registration.** When the server doesn't know the key yet (new or replaced), or the
  config has no `address`, the agent sends a signed `POST /api/v1/tunnel/agent/register`
  with `{"public_key": "<base64>"}` and gets `{"address": "10.77.0.20"}` (idempotent; a new
  key rotates and keeps the address). It also registers again when the config's
  `peer_public_key` differs from this PC's own public key (the server holds another one,
  e.g. after a restore of a backup older than a key rotation): the server then replaces its
  key with ours. A config that differs only in `peer_public_key` never restarts a running
  tunnel. Older agents ignore the field (unknown keys are ignored), and an older server
  sends none, so the agent then behaves as before. It uses the answer at once; the config carries the
  address from the next version on. Errors: `tunnel.not_enabled` (403, waits for the
  config and asks again every 5 minutes), `tunnel.pool_exhausted` (409, every 5 minutes,
  an admin has to act), `tunnel.key_in_use` (409, makes a new key and retries),
  `tunnel.busy` (409, retries with a growing pause), `tunnel.bad_key` (422); anything
  else (network, server errors) is retried after 5 s, 10 s, ... up to 5 minutes.
- **The tunnel** (`capabilities/tunnel/session.rs`): boringtun's `noise::Tunn` (library
  API only) with a UDP socket of our own. One thread reads IP packets from the adapter,
  encrypts them and sends them to the gateway; one receives, decrypts and writes to the
  adapter; the control thread runs Tunn's timers every 250 ms (handshake retries,
  keep-alive) and re-keys an idle tunnel after 2 minutes. Like WireGuard's cryptokey
  routing, a packet to or from an address outside `allowed_ips` is dropped.
- **Which endpoint** (`endpoint.rs`): it follows the HTTPS route of the hybrid logic
  above: on the LAN route the `lan` endpoint, on the public route the `public` one; with
  no route information the `lan` endpoint first. No handshake within 10 s: the other
  endpoint, then back again with the wait doubling each round (10 s, 20 s, 40 s, at most
  60 s); a working tunnel stays where it is. A route change switches at once. Host names
  are resolved with the system's resolver (IPv4 first); a name that doesn't resolve, or
  an address inside `allowed_ips` (which would loop into the tunnel itself), makes the
  agent use the other endpoint.
- **The adapter, on Windows** (`platform/win/tunnel.rs`): created from the SYSTEM service
  (so before anyone logs on) with Wintun, named "SMP", with this PC's address as a /32,
  the MTU 1420, and **one on-link route per `allowed_ips` entry**: a split tunnel, never a
  default route, and no DNS or other adapter is touched. It is removed (with its routes)
  whenever the tunnel stops. Linux uses a fake adapter, `capabilities/tunnel/tun.rs`
  (`fake`): the handshake and keep-alives with the gateway work, and no packet reaches an
  operating system.
- **Failing safely.** Every error is logged and retried with a growing pause, never a
  panic, and never touches the heartbeat. `stop()` ends the threads, removes the adapter
  and returns within about a quarter of a second (a registration still waiting for the
  server finishes on its own).
- **`wintun.dll`.** The prebuilt DLL from wintun.net is not in the repository (its
  licence: `THIRD-PARTY.md`). `tools/fetch-wintun.sh` downloads the pinned release
  (0.14.1), checks its SHA-256 and puts the DLL in `agent/smp-agent/vendor/wintun/`
  (git-ignored); `build.rs` then embeds it. At the first use the agent writes it
  unmodified to the state folder (`wintun.dll`; again whenever its SHA-256 differs, so
  the single-exe auto-update brings the right one) and loads it from there. A build
  without it looks for a `wintun.dll` next to the exe; with neither, the agent logs
  "wintun.dll isn't part of this agent build ..." once and the tunnel stays off. The
  server image's build runs the script itself and goes on without the tunnel if the
  download fails.
- **Logs:** lines starting with `tunnel:` (and `wintun:` for the driver's own messages) in
  `agent.log`; `RUST_LOG=smp_agent=debug` adds the packet-level details.

Not tested on a real Windows PC yet: the adapter, address, routes and MTU setup
(`platform/win/tunnel.rs`) is compile-checked only. Try it on a Windows 10/11 test PC with
the gateway running: `ipconfig` should show an adapter "SMP" with the tunnel address,
`route print` the routes (and no extra default route), `ping <gateway tunnel address>`
should answer, and the gateway's `wg show` the PC's last handshake.

## DNS resolver (site blocking everywhere)

Off unless the server's config has an `agentdns` section with `"enabled": true`. Then the
agent runs a forwarding DNS resolver on `127.0.0.1:53` and `[::1]:53` (UDP and TCP, only
loopback, never `0.0.0.0`) that sends the PC's lookups to the school's sinkhole (the DNS
server that answers blocked sites with the block page): the school LAN first, then through the
device tunnel, then as DNS over HTTPS to the SMP server, with a cache. The capability is called `dns` and is listed in
the heartbeat's `capabilities`; its config section is `agentdns`.

The resolver also answers the names of the config's `browser_blocklist` itself, on every route
(the school's list plus the extras the server adds for this PC's building, room or device, which the
sinkhole can't tell apart): `example.com` covers the name and its subdomains, `.example.com` that
name only. A listed A, AAAA, HTTPS or SVCB query is answered as the sinkhole would (A = `block_ip`,
AAAA = `::1`, HTTPS/SVCB empty) while the LAN route is in use, and with `0.0.0.0` / `::` otherwise
(and before any route has answered); it is never sent upstream or cached. Other query types, the
SMP server's own name and rule zones go on as before, and with no list (an old server, or a
teacher's unfiltered session) nothing changes.

An alias of a blocked name is blocked too. The sinkhole does that for the school's list (unless the
asked name is on the allowlist); the extras of the PC's building, room or device it doesn't know,
so the server also sends those on their own (`place_blocklist`) and the resolver checks every
answer from a route: a CNAME or DNAME record that leads to one of them gets the blocked answer
above (any other query type an empty NOERROR), never cached. The allowlist doesn't lift these
extras, so it doesn't spare their aliases either.

On Windows the agent also makes the PC use it (below); on Linux a fake backend only records what
would be done, so no adapter is ever touched there.

### What it changes on Windows, and how to undo it

- **Adapters** (`platform/win/dns.rs`, decisions in `capabilities/dns/adapters.rs`). Only
  *physical* adapters: up, Ethernet or Wi-Fi, a hardware interface (not Hyper-V, WSL, VPNs) and
  not SMP's own tunnel adapter. Before the first change the agent writes `dns-restore.json` in the
  state folder (readable by SYSTEM and administrators only): per adapter GUID the static IPv4 and
  IPv6 name servers from the registry (`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip{,6}\
  Parameters\Interfaces\{GUID}\NameServer`; empty = DHCP) and the servers then in effect.
  Loopback addresses (`127.0.0.0/8`, `::1`) are never recorded there, nor put back from an older
  file: they can only be the resolver itself, and a PC put back on them would have no DNS. An
  entry of an adapter already changed is never overwritten, so applying again after a crash keeps
  the originals. Like every state file of the agent (as `dns.json`) it is flushed to the disk
  before it replaces the old one and kept twice (`.bak`); a file that can't be read at all, nor
  its copy, is moved aside as `dns-restore.json.damaged`. Then `SetInterfaceDnsSettings` (Windows 10 2004 or later; older Windows: logged,
  the resolver just isn't used): IPv4 `127.0.0.1` and IPv6 `::1` (when the resolver listens on
  `::1`), nothing else, in both failure modes. The servers the adapter had are never kept behind
  ours: Windows moves to a second server whenever the first is slow and stays there for minutes,
  so one slow name would take the PC around the filter (an adapter an earlier agent left with them
  behind ours is set again). On a PC without an IPv6 loopback (nobody can listen on `::1` there)
  an adapter that has IPv6 DNS servers gets `::1` alone, where nothing answers, so Windows doesn't
  ask the router's IPv6 servers around the resolver. The resolver cache is flushed once.
  `adapters_ok` is true while every physical adapter's IPv4 DNS servers are `127.0.0.1` alone and
  its IPv6 ones, if it has any, `::1` alone (Windows' `fec0:0:0:ffff::1-3` placeholders don't
  count; checked every 60 s; an adapter that appears later, or one DHCP or a router advertisement
  reset, is set again).
- **Putting it back** uses only `dns-restore.json`: each adapter that exists gets its static
  strings back (empty = DHCP again). An adapter that isn't there now (a USB or dock adapter that is
  unplugged) but still has its settings under `Tcpip{,6}\Parameters\Interfaces\{GUID}` gets its
  original `NameServer` values written there directly, so it has its own DNS when it is plugged in
  again; an entry is dropped only when that key is gone (the adapter was removed). The file is
  deleted (entries that couldn't be restored stay for the next try). It runs when the config switches DNS off, when the agent or the service
  stops (also if the agent thread is stuck: `run_service` restores from the file), at
  `smp-agent uninstall`, and at the agent's start when a `dns-restore.json` is there but there is
  no `dns.json` to start a resolver from (a crashed run's leftovers; with a `dns.json` the resolver
  starts and takes over). **Manual repair** (as administrator): `smp-agent dns-restore`.
- **Browsers' own secure DNS** is switched off by machine policy, each value only if it does not
  exist yet (an existing value is the school's group policy: never overwritten, only logged):
  Chrome `HKLM\SOFTWARE\Policies\Google\Chrome\DnsOverHttpsMode` = `off` (REG_SZ), Edge
  `HKLM\SOFTWARE\Policies\Microsoft\Edge\DnsOverHttpsMode` = `off` (REG_SZ), Firefox
  `HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS` `Enabled` = 0 and `Locked` = 1
  (REG_DWORD), Brave `HKLM\SOFTWARE\Policies\BraveSoftware\Brave\DnsOverHttpsMode` = `off`
  (REG_SZ) and, because Tor windows resolve names at the Tor exit and so bypass the DNS filter,
  `TorDisabled` = 1 (REG_DWORD), Vivaldi `HKLM\SOFTWARE\Policies\Vivaldi\DnsOverHttpsMode` = `off`
  (REG_SZ), Chromium `HKLM\SOFTWARE\Policies\Chromium\DnsOverHttpsMode` = `off` (REG_SZ: Chromium
  builds, portable and ungoogled ones included, read this key). A proxy set in the browser or in the
  user's own Windows proxy settings (no administrator rights needed) resolves names at the proxy,
  around the resolver, so the browsers are also told to connect directly: `ProxyMode` = `direct`
  (REG_SZ) in the Chrome, Edge, Brave, Vivaldi and Chromium keys, and Firefox
  `HKLM\SOFTWARE\Policies\Mozilla\Firefox\Proxy` `Mode` = `none` (REG_SZ) and `Locked` = 1
  (REG_DWORD). A school whose browsers must use a proxy sets these by group policy (an existing
  value is left alone; a proxy bypasses the DNS filter anyway, as names are resolved there). Agents
  that upgrade write the new values at the next start of the resolver. Opera reads no machine policy
  at all, so nothing can be written for it: the PC's admins should block or not install it (see
  "What the filter can't catch" below). What the agent wrote is recorded in `HKLM\SOFTWARE\SMP\AgentDnsPolicies`; turning
  DNS off (or `dns-restore`, or uninstall) deletes only recorded values that still hold exactly
  what was written. Switching off always asks for this, even when the resolver never got its policies
  written (a failed or half-done write); `dns-restore` and uninstall remove the policies even when
  the adapters can't be restored (they then report the adapter error).
- **Sockets** are bound with `SO_EXCLUSIVEADDRUSE` (no other program can bind port 53 on the same
  address). While another program owns port 53, on `127.0.0.1` or on `[::1]` (a PC without an IPv6
  loopback only needs IPv4), the state is `bind_failed`, nothing is changed
  (except that adapters a crashed run left pointing at us are restored: with `fail_open` at the
  first failure, with `fail_closed` only when the bind failed a second time, a minute later, and
  only adapters of an earlier run, never those this run pointed itself), and the bind is retried
  every minute. The program holding the port is looked up (`GetExtended{Udp,Tcp}Table`, IPv4 and
  IPv6): a signed-in user's program is named in the state report, and stopped when the policy's
  `stop_port_holders` says so; a service (session 0) is left alone. The table names the process
  that *made* the socket: when that process has exited (the socket may live on in a program it
  handed it to), can't be opened, or started after the socket was made (its id now belongs to
  another process), the holder is reported as unknown and nothing is stopped.

```json
"agentdns": {"enabled": true, "failure_mode": "fail_open",
             "lan":    {"host": "192.168.1.10", "port": 53},
             "tunnel": {"host": "10.77.0.1", "port": 53},
             "doh":    {"path": "/api/v1/agentdns/agent/query"},
             "block_ip": "192.168.1.10", "block_ttl": 10,
             "lists_version": "a1b2c3",
             "listen": {"port": 53},
             "rules": [{"zone": "ad.example.org", "servers": ["10.77.0.2"]}],
             "browser_blocklist": ["friv.com", ".exact.example.org"]}
```

- **Strict.** No section or `enabled` not `true` = nothing runs and `dns.json` is removed.
  Anything doubtful (no/unknown `failure_mode`, none of `lan`/`tunnel`/`doh`, a loopback or
  unusable server address, a bad port or path, a `block_ip` that isn't an IPv4 address or is
  `0.0.0.0`, a root zone in `rules`...) is *invalid*: logged once, resolver stays off, `dns.json`
  untouched. `tunnel` is there only while the tunnel is enabled for the PC; `block_ip` may be
  `""`; `listen.port` is for tests; `rules` is optional (the server sends the AD zone);
  `browser_blocklist` (and `browser_blocklist_truncated`, `place_blocklist`) are optional too, and a bad list never
  makes the section invalid (see the end of this section). Unknown keys are ignored.
- **`dns.json`** (state folder, same permissions as `agent.json`): the last good section. The
  resolver starts from it at boot, before the first heartbeat. Only a config the *server*
  answered with can remove it (no or disabled section). A device the server rejects (401: removed
  or identity reset) says nothing about DNS: `Registry::suspend` stops the resolver and puts the
  DNS settings back, but keeps `dns.json` (a pending device that was never approved never gets
  as far as a config, so it deletes nothing either).
- **Routes** (`resolver.rs`): LAN, tunnel, DoH, each as the config offers them. LAN and tunnel
  wait 3 s (longer than the sinkhole's own 2 s per upstream server, so a name whose servers don't
  answer gets the sinkhole's SERVFAIL rather than a timeout), DoH 4 s (its first connection
  includes a TLS handshake through the relay). The route that answered last is tried first
  (sticky); when it fails the others are tried at once; a failed route is skipped for 5 s (with
  all of them skipped a query fails at once). A timeout counts against the name, not the route,
  while the route replied to anything in the last 5 s or replies to the probe query at once: then
  only that name fails (SERVFAIL, kept 5 s) and every other name still goes over that route. A
  SERVFAIL or REFUSED answer isn't an answer: the next route is asked. Better routes are looked at
  again (with a probe query for `probe.smp-agent.test`) every 5 minutes, 30 s after a failover,
  and when the network or the route to the server changed (`Client::net_epoch`); when the route
  in use failed and nothing replied since, all of them, at once and then every 30 s. The DoH query is
  the DNS message with ID 0 as the body of a signed `POST` (`Client::post_bytes`, content type
  `application/dns-message`) to the fixed `doh.path`; the answer is the raw message. All routes
  failing = SERVFAIL (kept 5 s), never a hang.
- **Blocked answers off the LAN.** The sinkhole answers a blocked name with `block_ip` (A) or
  `::1` (AAAA) or an empty NOERROR (HTTPS/SVCB). Over the tunnel or DoH the block page isn't
  reachable, so an A answer equal to `block_ip` becomes `0.0.0.0` and an authoritative AAAA
  `::1` becomes `::` (browsers fail at once, no certificate warning; TTL at most `block_ttl`, default 10 s).
  On the LAN nothing is rewritten. The cache keeps the rewritten form with the kind of route
  (LAN or not) and serves an entry only to the same kind; it is cleared when the sticky route
  changes kind and when the network changes.
- **Cache**: key = name (lowercase), type, class, DO bit. Positive: shortest TTL, at least 5 s,
  at most 30 s (`cache::MAX_TTL_S`). Negative: `min(SOA TTL, SOA MINIMUM)` at most 30 s, 5 s
  without a SOA. SERVFAIL and the like 5 s. Truncated answers never. TTLs count down on a hit.
  4096 entries, oldest out. **Every** answer the agent hands out, the first uncached one and a
  rule zone's too, has its TTLs cut to 30 s, so Windows' own DNS Client cache can't keep a
  blocked (or unblocked) name for longer: a block or unblock reaches a PC within seconds.
- **Windows' DNS cache is flushed** (`DnsBackend::flush_dns_cache`, DnsFlushResolverCache, else
  `ipconfig /flushdns`) whenever the section changes (a staff switch to `unfiltered`, an edit
  of the block/allow lists: the optional `lists_version` text changes on every one of them,
  missing = empty) and when the network changes, besides when the adapters are pointed at the
  resolver or put back. An unchanged section (the heartbeat sends it every time) flushes nothing.
- **Rule zones** (`rules`): names at or below the zone (whole labels: `dc1.ad.x` yes, `bad.x`
  no; the longest zone wins) go to the zone's servers instead, 3 s each, no TTL floor, failures
  not cached, and a failed server is skipped for 2 s, so the zone fails fast until the tunnel is up.
- **The server's own name** can't go over DoH (DoH needs it): it is tried on LAN and tunnel, and
  when nothing answers, answered from the addresses the agent last connected to (TTL 60, shown as 30, not cached).
- **What goes upstream**: a fresh query (random ID, RD, the client's CD and DO, a new OPT of 1232
  bytes: the client's EDNS options such as client subnet are never forwarded); a server that answers
  FORMERR gets it again without OPT. A client without EDNS gets no OPT back; a UDP answer larger
  than the client's buffer (512 without EDNS) is replaced by a truncated one (`TC`) so it asks again
  over TCP, which is forwarded over TCP. Queries are parsed defensively (`packet.rs`: compression
  loops, bad pointers, 255-byte names, impossible counts: an error answer or nothing, never a panic).
- **Limits**: UDP: 16 worker threads, a queue of 128 (the rest is dropped); TCP: one thread per
  connection, at most 64, dropped after 10 s idle or 5 s for a half-sent message. Names under
  `.invalid` are answered NXDOMAIN at once (that is also the start-up self-test).
- **Lifecycle** (`worker.rs`): bind both loopback addresses (IPv4 is required, IPv6 too unless the
  PC has no IPv6 loopback; a failure is `bind_failed` and retried every 60 s with the adapters untouched) -> start, send one
  test query through the real socket (any answer counts) -> only then `point_adapters` (retried 5 s
  ... 5 min while the resolver serves) and `browser_policies(true)` -> every 60 s (and after a
  network change) `adapters_ok()`, else point them again. Switching off, stopping the agent or
  dropping the capability puts the DNS settings back FIRST and then closes the sockets (under a
  second). If the listeners die or can't be bound again, `fail_open` restores the settings at once,
  `fail_closed` leaves them. `fail_open` also restores them while no route to the sinkhole replies
  to anything, not even to the probe of every route, for 45 s (`fallback_after`; state `degraded`,
  reported as `adapter_failed` with the reason), and points the adapters at the resolver again as
  soon as a route replies (the probe goes on every 30 s) or the network or the config changes. A
  slow name can't bring this about: the sinkhole still replies to the probe. `fail_open` also restores settings that a crashed earlier run left
  pointing at a resolver that can't start now; `fail_closed` does too, but only after the bind
  failed twice in a row (one `bind_retry`, 60 s, apart, counted after the first 30 s of the agent's life,
  during which a failed bind is only retried every 1.5 s): right after an agent update the old
  process may still hold port 53 (os error 10048) and its adapters must not be torn down while it
  is being replaced, whereas a port that still isn't ours a minute later means nobody is serving
  the PC, which would be left without DNS for good. Adapters this run pointed itself (the listeners
  died later) stay with `fail_closed`.
- **Status**: `Dns::status()` (an `Arc<Mutex<Status>>`: state `off | starting | active | degraded |
  bind_failed`, current route, `adapters_set`, last error) is for a later step (the heartbeat).
  State changes are logged once each: lines starting with `dns:` in `agent.log`.
- **Backend** (`capabilities/dns/backend.rs`, `DnsBackend`): `bind_udp`, `bind_tcp`,
  `point_adapters(listen)` (our addresses alone, in both failure modes; snapshot first;
  idempotent), `adapters_ok`, `restore_adapters`, `browser_policies(on)`,
  `browser_blocklist(domains)` (the worker hands it the config's list while the listeners run,
  again after a change or a failure, and an empty one at the end; see "Known limitation" below).
  `platform::dns_backend()` makes it: the Windows stub, or on Linux `backend::fake::FakeBackend`.

Testing: `cargo-docker test dns` runs everything on loopback (fake upstreams for the routing rules,
real UDP/TCP sockets for the listeners and the network upstream, the capability's whole lifecycle
against the fake backend). By hand on Linux: put the section in `dns.json` in the state folder
(`SMP_AGENT_STATE_DIR`) with `"lan": {"host": "<this PC's own non-loopback address>", "port": 5399}`
and `"listen": {"port": 15353}`, start any DNS server there (a few lines of Python will do), run
`smp-agent run` (needs a state folder from `smp-agent join --no-wait`; it need not reach a server)
and `dig @127.0.0.1 -p 15353 www.example.org`; `RUST_LOG=smp_agent=debug` shows the routes.

Not tried on a real Windows PC yet (compile-checked only): everything in `platform/win/dns.rs` and
`registry.rs`. The decisions behind it (`adapters.rs`, `policies.rs`) run in the Linux tests against
in-memory fakes. To try it: on a test PC with the server's `agentdns` section on, `ipconfig /all`
should show `127.0.0.1` alone (and `::1`) on the Ethernet/Wi-Fi adapter
and nothing changed on the "SMP" or virtual adapters; `nslookup` works and a blocked site shows the
block page; `smp-agent dns-restore` puts everything back (`ipconfig /all` as before). Unverified
details to look at: that an empty server string really switches an adapter back to DHCP, the
`HardwareInterface` bit, and the policy names (Edge's are from Microsoft's page; Chrome's and
Firefox's from memory/summaries).

Tried on a Windows 10 VM in the lab (2026-11-29, with an earlier agent, which still kept the
previous server behind ours with `fail_open`): the adapter shows `127.0.0.1, <previous server>`, the "SMP" adapter has no DNS server, AD names resolve through the rule to the DC,
blocked names answer the block page address on the LAN.

### Known limitation: HTTPS sites don't show the block page

DNS blocking alone can't show SMP's block page for an `https://` site. The browser expects a
valid certificate for *that* name (e.g. `friv.com`), and the block page can't have one; for sites
with HSTS (many popular ones, some preloaded in the browser) the browser doesn't even offer
"continue anyway". The site is still blocked, but the student sees a certificate error instead
of the block page. Every DNS filter has this limit. Off the LAN it shows as "can't be reached"
instead (the `0.0.0.0` rewrite above). Plain `http://` sites do get the block page.

Built: the agent also writes SMP's own block list into the browsers' enterprise policies, so
Chrome, Edge, Brave, Vivaldi, Chromium and Firefox show their own "blocked by your organization" page for a blocked
site, HTTPS and HSTS included (the DNS block page still serves everything else). Rejected: an SMP
root certificate on every PC so the block page can impersonate any site (whoever has the
server's CA key could then intercept HTTPS on every school PC). How it works and where it stops:

- **What is sent.** The `agentdns` section gets `"browser_blocklist": ["friv.com",
  ".exact.example.org", ...]` (server: `modules/dns/browser.py`): the school's blocked domains
  minus what the allowlist re-allows (the sinkhole's own matching), sorted, lower case.
  `friv.com` means the domain and its subdomains; a leading dot (`.exact.example.org`) that exact
  name only (an entry added without "include subdomains"). Left out because a browser policy
  can't say the same: a blocked name with an allowlist entry *below* it (block `example.com`,
  allow `sub.example.com`: DNS alone handles that one) and SMP's built-in list (DNS-over-HTTPS
  servers, iCloud Private Relay). It exists only while the agentdns policy is on for the PC, and
  changes to either list wake the agents' config at once (`dns.blocklist.updated`,
  `dns.allowlist.updated`; the server keeps the computed list per school until one of them, or
  5 minutes).
- **Size.** At most **1000** entries: Chrome and Edge take 1000 per `URLBlocklist` (more are
  ignored), Firefox 1000 per `WebsiteFilter` array. When the school's list is longer (in practice:
  a hosts-file import with tens of thousands of domains), only the *hand-added* entries are sent
  (the imported ones are dropped as a whole, not cut off alphabetically; the first 1000 if even
  those are too many) and the section carries `"browser_blocklist_truncated": true` (the server
  logs a warning, the agent too). Domains that are not in the browser list stay blocked by DNS
  and show the certificate error on HTTPS sites, as before.
- **Where it is written** (HKLM, REG_SZ values named `1`, `2`, ... `N`; a list is replaced
  as a whole, values beyond the new count are deleted):

  | browser | key | entry for `friv.com` | exact-only entry |
  |---|---|---|---|
  | Chrome | `SOFTWARE\Policies\Google\Chrome\URLBlocklist` | `friv.com` | `.friv.com` |
  | Edge | `SOFTWARE\Policies\Microsoft\Edge\URLBlocklist` | `friv.com` | `.friv.com` |
  | Brave | `SOFTWARE\Policies\BraveSoftware\Brave\URLBlocklist` | `friv.com` | `.friv.com` |
  | Vivaldi | `SOFTWARE\Policies\Vivaldi\URLBlocklist` | `friv.com` | `.friv.com` |
  | Chromium | `SOFTWARE\Policies\Chromium\URLBlocklist` | `friv.com` | `.friv.com` |
  | Firefox | `SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter\Block` | `*://*.friv.com/*` | `*://friv.com/*` |

  Check in the browser: `chrome://policy`, `edge://policy`, `brave://policy`, `vivaldi://policy`,
  `about:policies` (Active; "Reload policies" there if it doesn't show yet). The Chromium browsers
  refresh policies while running, Firefox reads them at start.
- **Ownership**, like the secure-DNS values above: a list key that already exists and isn't ours
  (the school's group policy, a hand-made value) is never touched, only logged. What the agent
  wrote is recorded in `HKLM\SOFTWARE\SMP\AgentDnsPolicies` (`chrome_url_blocklist`,
  `edge_url_blocklist`, `brave_url_blocklist`, `vivaldi_url_blocklist`, `chromium_url_blocklist`, `firefox_website_filter`:
  a fingerprint of the values, or `writing` in the middle of a change). A list someone changed after the agent wrote it is theirs from then on.
  Earlier agents took their own list of 10 or more entries for someone else's and left it
  as it was; such a list (no record, values `1` to `n`, the same domains in the same order in
  Firefox's list and in a Chromium browser's list, each in that browser's format) is taken back,
  then updated or removed as usual.
  Turning DNS off, stopping the agent or service, `smp-agent uninstall` and `smp-agent
  dns-restore` delete the values and the key of the lists the agent wrote, and the agent's start
  with no resolver config does the same for leftovers of a crashed run. A school allowlist policy
  of its own (Chrome `URLAllowlist`, Firefox `Exceptions`) still wins over our entries.
- **Config checking.** `browser_blocklist` is checked entry by entry: an entry that isn't a plain
  lower-case domain name (at least two labels, a last label that isn't all digits, nothing that
  means something in a policy pattern) is dropped and the others are used; a name that is there
  twice is used once (with its subdomains if either entry has them); entries beyond 1000 are
  dropped. What was dropped is logged and sent in the state report (`browser_list_problem`,
  left out when there is nothing to say; an older server ignores it). Only a value that isn't a
  list leaves the browsers without one. The rest of the section still works: a bad list never
  switches the resolver off.
- **Limits.** Only Chrome, Edge, Brave, Vivaldi, Chromium and Firefox, and only on Windows, and only while
  the agent's DNS feature is on for the PC. Opera reads no machine policy (nothing to write: the
  PC's admins should block or not install it), other browsers and private
  or portable copies that ignore machine policy are not covered. The browsers' page is theirs
  ("blocked by your organization", no SMP wording, no language switch). A user with
  administrator rights can undo the policy values (as they could undo the DNS settings).

### Allow-only mode (`allow_only`)

The agent reports the feature `dns_allow_only` (in the heartbeat's `capabilities`); the server sends the
key only to agents that have it. Without the key nothing changes: the key is optional, `browser_blocklist`
keeps its meaning, and an old server or an old agent never sees the other's part.

- **The key.** The `agentdns` section may carry `"allow_only": {"names": ["example.com", ...]}`. Present
  means the mode is on. A name is a domain suffix: it matches itself and its subdomains (same
  normalisation as the block list: lower-case, at least two labels, no IP addresses). The server sends
  the whole set, essentials (Windows Update, Microsoft sign-in, ...) included. The agent also always lets
  through SMP's own server name and the rule zones (the AD zone), as it always exempted them.
- **Resolver.** A query of type A, AAAA, HTTPS or SVCB for a name outside the set gets the block answer
  (the same as a blocked name: the block page on the LAN, `0.0.0.0` / `::` elsewhere, never cached);
  other types go on as before. The block list still applies inside the set: a name that is both allowed
  and blocked stays blocked (so the built-in blocklist entries, e.g. `dns.google`, stay blocked). A
  change of the names changes the section's `config_version`, so the resolver is rebuilt with an empty
  cache and Windows' DNS cache is flushed, whatever `lists_version` does.
- **Fail closed.** Unlike the lists, an unusable `allow_only` (not an object, `names` not a list of valid
  domain names, more than 5000 names) is never taken as "off": only SMP's name and the rule zones
  resolve (a warning is logged once per config), and the browsers get block-everything and no exceptions.
  It does not make the section invalid, the resolver keeps running.
- **Staff.** The server never sends the key to an unfiltered staff session, and the agent ignores it
  when the section says `unfiltered` (a teacher's session is never in allow-only).
- **Browsers.** While the mode is on the browsers' lists get block-everything plus the names as
  exceptions, so an HTTPS site doesn't just show a certificate error: Chrome, Edge, Brave, Vivaldi and Chromium
  `URLBlocklist` `*` + `URLAllowlist` (`example.com` covers the host and its subdomains); Firefox
  `WebsiteFilter\Block` `<all_urls>` + `WebsiteFilter\Exceptions` (`*://*.example.com/*`). The school's
  block list stays in the block lists (a more specific block wins in the Chromium browsers). The values
  use the marked-values mechanism above (marks `*_url_allowlist`, `firefox_website_exceptions`): a list
  that isn't ours is never touched, and the values are removed when the mode ends, DNS goes off, the
  agent stops or uninstalls, and by `smp-agent dns-restore`. The browsers take 1000 entries per list: with
  more than 1000 names they get no allow-only policy at all (a cut list would block sites the DNS allows;
  the DNS alone enforces), and a block list that fills 1000 entries loses its last entry to the `*`.
  A school's own `URLAllowlist` / `Exceptions` (not ours) is left alone, and that browser then gets no
  `*` either (it would block the allowed names there); the DNS alone enforces in it.
- **Bookmarks.** The students can't search for the allowed sites, so the key may also carry
  `"bookmarks": ["wikipedia.org", ...]` (the policy's own sites and the room's quick adds, at most 100,
  not the essentials). While there is at least one, the browsers get a managed bookmarks folder "SMP" and a
  bookmarks bar that is always shown: Chrome, Brave, Vivaldi and Chromium `ManagedBookmarks` + `BookmarkBarEnabled` 1;
  Edge `ManagedFavorites` + `FavoritesBarEnabled` 1; Firefox `ManagedBookmarks` + `DisplayBookmarksToolbar`
  `always`. The list is JSON text (`[{"toplevel_name":"SMP"},{"name":"wikipedia.org","url":"https://wikipedia.org/"}]`).
  An invalid or repeated entry is dropped, not the mode. Same ownership rules as the lists (marks
  `*_managed_bookmarks`, `*_bookmark_bar`, `*_managed_favorites`, `*_favorites_bar`, `firefox_bookmarks_toolbar`): a value that
  is the school's is left alone, a changed one is not deleted, and ours go when the mode ends, DNS goes
  off, the agent stops or uninstalls, and by `smp-agent dns-restore`. No key, an unusable `allow_only` and
  a teacher's session mean no bookmarks.

### What the filter can't catch

The resolver, the browser policies above and the sinkhole's built-in list of DNS-over-HTTPS
servers close the common ways around the DNS filter, not all of them:

- **DNS over HTTPS the list doesn't know, or by IP address.** The built-in list
  (`BUILTIN_BLOCKLIST` in `server/smp/modules/dns/domains.py`, the same in the sinkhole) holds
  the well-known public providers; a new or private one gets through until it is added to the
  school's block list, and DoH to an address (`https://1.1.1.1/dns-query`) can't be blocked by
  name at all. Blocking the known DoH addresses (and Tor) is a job for the school's firewall or
  gateway; SMP doesn't do it.
- **Browsers that ignore the machine policies**: Opera and Opera GX (with its built-in VPN),
  Yandex, Firefox forks (LibreWolf, Waterfox...), Tor Browser, and portable copies that don't read
  `HKLM\SOFTWARE\Policies` (Chromium builds read the Chromium key above). Their own secure DNS
  and proxy settings stay as they are, and they get no block list. Block them with AppLocker, WDAC
  or software restriction policies.
- **VPN and proxy programs that need no administrator rights** (user-level VPN clients, SOCKS
  proxies, SSH tunnels, a proxy set in any program other than the browsers above): their traffic,
  and so their name lookups, go around the PC's DNS.
- **A program that keeps port 53** across an agent restart is named in the state report and
  stopped with `stop_port_holders`; one that got its socket from a process that has exited can't be
  identified and isn't stopped: the resolver stays `bind_failed` on that PC until the program is
  gone (sign the user out, or restart the PC).
- **Administrators** of the PC can undo all of it; devices that aren't SMP PCs (phones, own
  laptops) get only the sinkhole, and only when they use the school's DNS.

### DNS after an agent update

After every agent update (upgrade or downgrade) the new agent starts while the old process may
still hold `127.0.0.1:53`. For the first 30 s after the agent starts, a failed bind is therefore
just tried again every 1.5 s (`startup_grace` / `startup_retry`): no `bind_failed`, no report, and
the PC's DNS settings stay as they are, so the old process's settings carry over and the new
resolver takes the port as soon as the old one lets go (normally within a few seconds). Only a
port that is still not ours after those 30 s takes the usual bind-failure path described above
(`bind_failed`, retried every 60 s, `fail_open` restoring the settings at once, `fail_closed`
after the second failure). Until the new resolver is up (a few seconds) the PC resolves through
whatever its DNS settings point at: the old process's resolver while that still runs.

## Software

The PC installs and removes the programs SMP assigns to it (**Software deployment** in
SMP; admins upload the installers there). Everything runs as SYSTEM, without a window:

- **When:** shortly after the list changes (a random wait up to *spread_s*, so a room
  doesn't start at once), and every 30 minutes (a program someone uninstalled comes
  back; failed ones are retried). One package at a time.
- **How:** the package's detection rule says whether it's there (.msi: its product code;
  else a registry key under HKLM, a value of it, its data equal to a text or at least a
  version, compared number by number; or a file, with a minimum version its file version,
  from its version resource, compared the same way: a file without a version resource then
  counts as not installed). If something needs doing, the installer is
  downloaded from SMP (signed, continues where it stopped; SMP lets a few PCs download at
  once and tells the others to wait), checked (size, SHA-256), and run:
  `msiexec /i <file> /qn /norestart /l*v <log>` plus the package's arguments, or the
  .exe with its arguments, with a temporary folder of its own (`TEMP`, `TMP` and the
  working folder: `software\tmp\run-...`, SYSTEM and administrators only, deleted by a later
  run after 6 hours). An .exe's uninstall command must quote a program path that may
  contain spaces (`"C:\Program Files\X\uninst.exe" /S`); unquoted, only a bare name or a
  path ending in `.exe` is accepted, else the removal fails with that reason. Exit code 0 is success, 3010/1641 success with a restart
  needed, 1618 "another installation is running" (tried again in 5 minutes). Then the
  rule is checked again and SMP gets the result. An .msi's product code is read from each
  new file (an upgrade usually changes it), unless SMP sent it with the package
  (*file_product_code*, read when it was uploaded): then a PC that is to remove the package,
  or that has it already, needn't download the installer for it. A removal looks for the
  current file's code and an older file's. A program the rule doesn't find after a "restart needed" exit code isn't
  installed again before the restart; still missing after it, it is a failure.
- **Restart:** only if the package says so (*always*, or *if required* and the installer
  asked): Windows shows its own countdown with a message (*reboot_warning_s*, 30 s when
  nobody is logged on). With *never*, SMP shows "restart pending" until the PC restarts.
  The restart is asked for at the end of the round; a round cut short by a new list or an
  agent restart leaves it in `software.json`, and the next round in the same boot asks for it.
- **Failures** wait 1, 2, 4, ... up to 24 hours before the next try, unless an admin
  changes the package. Also failures: a download that doesn't match the announced size and
  SHA-256, an installer file missing on the server ("upload the package's file again"), and
  too little disk space (the download must leave 1 GB free; checked before it starts, and a
  download that fills the disk deletes its partial file). A package this agent refuses to
  touch (e.g. arguments with control characters) is reported as failed with the reason.
- **Boots** are told apart by the boot time Windows had when first asked in that boot
  (kept in the volatile key `HKLM\SOFTWARE\SMP\Boot`): a correction of the clock is no
  restart.
- **Removing:** only when SMP says *remove* (a deleted assignment leaves the program).
- Files: `C:\ProgramData\SMP\software\` (downloads, deleted after a successful
  installation; `logs\<package id>.log` is the Windows Installer log) and
  `software.json` (what SMP installed, product codes, failures, pending restarts). Like
  every state file of the agent it is flushed to the disk before it replaces the old one,
  and kept twice (`.bak`): a copy a power cut damaged is replaced by the other when read
  (and kept as `.damaged`).

## My files

The logged-on user's cloud folder (**My files** in SMP) appears on the PC as
`Documents\SMP` and is kept in step both ways: what they save there is in the portal
from any browser, and what they upload in the portal is here at the next school PC they
log on to.

- **Who:** only domain users whom SMP knows and who may use My files (everybody except
  guests). The server sends the config section `files` only for the user the PC reports
  as logged on; local accounts, guests and a PC nobody is logged on to get none, and
  nothing syncs. When the user logs off or another logs on, the sync stops; every request
  names the user, and the server refuses it once that user is no longer at the PC.
- **Where:** the user's own Documents folder, found through their logon (so a redirected
  or OneDrive Documents works), and inside it only `SMP`. All file work runs
  **as that user** (impersonation): Windows checks their rights, and the files are theirs.
  A missing `SMP` folder is made again and filled from the server, never taken as
  "everything was deleted".
- **When:** at once when something changes in the portal (the change wakes the PC like
  any config change), and a scan of the folder every 30 s. A pass compares three things:
  the last synced state (`files-<SID>.json` in the agent's folder, one per user), the
  folder now and the server now. Changed on one side only: copied to the other. Deleted on
  one side and unchanged on the other: deleted there too. **Changed on both:** the server's
  version is kept under the name, the PC's is renamed to `name (conflict <PC> <date>).ext`
  and uploaded too, so nothing is lost.
- **How files arrive:** downloaded into `Documents\SMP\.smp-sync` (the work folder,
  never synced), checked that the file wasn't changed meanwhile, then renamed into place.
  A file open in a program is tried again next pass. Downloaded files are marked as coming
  from the Internet (`Zone.Identifier`), so Windows asks before it runs a program from
  there.
- **Skipped:** links and junctions (never followed), hidden and system files, files over
  the size limit (25 MB by default, Settings → Cloud folders) and names SMP can't store
  (Windows' rules: reserved names like `CON`, trailing dots or spaces, more than 8 folders
  deep...). More than 2,000 files pauses the sync.
  A synced file that is hidden later stays in the cloud as it is, until it is shown again
  or deleted.
- **When the folder is gone or moved** (`Documents\SMP` missing, Documents redirected
  elsewhere): nothing is deleted on the server; everything is compared again as on a new
  PC, and what is missing is downloaded.
- **Notices:** a balloon from the tray icon, in Hungarian or English by the Windows
  language, once per thing: a conflict copy was made, a file is too big or its name can't
  be used, the cloud folder is full, too many files.
- **After a restore of SMP's database:** the server forgets what was saved after the
  backup. A PC that synced after the backup point notices (the server tells it) and gives
  back what the server lost: its files are uploaded again under their own names, and where
  it can't tell which copy is newer (changed in the portal since the restore) it keeps
  both, the PC's as a conflict copy. Nothing is deleted on either side in that pass, so a
  file deleted after the backup can come back.
- Code: `capabilities/files/` (`plan.rs` decides, `sync.rs` runs a pass, `local.rs` is the
  folder), `platform/win/userfiles.rs` (the user's token, Documents, impersonation).

## Domain join

When the server turns it on (config section `domainjoin`; server side:
[domainjoin.md](domainjoin.md)), the agent joins the PC to the school's Active
Directory domain by itself: no `djoin` by hand, no domain admin password on the PC.

1. The server makes the PC's computer account and the offline-join data and says `blob: true`.
2. The agent fetches the data once (`POST /api/v1/domainjoin/agent/blob`, signed like every
   request) and applies it to the running Windows with `NetRequestOfflineDomainJoin`
   (flag `NETSETUP_PROVISION_ONLINE_CALLER`, the Windows directory), **in memory**. The
   data holds the machine account's password, so it is never written to disk or logged
   and the buffers are overwritten after use.
3. It sets `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon\SyncForegroundPolicy`
   = 1 ("always wait for the network at computer startup and logon"), so that a group change
   made in SMP applies at the next logon instead of the one after.
4. It restarts Windows (planned shutdown, 30 s warning, not forced) when that disturbs nobody:
   * **nobody logged on** (no user session, console or remote): at once;
   * **someone logged on**: only in the nightly window (the server's `reboot.nightly`, default
     02:00, for 2 hours, local time) **and** only if every session is locked (no input for 10
     minutes when Windows says) or disconnected for 15 minutes. Anyone working: never.
   Until then the state is `joined_pending_reboot` ("waiting for restart"), also after an
   agent restart (the wait is remembered in `domainjoin.json` in the state folder).
5. After the restart `NetGetJoinInformation` says the domain: `joined`.

Every change of state is reported (`POST /api/v1/domainjoin/agent/report`): `unsupported_edition`
(Windows Home can't join), `invalid_name` (the name isn't a NetBIOS name of at most 15
letters, digits and `-`, not starting or ending with `-`: **never renamed**, rename the PC), `joined_other_domain` (left
alone), `joined_pending_reboot`, `joined`, `trust_broken` (see below), `failed` (one English
line; the fetch is retried after 1, 2, 4, ... 30 minutes). A PC in a workgroup that the server
has as joined (reinstalled from an image and approved as the same device, or taken out of
the domain by hand) reports `failed` too, without waiting for join data: the server then
makes new join data for it, reusing its account.
A failed **leave** is retried the same way, but an admin's "Retry leaving" in SMP skips the
pause: the agent treats the server's state moving from `leave_failed` back to `leaving` as news, drops
its back-off and tries the unjoin at once. (Its other changes of that state follow its own
reports and change nothing; an older server never sends this move, so there the pause runs out.)

Guard rails: a restart is only asked for after a successful join, once per join; no new join
within 30 minutes of the last one; a PC whose sessions can't be read is not restarted. A
restart that was asked for but didn't happen (cancelled, or blocked by an app with unsaved
work) is not asked for again: restart the PC by hand.

`trust_broken` is only detected on the PC: every 30 minutes the agent verifies the
secure channel against a DC (`I_NetLogonControl2`, `NETLOGON_CONTROL_TC_VERIFY`, like
`nltest /sc_verify`; the cached status of `TC_QUERY` would not notice a reset password) and
reports it only for "access denied" / "no trust account" codes, never for "no DC reachable".
The repair ("Repair trust" in SMP) is a leave and a new join, done with the same steps as
above ([domainjoin.md](domainjoin.md)).

With an external domain controller the agent works the same. The server never orders a
leave for a PC it did not join (one an admin joined by hand): it stays in the domain, and
only a hand uninstall of the agent on it still makes the PC leave.

The code: `src/capabilities/domain/` (decisions in `engine.rs` and `rules.rs`, tested on
Linux with a fake PC and a fake server) and `src/platform/win/domain.rs` (the Windows calls).

**Trying it on a Windows VM** (the Windows part is compile-checked only):

* Watch: `C:\ProgramData\SMP\logs` (lines starting `domain:`; `RUST_LOG=debug` shows each wait
  for the restart), `C:\ProgramData\SMP\domainjoin.json` (pending join: uptime, boot time,
  `restart_requested`), Event Viewer -> Windows Logs -> System, event 1074 (the planned restart, reason
  "Operating System: Reconfiguration (Planned)", user SYSTEM), and `reg query
  "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon" /v SyncForegroundPolicy`.
* Simulate: with someone logged on, the log keeps saying it waits. Log off (or sign out the RDP
  session): the restart follows within 30 s. For the nightly rule set the server's `reboot.nightly`
  to a time a few minutes ahead, lock the screen and leave it alone for 10 minutes; a disconnected
  RDP session needs 15 minutes. An unlocked session must never be restarted.
* After the restart: `nltest /dsgetdc:<domain>`, `Test-ComputerSecureChannel` (admin), and a domain logon.
  For `trust_broken`: reset the computer account's password on the DC, then wait up to 30 minutes
  (and make one logon attempt, so the secure channel has a status).

## Guest accounts

Shared accounts with a fixed password must leave nothing on the PC. When the server's `classroom` section
carries `"guest_group_sid"` (the SID of the SMP-Guests group; an older server sends none, then nothing happens),
the agent checks the logged-on user's own logon token against that group, once per session. A user in the group
is recorded in `C:\ProgramData\SMP\guest-profiles.json`; their Windows profile is deleted (`DeleteProfileW`) at
the agent's start, about 10 s after they log off, and every minute while anything is still pending. Only users
recorded that way are ever deleted, and never one who is logged on. A guest session the agent never saw (agent down,
group not known yet) is caught by the optional `"guest_sids"` of the same section (the SIDs of all guest users of the
school, at most 10000): in every pass a profile on the PC (`ProfileList`) with one of these SIDs is deleted too, unless
that user is logged on. The list is kept in `guest-profiles.json` like the group, so a boot without the server still
wipes; an answer without it clears it, and invalid entries are ignored. A SID that leaves the list (the guest was
deleted on the server) is recorded like a seen guest first, so a profile of it still on the PC is deleted once. The
server sends these keys whether or not Monitoring is on for the school (then in a `classroom` section with
`"active": false`; an older server sent them only while it was on). Log: `guest profile ... wiped` in agent.log.

## Power actions

Teachers' one-shot actions from the Monitoring page arrive in the `classroom` config section
(`actions`, only for agents that report the capability; a 1.1.x agent gets none). The agent
acknowledges an action first and runs it only if the server took the acknowledgement, so a restart
never repeats. An action older than 2 minutes is dropped by the server.

| Action | What the agent does |
|---|---|
| shut down, restart | `InitiateShutdownW`, forced, no grace period |
| sign out | `WTSLogoffSession` on the session at the screen |
| open a link | starts the browser as the signed-in user (their token, environment and `winsta0\default`), never as SYSTEM; only `http(s)` links, passed as one argument. The teacher picks Edge, Chrome or Firefox (a browser that isn't installed, and "default", open the link through Explorer, so the user's default browser) |
| wake | broadcasts a Wake-on-LAN magic packet for each MAC in the order (UDP to `255.255.255.255:9`, so only this PC's own network); invalid MACs are skipped and logged |

- **Markers:** the agent reports `power` (shut down, restart), `logoff`, `open_url` and `wol` in
  its heartbeat's `capabilities`; the server sends an action only to an agent that reports its marker.
- **Wake:** a sleeping PC can't take an order, so the server gives the `wake` action to up to 2 online
  PCs of the sleeping PC's network that report `wol`, with the MACs to wake (at most 200 per action).
- **Unknown actions:** a kind this agent doesn't know is logged once and left unacknowledged.

The code: `src/capabilities/power/` (actions, `launch.rs` link rules, `wol.rs` the packets, tested on
Linux) and `src/platform/win/power.rs` (the Windows calls).

## Registry values

The server's `registry` section (sent only to agents that report the `registry` capability) is a list of HKLM values, text or number. The agent writes them and saves what was there before in `registry_values.json` (state folder) first; when a value leaves the list, the policy ends, or the agent is uninstalled, the old value is put back, unless someone changed it since. Values SMP manages itself and values of other types (binary, expandable text) are skipped; keys are never deleted. Log: `registry:` lines in agent.log.

- **Skipped, SMP's own:** `HKLM\SOFTWARE\SMP` (also under `WOW6432Node`), the `SMPAgent` service key, the DNS resolver's and browsers' policy values and the lock screen's Ctrl+Alt+Del policies (`capabilities/dns/policies.rs`, `capabilities/lock/ctrl_alt_del.rs`).
- **Limits:** text up to 2047 characters, names up to 255; an item the agent can't read, a repeated value or a bad one is skipped and logged, the others still apply.
- **Restore:** the old value comes back only if the value still holds what SMP wrote; a value that did not exist is deleted. While SMP can't be reached the values stay as they are.
- **Needs:** the `registry` capability; a 1.1.x agent doesn't report it, so it never gets the section.
- The code: `src/capabilities/registry_values/` (decisions, tested on Linux) and `src/platform/win/registry_values.rs` (HKLM).

## How it works

```
                      C:\Program Files\SMP\smp-agent.exe
 ┌───────────────────────────── session 0 ─────────────────────────────┐
 │ service (SYSTEM): join -> heartbeat (long poll) -> capabilities:     │
 │   screen (uploads JPEGs), lock, remote, power, software (installers),│
 │   registry values, files, dns, domain, tunnel (WireGuard), updates   │
 └──────────────┬──────────────────┬────────────────────────────────────┘
                │ private named pipes (SYSTEM/admins only, checked process id):
                │ requests/answers │ remote control input (one way)
 ┌──────────────┴──────────────────┴─ user's session ──────────────────┐
 │ session-helper (SYSTEM, on the user's desktop): tray icon,           │
 │   screen capture of the primary display (+ pointer) + shrink + JPEG, │
 │   lock screen over every monitor + keyboard/mouse block,             │
 │   the teacher's input (SendInput)                                    │
 └──────────────────────────────────────────────────────────────────────┘
```

- **Why a helper:** Windows services run in session 0, which has no screen. The
  service starts the helper in whoever's session is in front of the screen (the
  console, or a remote desktop session if nobody sits at the console) and replaces it
  when users log off/on. The helper runs as SYSTEM, not as the student, so a student
  can't kill it (to hide the icon) or tamper with it (to show the teacher a fake
  screen).
- **Heartbeat:** the agent sends its config version and the server holds the answer
  until something changes (max ~25 s). A teacher opening the Monitoring page reaches
  every PC in the room within a second, with one idle HTTPS request per PC meanwhile.
  Each heartbeat also reports the computer's own IP (the one it uses to reach SMP, so it's
  right behind a NAT too), so moving between rooms/VLANs works. It also reports the console
  user's SID (`user_sid`) and, for a local (non-domain) account only, `user_local_admin`
  (true/false: the logon token holds BUILTIN\Administrators `S-1-5-32-544`, nested groups
  included; a UAC-filtered administrator still counts); both are left out when unknown.
  The server uses `user_local_admin` only if its directory setting `local_admins_are_staff`
  is on.
- **Monitoring traffic** (schools often have 100 Mbps): nothing at all unless someone
  has the room open. Then a 480 px JPEG thumbnail every 5 s (15-40 KB; a room of 30
  PCs is about 1-2 Mbit/s), an unchanged screen costs an empty request, and only the
  one PC a teacher enlarged sends a 1600 px picture every 2 s. All of these numbers are
  SMP settings (school-wide) and `classroom` policies (per room / lesson schedule).
- **Aspect ratio:** the picture keeps the screen's shape (16:9, 16:10, 4:3, 1:1, ...);
  only the primary display is captured.
- **How the screen is read** (`platform/win/capture.rs`): DXGI Desktop Duplication first,
  which shows what the display really shows, also a full-screen game that GDI sees as black or
  stale; GDI is the fallback (no GPU device, a rotated screen, remote desktop quirks). The lock
  screen and UAC prompts (the secure desktop) can't be captured by either.
- **Screen lock:** the config's `classroom` section carries `"lock": {"message": ...,
  "logo": {"sha256", "size", "url"}}` while the PC is locked (nothing otherwise). The
  logo (a PNG) is downloaded once with a signed request and kept in memory by its
  SHA-256; the lock doesn't wait for it (SMP's logo until it's there). The helper shows
  a topmost window over the whole virtual screen (every monitor), puts itself on top
  again every half second, and blocks input with low-level keyboard and mouse hooks on a
  thread of their own (`platform/win/lock_window.rs`, `input_block.rs`). A full-screen game
  draws past every topmost window until it loses the focus, so a foreground window of another
  program that covers a whole monitor is minimized and the lock takes the focus.
- **Remote control:** the teacher's browser and SMP talk over a WebSocket; the agent
  keeps to signed HTTP, like everything else. While `classroom.remote` is in the config,
  one thread captures the screen with the pointer every `interval_ms` (200 = 5 pictures a
  second) and uploads it when it changed; another asks for the teacher's input with a
  long poll (answered as soon as there is some) and hands it to the helper over a second
  pipe, so a click never waits behind a capture. Mouse positions are 0..65535 across the
  primary screen; keys are scan codes, typed through the PC's own layout
  (`capabilities/remote/`, `platform/win/input_inject.rs`). These requests can repeat
  within a second, so each carries a request number in its signed URL (`?n=`): identical
  requests would otherwise have identical signatures, which the server refuses as replays.
  Blocking the student's input reuses the lock's keyboard/mouse hooks, which then let
  through only injected events that Windows doesn't mark as injected by a lower-integrity
  process and that carry the helper's random stamp (put on every event it injects for the
  teacher, drawn again for every block; readable by the window that gets the input, so it
  is only the second check); the helper alone decides what is blocked
  (`platform/win/helper.rs`, `Blocking`; `input_block.rs`). While input is blocked (also
  during a lock) the helper switches the screen back to the user's own desktop whenever
  it is on another one (one a program made), every 250 ms.
- **What the screen really shows:** while a lock is wanted or the room is watched, the
  lock capability asks the helper every 2 s (`STATUS` on the pipe: the lock window and the
  input block are up; the screen is on a desktop a program made) and reports it to SMP
  (`POST /api/v1/classroom/agent/screen-state`) when it changes and every minute while it
  says something. SMP marks a locked PC whose lock didn't come up, and a PC on another
  desktop (where the pictures and the lock don't reach). A server without the endpoint
  answers 404 and nothing else happens. The service starts the helper from its own program
  file (`platform::own_program`): during an update's hand-over the file at its path is
  already the new version, which may not speak the same pipe protocol, so then it starts
  the renamed old one, or none until the update's restart.
  Traffic: only the one controlled PC, about 2-6 Mbit/s at 5 pictures a second while the
  screen changes, almost nothing while it doesn't.

## Layout

```
agent/
  Cargo.toml                    workspace (one crate for now)
  Dockerfile.build              Rust + MinGW: builds the Linux binary and the Windows .exe
  .cargo/config.toml            Windows cross-compiling settings
  tools/make_tray_icons.py      the tray icons and the lock screen's SMP logo
  (../tools/fetch-wintun.sh     downloads the prebuilt wintun.dll, see "Device tunnel")
  smp-agent/
    assets/                     tray icons (grey/colour, 16-32 px), lock-logo.png
    src/
      main.rs                   commands: join | run | status | install | uninstall | ...
      core/                     platform-independent, unit-tested on Linux
        identity.rs             the device's P-256 key, fingerprint, request signing
        state.rs                agent.json: server, wrapped key, certificate pin, device id
        tls.rs                  which server certificates are accepted (CAs, pinning; strict on the LAN)
        route.rs                hybrid HTTPS: LAN address, probing, the resolver (LAN first),
                                the server name's last good addresses
        api.rs                  signed requests to the server: JSON, screen frames,
                                downloads (updates, the lock logo, installers; resumable)
        runner.rs               join -> wait for approval -> heartbeat loop
        presence.rs             logged-in user and own address, checked every second
        watchdog.rs             restarts the agent after 15 minutes without the server
        update.rs               update.json: an update in progress, confirmed or failed
        capability.rs           the Capability trait every feature implements
        sysinfo.rs              hostname, MAC, OS, logged-in user
      capabilities/
        mod.rs                  the list of capabilities this build runs
        screen/                 monitoring: config, timing, uploads (mod.rs),
                                shrink + JPEG (encode.rs), where pictures come from (source.rs)
        lock/                   screen lock: config, logo download (mod.rs),
                                logo PNG -> picture on the lock background (picture.rs)
        remote/                 remote control: config, picture and input threads (mod.rs),
                                input events, key codes -> scan codes (input.rs)
        software/               software deployment: the worker (mod.rs), config,
                                decisions + exit codes (plan.rs), software.json (local.rs),
                                reports (report.rs), a fake installer for Linux (fake.rs)
        dns/                    DNS resolver: config + dns.json (config.rs), wire format
                                (packet.rs), cache (cache.rs), routes/rules/rewrite (resolver.rs),
                                transports (upstream.rs), listeners (server.rs), control thread
                                (worker.rs), OS hooks + a fake (backend.rs), adapter and browser
                                policy decisions (adapters.rs, policies.rs), tests (tests.rs)
        tunnel/                 device tunnel: config (config.rs), WireGuard key (keys.rs),
                                registration (register.rs), LAN/public endpoint choice
                                (endpoint.rs), the adapter trait + a fake (tun.rs), the
                                tunnel itself (session.rs), the control thread (worker.rs),
                                embedded wintun.dll on disk (wintun_file.rs), tests (tests.rs)
        registry_values/        registry policy values: write, remember, put back (mod.rs), tests (tests.rs)
        files/                  My files: the sync pass (sync.rs), the three-way plan (plan.rs),
                                the folder (local.rs)
        guest/                  guest accounts: who to wipe (pending.rs), the worker (mod.rs)
        power/                  teacher actions: the worker, config, acknowledgement (mod.rs),
                                link rules + command line (launch.rs), Wake-on-LAN packets (wol.rs)
        domain/                 domain join: config (config.rs), the join data (blob.rs, wiped after use),
                                plain rules (rules.rs), domainjoin.json (store.rs), the signed requests
                                (api.rs), the OS trait (backend.rs), the state machine (engine.rs),
                                fakes + tests (fake.rs, tests.rs)
        update.rs               automatic updates
      platform/                 OS-specific bits behind one interface
        generic.rs              Linux (development, tests, demo PCs with a fake screen)
        helper_protocol.rs      service <-> helper messages (tested on Linux)
        log_file.rs             the service's log files, moved to .old at 5 MB (tested on Linux)
        state_dir.rs            which folder holds the identity and logs (C:\ProgramData\SMP,
                                or SMP-1, ... when someone else made that one; tested on Linux)
        win/                    Windows: service, session helper, capture, tray, lock window,
                                input block, input injection (remote control),
                                software (msiexec, registry, shutdown.exe),
                                the tunnel's Wintun adapter (tunnel.rs),
                                the DNS resolver's sockets, adapters and browser policies (dns.rs),
                                the domain join: offline join, sessions, restart (domain.rs),
                                shut down, sign out, open a link as the user (power.rs),
                                registry helpers (registry.rs), HKLM values for registry
                                policies (registry_values.rs), the user's files (userfiles.rs),
                                DPAPI, ACLs (mod.rs explains how they fit together)
```

How a request is signed, and why there is no token: see the comment at the top of
`core/identity.rs` and `server/smp/modules/agent/crypto.py` (they must match).

Rust notes for reading the code: everything runs on plain threads (no async runtime);
threads talk through channels (`std::sync::mpsc`) or a `Mutex`; things shared between
threads are in an `Arc`. Windows API calls are `unsafe` (Rust can't check what the
OS does with pointers), so each one is small and has a `SAFETY:` comment saying why
it's fine.

## Adding a capability

1. Create `src/capabilities/<name>.rs` (or a folder) with a type that implements
   `core::capability::Capability`: `name()` = its name in logs and the config section
   it reads (`section()` when that differs: the lock reads `classroom`),
   `apply_config()` called on every change (keep it fast: hand work to your own
   thread, like `screen` does), `stop()`.
2. Add it to `capabilities::all()`.
3. On the server, the matching module returns that section from
   `Module.agent_config()` (see [writing-a-module.md](writing-a-module.md), step 11).

## Building

For schools nothing is needed: `./install.sh` compiles the exe as part of the server
image (above). The first build takes a few extra minutes; after that Docker reuses the
compiled dependencies and rebuilds only when `agent/` changes. That stage and
`Dockerfile.build` pin the same toolchain; change both together.

For development, without the whole SMP stack: no Rust on the host is needed either;
everything builds in Docker with the pinned toolchain (`rust:1.100.0-slim-trixie` plus
the MinGW linker). A volume keeps the downloaded crates.

```sh
cd agent
docker build -t smp-agent-build -f Dockerfile.build .
docker volume create smp-cargo
docker run --rm -v smp-cargo:/cargo smp-agent-build chown $(id -u):$(id -g) /cargo
# The repository root is mounted (not just agent/): build.rs reads ../Version.toml
alias cargo-docker='docker run --rm --user $(id -u):$(id -g) -e CARGO_HOME=/cargo -v smp-cargo:/cargo -v "$PWD/..":/src -w /src/agent smp-agent-build cargo'

../tools/fetch-wintun.sh                                        # once: the tunnel's wintun.dll (optional)
cargo-docker test                                               # unit tests (Linux)
cargo-docker clippy --all-targets                               # lints, Linux
cargo-docker clippy --target x86_64-pc-windows-gnu              # lints, Windows code
cargo-docker build --release --target x86_64-pc-windows-gnu     # the Windows .exe
```

The exe is `target/x86_64-pc-windows-gnu/release/smp-agent.exe`. `fetch-wintun.sh` needs
`curl`, `unzip` and `sha256sum` on the host; without its DLL (`vendor/wintun/`) the exe
builds fine, with a build warning, and just has no tunnel adapter. `--network host` may be
needed in the `docker run` line when new crates have to be downloaded and containers have
no DNS.

GitHub Actions runs the test and both clippy lines (warnings as errors, with `wintun.dll`)
in the same image on every push to `main` and on pull requests
that change `agent/`: `.github/workflows/agent.yml`.

**Version:** the agent has no version in `Cargo.toml`. It is `[agent]` in
`../Version.toml` (the one file holding all SMP versions), compiled in by
`smp-agent/build.rs`: `smp-agent --version`, the heartbeats (Devices page) and the
download's `smp-agent.version` all show it. The build fails with a clear message if it
can't find the file; `SMP_VERSION_FILE=/path/to/Version.toml` points it elsewhere.

## Trying it on Linux

```sh
target/debug/smp-agent join --server https://<smp address>   # shows a fingerprint, waits
#   SMP -> Devices -> Waiting for approval: compare the fingerprint, Approve
SMP_AGENT_FAKE_SCREEN=1920x1080 target/debug/smp-agent run    # heartbeats + a test picture
target/debug/smp-agent status
```

`SMP_AGENT_STATE_DIR` changes where the identity is kept (default
`~/.local/state/smp-agent`), `SMP_AGENT_USER` the reported user, `SMP_AGENT_SID` that
user's reported SID (none by default; the heartbeat leaves the field out), `RUST_LOG=debug`
shows every picture sent ("thumb: 8049 bytes" / "thumb: unchanged"). There is no real
lock on Linux: a locked fake screen shows the lock picture (background and logo, no
text) and the log says "LOCKED", so locking can be tried on the Monitoring page too.
Remote control works too: the fake screen shows a black square where the teacher's
pointer is, and `RUST_LOG=debug` logs every input event. Several fake PCs
can run as containers with `--hostname LAB-PC02` and their own state directory.
The tunnel runs with a fake adapter on Linux: with the `wg` gateway up and the tunnel
switched on for the test PC in SMP, the PC registers its key, gets its address and holds
a real WireGuard handshake with the gateway (the Devices page and `wg show` show it);
only the packets of a real adapter are missing. `RUST_LOG=smp_agent=debug` shows the
details. The unit tests, `cargo-docker test tunnel`, run the whole tunnel on loopback
against a mock gateway.
`SMP_AGENT_FAKE_SOFTWARE=1` pretends to install software (nothing runs; the log says what
would, and SMP shows the results), `SMP_AGENT_FAKE_SOFTWARE_EXIT=1603` makes every
installation fail with that exit code.

## License

AGPL-3.0-or-later, like the rest of SMP: see [LICENSE](../LICENSE) and
[NOTICE](../NOTICE) in the repository root (`smp-agent --help` shows the notice too).
The exe includes the jpeg-encoder crate: this software is based in part on the work
of the Independent JPEG Group, and boringtun (BSD-3-Clause) for the tunnel; it carries
Wintun's prebuilt `wintun.dll` under its own licence. Their notices and conditions:
[THIRD-PARTY.md](../THIRD-PARTY.md).
