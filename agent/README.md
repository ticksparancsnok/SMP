# SMP agent

The small program that runs on each school PC. The SMP server manages the PC through
it, once an admin approves the PC.

One `smp-agent.exe` (about 4 MB, nothing else to install) does everything. What it does
depends on the command it is started with.

## What it does

- Reports to the server with a regular heartbeat.
- Shows the screen to the teacher, and can lock the screen.
- Lets a teacher use the PC remotely.
- Does what a teacher asks once: shut down, restart, sign out, open a link in the user's browser. It can also wake sleeping PCs of the same network (Wake-on-LAN).
- Sets Windows registry values (HKLM) that a policy lists, and puts the old values back when the policy ends.
- Installs software the admin chose.
- Blocks sites, with a local DNS resolver that sends every lookup to the school's sinkhole.
- Opens a WireGuard tunnel to the school's gateway (when the server turns it on).
- Joins the PC to the school's domain (when the server turns it on).
- Updates itself.

## Getting the exe

Every SMP server offers its own matching agent, no sign-in needed:

```
https://<smp address>/downloads/smp-agent.exe
```

In SMP, **Devices -> Agent for Windows** shows this link, the version, the SHA-256
checksum and the install command with your server's address filled in.

## Installing on a PC (Windows 10/11)

1. Download the exe on the PC.
2. Open a command prompt **as administrator** and run:

   ```
   smp-agent.exe install
   ```

   The agent built by SMP already knows its server. To name one yourself, or a building:

   ```
   smp-agent.exe install --server 192.168.1.10
   smp-agent.exe install --server 192.168.1.10 --building <id or name>
   ```

3. It prints the PC's fingerprint, such as `DBF0-7132-FE3D-8381-6739`.
4. In SMP, open **Devices -> Waiting for approval**, compare the fingerprint, click
   **Approve** and choose the room.
5. Within a few seconds the PC shows as online.

Double-clicking `smp-agent.exe` (no arguments) opens a small install form instead.
Running `install` again with a newer exe upgrades it and needs no new approval.

## Uninstalling

As administrator on the PC:

```
smp-agent.exe uninstall
```

It removes everything the agent set up: service, settings, identity, logs and program folder.
A PC that joined SMP's domain leaves it first. Or delete the PC in **Devices** and
the agent removes itself.

## Updates

Installed agents update themselves to the version their SMP server offers
(`[agent]` in `Version.toml`). Nobody has to visit the PCs again. Admins can switch
this off in **Settings -> Device agents**.

## Building it

School installs need nothing: `./install.sh` builds the exe into the server image.

For development, everything builds in Docker with the pinned toolchain. You need no Rust
on the host.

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

The exe is `target/x86_64-pc-windows-gnu/release/smp-agent.exe`.

- The agent's version is `[agent]` in `../Version.toml`. It is not in `Cargo.toml`.
- `fetch-wintun.sh` needs `curl`, `unzip` and `sha256sum`. Without the DLL the exe still
  builds, but has no tunnel adapter.
- Add `--network host` to the `docker run` line if new crates must be downloaded and the
  containers have no DNS.

## Trying it on Linux

```sh
target/debug/smp-agent join --server https://<smp address>   # shows a fingerprint, waits
#   SMP -> Devices -> Waiting for approval: compare the fingerprint, Approve
SMP_AGENT_FAKE_SCREEN=1920x1080 target/debug/smp-agent run    # heartbeats + a test picture
target/debug/smp-agent status
```

There is no real screen or lock on Linux, so the agent sends a test picture. Useful settings:

| Setting | What it does |
|---|---|
| `SMP_AGENT_STATE_DIR` | Where the identity is kept (default `~/.local/state/smp-agent`) |
| `SMP_AGENT_USER` | The user name reported to SMP |
| `SMP_AGENT_SID` | The user's reported SID (none by default) |
| `SMP_AGENT_FAKE_SOFTWARE=1` | Pretends to install software; the log says what would run |
| `SMP_AGENT_FAKE_SOFTWARE_EXIT=1603` | Makes every installation fail with that exit code |
| `RUST_LOG=debug` | Logs every picture sent and every remote input event |

## Read more

Everything else is in [docs/agent.md](../docs/agent.md), the agent reference:

- Installing and the approve step, the tray icon, screen lock, remote control
- Updates, Staying connected, Hybrid HTTPS
- Device tunnel (WireGuard), DNS resolver, Allow-only mode, What the filter can't catch
- Software, My files, Domain join, Guest accounts
- How it works, Layout, Adding a capability

More guides:

- [docs/security.md](../docs/security.md): how SMP is secured.
- [guides/](../guides/README.md): the guides for schools.

## License

AGPL-3.0-or-later, like the rest of SMP: see [LICENSE](../LICENSE) and
[NOTICE](../NOTICE) in the repository root (`smp-agent --help` shows the notice too).
The exe includes the jpeg-encoder crate: this software is based in part on the work
of the Independent JPEG Group, and boringtun (BSD-3-Clause) for the tunnel; it carries
Wintun's prebuilt `wintun.dll` under its own licence. Their notices and conditions:
[THIRD-PARTY.md](../THIRD-PARTY.md).
