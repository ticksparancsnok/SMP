# The device tunnel gateway (`wg`)

Phase 4 of `docs/plans/domain-tunnel-roadmap.md`. Opt-in: nothing here runs unless the compose profile `tunnel` is enabled.

## What it is

`wg` is a container that ends the WireGuard tunnels of approved PCs. It uses the Linux kernel's WireGuard (interface `wg0`), has no list of its own, and does only what the SMP server tells it in `peers.json`:

- which PCs may connect (public key and tunnel address, one `/32` each), and
- what they may reach (`allow` list).

Everything else is dropped. The gateway's private key is created on first start and lives only in the `wgdata` Docker volume: not in `.env`, not in the shared volume, not in logs. The server never sees it; the gateway reports only its public key.

Start it with `docker compose --profile tunnel up -d` (or `COMPOSE_PROFILES=...,tunnel` in `.env`; settings in `.env.example`). Until the server writes the first `peers.json` the gateway runs with no peers and drops everything.

## Host requirements

- **The `wireguard` kernel module on the Docker host.** Linux 5.6 and newer include it; check with `sudo modprobe wireguard && lsmod | grep wireguard`. The container cannot load it. If it is missing the container prints `NOT STARTED: cannot create the wg0 interface ... the Docker host has no WireGuard kernel support` and waits (it reports unhealthy). There is no userspace fallback in this phase. The host also needs `nf_tables` (every current kernel has it).
- A **rootful Docker** engine, as for the rest of SMP. The service gets `NET_ADMIN` (create `wg0`, set peers, load nftables rules) and `DAC_OVERRIDE` (read and write the shared volume as root without owning it), and nothing else: all other capabilities are dropped, it is not `privileged`, it does not use the host network, and its root file system is read-only.
- **A UDP port** (`SMP_WG_PORT`, default 51820) published on the server. For PCs **inside** the school nothing needs opening beyond that port being reachable on the server's LAN address. For PCs **outside** the school, set `SMP_WG_PUBLIC_UDP_PORT` (needs the `frp` profile): `frpc` then forwards that UDP port of the VPS to the gateway. That port must be allowed in the VPS's `frps` `allowPorts` and in both firewalls of the VPS; see `docs/frps-vps.md`, "Later phases".
- A **tunnel subnet** (`SMP_WG_SUBNET`, default `10.77.0.0/16`) that does not overlap `SMP_DOCKER_SUBNET` or the school's LAN. The gateway refuses to start when the subnet overlaps the network it is attached to.

## The contract with the server

Two files in the `wgshared` Docker volume (`/wg-shared` in the `server` container, `/shared` in the gateway). Both are written atomically (temporary file, then rename).

**`peers.json`, written by the server.** The gateway polls it every 5 seconds (sha256 of the content):

```json
{
  "version": 12,
  "subnet": "10.77.0.0/16",
  "gateway_address": "10.77.0.1",
  "port": 51820,
  "peers": [{"public_key": "<base64>", "address": "10.77.0.20"}],
  "allow": ["172.31.255.10,tcp,389", "172.31.255.0/24,udp,53", "172.31.255.10,icmp,any"]
}
```

- `subnet` and `gateway_address` win over `SMP_WG_SUBNET` once a valid file has been read; the gateway re-addresses `wg0` if they change. `port` is informational for the agents: the gateway always listens on 51820 inside its container (the published port is `SMP_WG_PORT`).
- Each peer becomes `PublicKey` + `AllowedIPs = <address>/32`: no endpoint (the PC dials in), no preshared key. On each change the peer set is replaced completely (`wg syncconf`), so **a peer removed from the file is cut off at the next poll** (within about 5 seconds), keys and all.
- `allow` entries are `<ip-or-cidr>,<tcp|udp|icmp|any>,<port|any>`. `icmp` and `any` need the port `any`. An entry that does not parse is skipped and logged (fewer rights, never more); everything else in the file is still applied.
- A missing, half-written or invalid file (bad JSON, bad key, address outside the subnet, duplicate peers, subnet overlapping the container's network) is ignored: the last good state stays, and the reason is logged once per change. The gateway does not accept a file it cannot fully validate.

**`status.json`, written by the gateway** at start and then about every 10 seconds (and right after each change):

```json
{
  "gateway_public_key": "<base64>",
  "updated": 1795872915,
  "peers_version": 12,
  "peers": {"<public_key>": {"last_handshake": 1795872910, "rx": 2948, "tx": 1612}}
}
```

`last_handshake` is a Unix time (0 = never); `rx`/`tx` are bytes received from / sent to that peer. `peers_version` is the `version` of the last `peers.json` the gateway applied (0 before the first). The container's health check requires `wg0` to exist and `status.json` to be less than 40 seconds old.

## The firewall model

nftables, table `inet smp_wg`, rebuilt and loaded atomically on every `peers.json` change (`wg/nft-ruleset.sh`; the generated rules are checked with `nft -c` first, and the previous ruleset stays if nft refuses the new one). Default is **drop** for everything arriving through `wg0`:

| Direction | Rule |
|---|---|
| input, from `wg0` | A packet whose source is not a current peer's address is dropped (WireGuard's `AllowedIPs` already pins each key to its own `/32`; this is the second lock). Then: replies of established connections, and an **ICMP echo request to the gateway's own address** (so an agent can test the tunnel). Nothing else: no DNS yet (Phase 5 adds it here), no other port. |
| forward, from `wg0` | `wg0` to `wg0` is dropped (**no PC to PC**). Non-peer sources dropped. Then **only** the `allow` entries, matched on every packet, so removing an entry also ends connections that are already running. Everything else is dropped. |
| forward, to `wg0` | Only replies of connections that a PC started (established/related). Nothing on the school network can open a connection to a PC through the tunnel. |

There is **no NAT** (no masquerade): the tunnel address stays the device's identity, which later per-device DNS policy and per-room rules depend on.

Consequence for the destinations (the DC and DNS containers of the later phases, or any host you put in `allow`): they must have a **route to the tunnel subnet via the gateway container**, otherwise their replies go to their default gateway and the connection never completes. Phases 5 and 6 add that route to the containers they introduce. For a test: `ip route add 10.77.0.0/16 via <gateway container address>` in the destination (it needs `NET_ADMIN` to do that).

## Inspecting it

```sh
docker compose --profile tunnel ps wg                  # healthy?
docker compose --profile tunnel logs wg                # start-up, applied versions, ignored files
docker compose --profile tunnel exec wg wg show        # peers, handshakes, transfer
docker compose --profile tunnel exec wg nft list ruleset
docker compose --profile tunnel exec wg cat /shared/peers.json /shared/status.json
```

## Troubleshooting

- **`NOT STARTED: ...`** in the logs: the message says what is wrong and the fix; then `docker compose --profile tunnel up -d` recreates the container.
  - *cannot create the wg0 interface ... no WireGuard kernel support*: `sudo modprobe wireguard` on the host (make it permanent in `/etc/modules-load.d/`).
  - *cannot create ... NET_ADMIN*: the service was started without its compose settings.
  - *SMP_WG_SUBNET overlaps ...*: pick another range.
  - *the firewall could not be loaded*: `sudo modprobe nf_tables` on the host.
- **No peers, "waiting for /shared/peers.json"**: the SMP server has not written the file (tunnel not enabled in SMP, or no approved device yet). Check `ls -l /wg-shared` in the `server` container. The server runs as an unprivileged user, so its image must own `/wg-shared`.
- **"ignoring /shared/peers.json ... : <reason>"**: the file was refused; the old state is still in force. Fix what the server writes.
- **A PC has no handshake** (`last_handshake` 0): the UDP port is not reachable (school firewall, VPS `allowPorts`/firewall, wrong `SMP_WG_PUBLIC_UDP_PORT`), or the PC uses a key that is not in `peers.json`. The gateway never answers an unknown key.
- **Handshake but no ping to the gateway address**: the PC's tunnel address must equal the file's `address`, and its allowed IPs must include the gateway address.
- **The tunnel works but a destination does not answer**: see the route requirement above, and check that an `allow` entry matches (protocol and port).
- **PC to PC does not work**: by design.
- The gateway re-creates `wg0` and its firewall on every container start. If `peers.json` is missing at that moment it starts with no peers; it never keeps peers from before.

## Not covered here

The agent side (key registration, endpoint choice), server-side allocation of addresses, DNS over the tunnel (Phase 5) and the domain controller (Phase 6) are separate phases.
