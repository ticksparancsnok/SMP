# The device tunnel gateway (`wg`)

Phases 4 and 5 (gateway side) of `docs/plans/domain-tunnel-roadmap.md`. Opt-in: nothing here runs unless the compose profile `tunnel` is enabled.

## What it is

`wg` is a container that ends the WireGuard tunnels of approved PCs. It uses the Linux kernel's WireGuard (interface `wg0`), has no list of its own, and does only what the SMP server tells it in `peers.json`:

- which PCs may connect (public key and tunnel address, one `/32` each), and
- what they may reach (`allow` list).

Everything else is dropped. The gateway's private key is created on first start and lives only in the `wgdata` Docker volume: not in `.env`, not in the shared volume, not in logs. The server never sees it; the gateway reports only its public key.

Start it with `docker compose --profile tunnel up -d` (or `COMPOSE_PROFILES=...,tunnel` in `.env`; settings in `.env.example`). Until the server writes the first `peers.json` the gateway runs with no peers and drops everything.

## Host requirements

- **The `wireguard` kernel module on the Docker host.** Linux 5.6 and newer include it; check with `sudo modprobe wireguard && lsmod | grep wireguard`. The container cannot load it. If it is missing the container prints `NOT STARTED: cannot create the wg0 interface ... the Docker host has no WireGuard kernel support` and waits (it reports unhealthy). There is no userspace fallback in this phase. The host also needs `nf_tables` (every current kernel has it); the DNS feature below uses NAT in the `inet` table, which needs **Linux 5.2 or newer** (WireGuard itself needs 5.6 or a backport, so this is rarely a limit).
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
| input, from `wg0` | A packet whose source is not a current peer's address is dropped (WireGuard's `AllowedIPs` already pins each key to its own `/32`; this is the second lock). Then: replies of established connections, and an **ICMP echo request to the gateway's own address** (so an agent can test the tunnel). Nothing else: no other port. DNS is **not** accepted here either: it is redirected before routing and arrives in the forward chain (below). |
| forward, from `wg0` | `wg0` to `wg0` is dropped (**no PC to PC**). Non-peer sources dropped. Then, when DNS is on, exactly one flow: UDP and TCP to the DNS upstream's address and port **that conntrack marked as DNATed** (`ct status dnat`). Then **only** the `allow` entries, matched on every packet, so removing an entry also ends connections that are already running. Everything else is dropped. |
| forward, to `wg0` | Only replies of connections that a PC started (established/related). Nothing on the school network can open a connection to a PC through the tunnel. |

### The one NAT exception: DNS

Apart from DNS there is **no NAT** (no masquerade): the tunnel address stays the device's identity, which per-room rules depend on.

DNS is the exception because the sinkhole (`dns-sinkhole`, CoreDNS on UDP and TCP 1053 inside the Docker network) has no route back to the tunnel subnet. Plain DNAT would deliver the query, but the answer would leave through the sinkhole's default gateway and never reach the PC. So, for this flow only:

1. `prerouting` (chain `dns_dnat`): a packet from `wg0`, whose source is a current peer, to the **gateway's own tunnel address**, UDP or TCP port 53, is DNATed to `<sinkhole address>:1053`.
2. `forward`: the packet is accepted only if it goes to that address and port **and** was DNATed; the anti-spoofing drop and the `wg0` to `wg0` drop come first.
3. `postrouting` (chain `dns_snat`): the same flow (peer source, destination sinkhole port 1053, DNATed, leaving through anything but `wg0`) is masqueraded, so the sinkhole sees the gateway container's Docker address and answers it. Replies are un-NATed by conntrack and go back through the tunnel.

Consequences: the sinkhole's logs show the gateway's address, not the PC's tunnel address, for these queries. Per-device DNS policy therefore cannot use the source address of this path; it needs the device id carried in the query (Phase 5, agent side). Nothing else is translated: any other destination or port from a PC stays dropped, and so does a direct query to `sinkhole:1053` that was not DNATed. UDP and TCP both work (a truncated UDP answer is retried over TCP by the resolver).

The feature does not depend on `peers.json`; with no peers nobody can use it, because the source must be a peer.

**`SMP_WG_DNS_UPSTREAM`** (`.env`, default `dns-sinkhole:1053`): `host:port`, the host a DNS name or an IPv4 address, the port 1 to 65535. A **set but empty** value switches the feature off: no NAT rules at all, the ruleset is exactly as without Phase 5. An invalid value stops the gateway with `NOT STARTED: SMP_WG_DNS_UPSTREAM ...`. A name is resolved with Docker's embedded DNS at start and on **every 5-second poll**; when the address changes (the sinkhole container was recreated) the ruleset is reloaded atomically (`nft -c` first, previous ruleset kept if nft refuses). While the name does not resolve, the DNS rules stay out and the gateway keeps running (logged once per change); they return when it resolves again. An address inside the tunnel subnet, loopback or multicast is refused (it would loop).

Consequence for the destinations (the DC and DNS containers of the later phases, or any host you put in `allow`): they must have a **route to the tunnel subnet via the gateway container**, otherwise their replies go to their default gateway and the connection never completes. Phases 5 and 6 add that route to the containers they introduce. For a test: `ip route add 10.77.0.0/16 via <gateway container address>` in the destination (it needs `NET_ADMIN` to do that).

## Testing DNS with dig

On a PC with the tunnel up (or from any host with a WireGuard peer in `peers.json`), query the gateway's tunnel address, with the default `10.77.0.1` as an example:

```sh
dig @10.77.0.1 example.com          # UDP
dig +tcp @10.77.0.1 example.com     # TCP (large answers, fallback after a truncated UDP answer)
```

A blocked name returns the block page address, an allowed one the real address. On the server: `docker compose logs dns-sinkhole` shows the queries with the gateway container's Docker address as the source (the masquerade). `docker compose --profile tunnel exec wg nft list ruleset` must show the chains `dns_dnat` and `dns_snat`, and the gateway log the line `DNS: queries to 10.77.0.1 port 53 from the tunnel go to <ip>:1053 (masqueraded)`.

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
- **DNS: no answer from the gateway address.** Check in this order: the tunnel itself (`ping` the gateway address); `docker compose --profile tunnel logs wg | grep DNS` (`does not resolve (yet)`: the `dns-sinkhole` container is down or not in the same Docker network; `cannot be used`: the name points into the tunnel subnet; `could not load the rules`: the host kernel lacks NAT in the `inet` table, Linux 5.2+ is needed, and the rest of the gateway keeps working); `SMP_WG_DNS_UPSTREAM` is not set empty by accident (`docker compose --profile tunnel exec wg env | grep DNS`); the sinkhole itself answers on its port 1053 (`docker compose ps dns-sinkhole`). The PC's source address must be in `peers.json`.
- **A recreated sinkhole is not picked up**: wait one poll (5 seconds); `docker compose --profile tunnel logs wg` shows `DNS upstream ... is <new address>`.
- **PC to PC does not work**: by design.
- The gateway re-creates `wg0` and its firewall on every container start. If `peers.json` is missing at that moment it starts with no peers; it never keeps peers from before.

## Not covered here

The agent side (key registration, endpoint choice), server-side allocation of addresses, the agent-side DNS resolver (Phase 5) and the domain controller (Phase 6) are separate phases.
