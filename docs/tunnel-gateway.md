# The device tunnel gateway (`wg`)

Phases 4, 5 and 6 (gateway side) of `docs/plans/domain-tunnel-roadmap.md`, and, for instances with several units, the section "Several units on one gateway" below (Phase 11). Opt-in: nothing here runs unless the compose profile `tunnel` is enabled.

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
  "dc_route": "172.31.255.7",
  "ports": {"lan": 51820, "public_udp": 51820, "route": "frp"},
  "peers": {"<public_key>": {"last_handshake": 1795872910, "rx": 2948, "tx": 1612}}
}
```

`last_handshake` is a Unix time (0 = never); `rx`/`tx` are bytes received from / sent to that peer. `peers_version` is the `version` of the last `peers.json` the gateway applied (0 before the first). `dc_route` is the address of the domain controller container that the DC route currently points to (see below), or `null` when there is none or the DC feature is off. `ports` tells how the gateway is published, from its environment: `lan` is `SMP_WG_PORT`; `public_udp` is `SMP_WG_PUBLIC_UDP_PORT`, the VPS port `frpc` forwards to the gateway (`null`: none); `route` is `frp` or `direct` (`SMP_PUBLIC_ROUTE`, on a hybrid or online install) or `local` (no public route). The three fields are additions: a reader that does not know them ignores them, and the server treats a gateway without `ports` (an older one) as "unknown" and skips the port checks below. The container's health check requires `wg0` to exist and `status.json` to be less than 40 seconds old.

## Several units on one gateway (`peers.json` v2)

> **Multi-unit (several schools on one instance) is still being tested and is not stable yet.** Use a single-unit install for production.

One `wg0`, one key, one UDP port serve several units (schools); each unit has its own tunnel subnet, peers, allow list, domain controller and DNS upstream, and the firewall keeps a unit's PCs to their own unit's destinations. This is for instances that host several units and are **tunnel and DoH only** (no LAN mode). Wave 2 of `docs/plans/phase11-multiunit-dc2.md` writes this file from the server; nothing in the gateway needs a setting to switch it on.

**The switch is the file.** A `peers.json` with a `units` member is v2; one without is v1 (everything above, unchanged). The gateway follows the file in both directions at run time (a v1 file after a v2 file takes the single-unit setup back; see "Switching" below). An old gateway that reads a v2 file refuses it (`subnet` is missing) and keeps its last state, so a half-upgraded stack fails safe. In a v2 file the top-level `subnet`, `gateway_address`, `peers` and `allow` are **ignored**: do not write them.

```json
{
  "version": 21,
  "port": 51820,
  "units": [
    {
      "id": "school-a",
      "subnet": "10.77.1.0/24",
      "gateway_address": "10.77.1.1",
      "peers": [{"public_key": "<base64>", "address": "10.77.1.16"}],
      "allow": ["10.77.1.2,any,any"],
      "dc_ip": "10.77.1.2",
      "dc_host": "samba-dc-school-a",
      "dns_upstream": "dns-sinkhole-school-a:1053"
    },
    {
      "id": "school-b",
      "subnet": "10.77.2.0/24",
      "gateway_address": "10.77.2.1",
      "peers": [],
      "allow": ["10.77.2.2,any,any"],
      "dc_ip": "10.77.2.2",
      "dc_host": "samba-dc-school-b",
      "dns_upstream": "dns-sinkhole-school-b:1053"
    }
  ]
}
```

| Field | Required | Meaning |
|---|---|---|
| `version` | yes | Integer, as in v1 (`status.json` reports it as `peers_version`). |
| `port` | no | Informational, as in v1. |
| `units` | yes | Array, may be empty (then nobody is connected and `wg0` has no address). The order is not significant. |
| `units[].id` | yes | The unit's slug: lowercase letters, digits and hyphens, 1 to 32 characters, starting and ending with a letter or digit, unique in the file. It appears in logs and as the key in `status.json`. |
| `units[].subnet` | yes | The unit's tunnel network, `a.b.c.d/len`, prefix length 8 to 30, no host bits. Units' subnets must not overlap each other or any network the gateway container is attached to (the same rule as `SMP_WG_SUBNET`). A /24 per unit from a parent such as `10.77.0.0/16` is the intended use. The layout inside is the one of `allocator.py`: `.1` the gateway, `.2` to `.15` infrastructure, PCs from offset 16. |
| `units[].gateway_address` | yes | The gateway's address in this unit: a host address of `subnet` (not network, not broadcast). It is the address the unit's PCs ping and send DNS to. `wg0` gets one address `gateway_address/len` per unit. |
| `units[].peers[]` | yes (may be empty) | `{"public_key", "address"}` as in v1. The address must be a usable host address of **this unit's** subnet (not the gateway's). Public keys and addresses are unique across the **whole file**: a key cannot be in two units. Each peer becomes `PublicKey` + `AllowedIPs = <address>/32`. |
| `units[].allow[]` | no | The unit's allow entries, same syntax and same skip-and-log rule as v1. They apply to this unit's peers only. The server puts the unit's DC address in here (`<dc_ip>,any,any`), as in v1. |
| `units[].dc_ip` | no (`null` or absent: no DC route for this unit) | The unit's DC address for its PCs. It must lie **inside the unit's subnet** with a host offset below 16 (not the gateway's, not a PC's). No LAN mode in v2. |
| `units[].dc_host` | no | The unit's DC container (a DNS name or an IPv4 address); default `samba-dc-<id>`. Used only when `dc_ip` is set. |
| `units[].dns_upstream` | no (`null` or absent: **no DNS for this unit**) | `host:port` of the unit's own sinkhole. Unlike v1 there is no default and no environment fallback. |

A file is accepted **as a whole or not at all**: bad JSON or a wrong type, a bad `id`, duplicate ids, keys or addresses, overlapping or clashing subnets, a gateway or peer address outside its subnet, a bad `dc_ip` / `dc_host` / `dns_upstream` syntax. The last good state stays and the reason is logged once (`ignoring /shared/peers.json ...: unit b: ...`). Settings that cannot be judged from the file alone (a DC address in the wrong place, a name that does not resolve, an upstream inside a tunnel subnet) are handled like their v1 twins: that unit's DC route or DNS rules stay out, one log line with `[unit <id>]`, nothing else is affected.

What the environment still does in v2: `SMP_WG_PORT` (published port) and `SMP_WG_SUBNET` (only the address `wg0` has before the first file). **`SMP_DC_IP`, `SMP_WG_DC_HOST` and `SMP_WG_DNS_UPSTREAM` are the single-unit settings and are not used while a v2 file is in force.** In a multi-unit install set `SMP_WG_DNS_UPSTREAM=` (empty) so the gateway does not look for `dns-sinkhole` before the first file arrives.

### What the gateway does per unit

- **Addresses.** `wg0` carries one address per unit. On every file the missing ones are added and the ones no unit has any more are removed (the v1 address too), without touching the others.
- **Peers.** One `wg syncconf` with all peers of all units; a peer removed from its unit (or a removed unit) is cut off at the next poll, as in v1.
- **DC route.** Per unit, like the v1 route: `<dc_ip>/32 via <address of dc_host>` on `eth0`, resolved at start and on every 5-second poll, replaced when the container's address changes, removed while the name does not resolve, put back when a route goes missing. A unit that disappears from the file, or whose `dc_ip` changes, loses the old `/32`. The gateway container must share a Docker network with each unit's DC container (and sinkhole). Each DC container must hold its `dc_ip` as a `/32` on its own `eth0` and route its unit's tunnel subnet back **via the gateway's address on that network** (what `samba-dc/entrypoint.sh` does for the one DC today); no NAT. **Units must not share a DC container** (see below).
- **DNS.** Per unit, like the v1 DNS exception (DNAT of UDP/TCP 53 to the gateway address of the unit, masquerade for that flow, `ct status dnat` accept), resolved and reloaded per unit; the DNAT rule matches **the unit's own peers and the unit's own gateway address**, so it can only lead to the unit's own upstream. An upstream address inside any unit's tunnel subnet, loopback or multicast is refused for that unit.

### The isolation, and why it holds

One table (`inet smp_wg`), generated by `nft-ruleset.sh --units`. Every right is matched on the **unit's own peer set** (`peers_1`, `peers_2`, ... one named set per unit, filled from that unit's `peers` and nothing else), never on the global set. The global set `peers` (all peers) is only the anti-spoofing lock, exactly as in v1.

Why per-unit sets and not "source in the unit's subnet": a subnet match would trust an address range; the set trusts the exact list that also builds the WireGuard `AllowedIPs`, and the gateway checks (a second time in the generator) that each peer address lies in its own unit's subnet and appears once in the file. So the same list drives WireGuard (cryptokey routing pins a key to its `/32`, so a stolen key cannot claim a neighbour's address), the global spoofing lock and the unit's rights; there is no other place where "which unit is this packet from" is decided, and nothing is derived from address arithmetic at packet time.

For a packet from a PC, in this order:

1. `wg0` to `wg0`: **dropped** (no PC to PC, in a unit or across units).
2. Source not in the global `peers` set: dropped.
3. In `input` (to the gateway itself): only an echo request to **the PC's own unit's** gateway address. A PC that pings or sends DNS to another unit's gateway address gets nothing (that DNAT rule does not match it either).
4. In `forward`, for the PC's unit only:
   1. the DNS flow, if it was DNATed (by the unit's own rule) to the unit's own upstream;
   2. **a drop of everything toward the other units**: their subnets, and their gateway address, `dc_ip`, the address their DC route currently points to and their DNS upstream address;
   3. the unit's own `allow` entries;
   4. everything else is dropped.

Step 4.2 is defence in depth: even when the server writes an `allow` entry that covers another unit (a `10.77.0.0/16` entry, or the whole Docker network that holds every unit's DC and sinkhole container), the other unit's addresses stay unreachable, because the drop is evaluated before any `allow` entry of the unit. For the same reason two units must not share a DC container: its address is protected for each of them. Two units may point at the same sinkhole, because the DNS accept (4.1) comes before the drop and matches only flows that the unit's own rule DNATed. A DC route that changes (container recreated) reloads the ruleset, so the protected address follows.

Replies: the unit's DC replies come back as established connections. A connection started toward a PC is dropped, as in v1.

### Switching between v1 and v2

Both directions happen live, with no restart, when a valid file of the other kind arrives and applies:

- **v1 to v2:** `wg0` gets the units' addresses and loses the v1 one, the peers are replaced, the v1 DC route and DNS rules are removed (the v1 settings from the environment are not used any more), then each unit's DC route and DNS rules are set up on the next poll (a few seconds).
- **v2 to v1:** the units' DC routes are removed, `wg0` goes back to the single v1 address, the peers are replaced, the v1 DC route and DNS rules come back from the environment.
- A refused file changes nothing.

### What the server writes, and what it refuses (several units)

- The server writes v1 while the install has one unit, and v2 as soon as it has two. Each unit needs a tunnel `subnet` of its own in its tunnel settings: a unit without one has no tunnel (its PCs get no tunnel section), so two units never both default to `10.77.0.0/16`.
- With several units, saving the tunnel settings without a `subnet` is refused (`422 tunnel.subnet_required`), as is a subnet that overlaps another unit's (`422 tunnel.subnet_overlap`; the answer names only the subnet asked for, not the other unit). A subnet outside the private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`) is refused too (`422 tunnel.subnet_unusable`): a public network would take those addresses away from the internet for the tunnel PCs; a subnet saved before this check still loads, but must be changed before the settings can be saved again. A PC's WireGuard key that another device already holds, in this unit or another, is refused at registration (`409 tunnel.key_in_use`), because the v2 file can hold a key only once; two devices that registered the same key before this check keep it only in the unit where it was registered first. The unit the install-wide settings describe (the oldest one with no `ad_domain`) gets `dc_host` `samba-dc`, the other units `samba-dc-<slug>`. With any number of units a subnet that overlaps a docker network of SMP's own is refused (`422 tunnel.subnet_reserved`): `SMP_DOCKER_SUBNET`, and with several units also `SMP_UNIT_NETWORK_BASE` (docker-compose.yml passes both to the server; defaults `172.31.255.0/24`, `172.30.0.0/16`), because the gateway would ignore every later peer list. A unit that saved such a subnet before this check is left out of the v2 `peers.json` (logged; the other units keep their tunnel) and shows the problem `subnet_reserved`.
- If the subnets overlap anyway (e.g. set through the database), the server stops updating `peers.json` for every unit until it is fixed, and logs it once.
- `GET /api/v1/tunnel/gateway` has `problem`: `no_subnet`, `subnet_overlap`, `subnet_reserved`, `unit_id` (the unit's slug can't be a gateway id) or `null`. The tunnel settings page shows it.

### `status.json` in v2

All v1 members keep their meaning and position; `peers` is one map with the peers of **all** units, keyed by public key. `dc_route` at the top level is `null` in v2 (it is per unit). One member is added, **only while a v2 file is in force**:

```json
{
  "gateway_public_key": "<base64>",
  "updated": 1795872915,
  "peers_version": 21,
  "dc_route": null,
  "peers": {"<public_key>": {"last_handshake": 1795872910, "rx": 2948, "tx": 1612}},
  "units": {
    "school-a": {"subnet": "10.77.1.0/24", "gateway_address": "10.77.1.1", "dc_route": "172.31.255.7", "dns": "172.31.255.9:1053"},
    "school-b": {"subnet": "10.77.2.0/24", "gateway_address": "10.77.2.1", "dc_route": null, "dns": null}
  }
}
```

`units.<id>.dc_route` is the address that unit's DC route points to (`null`: no route), `units.<id>.dns` is `ip:port` of the DNS rules that are loaded for it (`null`: none, because none is configured or it does not resolve yet). A reader that does not know `units` ignores it. To find the unit of a peer, use the `peers.json` the server wrote (the status does not repeat it).

## The firewall model

nftables, table `inet smp_wg`, rebuilt and loaded atomically on every `peers.json` change (`wg/nft-ruleset.sh`; the generated rules are checked with `nft -c` first, and the previous ruleset stays if nft refuses the new one). Default is **drop** for everything arriving through `wg0`:

| Direction | Rule |
|---|---|
| input, from `wg0` | A packet whose source is not a current peer's address is dropped (WireGuard's `AllowedIPs` already pins each key to its own `/32`; this is the second lock). Then: replies of established connections, and an **ICMP echo request to the gateway's own address** (so an agent can test the tunnel). Nothing else: no other port. DNS is **not** accepted here either: it is redirected before routing and arrives in the forward chain (below). |
| forward, from `wg0` | `wg0` to `wg0` is dropped (**no PC to PC**). Non-peer sources dropped. Then, when DNS is on, exactly one flow: UDP and TCP to the DNS upstream's address and port **that conntrack marked as DNATed** (`ct status dnat`). Then **only** the `allow` entries, matched on every packet, so removing an entry also ends connections that are already running. Everything else is dropped. |
| forward, to `wg0` | Only replies of connections that a PC started (established/related). Nothing on the school network can open a connection to a PC through the tunnel. |

### NAT: two exceptions

Apart from the two exceptions below there is **no NAT** (no masquerade): the tunnel address stays the device's identity at the destination.

**LAN destinations** (D-L6). A packet from a peer that leaves the Docker host, i.e. whose next hop is the gateway container's default gateway, is masqueraded (chain `lan_snat`): an external domain controller or any other LAN host in `allow` sees the Docker host's LAN address and answers it, without a route to the tunnel subnet on the school's router. The firewall decides first (the forward chain matches the real tunnel address); only the source the LAN host sees changes. Destinations inside the Docker networks (the sinkhole, other containers) and the own DC (reached through its `/32` route via the DC container) are not translated and still see the tunnel address. The entrypoint reads the default gateway at start (`ip -4 route show default`) and hands it to `nft-ruleset.sh` as `SMP_WG_LAN_VIA`; it logs `LAN destinations are masqueraded (next hop <ip>)`. Like the DNS rules, the chain is not part of the very first load. A container without a default route gets no such rule. Because masqueraded traffic arrives with the Docker host's own LAN address, which the host and the other domain controllers trust (a replica DC accepts every port from it), some addresses are **never reachable through the tunnel**, whatever `allow` says: the host's bridge address (the default gateway), its LAN address `SMP_SINKHOLE_IP`, every address in `SMP_DC_PEERS`, and the host's address in each other Docker network the container is attached to (the first address of each, which Docker gives the host). The host's addresses outside those networks (`docker0`, other stacks' networks, further network cards) cannot be seen from inside the container: keep them out of `allow`. The entrypoint passes them to `nft-ruleset.sh` as `SMP_WG_DENY` and logs `never reachable through the tunnel: <list>`; the drop comes after the DNS accept and before the allow entries, and the unit's own DC address is left out of it. An `allow` network wider than a `/8` is skipped as a bad entry (the server already refuses a list that covers more than 16 million public addresses in all, such as `0.0.0.0/1` plus `128.0.0.0/1`).

**DNS:**

DNS is the exception because the sinkhole (`dns-sinkhole`, CoreDNS on UDP and TCP 1053 inside the Docker network) has no route back to the tunnel subnet. Plain DNAT would deliver the query, but the answer would leave through the sinkhole's default gateway and never reach the PC. So, for this flow only:

1. `prerouting` (chain `dns_dnat`): a packet from `wg0`, whose source is a current peer, to the **gateway's own tunnel address**, UDP or TCP port 53, is DNATed to `<sinkhole address>:1053`.
2. `forward`: the packet is accepted only if it goes to that address and port **and** was DNATed; the anti-spoofing drop and the `wg0` to `wg0` drop come first.
3. `postrouting` (chain `dns_snat`): the same flow (peer source, destination sinkhole port 1053, DNATed, leaving through anything but `wg0`) is masqueraded, so the sinkhole sees the gateway container's Docker address and answers it. Replies are un-NATed by conntrack and go back through the tunnel.

Consequences: the sinkhole sees the gateway's address, not the PC's tunnel address, for these queries. Per-device DNS policy therefore cannot use the source address of this path; it needs the device id carried in the query (Phase 5, agent side). Apart from LAN destinations (above) nothing else is translated: any other destination or port from a PC stays dropped, and so does a direct query to `sinkhole:1053` that was not DNATed. UDP and TCP both work (a truncated UDP answer is retried over TCP by the resolver).

The feature does not depend on `peers.json`; with no peers nobody can use it, because the source must be a peer.

**`SMP_WG_DNS_UPSTREAM`** (`.env`, default `dns-sinkhole:1053`): `host:port`, the host a DNS name or an IPv4 address, the port 1 to 65535. A **set but empty** value switches the feature off: no NAT rules at all, the ruleset is exactly as without Phase 5. An invalid value stops the gateway with `NOT STARTED: SMP_WG_DNS_UPSTREAM ...`. A name is resolved with Docker's embedded DNS at start and on **every 5-second poll**; when the address changes (the sinkhole container was recreated) the ruleset is reloaded atomically (`nft -c` first, previous ruleset kept if nft refuses). While the name does not resolve, the DNS rules stay out and the gateway keeps running (logged once per change); they return when it resolves again. An address inside the tunnel subnet, loopback or multicast is refused (it would loop).

Consequence for destinations **inside the Docker networks** (the DC container, or a container you put in `allow`): they must have a **route to the tunnel subnet via the gateway container**, otherwise their replies go to their default gateway and the connection never completes. The DC container (Phase 6) gets that route from its own entrypoint. For a test: `ip route add 10.77.0.0/16 via <gateway container address>` in the destination (it needs `NET_ADMIN` to do that). Destinations outside the Docker host need nothing: they are masqueraded (LAN destinations, above).

## The domain controller route (Phase 6)

The Samba domain controller runs in its own container (`samba-dc`) on the same Docker network. PCs reach it at **one address**, `SMP_DC_IP`. The server puts an `allow` entry for it (`<SMP_DC_IP>,any,any`) into `peers.json` by itself; the gateway's job is the **route**, so that a packet for that address leaves through `eth0` toward the DC container instead of going into `wg0`.

**`SMP_DC_IP`** (`.env`, default `10.77.0.2`; empty or unset switches the feature off: no route, nothing changes compared with before Phase 6). Two shapes are valid:

- **Inside the tunnel subnet** (the default, "tunnel mode"): an address with a host offset **below 16** from the network address (`.2` to `.15` of `10.77.0.0/16`). The server's allocator hands PCs only offset 16 and up, so this can never collide with a PC. The address must not be the gateway's own address, the network or broadcast address, or an address that is already a PC's.
- **A LAN address of the Docker host** ("LAN mode"): any address that is outside the tunnel subnet and outside every network the gateway container is attached to (not in `SMP_DOCKER_SUBNET`).

Loopback, multicast, reserved (`0.x`, 224 and up) and unspecified addresses are refused in both. An invalid value stops the gateway with `NOT STARTED: SMP_DC_IP ...` and the reason. When `peers.json` later changes the subnet or the gateway address, `SMP_DC_IP` is checked again against the new values: if it has become invalid the route is removed and logged, and the gateway keeps running (it does not stop).

**`SMP_WG_DC_HOST`** (`.env`, default `samba-dc`): the DC container's name (a DNS name or an IPv4 address, validated like the host of `SMP_WG_DNS_UPSTREAM`). It is resolved with Docker's embedded DNS **at start and on every 5-second poll**, exactly like the DNS upstream. The gateway keeps one host route:

```
SMP_DC_IP/32 via <address of the DC container>     (ip route replace)
```

- When the DC container is recreated and gets another address, the route is replaced within one poll.
- While the name does not resolve (the DC is not running, or the domain profile is off) the route is **removed** and the gateway keeps running (in LAN mode it is replaced by a `blackhole` route for `SMP_DC_IP/32` instead, so the PCs' packets to the DC's address are dropped rather than masqueraded to the LAN, where any machine could take that address; `status.json` then reports `dc_route: null`); this is logged once per change, not on every poll. The route returns when the name resolves again. An address that cannot be used (inside the tunnel subnet, loopback, multicast, or `SMP_DC_IP` itself) is treated the same way.
- The route that is really installed is compared on every poll, so a route that went missing is put back.
- `status.json` reports the address the route points to as `dc_route` (`null`: no route).

How it fits the rest:

- **Tunnel mode.** `wg0` has the connected route for the whole tunnel subnet; the `/32` is more specific and wins, so the packet leaves through `eth0`. The `/32` lives on `eth0`, so re-addressing `wg0` (a subnet change in `peers.json`) does not remove it.
- **Firewall.** Nothing special is added. A packet from a PC to `SMP_DC_IP` is forwarded only if an `allow` entry matches (matched on every packet; remove the entry and a running connection ends). The `wg0` to `wg0` drop does not touch it, because the packet's output interface is `eth0`, and the anti-spoofing rule is about the source (a peer's own address). The DC's replies arrive on `eth0` and go out through `wg0` as replies of established connections. **No NAT**: the DC sees the PC's tunnel address as the source. A connection started by the DC toward a PC is dropped (only replies pass toward `wg0`).
- **Reverse-path filtering.** The DC's reply arrives on `eth0` with a source address inside the tunnel subnet, whose connected route is `wg0`. With strict `rp_filter` that would look spoofed, but the `/32` route via `eth0` makes the reverse-path lookup succeed, so nothing needs to be changed. Tested with `rp_filter = 1` on every interface of the container (which is what a Docker host with strict defaults gives the container; the default here is whatever the host's `net.ipv4.conf.default.rp_filter` is).
- The DC container has to hold `SMP_DC_IP` as an extra `/32` on its own `eth0` (in LAN mode as well) and route the tunnel subnet back via the gateway container; that is its entrypoint's job, not the gateway's.

## Testing DNS with dig

On a PC with the tunnel up (or from any host with a WireGuard peer in `peers.json`), query the gateway's tunnel address, with the default `10.77.0.1` as an example:

```sh
dig @10.77.0.1 example.com          # UDP
dig +tcp @10.77.0.1 example.com     # TCP (large answers, fallback after a truncated UDP answer)
```

A blocked name returns the block page address, an allowed one the real address. (The sinkhole does not log lookups; to see their source while debugging, add `log` to its Corefile for the test, see `Site-blocker/readme.md`: it shows the gateway container's Docker address, the masquerade.) On the server: `docker compose --profile tunnel exec wg nft list ruleset` must show the chains `dns_dnat` and `dns_snat`, and the gateway log the line `DNS: queries to 10.77.0.1 port 53 from the tunnel go to <ip>:1053 (masqueraded)`.

## Tests

```sh
sh wg/tests/ruleset-test.sh        # dry run of nft-ruleset.sh: no kernel, no root, no container
bash wg/tests/e2e.sh               # real kernel WireGuard in Docker (needs the wireguard module on the host)
```

`ruleset-test.sh` checks that the v1 ruleset is byte for byte the one generated before units existed (`wg/tests/golden/v1-*.nft`), shows a two-unit ruleset (`golden/v2-two-units.nft`) with explicit isolation assertions, and checks that bad input is refused; it also runs `nft -c` on the results when it can. `e2e.sh` builds the gateway image, starts a gateway, two DC stubs, two DNS stubs and PCs (real WireGuard peers) on a throw-away Docker network, and walks through v1, v1 to v2, two units, a mistaken `allow` entry, a removed peer, a removed unit, a refused file, v2 back to v1 and an empty unit list, sending real packets at every step. Everything it creates is named `wgm-*` and removed at the end.

## Inspecting it

```sh
docker compose --profile tunnel ps wg                  # healthy?
docker compose --profile tunnel logs wg                # start-up, applied versions, ignored files
docker compose --profile tunnel exec wg wg show        # peers, handshakes, transfer
docker compose --profile tunnel exec wg nft list ruleset
docker compose --profile tunnel exec wg cat /shared/peers.json /shared/status.json
```

## Where the endpoints and ports come from

A parameter is set where it is owned; Settings → Device tunnel only overrides it. **An empty field is automatic, a value in it wins.** The installer no longer writes these settings (`smp tunnel-seed` does nothing); values saved earlier stay as overrides.

| Setting | Empty means |
|---|---|
| `endpoint_lan` | this server's LAN address, `SMP_SINKHOLE_IP` in `.env` |
| `endpoint_public` | the unit's public host name (its own, else `SMP_PUBLIC_HOSTNAME`), only when `SMP_ACCESS_MODE` is `hybrid` or `online`; otherwise none, and the tunnel works inside the school only. With several units each gets its own name (a subdomain of the base), not the base's |
| `port` | the port the gateway reports (`ports.lan` in `status.json`, `SMP_WG_PORT`), else `SMP_WG_PORT` as the server sees it, else 51820 |
| `public_port` | with the `frp` route the UDP port frpc forwards (`ports.public_udp`, `SMP_WG_PUBLIC_UDP_PORT`), else the effective `port` |

Settings shows the automatic value read-only under each field, and `GET /api/v1/tunnel/gateway` returns it as `auto` (`{endpoint_lan, endpoint_public, port, public_port}`, each `{value, source}` with `source` one of `env`, `unit`, `gateway`, `port`, `default`; `value` is `null` when there is none). The `tunnel` section the agents get does not change: the same `endpoints` list (`kind`, `host`, `port`), only the values are derived. `SMP_ACCESS_MODE` and `SMP_WG_PORT` are passed to the `server` container for this (`docker-compose.yml`). A server on a gateway too old to report its ports uses `SMP_WG_PORT`; a gateway whose status went stale keeps its last reported ports, so the PCs' config does not change while it restarts.

A setting saved before is kept as an override, `port` included: the old form stored the whole settings object, so a stored 51820 may only be the old default, and the server cannot tell it from a deliberate one. An install on a different `SMP_WG_PORT` with such a row shows `port_mismatch`; clear the field to make it automatic.

## What Settings and the Devices page check

Settings → Device tunnel and `GET /api/v1/tunnel/gateway` compare what the PCs are told (the effective values: the settings, else the automatic ones above) with what the gateway reports in `status.json`, so a parameter that does not take effect is shown instead of failing silently.

- **`problem`** (one, it blocks the tunnel; the first that applies): `no_gateway` (there is no `status.json`, it holds no key, or `updated` is more than 60 seconds old: the gateway container is not running. Add `tunnel` to `COMPOSE_PROFILES` in `.env`, run `docker compose up -d`, and make sure the host has the `wireguard` kernel module), then `no_subnet`, `subnet_overlap`, `subnet_reserved` (the subnet overlaps a docker network of SMP's own; also with one school), `unit_id` (several schools) and `no_endpoint` (neither the settings nor `.env` give an endpoint).
- **`warnings`** (a list; they don't block, but something configured will not work; checked only while the gateway runs and reports its `ports`):
  - `port_mismatch`: the effective port differs from the port the gateway is published on (`ports.lan`, `SMP_WG_PORT`): only an override can.
  - `no_public_udp`: the route is `frp`, a public gateway host name is in effect (set, or automatic), but `SMP_WG_PUBLIC_UDP_PORT` is empty, so frpc forwards no UDP port and PCs outside the school cannot connect.
  - `public_port_mismatch`: the route is `frp` and the public port PCs are told (`public_port`; automatic is the port frpc forwards, so only an override can) differs from it (`ports.public_udp`).

  With the `direct` route (or a `local` install) the public checks are skipped: the school's router forwards whatever public port it likes, so it can legitimately differ. The API also returns the gateway's `ports`, and Settings shows them read-only.
- **Devices page** (`GET /api/v1/tunnel/status`, `state` per computer whose tunnel is on; the page asks only for its rows with `device_id`, repeated, up to 200 per request, and a retired computer is `off`): `gateway_down` (no gateway running: the same test as `no_gateway`, shown instead of "not registered"), `unregistered`, `registered` (no handshake yet; info), `connected` (a handshake within the grace time below), `no_handshake` (warning: the computer is online, but has had no handshake within the grace time and was not registered or changed in that time either: never, or no more) and `offline` (it had handshakes, but the computer is off now, so nothing to warn about). The grace time is 10 minutes, or the keep-alive plus 5 minutes if that is longer. A healthy tunnel handshakes again every 2 minutes or so while the keep-alive packets flow (`keepalive` setting, default 25 s, at most 600 s), so its newest handshake is at most 120 s + keep-alive old, plus up to 70 s until the server has read it (the gateway writes `status.json` every 10 s, the server stores handshakes about once a minute): an idle but healthy tunnel never reaches the warning. A computer that starts after a long time off shows the warning until its first handshake, normally within a minute or two.

## Troubleshooting

- **`NOT STARTED: ...`** in the logs: the message says what is wrong and the fix; then `docker compose --profile tunnel up -d` recreates the container.
  - *cannot create the wg0 interface ... no WireGuard kernel support*: `sudo modprobe wireguard` on the host (make it permanent in `/etc/modules-load.d/`).
  - *cannot create ... NET_ADMIN*: the service was started without its compose settings.
  - *SMP_WG_SUBNET overlaps ...*: pick another range.
  - *the firewall could not be loaded*: `sudo modprobe nf_tables` on the host.
- **No peers, "waiting for /shared/peers.json"**: the SMP server has not written the file (tunnel not enabled in SMP, or no approved device yet). Check `ls -l /wg-shared` in the `server` container. The server runs as an unprivileged user, so its image must own `/wg-shared`.
- **No peers although a tunnel policy applies; no PC ever registers**: no endpoint is known, so the server sends the agents no tunnel section at all: nothing in Settings → Device tunnel, and no `SMP_SINKHOLE_IP` in `.env` (nor a public name with `SMP_ACCESS_MODE` hybrid or online). Settings shows it ("no computer gets a tunnel"; `problem: "no_endpoint"` in `GET /api/v1/tunnel/gateway`). Set `SMP_SINKHOLE_IP` (the installer does) or enter an endpoint in Settings.
- **"ignoring /shared/peers.json ... : <reason>"**: the file was refused; the old state is still in force. Fix what the server writes.
- **A PC has no handshake** (`last_handshake` 0): the UDP port is not reachable (school firewall, VPS `allowPorts`/firewall, wrong `SMP_WG_PUBLIC_UDP_PORT`), or the PC uses a key that is not in `peers.json`. The gateway never answers an unknown key. (A server restored from a backup older than a key change holds an old key for the PC: the agent's tunnel config has carried `peer_public_key`, the key the server holds, since 1.1.1, and an agent that sees a different one registers its own again, so the PC repairs itself at its next heartbeat; agents before 1.1.1 ignore the field and need their key reset: delete `tunnel.json` in the agent's state folder and restart the service.) Off-site PCs only, after `wg` was recreated by hand (`docker compose up -d wg`, `rm` + `up`): `frpc` resolves `wg` once for its UDP forward and may still send to the old address; `docker compose restart frpc`. A plain `docker compose up -d` that recreates `wg` restarts `frpc` by itself (`depends_on` … `restart: true`).
- **Handshake but no ping to the gateway address**: the PC's tunnel address must equal the file's `address`, and its allowed IPs must include the gateway address.
- **The tunnel works but a destination does not answer**: see the route requirement above, and check that an `allow` entry matches (protocol and port).
- **DNS: no answer from the gateway address.** Check in this order: the tunnel itself (`ping` the gateway address); `docker compose --profile tunnel logs wg | grep DNS` (`does not resolve (yet)`: the `dns-sinkhole` container is down or not in the same Docker network; `cannot be used`: the name points into the tunnel subnet; `could not load the rules`: the host kernel lacks NAT in the `inet` table, Linux 5.2+ is needed, and the rest of the gateway keeps working); `SMP_WG_DNS_UPSTREAM` is not set empty by accident (`docker compose --profile tunnel exec wg env | grep DNS`); the sinkhole itself answers on its port 1053 (`docker compose ps dns-sinkhole`). The PC's source address must be in `peers.json`.
- **A recreated sinkhole is not picked up**: wait one poll (5 seconds); `docker compose --profile tunnel logs wg` shows `DNS upstream ... is <new address>`.
- **The DC does not answer (domain profile on).** In this order: `docker compose --profile tunnel logs wg | grep -E "DC|SMP_DC_IP"` (`DC: <ip> is routed via <addr>` is the good case; `does not resolve (yet)`: the `samba-dc` container is down, the domain profile is off, or it is not in the same Docker network as `wg`; `SMP_DC_IP ... no route to the DC`: the address became invalid for the current subnet; `could not route`: the kernel refused the route); `docker compose --profile tunnel exec wg ip route show exact <SMP_DC_IP>/32` must show `via <DC container address> dev eth0` (and `dc_route` in `status.json` the same address); an `allow` entry `<SMP_DC_IP>,any,any` must be in `peers.json`; and the DC container must hold `SMP_DC_IP` and route the tunnel subnet back via the gateway (see the route requirement above). `NOT STARTED: SMP_DC_IP ...` means the value is invalid: the message says why.
- **Several units: a unit's DC or DNS does not answer.** Same checks as above, but look for the `[unit <id>]` lines in the gateway log, `units.<id>` in `status.json`, and `ip route show exact <dc_ip>/32`. The gateway must share a Docker network with the unit's DC container and sinkhole; the DC container must route the unit's subnet back via the gateway. A whole file that is "ignored" (`ignoring /shared/peers.json ...`) names the unit and the reason.
- **Several units: a PC of unit A reaches nothing of unit B.** By design; see "The isolation".
- **PC to PC does not work**: by design.
- The gateway re-creates `wg0` and its firewall on every container start. If `peers.json` is missing at that moment it starts with no peers; it never keeps peers from before.

## Not covered here

The agent side (key registration, endpoint choice), server-side allocation of addresses and of the DC's `allow` entry, the agent-side DNS resolver (Phase 5) and the domain controller container itself (Phase 6: its `/32`, its return route, Samba) are separate parts. This document covers only what the gateway does for them: the DNS exception and the DC route.
