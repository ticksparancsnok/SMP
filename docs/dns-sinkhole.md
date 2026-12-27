# DNS sinkhole (Site-blocker)

Reference for the CoreDNS plugin and block page in `Site-blocker/`, which run as SMP's `dns-sinkhole` container.

## Running the local MVP

The `school-dns-demo` directory contains the local DNS sinkhole and block page
demo. The service is reachable over two protocols:

| Service | Default address |
|---|---|
| CoreDNS DNS service | `127.0.0.1:1053` |
| HTTP block page | `127.0.0.1:8080` |

The `schoolfilter` plugin reads `blocklist.json` at startup and keeps it in
memory, so the DNS hot path never touches the filesystem or the control plane.

## SMP API and web UI integration

The Go sinkhole also accepts control-plane synchronization:

```text
POST /api/blocklist/sync
Authorization: Bearer <DNS_SYNC_TOKEN>
```

The SMP Python API stores entries in PostgreSQL and synchronizes the complete
canonical `entries` (blocklist) and `allowlist` arrays after every change. The Go
service replaces its in-memory state and writes both to `blocklist.json`.

The sync also carries `blockPageLanguage` and `upstreams` (at most two `ip:port`,
tried in order; empty means the Corefile's `forward`). A server that is down is asked
last. An `NXDOMAIN` from a later server while the first gave no reply is not
trusted (the name may exist only there, like the AD zone): the client gets `SERVFAIL`.

Decision order for every query (`Match` in `blocklist.go`):

1. **allowlist**: the domain or a parent with `includeSubdomains` → allowed
2. **blocklist**: same matching → blocked (sinkhole answer, block page)
3. anything else → allowed

Public suffixes (com, hu, co.uk, …) never reach either list: the control plane
refuses them (Public Suffix List via `tldextract`).

The web UI route is `/dns`. Manual entries and imported hosts are not accepted
with a client-controlled `addedBy` value:

- manual entry: the authenticated SMP username
- hosts import: `imported by: <username>`
- API token caller: `token:<token name>` (if no browser user is present)

The Go status endpoint is:

```text
GET /api/blocklist/status
Authorization: Bearer <DNS_SYNC_TOKEN>
```

**Every `/api/blocklist/*` endpoint** (`sync`, `status`, `import`, `entries`)
requires `Authorization: Bearer <DNS_SYNC_TOKEN>`. Port 8080 also serves the
block page, so the API must not be open.

**In the Docker stack** DNS is published on **port 53 of the server's LAN address**
(`SMP_SINKHOLE_IP`; clients, Windows in particular, can only use port 53). Only that
address, because `0.0.0.0:53` usually collides with the host's own resolver
(systemd-resolved on 127.0.0.53). Inside the container CoreDNS still listens on 1053,
so it needs no privileges. `SMP_DNS_PORT` changes the published port for testing.

The synced lists are saved to `/app/data/blocklist.json` on the `dnsdata` volume
(`BLOCKLIST_PATH` overrides the Corefile's path), so a rebuilt or restarted container
keeps filtering without the server. With no file yet (a new volume) it starts with
empty lists, never the demo entries; `smp dns-sync` (run by `./install.sh`) pushes the
database's lists. The file is replaced atomically (a temporary file, fsynced and renamed
over it), and the API refuses lists the next start couldn't load. If the file still
can't be loaded (damaged by hand or by the disk), CoreDNS starts anyway, with empty
lists and the Corefile's `forward`, so the school keeps DNS. Only the built-in
private DNS blocks then apply: the log says `DNS FILTERING IS OFF` and the status shows
`loadError` until the next sync (any list change, or `smp dns-sync`) repairs it.
API bodies are limited (sync 512 MiB, import 64 MiB, one entry 64 KiB; `413` past
that). When the lists set `upstreams`, their answers are cached for at most a minute.
Block decisions are never cached, so a newly blocked site is blocked at once.

Port 8080 isn't published either: nginx forwards every request
for a name that isn't SMP's own (`SMP_SERVER_NAMES`) to it, on ports 80 and 443, so
students see the block page when they open a blocked site. For that, blocked names
must resolve to the server's LAN address: compose passes `SMP_SINKHOLE_IP` as
`SINKHOLE_IP`, which overrides the Corefile's `127.0.0.1` (only right for a local
demo). Blocked HTTPS sites show the browser's certificate warning first; sites on
browsers' HSTS preload lists (Google, YouTube, ...) can't show the page at all and
just fail to load, which still blocks them.
If `DNS_SYNC_TOKEN` is not set, the API answers `503` (disabled, not open);
DNS filtering and the block page keep working. `DNS_SYNC_TOKEN_FILE` names a
file to read the token from instead (used when `DNS_SYNC_TOKEN` is empty; a
missing file counts as no token).

Docker Compose configuration uses `SMP_DNS_SINKHOLE_URL` and
`SMP_DNS_SYNC_TOKEN` from `.env`. The token reaches both sides as the Compose
secret `dns_sync_token` (`secrets/dns_sync_token`, which `install.sh` writes
from `.env`): the server reads it through `SMP_DNS_SYNC_TOKEN_FILE`, the Go
container through `DNS_SYNC_TOKEN_FILE`, so it is not in `docker inspect`.

### Deploying with IntelliJ SFTP deployment

Set the target path of the IntelliJ Deployment configuration to:

```text
/home/vboxuser/school-dns-demo
```

These local project files and directories must be uploaded to the VM:

```text
school-dns-demo/
├── Corefile
├── blocklist.json
├── go.mod
├── go.sum
├── main.go
└── plugin/
    └── schoolfilter/
        ├── blocklist.go
        ├── blocklist_test.go
        ├── blockpage.html       the block page in Hungarian
        ├── blockpage.en.html    the same in English (keep the two in step)
        ├── forwardcache.go      the short answer cache for the synced upstreams
        ├── hostsimport.go
        ├── schoolfilter.go
        └── schoolfilter_test.go
```

In IntelliJ, use **Deployment → Upload to Debian**. Make sure the `plugin` and
`schoolfilter` directories are not listed under **Excluded Paths**.

### Building and running on the Debian VM

```bash
cd ~/school-dns-demo
go mod tidy
go test ./...
go build -ldflags "-X 'school-dns-demo/plugin/schoolfilter.Version=$(sh ../tools/version.sh Site-blocker ../Version.toml)'" .
export DNS_SYNC_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
./school-dns-demo
```

Without `DNS_SYNC_TOKEN` the `/api/blocklist/*` endpoints are disabled (`503`),
but DNS filtering and the block page still work.

The version (`[Site-blocker]` in the repository's `Version.toml`, the only place SMP's
versions are written) is stamped in by the `-ldflags` above; it appears in the startup
log and in `/api/blocklist/status`. That `go build` line expects `Version.toml` and
`tools/version.sh` one directory up (upload them too); a plain `go build .` works as
well and reports `dev`. The Docker image does this itself (its build context is the
repository root).

The last command keeps running until you stop it, for example with `Ctrl+C`.
Check the features from a separate terminal.

### Checking DNS

Blocked domain:

```bash
dig @127.0.0.1 -p 1053 example-blocked.com A
```

The subdomain is blocked too, because the sample entry has
`includeSubdomains` set to `true`:

```bash
dig @127.0.0.1 -p 1053 www.example-blocked.com A
```

Expected answer for both queries:

```text
example-blocked.com. 60 IN A 127.0.0.1
```

A non-blocked domain is forwarded to the upstream DNS:

```bash
dig @127.0.0.1 -p 1053 example.com A
```

AAAA check:

```bash
dig @127.0.0.1 -p 1053 example-blocked.com AAAA
```

For a blocked `AAAA` query the answer is `::` (no IPv6 address, so the browser uses IPv4 and
the block page). Every other query type for a blocked name (`HTTPS`, `SVCB`, `CNAME`, `MX`,
`TXT`, `ANY`, ...) gets an empty `NOERROR` answer: nothing about the real name is forwarded.
A name that is not on the lists but whose answer is an alias (`CNAME`/`DNAME`) of a blocked
name is answered as blocked too, unless the allowlist covers the name itself.
Queries go upstream with a random DNS ID of their own; the client's ID is put back on the answer.

### Checking the block page

```bash
curl -H 'Host: example-blocked.com' http://127.0.0.1:8080/
```

Checking the AI-classified example:

```bash
curl -H 'Host: ai-flagged-example.org' http://127.0.0.1:8080/
```

The page shows the requested domain and the block reason; the AI entry also shows its
confidence value. It never shows who added the entry (`addedBy`): the page is public,
and staff login names are kept to SMP's own admin pages.

**Language.** The block page exists in Hungarian (`blockpage.html`) and English
(`blockpage.en.html`), with a HU | EN switch in its corner. It opens in the school's
default (SMP -> Site blocker -> "Block page language", admins only; it reaches the
sinkhole as `blockPageLanguage` in the sync payload and is saved with the lists), and a
visitor's choice wins: `?lang=hu` or `?lang=en`.

```bash
curl -H 'Host: example-blocked.com' 'http://127.0.0.1:8080/?lang=en'
```

### Importing a blocklist

The import API accepts `hosts` files, newline-separated domains, and common Adblock
`||domain^` rules. Allow rules (`@@`), withdrawn rules (`$badfilter`) and browser
element-hiding rules (`example.com##.banner`, `#@#`, `#?#`, `#$#`, …) are ignored; a `#`
starts a comment only at the start of a line or after whitespace. It only accepts calls with the
`DNS_SYNC_TOKEN` Bearer token, and the uploading user's name must be sent in the
`X-Username` HTTP header. (The SMP web UI does not call this endpoint: the Python
API imports the file and then synchronizes.)

```bash
curl -X POST \
  -H "Authorization: Bearer $DNS_SYNC_TOKEN" \
  -H 'X-Username: kovacs.janos' \
  -F 'hosts=@/tmp/custom-hosts.txt' \
  http://127.0.0.1:8080/api/blocklist/import
```

The `addedBy` field of imported entries:

```text
imported by: kovacs.janos
```

The import:

- skips blank lines and comments,
- strips inline comments,
- lowercases domains and removes any trailing dot,
- deduplicates domains,
- blocks subdomains by default,
- sets the `reason` field to `"imported"`,
- saves the imported state to `blocklist.json` immediately.

### Adding a blocklist entry manually

Manual additions also require the Bearer token and the user's name:

```bash
curl -X POST \
  -H "Authorization: Bearer $DNS_SYNC_TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'X-Username: kovacs.janos' \
  -d '{
    "domain": "manual-blocked.example",
    "includeSubdomains": true,
    "reason": "Tanórai zavaró tartalom"
  }' \
  http://127.0.0.1:8080/api/blocklist/entries
```

For manual additions, `addedBy` is the frontend user's name as is:

```text
kovacs.janos
```

The system does not accept a client-sent `addedBy` value. Import is the only
exception: there the importing user's name gets the
`"imported by: <username>"` format.

### Configuration

#### `blocklist.json`

Fields of a blocklist entry:

```json
{
  "domain": "example-blocked.com",
  "includeSubdomains": true,
  "reason": "Tanórai zavaró tartalom",
  "addedBy": "admin",
  "confidence": 0.94,
  "addedAt": "2026-11-21T20:00:00Z"
}
```

- `domain`: required; lowercase domain without a trailing dot.
- `includeSubdomains`: if `true`, the base domain and all its subdomains are blocked.
- `reason`: the block reason shown to the user.
- `addedBy`: for example `admin`, `teacher` or `ai`.
- `confidence`: optional; used for entries added by AI.
- `addedAt`: RFC3339 timestamp.

The `reason` values in the samples are in Hungarian because the block page shows
them to students as they are: *Tanórai zavaró tartalom* means "content that is
distracting during lessons", and *Automatikus tartalomminősítés alapján
blokkolva* (in `blocklist.json`) means "blocked by automatic content
classification".

#### `Corefile`

```text
.:1053 {
    schoolfilter ./blocklist.json 127.0.0.1 :8080
    errors
    forward . 1.1.1.1
}
```

The `schoolfilter` plugin runs before `forward`. It answers blocked queries itself;
all other queries are passed on.

Lookups are **not logged**: CoreDNS's `log` plugin would write every query of every
school PC (its address, the name, the time) to the container's log, which nobody
needs and which would grow into a browsing history of each PC. `errors` logs only
failed queries (the name and the error, not who asked). For a short debugging session
add `log` to the Corefile (it is compiled in), rebuild, and remove it again. The block
page (nginx in front of it, `nginx/snippets/blockpage.conf`) keeps no access log either.

Only the CoreDNS plugins imported in `main.go` (`errors`, `forward`, `log` for
debugging, and `acl` for the open-resolver note in the Corefile) are compiled in, not all of CoreDNS's: a build of
all of them takes about 4x the time and memory. Any other directive added here needs its
import there too (`_ "github.com/coredns/coredns/plugin/<name>"`), or the server stops at
startup with `no action found for directive '<name>' with server type 'dns' (missing a plugin?)`.

### Testing

Run the tests with:

```bash
cd ~/school-dns-demo
go test ./...
```

The tests cover exact and subdomain matching, default private-DNS blocks, empty
answers for blocked domains' other query types, aliases of blocked names, common import formats, and API
authentication. The resolution benchmark compares lookups in 1,000-entry and
100,000-entry blocklists:

```bash
go test ./plugin/schoolfilter -run '^$' -bench '^BenchmarkBlocklistMatch$' -benchmem
```

### Common errors

```text
package school-dns-demo/plugin/schoolfilter: no such directory
```

The `plugin/schoolfilter` directory was not uploaded to the VM. Check:

```bash
ls -la ~/school-dns-demo/plugin/schoolfilter
```

```text
dig: communications error to 127.0.0.1#1053: timed out
```

CoreDNS is not running. Check the `./school-dns-demo` process, or restart it
with:

```bash
cd ~/school-dns-demo
go build .
./school-dns-demo
```

```text
Failed to connect to 127.0.0.1 port 8080
```

The HTTP block page did not start, or no CoreDNS instance is running. Check the
server's console output, then restart it.

## Bypass protection

- **DoH and Private Relay.** Well-known DNS-over-HTTPS servers and iCloud Private Relay names (`dns.google`, `cloudflare-dns.com`, `dns.quad9.net`, `mask.icloud.com`, `mask-h2.icloud.com`, ...) are blocked by default. The list is `defaultPrivateDNSDomains` in `school-dns-demo/plugin/schoolfilter/blocklist.go`; the server keeps an equal copy (`BUILTIN_BLOCKLIST` in `server/smp/modules/dns/domains.py`). An allowlist entry overrides them.
- **HTTPS/SVCB records.** A blocked name gets an empty `NOERROR` answer for `HTTPS` and `SVCB`, so those records cannot point the browser to another endpoint.
- **Router.** Block outbound UDP/TCP 53 and TCP 853 (DoT) on the school's router, except from the sinkhole server. SMP does not set this up.

## DNS sinkhole module

The `dns` module provides control-plane blocklist management under:

```text
GET    /api/v1/dns/blocklist?q=…&limit=…&offset=…   one page: {items, total}
POST   /api/v1/dns/blocklist
DELETE /api/v1/dns/blocklist/{entry_id}
POST   /api/v1/dns/blocklist/imports                 hosts file (raw body, max 50 MB) -> job, 202
GET    /api/v1/dns/blocklist/imports/{id}            state, progress, counts (poll it)
GET    /api/v1/dns/blocklist/imports/{id}/domains    ?kind=new|existing|skipped: preview, paged
POST   /api/v1/dns/blocklist/imports/{id}/confirm    add the new domains (in the background)
DELETE /api/v1/dns/blocklist/imports/{id}            forget it (not while saving)
GET    /api/v1/dns/blocklist/import-batches         the imports still on the list, newest first
DELETE /api/v1/dns/blocklist/import-batches?added_by=…&added_at=…   remove what that import added
GET    /api/v1/dns/allowlist
POST   /api/v1/dns/allowlist
DELETE /api/v1/dns/allowlist/{entry_id}
GET    /api/v1/dns/check?domain=…        would this be blocked now, and by what
GET    /api/v1/dns/status
```

Manual entries set `addedBy` server-side from the authenticated principal. Hosts
imports set `addedBy` to `imported by: <username>`. Clients cannot send or
override `addedBy`.

Imports are background jobs (`smp/modules/dns/imports.py`), so a big list (StevenBlack's
hosts file: 76k domains) never stalls the rest of SMP: checking runs in a worker thread,
saving COPYs the domains into a temporary table and adds them with one
`INSERT ... ON CONFLICT DO NOTHING`, and the job reports its progress for the UI. Jobs
live in the server process's memory and belong to the user who started them. With 76k
domains already listed, adding or deleting one entry still re-sends the whole list, but
Postgres builds that JSON itself, so it costs the event loop nothing.

After a successful database transaction, the API sends the complete blocklist to
the Go sinkhole:

```text
POST /api/blocklist/sync
Authorization: Bearer <SMP_DNS_SYNC_TOKEN>
```

The Go service stores the synchronized state in memory and writes
`blocklist.json`. DNS request handling does not access PostgreSQL or the control
plane hot path.

Configuration:

```text
SMP_DNS_SINKHOLE_URL=http://127.0.0.1:8080
SMP_DNS_SYNC_TOKEN=<shared secret>
```

In Docker Compose the sinkhole is available as `http://dns-sinkhole:8080`.
Set the same `SMP_DNS_SYNC_TOKEN` value in the server and
`DNS_SYNC_TOKEN` environment of the Go service. The Docker stack hands both the
`SMP_DNS_SYNC_TOKEN` of `.env` as a file instead (the `dns_sync_token` secret:
`secrets/dns_sync_token`, written by `install.sh`, read through
`SMP_DNS_SYNC_TOKEN_FILE` and `DNS_SYNC_TOKEN_FILE`), so it is not in `docker inspect`;
after changing it in `.env`, run `./install.sh --local`. Every `/api/blocklist/*` endpoint of the Go
service requires this token; without one configured its API is disabled.
`GET /api/v1/dns/status` reports `sync_configured: true` only when the sinkhole
is reachable **and** accepts the token.

Apply the database migration with:

```sh
smp migrate
```
