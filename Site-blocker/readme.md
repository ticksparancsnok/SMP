# Site-blocker

The DNS filter and block page of SMP. It runs as the `dns-sinkhole` container of the Docker stack.

- `school-dns-demo/`: a CoreDNS build (Go) with the `schoolfilter` plugin.
- Blocked names get the server's address, so students see the block page.
- All other names go to the upstream DNS.
- The server (`dns` module) sends it the blocklist and allowlist over HTTP.
- `hosts.txt`: StevenBlack's hosts list (about 80k domains), to try an import.

Full reference (sync API, block page, import, Corefile, errors): [docs/dns-sinkhole.md](../docs/dns-sinkhole.md).

## Run it locally

You need Go (the version in `school-dns-demo/go.mod`).

```bash
cd Site-blocker/school-dns-demo
go build .
export DNS_SYNC_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
./school-dns-demo
```

It reads `blocklist.json` and listens on:

| Service | Address |
|---|---|
| DNS | `127.0.0.1:1053` |
| Block page and API | `127.0.0.1:8080` |

Without `DNS_SYNC_TOKEN` the `/api/blocklist/*` API answers `503`. DNS and the block page still work.

Try it from a second terminal:

```bash
dig @127.0.0.1 -p 1053 example-blocked.com A       # 127.0.0.1
dig @127.0.0.1 -p 1053 example.com A               # forwarded
curl -H 'Host: example-blocked.com' http://127.0.0.1:8080/
```

## Test

```bash
cd Site-blocker/school-dns-demo
go test ./...
```

Image test (needs Docker; builds the image and checks the API, blocking and the block page):

```bash
Site-blocker/school-dns-demo/tests/run.sh
```

## Docker image

Build from the repository root (the build needs `Version.toml`):

```bash
docker build -f Site-blocker/school-dns-demo/Dockerfile .
```
