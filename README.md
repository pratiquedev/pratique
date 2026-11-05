# Pratique

A self-hosted package proxy for npm and Python. It holds new releases in quarantine, refuses known
malware, pins what it has seen and records who pulled what. See [PLAN.md](PLAN.md) for the roadmap.

## Run it

```sh
go build -o pratique .
PRATIQUE_ADMIN_TOKEN=choose-a-long-token ./pratique
```

Open <http://127.0.0.1:8484>, enter any username and the admin token as the password, then follow
**Connect** to set up npm, pip or uv. Blocking direct access to public registries is what makes the
protection enforceable.

## Settings

| Variable | Default | Purpose |
|---|---|---|
| `PRATIQUE_LISTEN` | `127.0.0.1:8484` | Listen address |
| `PRATIQUE_PUBLIC_URL` | `http://` + listen address | URL clients use, written into package metadata |
| `PRATIQUE_DATA` | `./data` | Database and package storage |
| `PRATIQUE_QUARANTINE` | `168h` | How long new releases are held |
| `PRATIQUE_ADMIN_TOKEN` | Generated each run | Password for the web UI |
| `PRATIQUE_CLIENT_TOKENS` | None | `name:token` pairs, separated by commas. Required on non-loopback addresses |
| `PRATIQUE_RESERVED` | None | Internal name patterns never looked up upstream, such as `@acme/*,acme-*` |

Set `PRATIQUE_PUBLIC_URL` whenever you listen on a non-loopback address. Otherwise clients receive
download URLs built from the listen address, such as `http://0.0.0.0:8484`.

TLS isn't built in, so put Pratique behind a TLS proxy before using it over a network.

## Tests

```sh
go test ./...        # policy, protocols and failure cases, against fake registries
scripts/e2e.sh       # real npm, pip and uv against the live registries and OSV
```
