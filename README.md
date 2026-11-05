<p align="center">
  <img src="docs/banner.png" alt="Pratique: npm and PyPI packages reach a checkpoint. Most are cleared through to developers and CI with pinned hashes, some are held in quarantine, and one typosquatted package is refused as known malware.">
</p>

Pratique is a self-hosted package proxy for npm, Python and Composer teams. It holds new releases in
quarantine, refuses known malware, pins file hashes and records who pulled what. It's one Go binary
with a web UI, and needs no external services.

- **Quarantine:** new releases wait 7 days by default. Set the window per registry or per package.
  Installs get the newest cleared version automatically.
- **Malware blocking:** versions reported in OSV are refused. A change feed reaches cached packages
  within minutes, and an incident lists who pulled a package reported later.
- **Risk rules:** warn on or block CVEs, install scripts, Composer plugins, licenses, typosquats, new
  publishers and dropped provenance. Everything starts on warn.
- **Hard stop at download:** lockfiles and direct URLs are checked too, not just metadata.
- **Integrity:** Pratique verifies each file's hash and pins it the first time it sees it, so it
  refuses a file that later changes upstream.
- **Private packages:** publish internal packages under reserved names, which are never looked up
  upstream. This stops dependency confusion.
- **Team workflow:** single sign-on, roles, personal tokens, exception requests with expiry, an audit
  log and alerts.
- **CI check:** `pratique lockcheck` fails a build when a lockfile points anywhere but Pratique.

See [PLAN.md](PLAN.md) for the roadmap and known limits.

## Run it

```sh
go build -o pratique .
PRATIQUE_ADMIN_TOKEN=choose-a-token-of-16-plus-characters ./pratique
```

Open <http://127.0.0.1:8484> and sign in with the token. The **Connect** page has the setup for npm,
pip, uv and Composer. On a local address, clients can connect without a token.

To deploy for a team, read [docs/OPERATIONS.md](docs/OPERATIONS.md). It covers Docker, single
sign-on, blocking direct registry access, CI checks, alerts, metrics and backups.

## Settings

| Variable | Default | Purpose |
|---|---|---|
| `PRATIQUE_PUBLIC_URL` | `http://` + listen address | URL clients use. Required on a non-loopback address |
| `PRATIQUE_LISTEN` | `127.0.0.1:8484` | Listen address |
| `PRATIQUE_DATA` | `./data` | Database and package storage |
| `PRATIQUE_QUARANTINE` | `168h` | Default quarantine. The UI can override it per registry and package |
| `PRATIQUE_RESERVED` | None | Internal name patterns, such as `@acme/*,acme-*` |
| `PRATIQUE_ADMIN_TOKEN` | Generated each run without SSO | Break-glass sign-in and scripts, 16+ characters |
| `PRATIQUE_CLIENT_TOKENS` | None | CI identities as `name:token` pairs, separated by commas |
| `PRATIQUE_OIDC_ISSUER` | None | Turns on single sign-on |
| `PRATIQUE_OIDC_CLIENT_ID` | None | OIDC client ID |
| `PRATIQUE_OIDC_CLIENT_SECRET` | None | OIDC client secret |
| `PRATIQUE_OIDC_ALLOWED` | None | Emails or `@domains` that may sign in. Required with SSO |
| `PRATIQUE_OIDC_TRUST_EMAIL` | `false` | For providers that omit `email_verified` |
| `PRATIQUE_ADMINS` | None | Emails with the admin role |
| `PRATIQUE_TRUST_PROXY` | `false` | Read client addresses from `X-Forwarded-For` |
| `PRATIQUE_WEBHOOK_URL` | None | Alerts for incidents and exception requests |
| `PRATIQUE_METRICS_TOKEN` | None | Turns on `/metrics` |
| `PRATIQUE_COMPOSER_DIST_HOSTS` | GitHub, GitLab, Bitbucket | Hosts Composer archives may come from |

## Tests

```sh
go test ./...        # policy, protocols, auth and failure cases, against fake services
scripts/e2e.sh       # real npm, pip, uv and twine against the live registries and OSV
                     # also runs real Composer when it's installed
```
