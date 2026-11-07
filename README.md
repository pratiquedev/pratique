<p align="center">
  <img src="docs/banner.png" alt="Pratique: npm and PyPI packages reach a checkpoint. Most are cleared through to developers and CI with pinned hashes, some are held in quarantine, and one typosquatted package is refused as known malware.">
</p>

Pratique is a self-hosted package proxy for npm, Python, Composer and Go teams. It holds new releases in
quarantine, refuses known malware, pins file hashes and records who pulled what. It's one Go binary
with a web UI, and needs no external services to get started.

- **Quarantine:** new releases wait 7 days by default. Set the window per registry or per package.
  Installs get the newest cleared version automatically.
- **Malware blocking:** versions reported in OSV are refused. A change feed reaches cached packages
  within minutes, and an incident lists who pulled a package reported later.
- **Risk rules:** warn on or block CVEs, install scripts, Composer plugins, licenses, typosquats, new
  publishers, dropped provenance, sudden releases after silence, and deprecated or unmaintained packages.
- **Fast-track security fixes:** a release named as the fix for a vulnerability you're exposed to can skip
  quarantine, unless it looks like an account takeover.
- **Enterprise sign-in:** OIDC, SAML and LDAP, with SCIM to end someone's access as soon as they leave.
- **Teams:** give a group of tokens its own quarantine and rules, such as strict for production CI.
- **Real provenance checks:** verifies each release's signed build record with Sigstore, and can hold a
  package to one repository, so a stolen publish token isn't enough.
- **Compliance reports:** the policy in force and what it did, to print or export for an audit.
- **Hard stop at download:** lockfiles and direct URLs are checked too, not just metadata.
- **Release diff:** see exactly what changed between two versions before you allow one.
- **Policy preview:** see what a rule would have done to your last 30 days of downloads before you
  turn it on.
- **Know who pulled what:** search every download by person, bot, package and version, and export it.
- **Build records:** which CI run made an artifact and what went into it, so a malware report names the builds.
- **Firewall mode:** make the same decisions and keep no package files, for less to own and protect.
- **Storage cleanup:** remove files that can be fetched again, with a preview first, and check they come back identical.
- **Know who has what:** CI reports each project's lockfiles, so a malware report names every project
  affected, even for what was installed before Pratique saw it.
- **Bring your own threat feeds:** add your own blocklist or a vendor's OSV feed alongside OSV.
- **AI triage:** connect Claude or another AI over MCP to look at what needs attention and record its opinion. It can never let a package in.
  It can raise concern, but it can never let a package in.
- **Configuration as code:** keep every setting in `pratique.yaml`, and check it in CI.
- **Integrity:** Pratique verifies each file's hash and pins it the first time it sees it, so it
  refuses a file that later changes upstream.
- **Private packages:** publish internal packages under reserved names, which are never looked up
  upstream. This stops dependency confusion.
- **Team workflow:** single sign-on, roles, personal tokens, exception requests with expiry and alerts.
- **Tamper-evident audit log:** a signed hash chain you can check with `pratique verify-log`.
- **Scales out:** run several replicas on Postgres and S3, with failover for background jobs.
- **CI check:** `pratique lockcheck` fails a build when a lockfile points anywhere but Pratique.

See [PLAN.md](PLAN.md) for the roadmap and known limits.

## Run it

```sh
go build -o pratique .
PRATIQUE_ADMIN_TOKEN=choose-a-token-of-16-plus-characters ./pratique
```

Open <http://127.0.0.1:8484> and sign in with the token. The **Connect** page has the setup for npm,
pip, uv, Composer and Go. On a local address, clients can connect without a token.

To manage settings as code, copy [`pratique.example.yaml`](pratique.example.yaml), then start with
`./pratique --config pratique.yaml`. Anything set in the file is read-only in the UI.

To deploy for a team, read [docs/OPERATIONS.md](docs/OPERATIONS.md). It covers Docker, single
sign-on, scaling, the audit log, blocking direct registry access, CI checks, alerts, metrics and
backups.

## Settings

These environment variables override the same setting in `pratique.yaml`.

| Variable | Default | Purpose |
|---|---|---|
| `PRATIQUE_PUBLIC_URL` | `http://` + listen address | URL clients use. Required on a non-loopback address |
| `PRATIQUE_MODE` | `artifactory` | `firewall` keeps no package files and hosts no private packages |
| `PRATIQUE_TLS_CERT`, `PRATIQUE_TLS_KEY` | | Serve HTTPS with this certificate chain and key. A renewal is picked up without a restart |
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
| `PRATIQUE_CONFIG` | None | Path to `pratique.yaml`, the same as `--config` |
| `PRATIQUE_REQUIRE_TOKENS` | `false` | Require a client token on a local address too |
| `PRATIQUE_METRICS_TOKEN` | None | Turns on `/metrics` |
| `PRATIQUE_AUDIT_KEY` | None | Signs the audit log. Create one with `pratique audit-keygen` |
| `PRATIQUE_DATABASE_URL` | SQLite in `PRATIQUE_DATA` | A `postgres://` URL, needed for more than one instance |
| `PRATIQUE_S3_BUCKET` | Local disk | Stores package files in S3, needed for more than one instance |
| `PRATIQUE_S3_ENDPOINT` | `s3.amazonaws.com` | Host of an S3-compatible service |
| `PRATIQUE_S3_REGION` | None | Bucket region |
| `PRATIQUE_S3_PREFIX` | None | Key prefix inside the bucket |
| `PRATIQUE_S3_ACCESS_KEY`, `PRATIQUE_S3_SECRET_KEY` | AWS credential chain | Static S3 credentials |
| `PRATIQUE_S3_INSECURE` | `false` | Connect to S3 without TLS, for local testing only |
| `PRATIQUE_COMPOSER_DIST_HOSTS` | GitHub, GitLab, Bitbucket | Hosts Composer archives may come from |

## Tests

```sh
go test ./...            # policy, protocols, auth and failure cases, against fake services
scripts/e2e.sh           # real npm, pip, uv and twine against the live registries and OSV
scripts/e2e-keycloak.sh  # OIDC and SAML sign-in through a real Keycloak on this machine. Needs Java 21
scripts/e2e-cluster.sh   # two replicas from the Docker image on Postgres and MinIO, with real
                         # Composer and npm clients. Needs Docker
```

To run the unit tests on real backends, set `PRATIQUE_TEST_DATABASE_URL`, or
`PRATIQUE_TEST_S3_ENDPOINT` with `PRATIQUE_TEST_S3_BUCKET`, `PRATIQUE_TEST_S3_ACCESS_KEY` and
`PRATIQUE_TEST_S3_SECRET_KEY`.
