<p align="center">
  <img src="docs/banner.png" alt="Pratique: npm and PyPI packages reach a checkpoint. Most are cleared through to developers and CI with pinned hashes, some are held in quarantine, and one typosquatted package is refused as known malware.">
</p>

Pratique is a self-hosted package firewall for npm, Python, Composer and Go. It holds new releases in
quarantine, refuses known malware, verifies file hashes and records who pulled what. It's one Go binary with a
web UI, and needs no external services to get started.

## How it works

Developers and CI install through Pratique instead of the public registries. Blocking direct access at your
network edge means they can't go around it.

```mermaid
flowchart LR
    dev["Developers"] --> P
    ci["CI and builds"] --> P
    P{{"Pratique<br/>decides on every<br/>listing and download"}} --> reg["npm, PyPI,<br/>Packagist, Go proxy"]
    feeds["OSV and your<br/>threat feeds"] --> P
    idp["Your identity<br/>provider"] -.-> P
    P --> rec["Audit log,<br/>incidents, alerts"]
    dev -.->|"blocked at your<br/>network edge"| reg
```

Each download goes through the same checks. Listings mark any version a client can't download, as deprecated
for npm and yanked for Python, so installs pick the newest cleared version, and a developer who asks for a
held one is told why. Composer and Go listings leave it out.

```mermaid
flowchart TD
    A["A client asks for a file"] --> B["Blocked by<br/>a person?"]
    B -->|Yes| R["Refused"]
    B -->|No| C["This version allowed<br/>by a person?"]
    C -->|Yes| V["Hash matches<br/>what was published<br/>and first seen?"]
    C -->|No| D["Reported as malware,<br/>or changed upstream?"]
    D -->|Yes| R
    D -->|No| E["Whole package allowed<br/>by a person?"]
    E -->|Yes| V
    E -->|No| F["Version or publish<br/>date unknown, or a<br/>blocking rule applies?"]
    F -->|Yes| R
    F -->|No| G["Still in<br/>quarantine?"]
    G -->|No| V
    G -->|Yes| H["The fix for a vulnerability<br/>you're exposed to,<br/>with no takeover signs?"]
    H -->|Yes| V
    H -->|No| Q["Held until the<br/>quarantine ends"]
    V -->|Yes| OK["Delivered and logged"]
    V -->|No| I["Refused, and<br/>an incident opens"]

    classDef ok fill:#b7e4c7,stroke:#2d6a4f,color:#10231a
    classDef held fill:#ffe29a,stroke:#b58900,color:#2b2100
    classDef no fill:#f5b7b1,stroke:#a93226,color:#2b0d0a
    class OK ok
    class Q held
    class R,I no
```

## Two ways to run it

| | Artifactory mode (default) | Firewall mode (`mode: firewall`) |
|---|---|---|
| **Good for** | Teams that also want a package cache and private registry | Security teams who want the control without owning a repository |
| **Malware, quarantine, rules, audit log** | Yes | Yes |
| **Package files** | Stored | Deleted within about 20 minutes |
| **Registry down or package deleted** | Stored files still install | Installs fail |
| **Traffic to the registries** | Once per file | Again after each short window |
| **Private packages** | Hosted | Not hosted. Reserved names still never go upstream |
| **Composer archives with no published hash** | Pinned by commit and by bytes | Pinned by commit only |

See [Firewall mode](docs/OPERATIONS.md#firewall-mode) for the details.

## What you get

**Stop bad packages**

- **Quarantine:** new releases wait 7 days by default. Set the window per registry or per package.
- **Malware blocking:** versions reported in OSV are refused, and a change feed reaches cached packages within minutes.
- **Your own threat feeds:** add your own blocklist or a vendor's OSV feed alongside OSV.
- **Risk rules:** warn on or block CVEs, install scripts, Composer plugins, licenses, typosquats, new publishers,
  dropped provenance, sudden releases after silence, and deprecated or unmaintained packages.
- **Fast-track security fixes:** a release named as the fix for a vulnerability you're exposed to can skip
  quarantine, unless it looks like an account takeover.
- **Provenance checks:** verifies each release's signed build record with Sigstore, and can hold a package to one
  repository, so a stolen publish token isn't enough.
- **Hard stop at download:** lockfiles and direct URLs are checked too, not just listings.
- **Integrity:** each file's hash is verified and pinned the first time it's seen, so a file that later changes
  upstream is refused. Go modules are also checked against Go's public checksum database.
- **Dependency confusion:** reserved internal names are never looked up upstream.

**See what's happening**

- **Know who pulled what:** search every download by person, bot, package and version, and export it.
- **Know who has what:** CI reports each project's lockfiles, so a malware report names every project affected,
  even for what was installed before Pratique saw it.
- **Build records:** which CI run made an artifact and what went into it, so a malware report names the builds.
- **Threats stopped:** the releases blocked in the last 90 days that were later reported as malware.
- **Release diff:** see exactly what changed between two versions before you allow one.
- **Policy preview:** see what a rule would have done to your last 30 days of downloads before you turn it on.
- **Compliance reports:** the policy in force and what it did, to print or export for an audit.
- **Tamper-evident audit log:** a signed hash chain you can check with `pratique verify-log`.
- **AI triage:** connect Claude or another AI over MCP to review what needs attention and record its opinion. It can
  raise concern, but it can never let a package in.

**Run it for a company**

- **Sign-in:** OIDC, SAML and LDAP, with SCIM to end someone's access as soon as they leave.
- **Teams:** give a group its own quarantine and rules, such as strict for production CI, with members taken from
  your identity provider's groups.
- **Team workflow:** roles, personal and bot tokens, and exception requests with owners, expiry and alerts.
- **Configuration as code:** keep every setting in `pratique.yaml`, and check it in CI.
- **CI check:** `pratique lockcheck` fails a build when a lockfile points anywhere but Pratique.
- **HTTPS:** serve it directly, with certificate renewals picked up without a restart, or from your own proxy.
- **Private packages:** publish internal packages under reserved names, in artifactory mode.
- **Storage cleanup:** remove files that can be fetched again, with a preview first, and check they come back
  identical.
- **Scales out:** run several replicas on Postgres and S3, with failover for background jobs.

See [PLAN.md](PLAN.md) for the roadmap and known limits.

## Run it

With Docker, from the published image (linux/amd64 and linux/arm64):

```sh
export PRATIQUE_ADMIN_TOKEN="$(openssl rand -hex 24)"
docker run -d -p 127.0.0.1:8484:8484 -v pratique:/data \
  -e PRATIQUE_ADMIN_TOKEN -e PRATIQUE_PUBLIC_URL=http://127.0.0.1:8484 \
  ghcr.io/pratiquedev/pratique:latest
```

Or from source:

```sh
go build -o pratique ./cmd/pratique
PRATIQUE_ADMIN_TOKEN=choose-a-token-of-16-plus-characters ./pratique
```

Open <http://127.0.0.1:8484> and sign in with the token. The **Connect** page has the setup for npm,
pip, uv, Composer and Go, and the one-line installer for `pratique-connect`, which does it for each developer.
On a local address, clients can connect without a token.

To manage settings as code, copy [`pratique.example.yaml`](pratique.example.yaml), then start with
`./pratique --config pratique.yaml`. Anything set in the file is read-only in the UI.

To deploy for a team, read [docs/OPERATIONS.md](docs/OPERATIONS.md). It covers Docker, HTTPS, sign-in, teams,
scaling, the audit log, blocking direct registry access, CI checks, alerts, metrics and backups.
For a worked example on one Hetzner Cloud server behind a Cloudflare Tunnel, read
[docs/DEPLOY-HETZNER.md](docs/DEPLOY-HETZNER.md).

Before relying on it, block direct access to the public registries. A proxy only protects those who can't go
around it.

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
| `PRATIQUE_ADMIN_GROUPS` | None | Identity provider groups with the admin role |
| `PRATIQUE_CLAIM_NEEDS_TEAM` | `false` | Stop someone with no team claiming a new project or build name |
| `PRATIQUE_SAML_METADATA`, `PRATIQUE_SAML_ENTITY_ID` | None | Turns on SAML sign-in, from your provider's metadata |
| `PRATIQUE_LDAP_URL`, `PRATIQUE_LDAP_BIND_DN`, `PRATIQUE_LDAP_BIND_PASSWORD`, `PRATIQUE_LDAP_USER_BASE`, `PRATIQUE_LDAP_USER_FILTER`, `PRATIQUE_LDAP_EMAIL_ATTR`, `PRATIQUE_LDAP_CA` | None | Turns on LDAP sign-in |
| `PRATIQUE_SCIM_TOKEN` | None | Turns on SCIM provisioning |
| `PRATIQUE_SCIM_REQUIRED` | `false` | Only people provisioned through SCIM may sign in |
| `PRATIQUE_TRUST_PROXY` | `false` | Read client addresses from `X-Forwarded-For` |
| `PRATIQUE_WEBHOOK_URL` | None | Alerts for incidents and exception requests |
| `PRATIQUE_CONFIG` | None | Path to `pratique.yaml`, the same as `--config` |
| `PRATIQUE_REQUIRE_TOKENS` | `false` | Require a client token on a local address too |
| `PRATIQUE_METRICS_TOKEN` | None | Turns on `/metrics` |
| `PRATIQUE_DRAIN_DELAY` | `0s` | On shutdown, fail `/readyz` for this long before stopping, so a load balancer moves traffic first |
| `PRATIQUE_CLIENTS_DIR` | `/clients` in the image | Folder of `pratique-connect` builds served at `/connect/download` |
| `PRATIQUE_AUDIT_KEY` | None | Signs the audit log. Create one with `pratique audit-keygen` |
| `PRATIQUE_EVENTS_DAYS` | `0` (keep forever) | Removes audit events older than this many days. `verify-log` still works. See the audit log section in OPERATIONS |
| `PRATIQUE_DATABASE_URL` | SQLite in `PRATIQUE_DATA` | A `postgres://` URL, needed for more than one instance |
| `PRATIQUE_S3_BUCKET` | Local disk | Stores package files in S3, needed for more than one instance |
| `PRATIQUE_S3_ENDPOINT` | `s3.amazonaws.com` | Host of an S3-compatible service |
| `PRATIQUE_S3_REGION` | None | Bucket region |
| `PRATIQUE_S3_PREFIX` | None | Key prefix inside the bucket |
| `PRATIQUE_S3_ACCESS_KEY`, `PRATIQUE_S3_SECRET_KEY` | AWS credential chain | Static S3 credentials |
| `PRATIQUE_S3_INSECURE` | `false` | Connect to S3 without TLS, for local testing only |
| `PRATIQUE_NPM_UPSTREAM`, `PRATIQUE_PYPI_UPSTREAM`, `PRATIQUE_PYPI_FILES`, `PRATIQUE_PACKAGIST_URL`, `PRATIQUE_PACKAGIST_API`, `PRATIQUE_GO_UPSTREAM`, `PRATIQUE_GO_SUMDB` | The public services | Use an internal mirror instead |
| `PRATIQUE_OSV_URL`, `PRATIQUE_OSV_FEED_URL` | OSV | Use a different OSV service |
| `PRATIQUE_COMPOSER_DIST_HOSTS` | GitHub, GitLab, Bitbucket | Hosts Composer archives may come from |

## Code layout

```text
cmd/pratique/        the command, a thin entry point
internal/server/     the proxy, web UI and API, one file per area (npm.go, composer.go, ui_*.go)
  ui/                HTML templates and assets, embedded in the binary
internal/policy/     the decision: held, refused or cleared, and why. No network or database
internal/database/   SQLite and Postgres behind one interface, and the migrations
internal/blobstore/  package files on local disk or in S3
internal/archive/    reading package archives without running or unpacking them
internal/lockfile/   where a lockfile's packages come from, for `pratique lockcheck`
internal/tlsreload/  certificates that renew without a restart
scripts/             end-to-end tests against real clients and services
docs/                the operations guide
```

Tests sit beside the code they cover. In `internal/server`, `world_test.go` starts a server against fake
registries and feeds, and each feature has its own test file.

## Tests

```sh
go test ./...            # policy, protocols, auth and failure cases, against fake services
scripts/e2e.sh           # real npm, pip, uv and twine, fetching well-known packages from the live registries
scripts/e2e-keycloak.sh  # OIDC and SAML sign-in through a real Keycloak on this machine. Needs Java 21
scripts/e2e-cluster.sh   # two replicas from the Docker image on Postgres and MinIO, with real
                         # Composer and npm clients. Needs Docker
```

To run the unit tests on real backends, set `PRATIQUE_TEST_DATABASE_URL`, or
`PRATIQUE_TEST_S3_ENDPOINT` with `PRATIQUE_TEST_S3_BUCKET`, `PRATIQUE_TEST_S3_ACCESS_KEY` and
`PRATIQUE_TEST_S3_SECRET_KEY`.

## Releases

Push a tag such as `v0.2.0` from `main`. If the release adds database migrations, first raise
`releasedMigrations` and `releasedHash` in `internal/database/migrations_test.go` to include them. The release
workflow runs every CI check on it, then:

- pushes `ghcr.io/pratiquedev/pratique` as `0.2.0`, `0.2` and `latest`, for linux/amd64 and linux/arm64, with an
  SBOM and build provenance, signed with cosign (keyless, through GitHub Actions)
- creates a GitHub Release with the server and `pratique-connect` binaries, `SHA256SUMS`, and notes generated
  from the merged pull requests

Verify an image before you run it:

```sh
cosign verify ghcr.io/pratiquedev/pratique:0.2.0 \
  --certificate-identity https://github.com/pratiquedev/pratique/.github/workflows/release.yml@refs/tags/v0.2.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## License

[FSL-1.1-ALv2](LICENSE.md): you can use, change and self-host Pratique, but not offer it to others as a competing
product or service. Each release becomes Apache-2.0 two years after it is published.
