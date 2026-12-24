<p align="center">
  <img src="docs/banner.png" alt="Pratique: npm and PyPI packages reach a checkpoint. Most are cleared through to developers and CI with pinned hashes, some are held in quarantine, and one typosquatted package is refused as known malware.">
</p>

<h3 align="center">Every package waits at the harbour until it’s cleared.</h3>

<p align="center">
  A self-hosted package firewall for <b>npm</b>, <b>PyPI</b>, <b>Composer</b>, <b>Go</b>, <b>Maven</b>, <b>NuGet</b>, <b>Terraform</b>, <b>OpenTofu</b> and <b>Helm</b> charts.<br>
  New releases wait in quarantine, known malware is refused, every hash is pinned, and every download is on record.
</p>

<p align="center">
  <a href="https://github.com/pratiquedev/pratique/actions/workflows/ci.yml"><img src="https://github.com/pratiquedev/pratique/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/pratiquedev/pratique/releases"><img src="https://img.shields.io/badge/release-v0.1.1-0c1624" alt="Release v0.1.1"></a>
  <a href="https://github.com/pratiquedev/pratique/pkgs/container/pratique"><img src="https://img.shields.io/badge/image-ghcr.io%2Fpratiquedev%2Fpratique-0c1624?logo=docker&logoColor=white" alt="Image on GHCR"></a>
  <a href="LICENSE.md"><img src="https://img.shields.io/badge/license-FSL--1.1--ALv2-f2c200" alt="License FSL-1.1-ALv2"></a>
  <img src="https://img.shields.io/badge/signed-cosign%20%2B%20SBOM-2f9a6c" alt="Signed with cosign, with an SBOM">
</p>

<p align="center">
  <a href="https://pratique.dev">Website</a> &nbsp;|&nbsp;
  <a href="https://docs.pratique.dev">Documentation</a> &nbsp;|&nbsp;
  <a href="https://docs.pratique.dev/quickstart">Quickstart</a> &nbsp;|&nbsp;
  <a href="https://github.com/pratiquedev/pratique/releases">Releases</a>
</p>

---

## Why

A maintainer’s token gets stolen, a poisoned release goes out, and every `npm install` that day pulls it. Most such
releases are reported within days. Pratique makes your company wait those days out, and refuses what gets reported.

| | |
|---|---|
| **454,600** | new malicious open-source packages found in 2025 ([Sonatype](https://www.sonatype.com/state-of-the-software-supply-chain/2026/open-source-malware)) |
| **1,300+** | npm packages poisoned by one worm in 2026, most caught within days ([TechRadar](https://techradar.com/pro/security/new-chaindrop-worm-poisons-over-1-300-npm-packages-keyv-and-cacheable-among-those-hit)) |
| **11 Sep 2026** | EU Cyber Resilience Act reporting began: say what shipped, and when you knew ([European Commission](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting)) |

## Quick start

```sh
export PRATIQUE_ADMIN_TOKEN="$(openssl rand -hex 24)"
docker run -d -p 127.0.0.1:8484:8484 -v pratique:/data \
  -e PRATIQUE_ADMIN_TOKEN -e PRATIQUE_PUBLIC_URL=http://127.0.0.1:8484 \
  ghcr.io/pratiquedev/pratique:latest
```

Open <http://127.0.0.1:8484>, sign in with the token, then set up each developer machine in one command:

```sh
curl -fsSL http://127.0.0.1:8484/connect/install.sh | sh   # npm, pnpm, Yarn, Bun, pip, uv, Go, Composer, Maven, Gradle, NuGet, Terraform, OpenTofu
```

The image is for linux/amd64 and linux/arm64. To build from source instead: `go build -o pratique ./cmd/pratique`.
Then follow the [quickstart](https://docs.pratique.dev/quickstart), and before relying on it, block direct access
to the public registries: a proxy only protects those who can’t go around it.

## How it works

Developers, CI and AI agents install through Pratique instead of the public registries. Your network edge or web
gateway blocks, or redirects, direct access, so nothing goes around it.

```mermaid
flowchart LR
    subgraph you["Your company"]
        dev["Developers<br/>npm, pip, go…"]
        ci["CI and builds"]
        ai["AI agents"]
    end
    dev & ci & ai -->|"token per person or bot"| P{{"<b>Pratique</b><br/>decides on every<br/>listing and download"}}
    P <-->|"fetch, then pin<br/>the hash"| reg["npm, PyPI, Packagist,<br/>Go proxy, Maven Central, nuget.org,<br/>Terraform Registry, OpenTofu Registry"]
    osv["OSV and your<br/>threat feeds"] --> P
    sig["Sigstore<br/>provenance"] --> P
    idp["Your identity provider<br/>OIDC, SAML, LDAP, SCIM"] -.-> P
    P --> log[("Signed audit log,<br/>incidents, alerts")]
    dev -. "blocked or redirected<br/>at your network edge" .-x reg

    classDef pr fill:#f2c200,stroke:#0c1624,color:#0c1624
    class P pr
```

### One install, step by step

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer
    participant P as Pratique
    participant R as Registry
    participant O as OSV
    Dev->>P: npm install harbourlight (with a personal token)
    P->>R: Fetch the package's listing
    P->>O: Any malware reports?
    O-->>P: None
    Note over P: 3.2.1 was published yesterday,<br/>so it's held. 3.2.0 is cleared.
    P-->>Dev: Listing with 3.2.1 marked deprecated
    Dev->>P: GET harbourlight-3.2.0.tgz
    P->>R: Fetch the file (first time only)
    Note over P: Hash checked against what was published<br/>and pinned, then stored
    P-->>Dev: The file
    Note over P: Logged as cleared, by you,<br/>with the hash, in the signed chain
```

### The checks, in order

Every download passes the same checks. Listings mark a version a client can’t download as deprecated (npm) or
yanked (Python), so installs pick the newest cleared version by themselves, and someone who asks for a held one is
told why and when it clears.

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

### Why quarantine works

A poisoned release usually lives for hours or days before it’s reported. During the 7-day default window nobody
installs it, so nobody receives it, even before anyone has written a detection for it.

```mermaid
gantt
    title A stolen token publishes harbourlight 3.2.1
    dateFormat  YYYY-MM-DD
    axisFormat  Day %e
    section The release
    Published by the attacker            :milestone, m1, 2026-01-01, 0d
    Held in quarantine (nobody gets it)  :active, held, 2026-01-01, 7d
    section The world
    Reported, listed in OSV              :crit, milestone, m2, 2026-01-03, 0d
    section Pratique
    Refused for good, incident if anyone had it :crit, refused, 2026-01-03, 5d
    Clients keep resolving 3.2.0         :done, prev, 2026-01-01, 8d
```

## What you get

<table>
<tr>
<td valign="top" width="33%">

**Stop bad packages**

- **Quarantine:** new releases wait 7 days by default, per registry or per package.
- **Malware blocking:** OSV reports, applied to cached packages within minutes.
- **Your own threat feeds:** a blocklist or a vendor’s OSV feed.
- **Risk rules:** CVEs, install scripts, Composer plugins, licenses, typosquats, new publishers, dropped
  provenance, releases after silence.
- **Fast-track fixes:** a fix for a vulnerability you’re exposed to can skip quarantine, unless it looks like a
  takeover.
- **Provenance:** Sigstore-verified build records, and packages held to one source repository.
- **Integrity:** every file’s hash pinned when first seen; Go modules also checked against Go’s checksum database,
  Maven files against their published checksums, NuGet packages against the catalog's SHA-512, Terraform
  providers against the registry's SHA-256.
- **Dependency confusion:** internal names are never asked upstream.

</td>
<td valign="top" width="33%">

**Know what happened**

- **Who pulled what:** every download by person, bot, package and version, searchable and exportable.
- **Who has what:** CI reports lockfiles, so a new malware report names every affected project.
- **Build records:** which CI run made an artifact, and what went into it.
- **Threats stopped:** releases blocked in the last 90 days that were later reported.
- **Release diff and policy preview:** see what changed, and what a rule would have done, before you decide.
- **Compliance reports** for an auditor.
- **Tamper-evident audit log:** a hash chain signed with ed25519, checked by `pratique verify-log`.
- **AI triage over MCP:** an AI can raise concern, never let a package in.

</td>
<td valign="top" width="33%">

**Run it for a company**

- **Sign-in:** OIDC, SAML and LDAP, with SCIM to end access when someone leaves.
- **Teams:** their own quarantine and rules, members from your identity provider’s groups.
- **Workflow:** roles, personal and bot tokens, exception requests with owners and expiry.
- **One-command developer setup** with `pratique-connect`, signed in through the browser.
- **Configuration as code** in `pratique.yaml`, checked in CI.
- **CI check:** `pratique lockcheck` fails a build that points anywhere else.
- **Private packages** under reserved names.
- **Scales out:** replicas on Postgres and S3, rolling upgrades without downtime.

</td>
</tr>
</table>

## Ways to run it

**Two modes.** Artifactory mode (the default) stores every file it delivers; firewall mode makes the same decisions
and keeps nothing.

| | Artifactory mode (default) | Firewall mode (`mode: firewall`) |
|---|---|---|
| **Good for** | Teams that also want a package cache and private registry | Security teams who want the control without owning a repository |
| **Malware, quarantine, rules, audit log** | Yes | Yes |
| **Package files** | Stored | Deleted within about 20 minutes |
| **Registry down or package deleted** | Stored files still install | Installs fail |
| **Traffic to the registries** | Once per file | Again after each short window |
| **Private packages** | Hosted | Not hosted. Reserved names still never go upstream |
| **Composer archives with no published hash** | Pinned by commit and by bytes | Pinned by commit only |

**Two sizes.** One binary with SQLite to start; several replicas when it must not stop.

```mermaid
flowchart LR
    subgraph one["One server"]
        p1["Pratique"] --- d1[("SQLite and<br/>local disk")]
    end
    subgraph ha["High availability"]
        lb["Load balancer<br/>health check /readyz"] --> r1["Replica"] & r2["Replica"]
        r1 & r2 --- pg[("Postgres")]
        r1 & r2 --- s3[("S3 bucket")]
    end
    one ~~~ ha
```

Replicas upgrade one at a time with no downtime: a stopping replica fails `/readyz` first, and migrations may only
add, which CI checks against the last release on every pull request. See
[Upgrade without downtime](https://docs.pratique.dev/scaling#upgrade-without-downtime) and the
[operations guide](docs/OPERATIONS.md). For a worked example on Hetzner behind a Cloudflare Tunnel, read
[docs/DEPLOY-HETZNER.md](docs/DEPLOY-HETZNER.md).

## Configuration

Admins can change sign-in (OIDC, SAML, LDAP, SCIM), who may sign in, reserved names, the registries, alerts and metrics in
**Settings**, with no restart; they're kept in the database. Every setting can also live in
[`pratique.yaml`](pratique.example.yaml) (`./pratique --config pratique.yaml`); anything set there is read-only
in the UI. Environment variables override the file.

<details>
<summary><b>All environment variables</b></summary>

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
| `PRATIQUE_SECRETS_KEY` | `secrets.key` in the data directory (SQLite) | Encrypts secrets saved in the UI, 32+ characters. Required to save them on Postgres |
| `PRATIQUE_CLIENT_TOKENS` | None | CI identities as `name:token` pairs, separated by commas |
| `PRATIQUE_OIDC_ISSUER` | None | Turns on single sign-on |
| `PRATIQUE_OIDC_CLIENT_ID` | None | OIDC client ID |
| `PRATIQUE_OIDC_CLIENT_SECRET` | None | OIDC client secret |
| `PRATIQUE_OIDC_ALLOWED` | None | Emails or `@domains` that may sign in. Required with SSO |
| `PRATIQUE_OIDC_TRUST_EMAIL` | `false` | For providers that omit `email_verified` |
| `PRATIQUE_ADMINS` | None | Emails with the admin role |
| `PRATIQUE_ADMIN_GROUPS` | None | Identity provider groups with the admin role |
| `PRATIQUE_CLAIM_NEEDS_TEAM` | `false` | Stop someone with no team claiming a new project or build name |
| `PRATIQUE_SAML_METADATA`, `PRATIQUE_SAML_ENTITY_ID` | None | Turns on SAML sign-in, from your provider's metadata. Needs an `https://` public URL |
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
| `PRATIQUE_EVENTS_DAYS` | `0` (keep forever) | Removes audit events older than this many days. `verify-log` still works |
| `PRATIQUE_DATABASE_URL` | SQLite in `PRATIQUE_DATA` | A `postgres://` URL, needed for more than one instance |
| `PRATIQUE_S3_BUCKET` | Local disk | Stores package files in S3, needed for more than one instance |
| `PRATIQUE_S3_ENDPOINT` | `s3.amazonaws.com` | Host of an S3-compatible service |
| `PRATIQUE_S3_REGION` | None | Bucket region |
| `PRATIQUE_S3_PREFIX` | None | Key prefix inside the bucket |
| `PRATIQUE_S3_ACCESS_KEY`, `PRATIQUE_S3_SECRET_KEY` | AWS credential chain | Static S3 credentials |
| `PRATIQUE_S3_INSECURE` | `false` | Connect to S3 without TLS, for local testing only |
| `PRATIQUE_NPM_UPSTREAM`, `PRATIQUE_PYPI_UPSTREAM`, `PRATIQUE_PYPI_FILES`, `PRATIQUE_PACKAGIST_URL`, `PRATIQUE_PACKAGIST_API`, `PRATIQUE_GO_UPSTREAM`, `PRATIQUE_GO_SUMDB`, `PRATIQUE_MAVEN_UPSTREAM`, `PRATIQUE_GRADLE_PLUGINS_UPSTREAM`, `PRATIQUE_NUGET_UPSTREAM`, `PRATIQUE_TERRAFORM_UPSTREAM` | The public services | Use an internal mirror instead |
| `PRATIQUE_OSV_URL`, `PRATIQUE_OSV_FEED_URL` | OSV | Use a different OSV service |
| `PRATIQUE_COMPOSER_DIST_HOSTS` | GitHub, GitLab, Bitbucket | Hosts Composer archives may come from |
| `PRATIQUE_TERRAFORM_DOWNLOAD_HOSTS` | HashiCorp releases, GitHub releases | Hosts Terraform and OpenTofu provider files may come from |
| `PRATIQUE_HELM_REPOS` | none | Classic Helm chart repositories, each `name=https://address`, served at `/helm/name/` |
| `PRATIQUE_HELM_REGISTRIES` | `ghcr.io`, Docker Hub, `quay.io`, `public.ecr.aws` | OCI registries Helm charts may come from, served at `oci://host/helm/registry/path` |
| `PRATIQUE_HELM_DOWNLOAD_HOSTS` | GitHub releases, and the registries' token and storage hosts | Hosts chart files and registry tokens may come from |
| `PRATIQUE_OPENTOFU_UPSTREAM` | `https://registry.opentofu.org` | The OpenTofu registry |
| `PRATIQUE_MODULE_COMMIT_AGE` | `true` | A Terraform module version is as old as its commit's merge on GitHub. `false` uses only the registry's date and Pratique's own record |
| `PRATIQUE_GITHUB_TOKEN` | none | Optional token with no scopes, for GitHub's higher rate limit when Pratique asks for merge dates |

</details>

## Development

<details>
<summary><b>Code layout</b></summary>

```text
cmd/pratique/          the server and its subcommands, a thin entry point
cmd/pratique-connect/  the developer setup tool, standard library only
internal/server/       the proxy, web UI and API, one file per area (npm.go, composer.go, ui_*.go)
  ui/                  HTML templates and assets, embedded in the binary
internal/policy/       the decision: held, refused or cleared, and why. No network or database
internal/connect/      pratique-connect's sign-in and per-tool setup
internal/database/     SQLite and Postgres behind one interface, and the migrations
internal/blobstore/    package files on local disk or in S3
internal/archive/      reading package archives without running or unpacking them
internal/lockfile/     where a lockfile's packages come from, for `pratique lockcheck`
internal/tlsreload/    certificates that renew without a restart
scripts/               end-to-end tests against real clients and services
docs/                  the operations guide and design notes
```

Tests sit beside the code they cover. In `internal/server`, `world_test.go` starts a server against fake registries
and feeds, and each feature has its own test file.

</details>

```sh
go test ./...            # policy, protocols, auth and failure cases, against fake services
scripts/e2e.sh           # real npm, pip, uv and twine, against the live registries
scripts/e2e-keycloak.sh  # OIDC and SAML sign-in through a real Keycloak. Needs Java 21
scripts/e2e-cluster.sh   # two replicas from the image on Postgres and MinIO, with real clients. Needs Docker
```

To run the unit tests on real backends, set `PRATIQUE_TEST_DATABASE_URL`, or `PRATIQUE_TEST_S3_ENDPOINT` with
`PRATIQUE_TEST_S3_BUCKET`, `PRATIQUE_TEST_S3_ACCESS_KEY` and `PRATIQUE_TEST_S3_SECRET_KEY`.

Every pull request runs: lint and `go vet`, the race detector on SQLite, the whole suite on Postgres and S3,
`govulncheck`, the image with real npm, pip, Go, Composer, Maven, Gradle, dotnet, Terraform and OpenTofu clients, `pratique-connect` on macOS and Windows, and a
rolling upgrade from the last release.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the DCO sign-off, the commit conventions the release workflow reads, and the pull request
checklist. Security bugs go through [SECURITY.md](SECURITY.md); the direction of the product is in [ROADMAP.md](ROADMAP.md).

## Releases

Every merge to `main` is released once CI passes on it; nobody pushes tags. The version comes from the commit
messages since the last release:

| Commits since the last release | Next version, from 0.2.0 |
|---|---|
| `feat!:`, or a `BREAKING CHANGE:` line in the body | 0.3.0 (1.0.0 → 2.0.0 once we are at 1.0) |
| `feat:` | 0.3.0 |
| `fix:`, `perf:`, `build(deps):` | 0.2.1 |
| only `docs:`, `ci:`, `test:`, `chore:` and the like | no release |

If several commits land while CI runs, the newest one's run releases them all. A pull request that adds a
database migration must also raise `releasedMigrations` and `releasedHash` in
`internal/database/migrations_test.go`; the test prints the values. The release workflow then:

- pushes `ghcr.io/pratiquedev/pratique` as `0.2.0`, `0.2` and `latest`, for linux/amd64 and linux/arm64, with an
  SBOM and build provenance, signed with cosign (keyless, through GitHub Actions)
- creates a GitHub Release with the server and `pratique-connect` binaries, `SHA256SUMS`, and notes generated from
  the merged pull requests

Verify an image before you run it, with cosign 3 or newer (cosign 2 doesn't find the signature):

```sh
cosign verify ghcr.io/pratiquedev/pratique:0.2.0 \
  --certificate-identity https://github.com/pratiquedev/pratique/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## License

[FSL-1.1-ALv2](LICENSE.md): you can use, change and self-host Pratique, but not offer it to others as a competing
product or service. Each release becomes Apache-2.0 two years after it is published.
