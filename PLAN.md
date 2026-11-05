# Pratique: implementation plan

> **pratique** (n.): a ship's permission to enter port once it is cleared of contagion.

Pratique is a self-hosted package proxy for teams. Packages pass through it on the way from
public registries to developers and CI, and it decides what gets in.

**Scope:** npm, Python and Composer. Swift is out of scope.

## Principles

1. **Fail closed.** Missing publish time, missing hash, unavailable threat data or an unknown
   file all mean no package is served.
2. **Enforce twice.** Metadata hides blocked versions so resolvers pick a safe one. The download
   path checks again, which catches lockfiles and direct URLs.
3. **Never trust upstream content.** Pratique computes hashes itself, pins what it saw first and
   never extracts or runs packages.
4. **Explain every decision.** Each block has a rule, a reason and a way to request an exception.
5. **Stay small.** One Go binary with no external services or JS frameworks until they're needed.

## Decisions

Each version ends up **cleared**, **held** (temporary) or **refused**. Rules run in this order:

| # | Rule | Result |
|---|---|---|
| 1 | Reserved internal name | Never looked up upstream |
| 2 | Block override (exact version or whole package) | Refused |
| 3 | Allow override, exact version | Cleared, even if flagged as malware |
| 4 | Known malware in OSV: `MAL-*`, CWE-506, or an explicit malware summary | Refused |
| 5 | A Composer release moved to a different commit | Refused |
| 6 | Allow override, whole package | Cleared, but can't override rules 4 and 5 |
| 7 | Missing publish time | Refused |
| 8 | A risk rule set to block | Refused |
| 9 | Newer than the quarantine window (default 7 days) | Held |
| 10 | Otherwise | Cleared, with any warnings shown and logged |

## Architecture

```
npm / pip / uv ──▶ /npm, /pypi ──▶ policy ──▶ metadata + blob cache ──▶ upstream registries
                                     ▲
browser ─────────▶ UI ───overrides───┘◀── OSV threat data, rechecked hourly
```

- **Storage:** SQLite (WAL) for state and content-addressed files on disk for artifacts.
- **Network:** upstream hosts are fixed by config, so metadata can't send Pratique elsewhere.
- **Auth:** OIDC sessions for people, hashed personal tokens for package clients, and an optional
  admin token for break-glass and scripts. Anonymous package access exists only on loopback.
- **UI:** server-rendered and works without JS, under a strict CSP.
- **Private packages:** publishing requires a reserved name, so a publish token can't shadow a
  public package. Published names are never looked up upstream.

## Milestones

### M1: Proxy and quarantine (done)
- [x] npm: full and abbreviated metadata, scoped packages, tarballs, `latest` repointing
- [x] Python: PEP 503 HTML, PEP 691 JSON, PEP 658 metadata files, per-file quarantine
- [x] Policy rules above, with OSV malware data
- [x] Hash verification, first-seen pinning and a hash-change incident
- [x] Hourly recheck of cached packages, with a list of who pulled them
- [x] Audit log, overrides and web UI
- [x] Tests, plus an end-to-end check with real `npm`, `pip` and `uv`

### M2: Team-ready (current)
- [x] Quarantine windows per registry and per package, set in the UI
- [x] OIDC SSO with admin and viewer roles, sessions and personal access tokens
- [x] Exception requests: developer asks, admin approves, optional expiry
- [x] Private package hosting (`npm publish`, `uv publish`, `twine upload`) for reserved names
- [x] npm audit forwarding that never sends private names upstream, and gzip on metadata
- [x] Bypass checks: `pratique lockcheck` for CI, and egress-blocking recipes
- [x] Docker image, health checks, Prometheus metrics and backups
- [x] Slack and webhook alerts for incidents and requests
- [ ] Verify the Docker image builds and runs (needs a machine with Docker running)
- [ ] Verify SSO against a real identity provider (tested so far against a real OIDC flow with a
      fake issuer)

**Done when:** a team of 20 can use it through SSO, and CI fails if a lockfile points elsewhere.

### M3: Composer and deeper checks (current)
- [x] Composer v2 metadata with download URLs rewritten and Git source fallback removed
- [x] Commit and first-seen tracking, because Packagist has no file hashes and its dates can be forged
- [x] Private Composer packages and `composer audit` forwarding
- [x] Flags for Composer plugins and npm install scripts
- [x] CVE severity and license rules
- [x] Typosquat, new-publisher and install-script-added signals
- [x] Provenance-dropped signal for npm and Python
- [x] OSV change feed, so a new report reaches cached packages within minutes
- [ ] Verify with the real Composer client (`scripts/e2e.sh` runs it once Composer is installed)
- [ ] Cryptographic provenance verification (Sigstore), beyond checking that provenance is present

**Done when:** Composer has the same guarantees as npm and Python.

### M4: Production hardening
- [ ] Postgres and S3 backends, once SQLite or local disk actually falls short
- [ ] Signed, tamper-evident audit log
- [ ] Horizontal scaling and storage cleanup
- [ ] Independent security review

## Known limits

- Registries often delete malware before Pratique sees it, so the quarantine does most of the
  work during an attack, and the malware rule mostly covers the gap until the deletion.
- Composer has weaker integrity than npm and Python. Packagist publishes no file hashes, so the
  first download is trusted over TLS and pinned from then on.
- The first time Pratique sees a Composer package, it has to accept upstream dates, so a backdated
  release can pass quarantine on that first sight. Later releases are timed from when they appear.
- Provenance signals notice when provenance disappears, and don't verify its signature yet.
- History-based signals only cover the last 90 days, and only npm exposes publisher names.
- Python license checks use the newest release's license for every version.
- Metadata is parsed on each request, about 0.5 seconds for the largest packages (Next.js). Cache
  the filtered result if that becomes a bottleneck.
- Malware matching relies on OSV wording for older records, and version ranges compare only the
  numeric release. Anything ambiguous, such as a prerelease at a range boundary, gets blocked.
- OSV only knows about reported malware, so an attack that outlasts the quarantine gets through.
- A proxy protects only those who can't bypass it, so egress blocking is required for real
  enforcement. See [docs/OPERATIONS.md](docs/OPERATIONS.md).
- Removing a person from the SSO allow list doesn't revoke their access tokens yet.
- SSO roles come from an email list, not identity provider groups.
- Webhook retries are held in memory, so an alert can be lost on restart. Incidents themselves are
  stored.
- GitHub Actions, IDE extensions and container images are not covered.
- Python versions are matched from filenames with light normalization, so an unusual PEP 440
  spelling could miss an OSV entry until M3.
