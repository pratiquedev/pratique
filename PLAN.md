# Pratique: implementation plan

> **pratique** (n.): a ship's permission to enter port once it is cleared of contagion.

Pratique is a self-hosted package proxy for teams. Packages pass through it on the way from
public registries to developers and CI, and it decides what gets in.

**Scope:** npm, Python and Composer. Swift is out of scope.

## Principles

1. **Fail closed.** Missing publish time, missing hash, unavailable threat data or an unknown
   file all mean no package is served.
2. **Enforce twice.** Listings steer resolvers to a safe version: npm marks a blocked version deprecated
   and Python lists it as yanked, each with the reason, so a developer who pins one learns why. Composer
   and Go leave it out. The download path checks again, which catches lockfiles and direct URLs.
3. **Never trust upstream content.** Pratique computes hashes itself and pins what it saw first. It
   never runs a package. It reads inside archives only in memory, under hard limits, and treats every
   name and size in them as untrusted.
4. **Explain every decision.** Each block has a rule, a reason and a way to request an exception.
5. **Stay small.** One Go binary, with no external services required and no JS frameworks.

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
| 8 | A risk rule set to block, including remote dependencies by default | Refused |
| 9 | Newer than the quarantine window (default 7 days) | Held |
| 10 | Otherwise | Cleared, with any warnings shown and logged |

## Architecture

```
npm / pip / uv ──▶ /npm, /pypi ──▶ policy ──▶ metadata + blob cache ──▶ upstream registries
                                     ▲
browser ─────────▶ UI ───overrides───┘◀── OSV threat data, rechecked hourly
```

- **Storage:** SQLite and local disk by default, or Postgres and S3 for more than one instance.
  Package files are content-addressed in both.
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

### M2: Team-ready (done)
- [x] Quarantine windows per registry and per package, set in the UI
- [x] OIDC SSO with admin and viewer roles, sessions and personal access tokens
- [x] Exception requests: developer asks, admin approves, optional expiry
- [x] Private package hosting (`npm publish`, `uv publish`, `twine upload`) for reserved names
- [x] npm audit forwarding that never sends private names upstream, and gzip on metadata
- [x] Bypass checks: `pratique lockcheck` for CI, and egress-blocking recipes
- [x] Docker image, health checks, Prometheus metrics and backups
- [x] Slack and webhook alerts for incidents and requests
- [x] Verify the Docker image builds and runs
- [x] Verify SSO against a real identity provider: OIDC and SAML with Keycloak, in `scripts/e2e-keycloak.sh`
- [ ] Verify SSO against Microsoft Entra ID and Okta, which many companies use and which differ in the details

**Done when:** a team of 20 can use it through SSO, and CI fails if a lockfile points elsewhere.

### M3: Composer and deeper checks (done)
- [x] Composer v2 metadata with download URLs rewritten and Git source fallback removed
- [x] Commit and first-seen tracking, because Packagist has no file hashes and its dates can be forged
- [x] Private Composer packages and `composer audit` forwarding
- [x] Flags for Composer plugins and npm install scripts
- [x] CVE severity and license rules
- [x] Typosquat, new-publisher and install-script-added signals
- [x] Provenance-dropped signal for npm and Python
- [x] OSV change feed, so a new report reaches cached packages within minutes
- [x] Verify with the real Composer client
- [x] Cryptographic provenance verification (Sigstore), beyond checking that provenance is present

### M4: Production hardening (current)
- [x] Postgres and S3 backends, verified by running the whole test suite on real servers
- [x] Tamper-evident audit log: a signed hash chain, with anchors published outside the server
- [x] Horizontal scaling: shared sessions and tokens, with leases for background jobs
- [x] Storage cleanup for unreferenced files
- [x] Storage cleanup policies, with a preview, and removed files checked when they come back
- [x] HTTPS served directly, with certificate renewals picked up without a restart
- [x] Firewall mode, which keeps no package files
- [x] Go module proxy, checked against Go's public checksum database
- [x] SAML, LDAP and SCIM
- [x] Build records
- [x] Automated security review, with its findings fixed
- [ ] Independent security review by a human or firm
- [ ] Verify against AWS S3 and IAM roles (tested so far on MinIO with static keys)
- [x] Verify SSO against a real identity provider: OIDC and SAML with Keycloak, in `scripts/e2e-keycloak.sh`
- [ ] Verify SSO against Microsoft Entra ID and Okta, which many companies use and which differ in the details

**Done when:** an outside reviewer has signed off, and it has run under real load.

### M5: Knowing what's inside, and running it as code (current)
- [x] Release inspection: heuristics on held and downloaded releases (later removed, so that held releases are never fetched)
- [x] Release diff in the UI, linked from packages and exception requests
- [x] Policy preview against the last 30 days of real downloads
- [x] Downloads page: who pulled what and when, with CSV export and separate bot tokens
- [x] Custom threat feeds, and a page showing every source and its status
- [x] Every setting in `pratique.yaml`, read-only in the UI when set there
- [x] One page for what's blocked, why, and every exception

### M6: AI triage (current)
- [x] MCP endpoint with its own token type and no anonymous access
- [x] Read tools: triage queue, release details, diff, policy preview, and who pulled (separate permission)
- [x] Assessments, shown to people as an opinion and never read by policy
- [x] Time-limited holds that can only tighten, and can't override a person
- [x] A ready-made `triage` prompt
- [ ] Scheduled triage, set up on the operator's side
- [ ] Measure verdict accuracy on real traffic

**The rule:** an AI can raise concern, but it can never let a package in. Adding a tool is a security
decision, and a test fails if the tool list changes.

### M7: A company of 1000+ developers (current)
People sign in, make their own tokens and see their team's work. Security runs policy and sees everything.

**Decided:** "my team" is the default view and people's names are hidden from other teams. Package safety
data, policy and project names stay visible to everyone, because a developer benefits from seeing who else
uses a package. Strict isolation between teams isn't a goal unless a customer's compliance rules require it.

- [x] Ownership and write protection: a project or build belongs to a team, or to whoever reported it first,
      and only an admin can change that
- [x] Teams from the identity provider: groups map to teams, so people and their tokens get one automatically,
      and `claim_needs_team` stops someone with no team claiming a new name
- [x] OIDC groups: `admin_groups` and team mapping read the `groups` claim
- [ ] Scoped views: "My activity", team views by default, and other people's names hidden
- [ ] Team self-service: team leads manage their team's bot tokens, which survive someone leaving
- [ ] Token rules: a company-wide maximum lifetime, and expiry reminders
- [ ] Routing: alerts and exception requests go to the owning team
- [ ] Load test at this scale, on Postgres and S3

### Later: one command for builds and projects
Both read the same lockfiles today, and project reports overwrite each other across branches.
- [ ] `build record` also records the default branch; `inventory` stays for a while as an alias
- [ ] Projects page shows each project's latest default-branch build
- [ ] That build is always rechecked, protected from cleanup and kept, whatever its age or `build_days`
      (deleting Projects outright would stop malware alerts after 90 days for a service not rebuilt)
- [ ] Package page, reports, incidents and MCP read the new view
- [ ] Migrate existing project reports, so they keep their protection until the next CI run
- [ ] Browser lockfile upload creates a build with no CI details

## Known limits

- Registries often delete malware before Pratique sees it, so the quarantine does most of the
  work during an attack, and the malware rule mostly covers the gap until the deletion.
- Someone with database write access can still remove the newest audit events. Only an anchor
  published outside the server can prove that, so up to a day of events since the last one can go
  unnoticed.
- npm signals read the registry's metadata, not the package.json inside the tarball, and a forged
  publish can make those differ. The manifest check compares the two and opens an incident, but it runs in
  the background after the first download, so it can't stop that download.
- Backdating is only detected against the last listing Pratique read, so a package nobody has asked
  about for longer than its quarantine has less protection on that first read.
- Login throttling is per instance, so its limit multiplies with the number of replicas.
- Composer has weaker integrity than npm and Python. Packagist publishes no file hashes, so the
  first download is trusted over TLS and pinned from then on.
  In firewall mode only the commit is checked, because there's no stored copy to compare bytes with.
- If a file is deleted upstream after storage cleanup or firewall mode removed it here, it's gone.
- In firewall mode, the manifest check only sees files on the replica that runs it, so use one replica.
- The first time Pratique sees a Composer package, it has to accept upstream dates, so a backdated
  release can pass quarantine on that first sight. Later releases are timed from when they appear.
- History-based signals only cover the last 90 days, and only npm exposes publisher names.
- Python license checks use the newest release's license for every version.
- Malware matching relies on OSV wording for older records, and version ranges compare only the
  numeric release. Anything ambiguous, such as a prerelease at a range boundary, gets blocked.
- An AI assessment can be wrong or manipulated. The tool set limits the damage to a misleading opinion
  or a temporary hold, but people still have to read assessments critically.
- OSV only knows about reported malware, so an attack that outlasts the quarantine gets through.
- A proxy protects only those who can't bypass it, so egress blocking is required for real
  enforcement. See [docs/OPERATIONS.md](docs/OPERATIONS.md).
- Removing a person from the SSO allow list doesn't revoke their access tokens yet.
- A project or build name is claimed by whoever reports it first, so a team can take a new name before its
  rightful owner does. An admin can reassign it, and the audit log shows who claimed it.
- Without SCIM, someone who leaves a team keeps it on their personal tokens until they next sign in.
- Webhook retries are held in memory, so an alert can be lost on restart. Incidents themselves are
  stored.
- GitHub Actions, IDE extensions and container images are not covered.
- Python versions are matched from filenames with light normalization, so an unusual PEP 440
  spelling could miss an OSV entry.
