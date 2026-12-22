# Roadmap

This is what the maintainer is working on, in rough order. It is a direction, not
a promise: there are no dates, and priorities move with what design partners
need. Open an issue or a discussion if something here matters to you, or if it is
missing.

## Where it is now (v0.2.x)

- **Ecosystems:** npm (npm, pnpm, Yarn, Bun), PyPI (pip, uv, Poetry), Composer,
  Go, Maven, NuGet and Terraform (providers and modules).
- **Stopping bad packages:** quarantine for new releases, malware blocking from
  OSV and custom feeds, risk rules (CVEs, install scripts, licences, typosquats,
  new publishers, dormant packages), fast track for security fixes, Sigstore
  provenance, hash pinning (and Go's checksum database, Maven checksums, NuGet's
  SHA-512), and dependency confusion protection for reserved names.
- **Proof:** a signed, hash-chained audit log (`pratique verify-log`), "who has
  it" incidents, lockfile inventory, build records, threats-stopped reports and
  compliance reports.
- **Running it for a company:** OIDC, SAML, LDAP, SCIM, teams, roles, personal
  and bot tokens, exception requests, Postgres and S3 for high availability,
  rolling upgrades, metrics and webhooks.
- **Getting developers onto it:** `pratique-connect` in one command, gateway
  redirect so a client cannot go around the policy, configuration as code, and
  `pratique lockcheck` in CI.
- **Modes:** Artifactory mode (stores files) or firewall mode (keeps no files).

## Next

- **Harden Maven, NuGet and Terraform.** They are new. More client versions, more real
  builds, the checksum edge cases that only show up in production.
- **CycloneDX SBOM export** from the inventory, so a build record becomes a
  document an auditor accepts.
- **Audit export to SIEMs.** Webhooks exist; add structured export for Splunk,
  Datadog and Microsoft Sentinel, with the part of the hash chain each event
  needs to be verifiable.
- **Hosted Team.** One instance per customer, run and patched for you, in the EU.
- **Enforcement polish.** Make direct-registry blocking and the gateway redirect
  easier to set up correctly, and harder to misconfigure.
- **Compliance report formats** that map the signed log and build records to the
  evidence a CRA or NIS2 reviewer asks for.

## Later

- **More ecosystems, by demand:** OpenTofu's own registry, RubyGems, Cargo, and Swift / CocoaPods.
- **Optional shared signals.** Anonymous, opt-in data from hosted instances:
  releases held and later reported, new publishers, unusual release patterns.
  Needs a privacy design and customer consent first.
- **MSSP multi-tenancy.** Several isolated tenants per install, for partners who
  run it for other companies.

## What Pratique is not

- **Not an artifact repository.** It caches and hosts private packages, but it
  does not try to match the binary-repository features of JFrog Artifactory or
  Sonatype Nexus. Run it next to one, or instead of one, or not at all.
- **Not a source-code scanner.** It does not read package source to find unknown
  malware. Detection depends on reported malware, the quarantine window, hash
  pinning, provenance and your rules. See [SECURITY.md](SECURITY.md).
- **Not a binary scanner.** It does not unpack and analyse compiled artifacts.
