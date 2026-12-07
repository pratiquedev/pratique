# Security policy

Pratique sits between every developer, CI job and AI agent and the public
registries. A bug that lets an unchecked package through, or lets someone go
around the policy, is exactly the thing this project exists to prevent. We treat
security reports as the highest priority work.

## Supported versions

| Version | Security fixes |
|---|---|
| latest release (today 0.2.x) | yes |
| older releases | no: upgrade to the latest release |

Fixes ship as a new patch release of the latest minor version.

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a security bug.**

Report it privately through GitHub: on the repository's **Security** tab, choose
**Report a vulnerability**. You can also write to `hello@pratique.dev`.

Please include:

- the version (`pratique version`) or commit, and how it runs (the image, a
  binary, which database and storage backend);
- the registry involved (npm, PyPI, Composer, Go, Maven, NuGet) and the
  relevant part of the configuration or policy, with secrets removed;
- steps to reproduce, and what an attacker gains.

What to expect:

- an acknowledgement within 3 business days;
- an assessment (accepted or not, severity) within 10 business days;
- a fix for critical and high issues within 30 days of the assessment, and
  updates from us at least every 2 weeks until it ships;
- credit in the advisory if you want it.

We ask you to give us 90 days, or until the fix is released, before you
disclose. Testing against your own deployment is welcome. Do not test against
other people's deployments.

## What counts

In scope, for example:

- a request that reaches a registry, or is served to a client, when the policy
  should have held or refused it, because Pratique parsed the request
  differently from the registry (a parser differential, an encoding, a redirect,
  a path or query trick) on any supported ecosystem;
- a way around authentication or authorisation: the admin token, client tokens,
  OIDC, SAML, LDAP, SCIM, teams, or the browser sign-in flow;
- a download whose bytes do not match the hash pinned when the file was first
  seen, or a hash-pinning check that can be skipped;
- audit log tampering that `pratique verify-log` does not detect, beyond what
  the operations guide lists as out of reach;
- a lockfile, build record or "who has it" search that points at the wrong
  person, package or version;
- injection, SSRF or path traversal in the proxy, the web UI, the API, the MCP
  endpoint or the embedded setup script;
- a crafted package archive that escapes the in-memory reader, or makes
  Pratique use unbounded memory or CPU, from one request or one package;
- dependency confusion: an internal reserved name that is still looked up
  upstream;
- a crash or a deadlock a single client can trigger.

Not in scope:

- an upstream package that turns out to be malicious but is not yet reported
  anywhere. That is the known detection limit, explained below;
- a missed detection or a false positive from OSV, a custom feed or a risk rule:
  open a normal issue (detection quality, not a vulnerability);
- traffic that does not go through Pratique. Blocking or redirecting direct
  registry access is the deployer's job;
- findings that need control of the host, the configuration file or the
  environment variables;
- missing hardening with no attack, and reports from scanners alone.

## What Pratique does not do

Pratique does not read package source code to find unknown malware. It relies on
reported malware (OSV and your own feeds), the quarantine window, hash pinning,
Sigstore provenance and your rules. Say so in reports: "the package was malicious
but not yet reported" is a real gap, not a bug.

## How we handle a report (maintainers)

1. Acknowledge it in the private report thread. If it arrived another way, open
   a **draft security advisory** (Security → Advisories → New draft) and move
   the conversation there.
2. Reproduce, then set the severity with CVSS 4.0 and the affected versions in
   the advisory.
3. Fix it in the advisory's **temporary private fork**, with a regression test.
   Do not push the fix to a public branch before the release.
4. Request a CVE from GitHub in the advisory when the severity is medium or
   higher.
5. Release a patch version, then publish the advisory with upgrade steps and any
   workaround.
6. Tell anyone running it directly, before or when the advisory is published.

GitHub private vulnerability reporting works once the repository is public. Until
then, use `hello@pratique.dev`.
