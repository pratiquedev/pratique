# Running Pratique

- **Get started:** [Deploy](#deploy), [Configuration as code](#configuration-as-code), [Run more than one instance](#run-more-than-one-instance), [Firewall mode](#firewall-mode), [Back up and restore](#back-up-and-restore)
- **Sign-in and people:** [Single sign-on](#single-sign-on), [SAML, LDAP and SCIM](#saml-ldap-and-scim), [Roles](#roles), [Teams](#teams)
- **Policy:** [Quarantine](#quarantine), [Metadata cache](#metadata-cache), [Risk rules](#risk-rules), [Threat feeds](#threat-feeds), [Keep exceptions honest](#keep-exceptions-honest), [Blocked and allowed](#blocked-and-allowed), [Preview a change](#preview-a-change), [Compare releases](#compare-releases), [AI triage](#ai-triage)
- **Registries and clients:** [Block direct access](#block-direct-access), [Composer](#composer), [Go](#go), [Publish private packages](#publish-private-packages), [Check lockfiles in CI](#check-lockfiles-in-ci)
- **Visibility:** [Know who downloaded what](#know-who-downloaded-what), [Know who has a package](#know-who-has-a-package), [Build records](#build-records), [Threats stopped](#threats-stopped), [Compliance reports](#compliance-reports), [Audit log](#audit-log), [Alerts](#alerts), [Health and metrics](#health-and-metrics)
- **Upkeep:** [Clean up storage](#clean-up-storage)

## Deploy

```sh
export PRATIQUE_ADMIN_TOKEN=$(openssl rand -hex 24)
docker compose up -d --build
```

Edit `compose.yaml` first: set `PRATIQUE_PUBLIC_URL` and your reserved names. Then serve it over HTTPS, either
directly or from a proxy.

**Directly:** give Pratique a certificate and key, and set a public URL that starts with `https://`:

```yaml
server:
  listen: 0.0.0.0:8443
  public_url: https://pratique.example.com:8443
  tls_cert: /etc/pratique/cert.pem   # the full chain
  tls_key: /etc/pratique/key.pem
```

A renewed certificate is picked up from those files without a restart. Replace the key and certificate together.
Pratique doesn't obtain certificates itself, and plain HTTP isn't answered on that port, so there's no redirect.
Clients that don't trust your certificate authority by default need it installed, or `SSL_CERT_FILE` set for
`pratique` commands.

**From a proxy:** run a proxy such as Caddy or nginx in front of it. The proxy must preserve the
`Host` header and set `X-Forwarded-For`. Only set `PRATIQUE_TRUST_PROXY=true` when a proxy is
actually in front, because otherwise clients can forge the addresses in your audit log.

### Memory

Give the container a memory limit of 1 GB or more. Pratique reads the limit and sizes itself to it:
the Go runtime gets three quarters of it, and the work that needs most memory, parsing the metadata of
packages with thousands of releases, takes a share of that. With less memory, big packages wait for
each other instead of the server being killed. A fresh server under load is slower for the first
minutes, until metadata is cached.

Set `GOMEMLIMIT` (for example `GOMEMLIMIT=1500MiB`) to choose the figure yourself. You need it on a host
with cgroup v1 or with no container limit, where Pratique finds no limit and assumes it has several
gigabytes.

## Configuration as code

Every setting can live in one file. [`pratique.example.yaml`](../pratique.example.yaml) shows them all.

```sh
pratique --config pratique.yaml            # or set PRATIQUE_CONFIG
pratique config check pratique.yaml        # validate it, for example in CI
pratique config export > pratique.yaml     # start from what's been set in the UI
```

- **The file wins.** Anything set in it shows as **In code** in the UI, which refuses to change it.
  Anything you leave out stays editable in the UI.
- **Changes need a restart.** Each new version of the file is recorded in the audit log, with its hash.
- **Typos are errors.** An unknown key or rule stops the server from starting, so a typo can't quietly
  weaken a policy.
- **Secrets stay out of it.** Use `${VAR}` to fill a value from the environment. Export never includes
  secrets.
- **Environment variables win over the file** for server settings, so one deployment can differ from a
  shared file.
- **Replicas need the same file**, or they'll apply different policy.

## Know who downloaded what

Give each person and each bot their own token. The **Cleared** tab of **Activity** then shows who pulled which
package and version, when, and from what address, and you can filter it and export it as CSV. Create a bot's token
as an admin by choosing **A bot or CI system**, so records name the system rather than whoever made
the token. Tokens set in the config file count as bots too.

Anonymous access is only on for a server that's entirely local: a loopback listener, a local public
URL and no trusted proxy. Otherwise every client needs a token. A local client without one shows as
`anonymous`, and `access.require_tokens: true` rules that out. Only files clients actually received
count, so resolving a dependency or sending a HEAD request doesn't.

### Tokens from the command line

Setup scripts can manage tokens on the server's shell, with the same rules as the **Tokens** page. Only the
token goes to standard output:

```sh
pratique token create --name ci --bot --days 365 > ci-token
pratique token create --name laptop --owner alice@example.com --days 90
pratique token list
pratique token revoke 12
```

Flags for `create`: `--bot` or `--owner EMAIL`, `--publish`, `--team NAME`, and `--days` (0 never expires; a
personal token with publish access expires within 90 days).

### Set up developer machines

`pratique-connect` gives each developer their own token and sets up their package managers in one step:

```sh
curl -fsSL https://pratique.example.com/connect/install.sh | sh
```

It signs in through the browser with a short code, so it works over SSH too, then sets up npm, pnpm, Yarn, Bun,
pip, uv, Go, Composer, Maven, Gradle, NuGet and Terraform, whichever are installed. The token can't publish, lasts 90 days, and shows on the
person's **Tokens** page as `connect: <hostname>`. `pratique-connect doctor` checks every tool, including
settings that override it, `status` shows the connection, `update` installs the server's current build, and
`pratique-connect logout` revokes the token and undoes the changes. The Docker
image serves the builds for Linux, macOS and Windows; a server built from source serves them from
`PRATIQUE_CLIENTS_DIR`. See [Developer machines](ENDPOINT-AGENT.md) for what it changes and what's planned.

## Threat feeds

**Threat feeds** shows every source and whether it's working. Pratique uses OSV by default, checked per
package with changes picked up every 5 minutes. It can also read your own sources:

```yaml
threat_feeds:
  custom:
    - name: security-team
      url: https://intel.example.com/blocklist.txt?key=${INTEL_KEY}
      format: blocklist
```

A `blocklist` has lines of `registry name version reason`, where the version can be `*`. The `osv`
format reads OSV records. Everything listed in a custom feed is refused, so only add sources you trust.
Feeds refresh every 15 minutes. If a refresh fails or the file is malformed, Pratique keeps the last
good copy and shows the feed as failing. A feed that listed packages and then returns none counts as
failing too, so a broken export can't unblock everything. To retire a feed, remove it from the config
file. One unreadable record in an OSV feed is skipped and logged, and the rest are used. Feed URLs
must use `https://`. Plain `http://` is accepted only for `localhost`. A package newly listed after
someone pulled it opens an incident.

If OSV can't be reached, Pratique uses its cached threat data for a package for up to 7 days. After
that, it can't evaluate the package and doesn't serve it (HTTP 503) until OSV answers again. You can turn OSV off with `threat_feeds.osv.enabled: false`, but Pratique then won't refuse
reported malware unless a custom feed lists it.

## Keep exceptions honest

An allow is a promise to look again, so each has an owner, whoever set it unless you name someone, and an
approved request belongs to whoever asked. An exception made in the UI can be renewed once it's due.

**Ending this week** on **Blocked and allowed** lists allows with under 7 days left that are past half
their life, so a 3-day exception doesn't raise an alarm the moment it's made. Each has a button to renew it
or hand it to a new owner, and **Overview** counts them. Your webhook gets one reminder, with package names
and owners but never a free-text reason. When an allow ends, that version stops being offered, which
is the point, but it can break a build that still needs it. The same page warns about allows with no end.

## Compare releases

**See changes** on a package's page or an exception request shows what a release changed since the
previous one. Package contents are shown as plain text, and never run.

Pratique only downloads a release to compare it if clients could install it. **A release that's held,
refused or reported as malware is never fetched**, so its changes can't be shown until it's cleared, for
example by a person's allow.

## Preview a change

**Preview** next to a rule or quarantine setting shows what it would have done to the last 30 days of
real downloads, including who would have been affected, without changing anything. Rules are judged
with today's data, and quarantine by how old each release was when it was pulled. A preview of a
longer quarantine also tells you which pulled versions were later reported as malware.

## Blocked and allowed

**Blocked and allowed** is the one place to see what's being kept out and why, every exception in force,
and the requests waiting for a decision. Each list has its own pages, and you can search them all by package.

Working out what's still blocked means looking at every package, so the list is reused for 30 seconds and
then refreshed in the background, and the page says when it was last checked. A change you make to a rule,
quarantine or exception shows straight away on the instance you made it on. It uses cached metadata, and
what clients are actually offered is always decided fresh.

## AI triage

An AI can connect to Pratique over MCP, the Model Context Protocol, to work through what needs
attention and record its opinion for you. **It can raise concern, but it can never let a package in.**

Package contents are written by whoever published them, and they can include text meant to manipulate
an AI. So safety comes from what the tools can do, and not from trusting a model to resist:

| An AI can | An AI can't |
|---|---|
| Read the queue, releases and what changed | Allow a version or approve a request |
| Record an assessment, shown to people as an opinion | Change a rule or quarantine setting |
| Hold a recent release for longer, within limits | Close an incident, or manage tokens |
| Preview a policy change | Read private packages |

**Set it up.** As an admin, create a token under **Access tokens**, choosing **An AI triage agent**. It
only works at `/mcp`, so it can't download packages or sign in to the UI. Then connect it:

```sh
claude mcp add --transport http pratique https://pratique.example.com/mcp \
  --header "Authorization: Bearer YOUR_TOKEN"
```

Any MCP-compatible AI can connect the same way. Ask it "what needs my attention in Pratique?", or use
the `triage` prompt it provides.

The same rule applies to an AI. It can read the decision, threat reports and warnings for a held release,
but not its code.

**Limit what else the agent can do.** This is the one risk Pratique can't control. Text in a malicious
package could tell the agent to misuse any other tool it has, such as your email or source control, so
give a triage agent as few other tools as possible.

**Assessments** appear on the package page, the comparison page and exception requests, marked as an AI
assessment and not a decision. A "benign" verdict clears nothing, and a "malicious" one blocks nothing.
Suspicious and malicious verdicts alert your webhook, using fixed wording only, so a chat message never
repeats text a package may have influenced. Each agent keeps one current opinion per release, and every
one is recorded in the audit log.

**Holds** keep a release out for longer, so a person can review it. A manipulated agent's worst case is a
delay, so holds are limited:

- One exact version, published in the last 30 days or still in quarantine.
- Up to 14 days at a time, and 30 days in total.
- At most 20 active holds per agent.
- Never over a decision a person or the config file has made, including for a whole package.
- Once per version. A hold that was lifted or has ended can't be placed again, so a person's decision stays.
- A person's allow for the whole package outranks a running hold.

Holds alert your webhook and appear under **Blocked and allowed**. Lift one with **Remove** on the
package's page, or allow the version, which replaces the hold.

**Who downloaded what** needs its own permission, set when creating the token, because it exposes
people's identities. Each lookup is recorded in the audit log.

**Automate it** by running your agent on a schedule, such as a Claude Code routine that runs the `triage`
prompt every hour. Pratique doesn't start agents itself, and it runs the same without one.

## Compliance reports

**Reports** shows the policy in force and what it did over the last 30, 90 or 365 days: quarantine, rules,
teams, every exception with its owner and reason, incidents, tokens, and the audit log's head. Print the page
or save it as a PDF, or download it as JSON. Exports are recorded in the audit log, and only admins can see
reports. To keep copies on a schedule, somewhere the server can't reach, run this from cron:

```sh
pratique report --days 90 > compliance-$(date +%F).json
```

Rules and exceptions show what's in force now. Counts and incidents cover the chosen period. To prove the
log behind it hasn't been changed, run `pratique verify-log` and compare the head.

## Run more than one instance

```mermaid
flowchart LR
    c["Clients"] --> lb["Load balancer"]
    lb --> r1["Replica"]
    lb --> r2["Replica"]
    r1 --> db[("Postgres")]
    r2 --> db
    r1 --> s3[("S3 bucket<br/>package files")]
    r2 --> s3
```

SQLite and local disk suit one instance. To run several, every replica needs the same database and
storage:

```sh
PRATIQUE_DATABASE_URL=postgres://pratique:PASSWORD@db.example.com:5432/pratique
PRATIQUE_S3_BUCKET=acme-pratique
PRATIQUE_S3_REGION=eu-west-1
```

- **Credentials:** without static S3 keys, Pratique uses the AWS environment variables, shared
  config, then an instance or pod role.
- **Other S3 services:** set `PRATIQUE_S3_ENDPOINT` as well.
- **Moving data:** there's no migration from SQLite and local disk yet, so start fresh on the new
  backends, or stay on one instance.
- **Upgrades:** see [Upgrade without downtime](#upgrade-without-downtime).
- **Background jobs:** the threat feed, recheck and cleanup run on one replica at a time, and another
  takes over if it stops.
- **Temp files:** each replica still needs `PRATIQUE_DATA` for files being verified, with room for
  your largest package.
- **Load balancing:** any replica can serve any request, so no sticky sessions are needed.
- **Login throttling:** this is per instance, so the limit multiplies with the number of replicas.

Harden the bucket as well. Pratique hashes files from S3 as it serves them and aborts a download if
they don't match, but a bucket should still be private, with versioning on.


### Upgrade without downtime

With two or more replicas behind a load balancer, upgrade them one at a time:

1. Set `PRATIQUE_DRAIN_DELAY` to a bit more than the load balancer's health-check interval times its
   unhealthy threshold, such as `15s`. Give the container that long plus 30 seconds to stop
   (`docker stop --time 45`, or `stop_grace_period: 45s` in Compose).
2. Point the load balancer's health check at `/readyz`.
3. Replace one replica with the new version and wait until its `/readyz` answers. It applies any
   database migrations when it starts, under a lock, so it's safe if two start at once.
4. Repeat for each other replica.

When a replica is told to stop, `/readyz` fails at once, so the load balancer stops sending it new
requests. It keeps serving for `PRATIQUE_DRAIN_DELAY`, then stops taking connections and gives
requests in progress up to 30 seconds to finish. Its background jobs move to another replica.

Old and new replicas share the database during the upgrade. That's safe because a migration may only
add tables, columns with a default, and indexes; a test refuses anything that drops, renames or
changes a column, and another fails if a released migration changes. To remove something, stop using it
in one release and drop it in a later one, marking that line `-- safe: unused since vX.Y.Z`. CI runs the last release and the
new version side by side on the same Postgres and S3 before anything is merged, and checks draining.
To skip versions, upgrade through each release in turn, or stop every replica first.

A single instance has a few seconds of downtime while its container restarts. npm, pip, uv, Go and
Composer retry, so most installs don't notice.

### High availability on Hetzner

```mermaid
flowchart LR
    c["Clients"] --> cf["Cloudflare"] --> lb["Hetzner Load Balancer<br/>health check: /readyz"]
    lb --> a["Server A"]
    lb --> b["Server B"]
    a --> db[("Postgres<br/>replicated or managed")]
    b --> db
    a --> s3[("Hetzner Object Storage")]
    b --> s3
```

- **Servers:** two small Cloud servers in different locations or placement groups, each running the image.
- **Load balancer:** a Hetzner Load Balancer with a private network to the servers, HTTP health check on
  `/readyz`, and TLS or Cloudflare in front.
- **Files:** Hetzner Object Storage, S3-compatible: `PRATIQUE_S3_ENDPOINT=fsn1.your-objectstorage.com`,
  `PRATIQUE_S3_REGION=fsn1`.
- **Database:** Hetzner has no managed Postgres. Use a managed provider, or run Postgres with a replica
  and failover (for example Patroni), or the database stays the single point of failure.

## Settings in the UI

Admins can set single sign-on (OIDC, SAML, LDAP), who may sign in, admins and admin groups, SCIM, reserved
names, the alert webhook and the metrics token in **Settings**, with no restart. Every replica picks up a
change within 30 seconds, and each change is in the audit log, without secret values.

- **Where they're kept:** in the `config` table of Pratique's database, so a database backup carries them.
- **Secrets** (client secret, bind password, SCIM token, webhook URL, metrics token) are encrypted with
  `PRATIQUE_SECRETS_KEY`. Without it, SQLite servers make `secrets.key` in the data directory on first start,
  and `pratique backup` and `restore` copy it. Postgres replicas don't share a directory, so set
  `PRATIQUE_SECRETS_KEY` (`openssl rand -hex 32`) on each of them, and keep it with your other secrets, apart
  from the database backups. Without the key, secrets saved in the UI can't be read back.
- **Precedence:** a setting made with an environment variable or the config file wins, and the UI shows it
  read-only. Remove the variable and restart to manage it in the UI.
- **Lock-out:** Pratique checks that it can reach the identity provider or directory before it saves, and it
  won't save a change that leaves no way to sign in. `PRATIQUE_ADMIN_TOKEN` always works.
- **Only at start:** where Pratique listens, its public URL, mode, TLS, data directory, database, S3,
  admin token and audit key. They decide how Pratique starts and is reached, so they stay in the environment.

## Single sign-on

Set it up in **Settings**, or with environment variables. Create an OIDC application at your identity
provider, with this redirect URL:

```
https://pratique.example.com/auth/callback
```

Then set:

```sh
PRATIQUE_OIDC_ISSUER=https://idp.example.com
PRATIQUE_OIDC_CLIENT_ID=...
PRATIQUE_OIDC_CLIENT_SECRET=...
PRATIQUE_OIDC_ALLOWED=@example.com,contractor@partner.com   # required
PRATIQUE_ADMINS=alice@example.com,bob@example.com
```

- Everyone on the allow list can sign in as a viewer. People in `PRATIQUE_ADMINS` are admins.
- Changes to either list apply on the next request, after a restart, even to open sessions.
- Removing someone from the list ends their web access, but **doesn't revoke their access tokens**.
  Revoke those under **Access tokens**.
- Pratique requires a verified email. Some providers, such as Microsoft Entra ID, omit the
  `email_verified` claim. Set `PRATIQUE_OIDC_TRUST_EMAIL=true` for those, once you've confirmed the
  provider controls that field.
- Leave `PRATIQUE_ADMIN_TOKEN` set as a break-glass login for identity provider outages, or unset it
  to allow single sign-on only.

## SAML, LDAP and SCIM

These sit beside OIDC under `sso:` in the config file. Anyone allowed in still has to pass the same checks,
and `allowed` is optional here, because a company's own directory only knows its own people.

**SAML.** Give your identity provider the sign-on address and entity ID shown under **People**, then point
Pratique at its metadata, a URL or a file:

```yaml
sso:
  saml:
    metadata: https://idp.example.com/metadata.xml
```

It reads an email from the usual attributes, then from the name ID. A login must start at Pratique, because
accepting one started at the provider would let a stolen response be replayed. Each response works once, and
only in the browser that started that login, which a short-lived cookie checks. The provider posts the response
from its own site, so that cookie is `SameSite=None; Secure`, and SAML needs an `https://` `PRATIQUE_PUBLIC_URL`.
Over plain HTTP, browsers don't send the cookie with the provider's POST, and sign-in fails. Pratique
doesn't sign its requests or accept encrypted assertions yet, so turn those requirements off in your provider.

**LDAP.** People type their directory username and password on the sign-in page:

```yaml
sso:
  ldap:
    url: ldaps://ldap.example.com
    bind_dn: cn=pratique,ou=services,dc=example,dc=com
    bind_password: ${LDAP_PASSWORD}
    user_base: ou=people,dc=example,dc=com
```

`ldap://` uses StartTLS, unless it's on this machine, so a password can't cross the network in the clear. Set
`ca` to trust a private certificate authority. It finds someone with `(|(mail={login})(uid={login}))` by
default, which `user_filter` changes, and reads their email from `mail`, which `email_attr` changes. Failed
attempts share the sign-in limit.

**SCIM.** Your identity provider tells Pratique who works there, at the base address shown under **People**:

```yaml
sso:
  scim:
    token: ${SCIM_TOKEN}   # at least 32 characters
    required: true         # only people it has provisioned can sign in
```

**When it switches someone off or deletes them, their sessions and personal tokens stop working straight
away**, by whichever route they signed in. Tokens they made for bots keep working, because revoking them could
stop a production build. The audit log says how many remain, so an admin can review them under **Access tokens**.

**Admins from groups.** List the groups that make someone an admin. They can come from SCIM, an OIDC `groups`
claim in the ID token, a SAML attribute such as `groups`, or LDAP's `memberOf`, where either the full name or the
CN works:

```yaml
sso:
  admin_groups: [pratique-admins]
```

A change through SCIM applies at once. OIDC, SAML and LDAP only say so at sign-in, so it lasts until the session ends,
up to 12 hours. Removing someone through SCIM ends their session, which covers the urgent case.

## Roles

| Action | Viewer | Admin |
|---|---|---|
| See packages, activity, incidents and settings | Yes | Yes |
| Create and revoke their own read tokens | Yes | Yes |
| Request an exception | Yes | Yes |
| Approve requests and set exceptions | No | Yes |
| Change quarantine settings and resolve incidents | No | Yes |
| Create publish tokens and revoke anyone's tokens | No | Yes |

## Quarantine

Set the window under **Settings**, or on a package's page. The most specific rule wins:

1. A window for that package.
2. The team's window, for that team's tokens.
3. A window for its registry (npm, Python, Composer or Go).
4. `PRATIQUE_QUARANTINE`, the server default of 168 hours.

At the package and registry levels, a window set in the config file wins over one set in the UI.

A value of 0 turns quarantine off for that scope. Known malware is refused either way.

**Fast-track security fixes** lets an urgent patch through without waiting. It's off by default. Turn it
on under **Settings**, or with `security-fast-track: { action: fast-track, severity: high }`. A held
release then skips the rest of its quarantine only if all of these are true:

- A vulnerability report at or above that severity names this exact version as the fix.
- For PyPI, the file was published within a day of the version's first file. A file added to the fix
  release later waits for its own quarantine.
- You already use a version the report affects: a client received it through Pratique, or a project's
  lockfile lists it.
- Nothing suggests an account takeover: no new publisher, newly added install script, dropped provenance,
  sudden release after silence, remote dependency, manifest mismatch, provenance that doesn't verify, or
  build from another repository. A sign only counts while its rule isn't off.

It only shortens quarantine. Malware reports, blocking rules and a person's decision still apply, and the
package's page and **Activity** say why the release was let through. The risk that remains is a report
naming a malicious version as the fix, so a report source you don't trust shouldn't feed this.

## Metadata cache

Pratique reuses a package's list of releases for 5 minutes before asking the registry again. Change this
under **Settings**, or with `metadata_cache: 30m` in the config file, from 1 minute up to 24 hours.

A longer cache makes requests faster and sends fewer of them upstream, especially for large packages. In
exchange, new releases and removals show up later. It doesn't weaken policy: quarantine, rules, exceptions
and threat data are all checked on every request, downloads are still verified against their hash, and
threat data has its own schedule. A release that first appears while the list is cached is judged by when
the list was fetched, so it isn't mistaken for a backdated one.

## Teams

A team gives a group of tokens its own quarantine and rules, such as strict for production CI and looser
for experiments. Create one under **Teams**, then choose it when creating a token, or move a token under
**Access tokens**. A token's next request uses the new policy, and a token with no team follows the default.

```yaml
teams:
  - name: production-ci
    quarantine: 14d
    rules:
      new-publisher: { action: block }
    tokens: [ci]   # names under access.client_tokens
```

Anything a team doesn't set follows the Settings page. **What a team can't do:**

- Change known malware or a person's decision on a package, which apply to everyone.
- Override a quarantine rule set for one package, because that's the most specific decision.
- If made in the UI, relax something the config file sets. A team in the config file can.

To check a team's policy, open a package's **Versions** tab and choose the team under **Team policy**. People's sign-ins
and AI agents use the default policy.

### Who can report a project or build

A project or build name belongs to one owner, so a token can't rewrite what another team reported. That
matters because these records decide who gets a malware alert and what cleanup keeps.

- **The first report claims the name.** It goes to the token's team, or to the person or bot if there's no team.
- **After that,** only the owner or an admin can report under that name, and anything else gets a 403 and shows
  as **Report refused** under **Activity**. Projects and builds share one set of names.
- **Moving a token into a team** moves the names it owns to that team on its next report.
- **To reassign a name,** open the project or build and use **Owner**. "Whoever reports next" frees it for its
  rightful owner to claim.

Records from before this change belong to whoever last reported them. If a different token reports them from
now on, such as a rotated bot with a new name, reassign the name first. A name nobody owns yet can be taken by
anyone with a token, unless you set `claim_needs_team`, so report your important projects early.

### Teams from identity provider groups

List groups on a team's page, or in the config file, and people join without an admin doing anything:

```yaml
access:
  claim_needs_team: true   # someone with no team can't claim a new project or build name
teams:
  - name: payments
    groups: [payments-devs]
```

- **Personal tokens follow their owner.** A token with no team joins its owner's team, if they have exactly one. If
  they have several, they choose when creating the token, and can only choose a team they belong to.
- **Leaving is automatic.** Once someone leaves a team's groups, their personal tokens stop acting for it, and an
  admin's earlier choice doesn't keep them there.
- **How fresh it is.** SCIM applies at once. OIDC, SAML and LDAP are as fresh as the person's last sign-in, so without
  SCIM someone who left keeps the team on their tokens until they next sign in.
- **If a provider sends no groups,** people lose their teams instead of keeping stale ones. Microsoft Entra ID sends
  group IDs instead of names unless told otherwise, and leaves them out for people in too many groups, so use SCIM
  or a filtered groups claim there.
- **Bot tokens** don't follow a person, so their team stays what an admin chose.

## Risk rules

Under **Settings**, each rule can be off, warn or block. Warn shows a flag on the package page and
logs a `flagged` event for each download, without stopping anything. Watch what a rule catches under
**Activity**, then decide whether to block with it.

Most rules start on warn. Unmaintained starts off, and remote dependencies start on block. npm fetches those straight from the URL, which
skips every check here, so they start on block. In a sample of 291 popular packages, no latest version
was affected, and 0.58% of all versions were, mostly old `pm2` releases.

| Rule | Registries | Flags |
|---|---|---|
| Remote dependencies (starts on block) | npm | Dependencies on a URL or Git repository |
| Known vulnerabilities | All | Versions affected by a CVE at or above your chosen severity |
| Sudden release after silence | All | A recent version after a long gap, 12 months by default |
| Deprecated or abandoned | All | Versions marked deprecated or yanked, or packages marked abandoned |
| Unmaintained (starts off) | All | Packages with no release for a long time, 2 years by default |
| Provenance doesn't verify | npm, Python | A release's signed build record fails, or doesn't cover its file |
| Built from another repository | npm, Python | A verified build from a different repository than the last, or than you require |
| Manifest mismatch | npm | A downloaded file has an install script or dependency the listing hides |
| Install scripts | npm | Versions that run code during install |
| Install script newly added | npm | A recent version with a script when the one before had none |
| Composer plugins | Composer | Plugins, which run code during install |
| New publisher | npm | A recent version from an account new to this package |
| Provenance dropped | npm, Python | A recent version without provenance when the one before had it |
| Possible typosquat | All | Names one edit from a popular package |
| License deny list | All | Licenses on your list |

**Provenance** is a signed record of where a release was built. A stolen publish token can upload anything,
but it can't sign as your project's CI. For the three newest releases of each package clients request, and any
prereleases published among them, Pratique fetches that record from the registry, then verifies its signature against Sigstore's public trust
root and transparency log, and that it covers the exact file listed. It never fetches the package, so this
also works in quarantine. A failure opens an incident, and so does a change of repository. Rules start on
warn, so watch them before you block, and to hold a package to one repository, use **Require a repository**
on its page. A release of that package published after you required it is flagged until its check has
finished, and a check that can't finish counts as a mismatch. Set **Built from another repository** to block
to refuse those releases instead of flagging them. It needs outbound access to
`tuf-repo-cdn.sigstore.dev`, and if that's unavailable, releases of other packages stay unchecked rather
than flagged. Many packages don't publish provenance, and that isn't flagged, unless
you've required a repository. Composer has no equivalent.

**Manifest mismatch** catches manifest confusion. npm's registry lists what a version's manifest says, but
clients run what's in the tarball, and nothing makes the two agree. So each stored file's `package.json` is
compared with its listing, and a difference opens an incident. It reads only files clients already pulled, so
nothing extra is downloaded, and it can only act after the first download of a version. It ignores what the
listing adds, such as the install script the registry adds for a native build.

Some things to expect before you block:

- **Known vulnerabilities:** most older versions of popular packages have one, so this rule refuses a
  lot. New installs move to a patched version, but a lockfile pinned to an affected version stops
  working until someone updates it.
- **Install scripts:** this will catch legitimate packages such as `esbuild` and `sharp`. Add an
  exception for the ones you trust.
- **Exceptions:** an exception on a version overrides every rule. An exception on a whole package
  overrides rules too, but not the malware check.

`internal/policy/popular.txt` holds the names used for typosquat checks. Refresh it with
`node scripts/gen-popular.mjs` now and then, and review the diff.

## Audit log

Each event's hash covers its contents and the previous hash, so editing, inserting or removing an
event breaks the chain. To stop someone with database access from rebuilding it, sign it:

```sh
pratique audit-keygen   # prints PRATIQUE_AUDIT_KEY and a public key
```

Set `PRATIQUE_AUDIT_KEY` on every replica, and keep it out of the database and its backups. Keep the
public key somewhere separate. Then check the log at any time, which needs only read access:

```sh
pratique verify-log --public-key PUBLIC_KEY --anchor HEAD
```

What it can and can't prove:

| Change made with database access | Without the key | Detected by |
|---|---|---|
| Editing, inserting or removing an event | Can't re-sign the chain | `--public-key` |
| Removing the newest events | Chain still looks valid | `--anchor`, back to when that head was published |
| Adding unchained events, or clearing every hash so the log looks older than the chain | Fails, unless you pass `--allow-legacy` | Always |

A server that ran before the chain existed has old events that can't be checked, so it needs
`--allow-legacy`. Those events could have been added or changed, so with that flag only `--anchor` can
show that the chain itself is intact.

An anchor is the chain's head at a point in time. With `PRATIQUE_WEBHOOK_URL` set, Pratique posts one
daily, so keep those messages somewhere the database's admins can't change. Anything newer than the
latest anchor can be removed without being detected, so that's up to a day of events, which could be
the record of an intrusion. If that matters, ship the log to another system as it's written. On a
server that never ran an older version, events "not protected by the chain" mean the log was probably
tampered with.

Events are kept forever by default. `PRATIQUE_EVENTS_DAYS` removes older ones once a day. Each
removal appends a signed event that names the hash of the last removed event, and `verify-log`
checks the chain from there. A log that was cut without that record still fails. Two things change
when you turn it on:

- An `--anchor` older than the cut can't be found anymore, so use one newer than the retention period.
- The first run on a large log removes them 5,000 at a time, and leaves one signed removal event per
  batch. New events wait for a batch, not for the whole run.
- Who-pulled, incidents and "malware after pull" use the downloads in this log. A package reported
  after its download events were removed won't show who pulled it or open that incident. Keep the
  period longer than you'd want to look back, and export the log first if you need it longer.

Someone who has the signing key, such as a person with access to the running server, can forge
events going forward. So this protects past records from database access, and doesn't protect
against a full compromise of the server.

## Block direct access

A proxy only protects clients that can't go around it. These hosts should be unreachable except
from Pratique:

```
registry.npmjs.org
registry.yarnpkg.com
pypi.org
files.pythonhosted.org
repo.packagist.org
packagist.org
api.github.com
codeload.github.com
repo1.maven.org
repo.maven.apache.org
plugins.gradle.org
plugins-artifacts.gradle.org
api.nuget.org
www.nuget.org
registry.terraform.io
```

These registries sit behind CDNs with changing addresses, so blocking by IP is unreliable. It's
stronger to deny all egress by default and allow only what's needed. These examples are starting
points, so test them in your environment.

**Kubernetes CI runners:**

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ci-egress-through-pratique
  namespace: ci
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: pratique }
    - to:
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: kube-system }
      ports:
        - { protocol: UDP, port: 53 }
```

**Self-hosted Linux runners:** allow egress to Pratique and your other required hosts in your
firewall or egress proxy, then deny the rest.

**GitHub-hosted runners:** you don't control their network, so use self-hosted runners for a real
guarantee. Lockfile checks still catch mistakes.

**Developer machines:** full enforcement usually needs a managed proxy or endpoint policy. As a
lighter step, distribute `.npmrc` and `pip.conf`, and rely on the CI check below.

### Redirect at your web gateway

If your company inspects HTTPS at a secure web gateway or SASE service (for example Zscaler, Netskope,
Cloudflare Gateway, Palo Alto Prisma Access or an on-premises proxy), you can redirect the registries to
Pratique instead of only blocking them. This covers developer machines, CI and AI agents, with nothing to
install on them.

Add one redirect rule per host. Keep the path and query, and use a 307 or 308 redirect:

| Requests to | Redirect to |
|---|---|
| `https://registry.npmjs.org/*` | `https://pratique.example.com/npm/*` |
| `https://registry.yarnpkg.com/*` | `https://pratique.example.com/npm/*` |
| `https://pypi.org/simple/*` | `https://pratique.example.com/pypi/simple/*` |
| `https://files.pythonhosted.org/packages/*` | `https://pratique.example.com/pypi/packages/*` |
| `https://repo.packagist.org/*` | `https://pratique.example.com/composer/*` |
| `https://proxy.golang.org/*` | `https://pratique.example.com/go/*` |
| `https://sum.golang.org/*` | `https://pratique.example.com/go/sumdb/sum.golang.org/*` |

What happens then:

- **A configured client** sends its requests to Pratique directly, with its token. The rules don't touch it.
- **A client that isn't configured** is redirected, and gets a 401 that says where to create a token and how
  to set up the package manager (the **Connect** page). Package managers only send a token to the address
  they're configured for, so a redirected request never carries one. Nothing is downloaded without a token,
  so every download in the audit log still names a person or a bot.
- **Lockfiles** that record public addresses, such as `files.pythonhosted.org` links in `uv.lock`, keep
  working once the client is configured, because those addresses are redirected too.

Keep blocking the hosts the rules don't cover, such as `api.github.com` and `codeload.github.com` for
Composer downloads. They serve far more than packages, so redirecting them isn't possible. A configured
Composer client downloads through Pratique instead. Without HTTPS inspection, a gateway can't see paths, so
block the hosts instead.

## Composer

Add Pratique to `composer.json` and turn off Packagist. The **Connect** page has the exact block.

Composer differs from npm and Python in ways worth knowing:

- **Integrity:** Packagist publishes no file hashes. Pratique pins each release's Git commit and the
  hash of its first download. If a tag later moves to a different commit, the release is refused and
  an incident opens.
- **Quarantine dates:** Packagist's dates can come from Git, which an author can backdate. So a new
  release's clock starts when Pratique first sees it. The first time Pratique sees a whole package,
  it has no history and accepts upstream dates, so request your important packages early.
- **Git:** every release's Git source is removed, so Composer can't clone around the proxy. Releases
  with no downloadable archive aren't offered, and neither are development branches (`dev-main`).
- **Scripts:** Composer only runs scripts from your own project, not from dependencies. Plugins do
  run code, so review the Composer plugins rule alongside Composer's own `allow-plugins` setting.
- **Hosts:** archives may only come from `codeload.github.com`, `api.github.com`, `gitlab.com` and
  `bitbucket.org`. Set `PRATIQUE_COMPOSER_DIST_HOSTS` to change that.

## Know who has a package

When a package is reported after people have already installed it, Pratique works out who's affected:

```mermaid
flowchart LR
    f["A threat feed reports<br/>a version as malware"] --> b["Further downloads<br/>are refused"]
    f --> i["An incident opens"]
    i --> w["Who downloaded it"]
    i --> p["Projects that<br/>list it in a lockfile"]
    i --> u["Builds that used it"]
    i --> a["Alert to your webhook"]
```

**Projects** lists what each project's lockfiles say it uses, including anything installed before
Pratique saw it. Add this to CI, with `PRATIQUE_TOKEN` set to an access token:

```sh
pratique inventory --registry https://pratique.example.com --project acme/api .
```

It finds `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `composer.lock`,
`uv.lock`, `poetry.lock` and `requirements*.txt`, and sends names and versions, not code. Each report
replaces that project's last one. The command fails if the project uses something already known to be
malware, so a build can stop on it. To try it without CI, upload a lockfile on the page.

When a package is reported as malware, the hourly recheck opens an incident naming every project with
that version, and **Who uses this package?** answers the same question at any time. Reported packages are
added to what the hourly recheck looks up, one query each, and private names are never sent. A project that
doesn't report isn't covered, and one that hasn't reported for 30 days is marked out of date.

## Go

Point Go at Pratique, leaving `direct` out so nothing goes around it:

```sh
go env -w GOPROXY=https://pratique.example.com/go GONOSUMDB= GONOPROXY= GOPRIVATE=
```

To use a token, add it to `~/.netrc` as `machine pratique.example.com login token password YOUR_TOKEN`.
The machine must match the address's host, including its port if it has one, such as
`pratique.example.com:8443`. Go only sends these credentials over HTTPS.

Quarantine, threat data, exceptions, teams and the rules that use dates work as they do elsewhere, and
`go.sum` works with `pratique inventory`. Go's protocol lists no hashes, so every file is verified against
[sum.golang.org](https://sum.golang.org), a public log that can't be quietly rewritten, including that the log
agrees with what it showed before. **If the database can't vouch for a file, it isn't served.** Lookups pass
through Pratique, so clients can still check for themselves.

Know these limits:

- **A release's date comes from its commit, which its author controls.** Once Pratique has seen a module, a
  new tag dated before the last listing has its clock started when it's first seen, so tagging an old commit
  doesn't skip quarantine. The first time it sees a module, and for pseudo-versions, the date is taken as given.
- **Reserved names aren't proxied.** Set `GOPRIVATE` so Go fetches internal modules directly, because Pratique
  doesn't host Go modules. A reserved name is never sent to the public proxy or the checksum database.
- **Install script, publisher, license and provenance rules don't apply.** Go has no install step, and its
  protocol doesn't provide the rest.

## Maven and Gradle

Maven, Gradle and other clients of the Maven repository layout use `/maven/`. It serves
[Maven Central](https://repo1.maven.org/maven2) and the [Gradle Plugin Portal](https://plugins.gradle.org/m2), so
one address covers plugins and dependencies. A version Central lists always comes from Central, and the portal
adds only versions Central doesn't list, so a portal upload can't shadow anything on Central. Some plugins keep
old versions on Central and new ones only on the portal. If Central can't be reached, nothing falls back to
the portal.
`PRATIQUE_MAVEN_UPSTREAM` and `PRATIQUE_GRADLE_PLUGINS_UPSTREAM` point them at mirrors.

For Maven, add a mirror and the token to `~/.m2/settings.xml`:

```xml
<settings>
  <mirrors>
    <mirror><id>pratique</id><mirrorOf>*</mirrorOf><url>https://pratique.example.com/maven/</url></mirror>
  </mirrors>
  <servers>
    <server><id>pratique</id><username>token</username><password>YOUR_TOKEN</password></server>
  </servers>
</settings>
```

A mirror of `*` sends every repository through Pratique. To keep an internal repository, write `*,!its-id`.

For Gradle, declare the repository in `settings.gradle.kts` for plugins and dependencies:

```kotlin
pluginManagement {
    repositories { maven("https://pratique.example.com/maven/") { name = "pratique"; credentials(PasswordCredentials::class) } }
}
dependencyResolutionManagement {
    repositories { maven("https://pratique.example.com/maven/") { name = "pratique"; credentials(PasswordCredentials::class) } }
}
```

and put `pratiqueUsername=token` and `pratiquePassword=YOUR_TOKEN` in `~/.gradle/gradle.properties`.
`pratique-connect` does both for a whole machine: it adds the mirror to `settings.xml`, and writes an init script,
`~/.gradle/init.d/pratique.gradle`, that replaces every build's repositories with Pratique.

How it works:

- **The name is `groupId:artifactId`**, as OSV writes it, such as `com.google.guava:guava`.
- **A version's date is the `Last-Modified` of its `.pom`.** Maven's metadata has no publish times. Central and
  the portal set this header when the file is stored, and a publisher can't choose it. It's kept at first
  sight. Central's search API also has timestamps, but it's often slow or down and doesn't cover the portal.
  **A version with no date isn't served.** A version the listing doesn't show yet waits from when it's first
  asked for, and once Pratique has seen a listing, a new version dated before it has its clock started when
  it's first seen.
- **`maven-metadata.xml` lists only cleared versions,** and `<latest>` and `<release>` name the newest cleared one,
  so version ranges and Gradle's dynamic versions pick what can be downloaded. A held version asked for directly
  gets a 403 that says why.
- **Every file is checked against the checksum published next to it,** SHA-512 or SHA-256 when there is one, else
  SHA-1, and pinned when first seen. A file with no checksum isn't served. Checksum files, including MD5, are
  worked out from the file Pratique serves, and those of `maven-metadata.xml` from the rewritten list. Signatures
  (`.asc`) pass through.
- **Snapshots aren't served.** A snapshot is rebuilt under the same version, so there's nothing to pin or
  quarantine. Fetch them from your own repository.
- **Reserved names never go upstream.** A reserved groupId such as `com.acme` covers `com.acme:*` and subgroups
  such as `com.acme.billing:*`. Pratique doesn't host Maven artifacts, so keep internal ones in your own
  repository and exclude it from the mirror.
- **`.pom` and `.module` files aren't counted as downloads,** because builds read them for every version they
  consider. `gradle.lockfile` works with `pratique inventory`.

Know these limits:

- **Release history rules use the full listing.** A build that names exact versions never reads
  `maven-metadata.xml`, so for those files only dates, threat data, exceptions and hashes apply.
- **Typosquat, install script, publisher, license and provenance rules don't apply.** Central checks who owns a
  groupId, so typosquats are rare there, and the rest isn't in the protocol.
- **An artifact with no `maven-metadata.xml` upstream isn't served,** which affects a few very old ones.
- **`<latest>` and `<release>` are the newest cleared version by date,** not by Maven's version order. Only the
  deprecated `LATEST` and `RELEASE` keywords read them.

## NuGet

`dotnet`, `nuget` and Visual Studio use `/nuget/v3/index.json`, a NuGet V3 service index that Pratique writes
itself. It names two resources, both served by Pratique: the flat container (`PackageBaseAddress`), which lists
versions and holds the packages, and the registration (`RegistrationsBaseUrl`, every version of it), which is
package metadata. Upstream is [nuget.org](https://api.nuget.org/v3/index.json); `PRATIQUE_NUGET_UPSTREAM` points
at another V3 service index. Its flat container and registration must be on the same host as the index.

Add Pratique to the user-level `NuGet.Config`, `~/.nuget/NuGet/NuGet.Config` on macOS and Linux and
`%APPDATA%\NuGet\NuGet.Config` on Windows, after a `<clear />` so nuget.org and the sources listed before it
aren't used:

```xml
<configuration>
  <packageSources>
    <clear />
    <add key="pratique" value="https://pratique.example.com/nuget/v3/index.json" protocolVersion="3" />
  </packageSources>
  <packageSourceCredentials>
    <pratique>
      <add key="Username" value="token" />
      <add key="ClearTextPassword" value="YOUR_TOKEN" />
    </pratique>
  </packageSourceCredentials>
</configuration>
```

NuGet sends the token as a Basic password, and the user name can be anything. `pratique-connect` adds these
entries as marked blocks at the end of the existing elements, and `logout` takes out exactly those bytes. It
refuses a file that uses `<packageSourceMapping>`, which would name the sources it clears, or that already has a
source called `pratique`. For a server on plain HTTP it adds `allowInsecureConnections="true"`, which recent SDKs
need. A `nuget.config` in a repository is read after the user one and can add sources back; `pratique-connect
doctor` runs `dotnet nuget list source` to show what is really used.

How it works:

- **Package ids are case-insensitive,** and Pratique uses the lower-case form, as the flat container and OSV's
  `NuGet` ecosystem do. Versions are lower case without build metadata, so `1.0.0-Beta+abc` is `1.0.0-beta`.
- **A version's date is the registration's `published` time.** nuget.org sets that to 1900-01-01 for an unlisted
  version, so **an unlisted version has no date and isn't served**, even by exact version. A version first seen
  after a listing that didn't include it, with an older date, has its clock started when it's first seen.
- **The flat container's `index.json` and the registration list only cleared versions,** so floating versions
  pick what can be downloaded. The registration is served with every page inline, including pages nuget.org
  only links to. A held version asked for directly gets a 403 that says why.
- **Every `.nupkg` is checked against the catalog's `packageHash`,** the SHA-512 nuget.org records for it, and
  pinned when first seen. Only the catalog entry of a version that passes policy is read. A package with no
  catalog entry, as on mirrors without a catalog, isn't served. A mismatch opens a hash-mismatch incident.
- **Deprecation** in the registration feeds the deprecated rule.
- **Reserved names never go upstream.** Prefixes work as on nuget.org: `Acme.*` covers `Acme.Billing` and
  `Acme.Billing.Api`. Pratique doesn't host NuGet packages, so keep internal ones in your own feed.
- **`packages.lock.json` works with `pratique inventory`.**

Know these limits:

- **Search and autocomplete aren't served.** They run on other hosts, list every version and would send internal
  names upstream. Browse on nuget.org and install through Pratique; restore doesn't need search.
- **Vulnerability data isn't served,** so NuGet Audit warns that no source provides it (NU1905). Pratique
  checks OSV itself; to keep NuGet Audit, add nuget.org as an `auditSources` entry, which only fetches advisories.
- **A `.nuspec` passes through for cleared versions without a hash check.** Restore reads the one inside the
  verified `.nupkg`.
- **Registration leaf documents aren't served.** Clients read the index, where every leaf is inline.
- **Typosquat, install script, publisher, license and provenance rules don't apply.** nuget.org prefix
  reservation guards popular names, and the rest isn't in the protocol.

## Terraform and OpenTofu

Terraform uses `/terraform/v1/providers/` and `/terraform/v1/modules/`, the two services of the Terraform registry
protocol. Upstream is [registry.terraform.io](https://registry.terraform.io). `PRATIQUE_TERRAFORM_UPSTREAM` points
at another registry, which must also have the public registry's v2 API, because the dates come from there.

Terraform has no mirror setting that covers modules. So send the two services of the public registry to Pratique
in the CLI configuration file, `~/.terraformrc` on macOS and Linux and `%APPDATA%\terraform.rc` on Windows:

```hcl
host "registry.terraform.io" {
  services = {
    "providers.v1" = "https://pratique.example.com/terraform/v1/providers/"
    "modules.v1"   = "https://pratique.example.com/terraform/v1/modules/"
  }
}
credentials "registry.terraform.io" {
  token = "YOUR_TOKEN"
}
```

The `source` lines in `.tf` files and the provider addresses in `.terraform.lock.hcl` stay as they are, and a
module that another module uses comes through Pratique too. Terraform sends the token as a Bearer token.
Remove both blocks together: the `credentials` block on its own would send the Pratique token to the public
registry. `pratique-connect` adds both as one marked block, in the file `TF_CLI_CONFIG_FILE` names when that is
set. It refuses a file that already has settings for `registry.terraform.io`, and it skips Terraform for a
server on plain HTTP, because Terraform only talks to a registry over HTTPS.

How it works:

- **A provider is named `hashicorp/aws` and a module `terraform-aws-modules/vpc/aws`,** as Terraform writes
  them. The registry ignores case, and Pratique uses the lower-case form, so `Azure/naming/azurerm` is
  `azure/naming/azurerm`.
- **A version's date is the registry's `published-at`,** from its v2 API. The version list of the protocol has
  no dates. A version with no date isn't offered.
- **A module's date isn't only the registry's.** See [How old a module version is](#how-old-a-module-version-is).
- **The version lists have only cleared versions,** so a constraint such as `~> 5.0` picks a version that can be
  downloaded. A held version asked for by a lock file gets a 403 at the file.
- **A provider's list says why its newest version is missing.** `terraform init` and `tofu init` print it as a
  warning from the registry. The module protocol has no warnings, so for a module the reason is on its page
  in Pratique.
- **A provider archive is checked against the SHA-256 the registry states,** and pinned when first seen. The
  checksum file and its signature pass through, so Terraform still verifies the signature, and the lock file
  gets the checksums of every platform, as without Pratique.
- **A module has no hash anywhere.** The registry names a commit on GitHub. Pratique downloads that commit's
  archive and pins it at first sight. In firewall mode, which keeps no files, the pin is the commit. A version
  that later points at another commit opens a hash-changed incident.
- **Download links are signed.** Terraform sends no token when it follows a link, so each link is good for one
  file, for 15 minutes, and is logged as the client that asked. The signing key is made on first start and kept
  in the database, so every replica uses the same one and there is nothing to set.
- **Provider files come from `releases.hashicorp.com` and GitHub releases.** Set
  `PRATIQUE_TERRAFORM_DOWNLOAD_HOSTS` to change that. Module archives come from `codeload.github.com`.
- **Reserved names never go upstream.**
- **`pratique inventory` reads `.terraform.lock.hcl`** for providers, and `.terraform/modules/modules.json` for
  modules. Terraform keeps no lock file for modules, and `terraform init` writes that list, so run the command
  after it.
- **`pratique lockcheck` reads the same list** and fails for a module that came from a git repository, an
  archive or another registry. See the limits below.
- **A custom threat feed can name a provider or a module.** In a blocklist, write
  `terraform hashicorp/null 3.2.3 reason`. In an OSV feed, use the ecosystem `Terraform`.
- **`/.well-known/terraform.json` is served,** so a module can also be addressed as
  `pratique.example.com/namespace/name/provider`, with `credentials "pratique.example.com"`.

### Settings in the web UI

An admin can set these on the **Settings** page, under **Terraform and OpenTofu**, and they apply to the next
request without a restart: the two registries, the hosts provider files may come from, the merge-date proof, and
the GitHub token. The token is stored encrypted. A setting that is in the environment or the config file is
read-only on the page. The quarantine time of each registry is on the **Quarantine** page.

The registries of the other package types, the OSV addresses and the hosts Composer archives may come from are
on the same page, under **Registries and threat data**. An address typed there must be HTTPS, and an empty
field goes back to the server's default. A plain `http://` mirror can only be set in the environment.

These stay startup settings, and the page lists them read-only under **Server configuration**: the listen
address, public URL, mode, TLS files, data folder, database, S3 storage, secrets key, audit key, audit
retention, admin token, client tokens, `PRATIQUE_REQUIRE_TOKENS`, `PRATIQUE_TRUST_PROXY`, default quarantine,
drain delay and the clients folder. Pratique needs them before it can read its database, or they protect what
a signed-in admin must not be able to undo.

### OpenTofu

OpenTofu uses its own registry, [registry.opentofu.org](https://registry.opentofu.org), and Pratique serves it at
`/opentofu/v1/providers/` and `/opentofu/v1/modules/`. Everything above applies, with these differences:

- **It is its own registry in Pratique,** shown as OpenTofu, with its own quarantine setting. OpenTofu's registry
  holds its own builds of the HashiCorp providers, so `hashicorp/null` there is another file with another hash
  than Terraform's, signed with OpenTofu's key.
- **The setup is the same block for another host:**

  ```hcl
  host "registry.opentofu.org" {
    services = {
      "providers.v1" = "https://pratique.example.com/opentofu/v1/providers/"
      "modules.v1"   = "https://pratique.example.com/opentofu/v1/modules/"
    }
  }
  credentials "registry.opentofu.org" {
    token = "YOUR_TOKEN"
  }
  ```

  OpenTofu reads `~/.tofurc` when that file exists, and `~/.terraformrc` otherwise. `pratique-connect` writes
  both hosts into the file each installed tool reads, and it doesn't create a `.tofurc`, because that would hide
  the settings in `.terraformrc` from OpenTofu.
- **A version's date is the day OpenTofu's registry discovered it,** which the version list states. That
  registry didn't record the day before April 2026, so every older version has one date from then.
- **`PRATIQUE_OPENTOFU_UPSTREAM`** points at another registry that states `discovered` in its version lists.
- **In a custom OSV feed, the ecosystem is `OpenTofu`.** In a blocklist, the word is `opentofu`.
- **Lock files name the registry.** `pratique inventory` sends a provider under `registry.opentofu.org` to
  OpenTofu and one under `registry.terraform.io` to Terraform.

### How old a module version is

The registry dates a module's versions when it reads the repository, and it reads it again from time to time.
Every version then has a new date, although nothing was published. A tag can also have moved by then. So
Pratique keeps its own record of which commit each version is, and uses the oldest date it can stand behind:

- **The registry's date,** when nothing else is known.
- **The first time Pratique saw the version at this commit.** When a module is first listed, Pratique asks the
  registry for the commit of every version, in the background. A later new date from the registry then changes
  nothing, as long as the commit is the same.
- **The date the commit was merged into the default branch on GitHub.** GitHub sets that date, and a
  repository's owner can't choose it. Pratique asks only for versions that are still in quarantine, once for
  each commit. A commit that a release bot pushed without a pull request has no such date.

A version that names another commit than before is a moved tag. It waits out quarantine again, whatever the
registry's date says, and an exception granted for the old commit ends.

The merge date changes what age means: a version clears when its code has been on the default branch for the
quarantine time, even if the tag is new. To use only the registry's date and Pratique's own record, set
`PRATIQUE_MODULE_COMMIT_AGE=false`, or `quarantine.module_commit_age: false` in the config file.

GitHub allows 60 questions an hour without a token. A module with many versions that the registry just dated
again needs more. Set `PRATIQUE_GITHUB_TOKEN`, or `upstreams.github_token`, to a token with no scopes for 5,000
an hour. The token is only sent to `api.github.com`. When the limit is reached, Pratique stops asking for 15
minutes, and the versions keep the registry's date meanwhile.

When versions are held for a date the registry gave three or more of them together, the package page says so.
An admin can then allow those versions in one step. The allow covers them at the commits they are now, and
ends when their quarantine would have ended. A version published later still waits.

Know these limits:

- **A module with a `git::`, GitHub or HTTP source doesn't use a registry,** so it doesn't come through
  Pratique. Only registry sources do. `pratique lockcheck` finds them after `terraform init`.
- **Runs on HCP Terraform's own workers don't read your CLI configuration,** so they fetch from the public
  registry directly. Use an HCP Terraform agent in your network, or run Terraform in your own CI, and set up
  the CLI configuration there.
- **OSV has no records for Terraform,** so the vulnerability and malware checks have nothing to match unless
  a custom feed names the package. Quarantine, blocks and exceptions apply. The typosquat, install script,
  publisher, license and provenance rules don't.
- **Terraform prints only the status,** such as `403 Forbidden`. The reason is on the package's page in Pratique.
- **Only modules at a commit on GitHub are served,** which is every module on the public registry. A private
  registry that names another host isn't.
- **A repository renamed on GitHub** has an archive folder with its new name, so its modules aren't found until
  the registry reads it again.
- **Pratique doesn't host private providers or modules.**

## Build records

**Builds** links what a CI run made to what went into it, which answers two questions in an incident: this
package is bad, so which builds used it? And this artifact is in production, so which commit made it? Add this
to the end of a CI job, with `PRATIQUE_TOKEN` set to an access token:

```sh
pratique build record --registry https://pratique.example.com \
  --produces npm:acme-api@1.2.3=dist/acme-api-1.2.3.tgz .
```

On GitHub Actions and GitLab CI it finds the name, number, commit, branch and link itself. Elsewhere, pass
`--name` and `--number`, and optionally `--commit`, `--repo`, `--branch`, `--url` and `--status`. Repeat
`--produces` for each artifact, and the `=path` part records its hash. The path at the end is searched for
lockfiles, the same files `pratique inventory` reads. Reporting the same name and number again replaces it.

- **What it checks.** The command fails if the build used known malware, or if a file stored under an artifact's
  version isn't the one this build made, which also opens an incident. That's what a stolen publish token looks
  like. It compares what's stored, so record the build after publishing.
- **Later reports.** The hourly recheck looks up what builds from the last 90 days used, and a malware report
  names those builds on the incident and on the package's page.
- **Search** by a build's name, a commit, a file's hash, or a package such as `lodash@4.17.20`.

CI reports these records, so they're only as true as CI. To prove where a release was built, use
[provenance](#risk-rules), which is signed.

## Threats stopped

**Threats stopped** lists releases from the last 90 days that Pratique blocked, that were reported as malware,
and that no client ever downloaded. A version a client downloaded isn't counted as stopped. It shows under
**Reached clients** instead, as an incident.

- **Requested or listed.** A client either requested the file, or was shown a listing that marked that version
  as not installable. A listing records only its newest such version, so the page can undercount.
- **Margin.** How long before OSV published its report that Pratique first blocked the release. It uses OSV's
  date, not when Pratique learned of the report, and is blank if the report came first.
- **Quarantine chart.** Whether each release would still have been held when its report came out. A release
  whose date the registry has removed is left out.

## Check lockfiles in CI

`pratique lockcheck` fails when a lockfile would fetch from anywhere but Pratique, including Git
dependencies and direct URLs. It reads `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`,
`pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `composer.lock` and `requirements*.txt`.

```sh
pratique lockcheck --registry https://pratique.example.com
```

It also fails when it finds no lockfiles, so a misconfigured path can't pass silently. Credentials in URLs are redacted from its output.

It doesn't read `go.sum`, `packages.lock.json`, `gradle.lockfile` or a Maven `pom.xml`, because those files
hold names and hashes, not where a package comes from. For Go, Maven, Gradle and NuGet the source is the
client's configuration (`GOPROXY`, `settings.xml`, `NuGet.Config`), which a build can change. For
these, [block direct access](#block-direct-access) at the network.

## Helm charts

Helm has no central registry. A chart comes from a repository that somebody runs, so Pratique only fetches
from the sources an admin lists, on the **Settings** page under **Helm charts** or in the environment.

**A classic repository** is an `index.yaml` next to `.tgz` files. Give each one a short name:

```sh
PRATIQUE_HELM_REPOS=jetstack=https://charts.jetstack.io,prom=https://prometheus-community.github.io/helm-charts
```

```sh
helm repo add jetstack https://pratique.example.com/helm/jetstack --username pratique --password "$TOKEN"
helm pull jetstack/cert-manager
```

Pratique serves the index with only the cleared versions, and every file passes the same checks as any other
package: the policy runs again, and the file must match the sha256 the index states. The chart is named
`jetstack/cert-manager` in rules, exceptions and the audit log. An index often points at files on another
host, such as GitHub releases. Those hosts are in `PRATIQUE_HELM_DOWNLOAD_HOSTS`.

**An OCI registry** is one that also holds container images. The registry protocol only works at `/v2/` on a
host, so every chart is under `/helm/` there, followed by its own address:

```sh
helm registry login pratique.example.com --username pratique --password "$TOKEN"
helm pull oci://pratique.example.com/helm/ghcr.io/stefanprodan/charts/podinfo --version 6.7.1
```

`PRATIQUE_HELM_REGISTRIES` lists the registries, by default `ghcr.io`, `registry-1.docker.io`, `quay.io` and
`public.ecr.aws`. Only public charts are fetched. Only Helm charts pass: a container image is refused, so
this is not a way to pull images around the firewall. A registry sends Pratique to other hosts for a token
and for the files. If a pull fails with a redirect to a host that isn't allowed, the server log names the
host: add it to `PRATIQUE_HELM_DOWNLOAD_HOSTS`.

How old a version is:

- A classic index states a date for each version, and the repository's owner writes it. A version that
  appears with a date older than an index Pratique already read is treated as new, and opens an incident.
- A registry states no date. Many charts carry one in an annotation, and many don't. A tag that exists the
  first time Pratique lists a chart has the date it claims, and with no date it counts as old. A tag that
  appears after that is as old as the day Pratique first saw it. So the first pull of a chart is the one time
  that a version published yesterday can pass.
- A tag can be moved to other content. Pratique keeps the manifest of a tag the first time it's pulled, and
  serves that one from then on.

OSV has no records for Helm charts, so the malware and vulnerability rules find nothing. Quarantine, blocks,
exceptions and custom feeds apply. `pratique-connect` doesn't set up Helm, because Helm has no global
registry setting.

**Private charts** are published under a name that matches `PRATIQUE_RESERVED`, such as `acme/*`, with a
token that has publish access. Both ways store the same chart, and both protocols serve it:

```sh
helm push web-1.0.0.tgz oci://pratique.example.com/helm/acme
curl -u "pratique:$TOKEN" --data-binary @web-1.0.0.tgz https://pratique.example.com/helm/acme/api/charts
```

The second form is the one ChartMuseum has, so `helm cm-push` works too. The chart is then `acme/web`: at
`oci://pratique.example.com/helm/acme/web` and in the repository `https://pratique.example.com/helm/acme`. A
published version can't be changed. A provenance file (`.prov`) isn't kept yet.

Some repositories keep only the index and put the chart files in a registry (`oci://` addresses in the index, as Bitnami does). Pratique fetches those files from the registry, so that registry must be in the list of allowed registries.

## Publish private packages

1. Set `PRATIQUE_RESERVED` to your internal patterns, such as `@acme/*,acme-*`.
2. As an admin, create a token with publish access under **Access tokens**. Use a bot token for CI. A
   personal token with publish access must expire within 90 days, and it loses publish access when its
   owner signs in and is no longer an admin.
3. Publish with `npm publish`, `uv publish` or `twine upload`. Composer has no publish command, so
   upload a zip that contains `composer.json`:

   ```sh
   curl -u token:YOUR_TOKEN --upload-file package.zip \
     'https://pratique.example.com/composer/upload?version=1.0.0'
   ```

Only reserved names can be published, so a private package can't shadow a public one. Reserved names
are never looked up upstream, and neither are names that have been published. Published versions
can't be changed, and they skip quarantine and malware checks, because your team made them. A block
that a person sets still applies.

A name belongs to the team, or the person, whose token published it first, so one leaked token can't
publish over every internal package. To give a name to a team, an admin uses **Owner** on the
package's **Policy** tab. A version that package managers treat as one already published, such as `1.0` for
`1.0.0`, `v1.0.0` or `1.0.0+build`, is refused.

## Alerts

Set `PRATIQUE_WEBHOOK_URL` to receive new incidents and exception requests. Slack incoming webhooks
work as they are. Other endpoints receive JSON with `text`, `title` and `body`. Delivery retries
three times from memory, so an alert can be lost if the server restarts during an outage. The
incident itself is stored either way, so check the **Incidents** page after any downtime.

## Health and metrics

| Endpoint | Purpose |
|---|---|
| `/healthz` | The process is up |
| `/readyz` | The database and storage work, each within 3 seconds. Storage that answered in the last 30 seconds isn't asked again, so one failed call doesn't take every replica out together. It ignores upstream outages on purpose |
| `/metrics` | Prometheus metrics, off until `PRATIQUE_METRICS_TOKEN` is set |

```yaml
scrape_configs:
  - job_name: pratique
    authorization: { credentials: YOUR_METRICS_TOKEN }
    static_configs:
      - targets: ["pratique:8484"]
```

Alert on `pratique_incidents_open > 0`, on `/readyz` failing, and on
`pratique_feed_last_sync_timestamp_seconds` going stale. If the feed stops, the hourly recheck still
runs, but new malware reports take longer to arrive.

Alert on `pratique_audit_write_failures_total` rising too. An install isn't refused because its audit
event couldn't be written, so this counter is how you learn the log has a gap. It counts per instance,
from when that instance started.

## Firewall mode

```mermaid
sequenceDiagram
    participant C as Client
    participant P as Pratique
    participant R as Registry
    C->>P: Ask for a file
    P->>P: Run the policy checks
    alt Refused or held
        P-->>C: Refused, and nothing is downloaded
    else Cleared
        P->>R: Download
        R-->>P: File
        P->>P: Verify the hash and record it
        P-->>C: Deliver
        Note over P: Installs in the next 15 minutes share this copy
        P->>P: Delete the file, keep the record
        Note over C,R: Later requests run the same checks, and the file has to match the recorded hash
    end
```

By default Pratique stores every file it delivers, like an artifact repository. In firewall mode it makes the same
decisions but keeps no package files, so there's less to own, back up and protect:

```yaml
server:
  mode: firewall
```

A cleared file is downloaded, verified, delivered, and deleted within about 20 minutes. Installs in that window
share one download. The database stays, with the audit log, hashes, projects and build records.

Clients still point at Pratique, because that's what makes every install pass through it. These things change:

- **No outage protection.** If the registry is down or a package has been deleted, installs fail.
- **More upstream traffic.** After that short window, each download goes to the registry again, which is slower and
  can hit rate limits with heavy CI.
- **No private packages.** Publishing is refused, and the server won't start while it still hosts any. Reserved names
  still never go upstream, so point those scopes at your own registry.
- **Composer archives with no published hash.** The commit each version is built from is still checked, so a moved
  tag opens an incident. Their bytes aren't, because GitHub can build the same commit into a different zip and there's
  no stored copy to compare with.
- **More than one server.** The manifest check reads the short-lived copy, so it can only see files on the server
  that runs it. S3 storage isn't used, and is refused at startup.

**Switching an existing server deletes its stored package files** within the same window. Going back is safe: files
are stored again as they're next requested. Storage cleanup's page goes away, though a saved or file-based policy
still forgets old build records.

## Clean up storage

```mermaid
stateDiagram-v2
    [*] --> Stored: First download, hash recorded
    Stored --> Removed: Cleanup policy applies
    Removed --> Stored: Requested, cleared, and the hash matches
    Removed --> Refused: Requested, and it came back different
    Refused --> [*]: An incident opens
```

The server removes unreferenced package files daily, and temp files left by rejected uploads and interrupted
requests. To run it by hand, use `pratique gc`.

**Storage** adds a policy for what's still referenced, which is off until you turn it on. Preview any settings
first, run them once, or run them daily:

```yaml
storage_cleanup:
  enabled: true
  undelivered_days: 30  # files no client ever received, such as one only fetched to compare
  unused_days: 90       # files nobody has downloaded for this long
  keep_newest: 3        # the newest versions of each package stay anyway
  max_gb: 500           # past this, the least recently used go first
  build_days: 365       # forget older build records
```

Removing a file doesn't forget it. Its record stays with the hash first seen, so when someone asks for it again,
the usual policy applies and then it's fetched and **has to come back identical**. If it doesn't, it's refused
and an incident opens.

Some files are never removed:

- Private packages, because nothing else has a copy.
- Composer archives with no published hash, because they can't always be fetched again identically.
- Versions a project's lockfile lists or a build from the last 90 days used, because upstream could remove them.

The risk that remains is a file removed upstream after you removed it here, which would then be gone. To avoid
that for something you depend on, report it with `pratique inventory`, which protects it.

## Back up and restore

**Postgres and S3:** use `pg_dump` or your provider's snapshots, and bucket versioning or replication.
`pratique backup` refuses to run on Postgres, so a backup can't silently miss your data.

**SQLite and local disk:** backups are safe while the server runs. Repeat runs copy only new package
files.

```sh
PRATIQUE_DATA=/data pratique backup /backups/pratique
```

To restore, stop the server, then:

```sh
PRATIQUE_DATA=/data pratique restore /backups/pratique          # into an empty data directory
PRATIQUE_DATA=/data pratique restore --force /backups/pratique  # over an existing database
```

`restore` checks the backup's database first, refuses while something answers on `PRATIQUE_LISTEN`, and keeps
a replaced database as `pratique.db.before-restore-TIME`. Back up on a schedule, and test a restore. The database holds your
audit log, token hashes and the settings saved in the UI, `secrets.key` decrypts the secrets among them, and
`blobs/` is the only copy of your private packages. If you set `PRATIQUE_SECRETS_KEY` instead, keep it safe:
a restore needs the same key.
