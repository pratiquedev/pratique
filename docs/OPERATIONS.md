# Running Pratique

## Deploy

```sh
export PRATIQUE_ADMIN_TOKEN=$(openssl rand -hex 24)
docker compose up -d --build
```

Edit `compose.yaml` first: set `PRATIQUE_PUBLIC_URL` and your reserved names. Pratique doesn't
terminate TLS, so put a proxy such as Caddy or nginx in front of it. The proxy must preserve the
`Host` header and set `X-Forwarded-For`. Only set `PRATIQUE_TRUST_PROXY=true` when a proxy is
actually in front, because otherwise clients can forge the addresses in your audit log.

## Single sign-on

Create an OIDC application at your identity provider, with this redirect URL:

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

1. A rule for that package.
2. A rule for its registry (npm or Python).
3. `PRATIQUE_QUARANTINE`, the server default of 168 hours.

A value of 0 turns quarantine off for that scope. Known malware is refused either way.

## Risk rules

Under **Settings**, each rule can be off, warn or block. They all start on warn, which shows a flag
on the package page and logs a `flagged` event for each download, without stopping anything. Watch
what a rule catches under **Activity**, then decide whether to block with it.

| Rule | Registries | Flags |
|---|---|---|
| Known vulnerabilities | All | Versions affected by a CVE at or above your chosen severity |
| Install scripts | npm | Versions that run code during install |
| Install script newly added | npm | A recent version with a script when the one before had none |
| Composer plugins | Composer | Plugins, which run code during install |
| New publisher | npm | A recent version from an account new to this package |
| Provenance dropped | npm, Python | A recent version without provenance when the one before had it |
| Possible typosquat | All | Names one edit from a popular package |
| License deny list | All | Licenses on your list |

Some things to expect before you block:

- **Known vulnerabilities:** most older versions of popular packages have one, so this rule refuses a
  lot. New installs move to a patched version, but a lockfile pinned to an affected version stops
  working until someone updates it.
- **Install scripts:** this will catch legitimate packages such as `esbuild` and `sharp`. Add an
  exception for the ones you trust.
- **Exceptions:** an exception on a version overrides every rule. An exception on a whole package
  overrides rules too, but not the malware check.

`popular.txt` holds the names used for typosquat checks. Refresh it with
`node scripts/gen-popular.mjs` now and then, and review the diff.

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

## Check lockfiles in CI

`pratique lockcheck` fails when a lockfile would fetch from anywhere but Pratique, including Git
dependencies and direct URLs. It reads `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`,
`pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `composer.lock` and `requirements*.txt`.

```sh
pratique lockcheck --registry https://pratique.example.com
```

It also fails when it finds no lockfiles, so a misconfigured path can't pass silently. Credentials in URLs are redacted from its output.

## Publish private packages

1. Set `PRATIQUE_RESERVED` to your internal patterns, such as `@acme/*,acme-*`.
2. As an admin, create a token with publish access under **Access tokens**.
3. Publish with `npm publish`, `uv publish` or `twine upload`. Composer has no publish command, so
   upload a zip that contains `composer.json`:

   ```sh
   curl -u token:YOUR_TOKEN --upload-file package.zip \
     'https://pratique.example.com/composer/upload?version=1.0.0'
   ```

Only reserved names can be published, so a private package can't shadow a public one. Reserved names
are never looked up upstream, and neither are names that have been published. Published versions
can't be changed, and they skip quarantine and malware checks, because your team made them.

## Alerts

Set `PRATIQUE_WEBHOOK_URL` to receive new incidents and exception requests. Slack incoming webhooks
work as they are. Other endpoints receive JSON with `text`, `title` and `body`. Delivery retries
three times from memory, so an alert can be lost if the server restarts during an outage. The
incident itself is stored either way, so check the **Incidents** page after any downtime.

## Health and metrics

| Endpoint | Purpose |
|---|---|
| `/healthz` | The process is up |
| `/readyz` | The database and storage work. It ignores upstream outages on purpose |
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

## Back up and restore

Backups are safe while the server runs. Repeat runs copy only new package files.

```sh
PRATIQUE_DATA=/data pratique backup /backups/pratique
```

To restore, stop the server, copy `pratique.db` and `blobs/` from the backup into the data
directory, and start it again. Back up on a schedule, and test a restore. The database holds your
audit log and token hashes, and `blobs/` is the only copy of your private packages.
