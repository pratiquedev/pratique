# Deploy on Hetzner Cloud

This guide describes one way to run Pratique on Hetzner Cloud for a team. It uses one server, a
Cloudflare Tunnel in front, and no open inbound ports. For general settings, read
[OPERATIONS.md](OPERATIONS.md).

## Architecture

```mermaid
flowchart LR
    dev["Developers<br/>(Cloudflare WARP)"] --> cf
    ci["CI runners"] --> cf
    cf{{"Cloudflare<br/>Access + Gateway"}} -->|tunnel| cfd
    subgraph hz["Hetzner Cloud, EU location"]
        subgraph vm["CX23 server, Cloud Firewall: no inbound ports"]
            cfd["cloudflared"] --> p["Pratique<br/>container"]
            p --> vol[("Hetzner Volume<br/>/data: SQLite + blobs")]
        end
        vol -. nightly backup .-> os[("Hetzner<br/>Object Storage")]
    end
    p -->|egress 443| reg["npm, PyPI, Packagist,<br/>Go proxy, OSV, Sigstore"]
    p -. alerts .-> chat["Chat webhook"]
    dev -. blocked by Gateway .-> reg
```

| Part | Choice | Reason |
|---|---|---|
| Server | CX23 (2 vCPU, 4 GB RAM), Ubuntu LTS, EU location | Enough for one instance. Use CX33 if many CI jobs run at the same time. |
| Data | Hetzner Volume, for example 100 GB, mounted at `/data` | You can replace or resize the server and keep the data. Not necessary in [firewall mode](OPERATIONS.md#firewall-mode). |
| Inbound traffic | `cloudflared` tunnel. The Cloud Firewall blocks all inbound traffic. | The server has no open ports. |
| Access control | Cloudflare Access with SSO for the web UI. Bypass for package and API paths. | Package clients cannot do browser SSO. Pratique client tokens protect those paths. |
| Direct registry access | Cloudflare Gateway blocks the public registries for WARP devices | Pratique protects only clients that cannot go around it. |
| Backups | Nightly `pratique backup`, then copy to Object Storage with versioning | The SQLite backup is safe while the server runs. |
| Alerts and metrics | `PRATIQUE_WEBHOOK_URL`, `/readyz`, and `/metrics` with `PRATIQUE_METRICS_TOKEN` | Connect them to your chat and monitoring tools. |

## 1. Create the server

1. Create a CX23 server with Ubuntu LTS in an EU location. Add your SSH key.
2. Create a Volume (for example 100 GB, ext4) and attach it to the server. Mount it at `/data`.
3. Create a Cloud Firewall and attach it to the server:
   - Inbound: allow TCP 22 only from your admin IP address. Allow nothing else.
   - Outbound: allow all, or only TCP 443 and TCP and UDP 7844 (for cloudflared) if you restrict egress.
4. On the server, install Docker and enable automatic security updates (`unattended-upgrades`).
5. Give the container user write access to the volume: `chown 65532:65532 /data`.

## 2. Create the tunnel

In Cloudflare Zero Trust, create a tunnel and copy its token. Add a public hostname, for example
`pratique.example.com`, with the service `http://pratique:8484`.

## 3. Run Pratique and cloudflared

Put the secrets in `/opt/pratique/.env` and run `chmod 600` on it:

```sh
PRATIQUE_PUBLIC_URL=https://pratique.example.com
PRATIQUE_RESERVED=@acme/*,acme-*,github.com/acme/*
PRATIQUE_OIDC_ISSUER=https://idp.example.com
PRATIQUE_OIDC_CLIENT_ID=...
PRATIQUE_OIDC_CLIENT_SECRET=...
PRATIQUE_OIDC_ALLOWED=@example.com
PRATIQUE_ADMINS=alice@example.com
PRATIQUE_AUDIT_KEY=...
PRATIQUE_METRICS_TOKEN=...
PRATIQUE_WEBHOOK_URL=...
TUNNEL_TOKEN=...
```

With single sign-on set, leave `PRATIQUE_ADMIN_TOKEN` unset. Then no admin token exists that can leak.

Use this `/opt/pratique/compose.yaml`:

```yaml
services:
  pratique:
    image: pratique:latest   # build it from this repository, or pull it from your registry
    restart: unless-stopped
    env_file: .env
    environment:
      PRATIQUE_TRUST_PROXY: "true"   # safe: cloudflared is the only way in
    volumes:
      - /data:/data
    read_only: true
    tmpfs: ["/tmp"]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    # No "ports": only cloudflared reaches Pratique, on the internal network.

  cloudflared:
    image: cloudflare/cloudflared:<release>   # pin a release tag or digest, and update it on purpose
    restart: unless-stopped
    command: tunnel --no-autoupdate run
    env_file: .env
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
```

Start it with `docker compose up -d`. Check the logs for errors, then open the public URL.

Cloudflare adds the real client address as the last `X-Forwarded-For` entry, so the audit log records
the correct address.

## 4. Configure Cloudflare Access

Make two Access applications for the hostname:

1. **Web UI:** the whole hostname, with a policy that allows your SSO group.
2. **Bypass:** these paths, with a Bypass policy. Pratique authenticates them itself.
   - `/npm/*`, `/pypi/*`, `/composer/*`, `/go/*`
   - `/api/inventory`, `/api/builds`
   - `/scim/v2/*` (your identity provider calls it)
   - `/auth/*` (single sign-on callbacks)
   - `/mcp`

Access applications with a more specific path take priority over the hostname application.

Cloudflare limits the size of a request body: 100 MB on Free and Pro plans. A larger private package
upload fails. For large uploads, publish from a host that reaches Pratique directly.

## 5. Block direct access to the registries

In Cloudflare Gateway, add an HTTP or DNS policy that blocks the hosts in
[Block direct access](OPERATIONS.md#block-direct-access) for WARP devices. The Hetzner server does not
run WARP, so Pratique can still reach the registries.

To send those requests to Pratique instead of blocking them, use redirect rules. See
[Redirect at your web gateway](OPERATIONS.md#redirect-at-your-web-gateway).

CI runners that do not run WARP need their own egress rules. See the examples in the same section.

## 6. Back up

Back up every night to the volume, then copy the backup to Hetzner Object Storage. Turn on versioning
on the bucket.

`/etc/cron.d/pratique-backup`:

```sh
30 2 * * * root docker compose -f /opt/pratique/compose.yaml exec -T pratique /pratique backup /data/backup && rclone sync /data/backup hetzner-os:pratique-backup
```

- Configure the `hetzner-os` remote in rclone as S3 with your Object Storage endpoint.
- Do not put `PRATIQUE_AUDIT_KEY` in the backup. Keep it in a password manager.
- Test a restore regularly. See [Back up and restore](OPERATIONS.md#back-up-and-restore).

## 7. Monitor

- Monitor `https://pratique.example.com/readyz` from outside. Add the path to the Access bypass list,
  or monitor it from the server.
- Collect `/metrics` with the token in `PRATIQUE_METRICS_TOKEN`.
- Send alerts to your chat with `PRATIQUE_WEBHOOK_URL`.

## Cost

This is an estimate. Hetzner changed its prices in April and June 2026, so check the current prices.

| Item | Per month |
|---|---|
| CX23 server with IPv4 | about €6 |
| 100 GB Volume | about €6 |
| Object Storage, base price | about €6.50 |
| Cloudflare Tunnel and Access (Zero Trust Free, up to 50 users) | €0 |
| **Total** | **about €18–20** |

## Before you use it for a company

- The audit log stores email addresses and IP addresses. Ask your data protection officer before you
  start.
- Run it in a company cloud account, not a personal one, because it holds internal package names.

## Grow to more than one instance

Put two servers behind a Hetzner Load Balancer. Run Postgres on a third server, because Hetzner has no
managed Postgres. Store package files in Object Storage with `PRATIQUE_S3_ENDPOINT`. See
[Run more than one instance](OPERATIONS.md#run-more-than-one-instance).
