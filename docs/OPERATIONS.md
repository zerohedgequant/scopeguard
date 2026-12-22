# Running ScopeGuard in production (single VM)

For Kubernetes see [DEPLOY.md](DEPLOY.md). This page covers `deploy/compose/`: ScopeGuard + Postgres 16 + Caddy (TLS) + nightly backups on one VM. Sizing for a first deployment: 2 vCPU, 4 GB RAM, 40 GB disk.

## Install

```bash
cd deploy/compose
cp .env.example .env          # set SCOPEGUARD_VERSION, SCOPEGUARD_DOMAIN, POSTGRES_PASSWORD (openssl rand -base64 32), allowlist
chmod 600 .env
docker compose up -d
docker compose exec scopeguard python -m scopeguard init-tenant --name "Your NBFC"   # prints the admin key once
curl -k https://$SCOPEGUARD_DOMAIN/health
```

What the stack does:

| Choice | Why |
|---|---|
| Only Caddy publishes ports (443/80) | The gateway and the database are not reachable from the network directly. |
| `internal` network for Postgres and backups | They have no route out of the VM. |
| Gateway container: read-only root FS, all capabilities dropped, `no-new-privileges`, 1 GB memory cap | It handles borrower data; a compromised process should find nothing to reuse. |
| `SCOPEGUARD_TLS=internal` by default | Inside a lender's network there is usually no public DNS name. Caddy issues a certificate from its own CA; export the root with `docker compose exec caddy cat /data/caddy/pki/authorities/local/root.crt` and add it to the agents' trust store. Use an email address instead to get a public Let's Encrypt certificate. |
| One ScopeGuard container | The audit hash chain has one writer. |

## Backups

The `backup` service runs `pg_dump` every 24 hours into `BACKUP_DIR` (default `deploy/compose/backups/`), writes a `.sha256` beside each file, and deletes files older than `BACKUP_KEEP_DAYS`. **Copy that folder off the VM** with the customer's normal backup tooling; a backup on the same disk is not a backup.

## Restore (test this once a quarter and keep the record: auditors ask)

```bash
cd deploy/compose
sha256sum -c backups/scopeguard-<ts>.dump.sha256
docker compose stop scopeguard
docker compose exec -T postgres dropdb -U scopeguard scopeguard
docker compose exec -T postgres createdb -U scopeguard scopeguard
docker compose exec -T postgres pg_restore -U scopeguard -d scopeguard --no-owner < backups/scopeguard-<ts>.dump
docker compose start scopeguard
docker compose exec scopeguard python -m scopeguard verify --tenant ten_...   # audit chain must report "ok": true
```

## Upgrade

```bash
# read the release notes, verify the signature (docs/RELEASING.md), then:
docker compose exec backup sh -c 'pg_dump --format=custom --file=/backups/pre-upgrade.dump'
sed -i 's/^SCOPEGUARD_VERSION=.*/SCOPEGUARD_VERSION=0.3.0/' .env
docker compose pull scopeguard && docker compose up -d scopeguard
docker compose exec scopeguard python -m scopeguard verify --tenant ten_...
```

Schema changes are additive and applied at startup. To roll back, set the old version and restore `pre-upgrade.dump`.

## Monitoring

- Liveness: `GET /health` returns `{"ok": true, "version": ...}`. Point the customer's uptime monitor at it.
- Logs: `docker compose logs -f scopeguard` (rotated at 5 × 20 MB per container). Ship them to the customer's SIEM with their usual agent.
- Alerts on policy violations go to the tenant's Slack webhook (must be `https://`).
