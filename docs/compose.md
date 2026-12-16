# Single-host Docker deployment

Use Docker Compose v2 on a trusted machine. This starts a separate, empty PostgreSQL database. It does not import SQLite records. Stop any other service on 8765 before using the extension. Start from the repository root with a private shell and a new .env file.

```sh
umask 077
( set -C; printf 'NEXUS_PG_PASSWORD=%s\n' "$(openssl rand -hex 32)" > .env )
docker compose up --build --wait
docker compose exec -T proxy cat /data/caddy/pki/authorities/local/root.crt > nexus-root.crt
curl --cacert nexus-root.crt https://localhost:9443/api/v1/health
```

Keep the original password with the database volume. Changing the file alone does not rotate PostgreSQL credentials. Docker administrators can inspect container environment variables. Keep the Caddy data volume private. For a build behind a private CA, pass the approved certificate bundle as the optional BuildKit secret buildca.

The browser dashboard is available at https://localhost:9443 using Caddy's private CA. Use the public root certificate only in an isolated client trust store after verifying its origin. Never bypass browser certificate errors. The extension talks to http://127.0.0.1:8765 on this same machine. Use the matching extension artifact or build it from README.md. No database or Redis port is published. Redis holds only expiring rate counters. Outages cause API requests to fail closed. The limit is shared across this instance, with 30 authentication or pairing requests and 600 other API requests per minute.

Run one API instance. A transaction lock serializes writers to preserve stream sequence order. The PostgreSQL account initializes its own database and has administrative privileges in this isolated cluster. Before any shared or internet deployment, separate migration and runtime roles, implement account admission controls, configure managed secrets, trusted public TLS and a tenant-aware rate policy, then review the browser origin and extension permissions. Keep the default loopback bindings.

## Verify and recover

On a disposable installation with Python dependencies installed, run `python -m scripts.check_stack nexus-root.crt` to exercise a temporary account, scan, WebSocket update and deletion. Run `docker compose exec -T api python -m pytest -p no:cacheprovider -q apps/api` for isolated test schemas. CI checks both on a fresh stack.

Use `bash scripts/backup.sh /secure/path/nexus.dump` on Linux with space for an extra database. It refuses existing files, uses pg_dump and verifies a restore into a new temporary database. Protect and encrypt the dump separately. It contains account hashes, credential digests and browsing history. Retain the printed checksum in a trusted location. Apply your retention policy to backups too.

To recover, create a separate Compose project with fresh volumes, the intended application revision and a new .env. Start only postgres and redis. Check the dump checksum before restoring trusted data.

```sh
docker compose up -d --wait postgres redis
docker compose exec -T postgres pg_restore --exit-on-error --single-transaction --no-owner -U nexus -d nexus < /secure/path/nexus.dump
docker compose exec -T postgres psql -U nexus -d nexus -v ON_ERROR_STOP=1 -c 'DELETE FROM credentials'
docker compose up --build --wait
```

Stop the original project before binding its ports. Recheck health using the new certificate and pair devices again. Keep the previous volumes until acceptance. Normal shutdown with `docker compose down` preserves named volumes. Restored data may include previously deleted records.

## Optional services

AI remains off unless the operator sets NEXUS_AI_ENABLED=1 and supplies NEXUS_AI_KEY. Recreate the API after changes. Verify with a synthetic HTTP assessment and explicit per-question consent. The expected success mode is “AI prioritized”. A fallback is not a live validation. Costs may apply. No AI key is needed for deployment or CI.

[Retraining run](https://github.com/raja-2110/NEXUS/actions/runs/49840045376) evaluated the two baselines and the new host-only forest. The latter measured 76.25% precision and 54.41% recall on the previously examined external set. All three missed the 90% gate. Runtime ML stays off.
