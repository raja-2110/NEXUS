#!/usr/bin/env bash
# Snapshot the Compose database and prove it restores into a fresh database.
set -euo pipefail
umask 077
dest=${1:?Provide a new backup path}
if [[ -e "$dest" || -L "$dest" ]]; then echo "Destination exists" >&2; exit 1; fi
pg() { docker compose exec -T postgres "$@"; }
scratch="verify_$(openssl rand -hex 8)"
tmp=$(mktemp "${dest}.tmp.XXXXXXXX")
trap 'unlink "$tmp"' EXIT
pg pg_dump -U nexus -Fc nexus > "$tmp"
pg createdb -U nexus "$scratch"
trap 'pg dropdb -U nexus "$scratch"; unlink "$tmp"' EXIT
pg pg_restore -U nexus -d "$scratch" --exit-on-error --no-owner --no-acl < "$tmp"
pg psql -U nexus -d "$scratch" -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM records" >/dev/null
ln "$tmp" "$dest"
sha256sum "$dest"
