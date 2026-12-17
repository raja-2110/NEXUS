# Invitation-only HTTPS deployment candidate

This configuration is for one dedicated Linux server with a direct public address, Docker Compose 2.24.4 or newer, a DNS hostname you control and inbound TCP 80 and 443. Use a fresh directory and database. Do not publish an existing local browsing history. No public service starts when you run the normal local install.

## Before publishing

Point the hostname at the server and verify every A and AAAA record. Do not place a CDN or another proxy in front of this configuration. Caddy uses the direct client address for rate limiting. Plan private backups, monitor disk use and logs, and establish who can administer browsing history. Review the operator's privacy policy and access controls before inviting anyone. This candidate has not received an independent security audit.

From a clean checkout or extracted release, create a private .env file. Replace the example with the actual lowercase DNS name, without a scheme, port or path. Keep both generated passwords in a secure backup. The following command refuses to overwrite an existing file.

```sh
umask 077
( set -C
  printf 'NEXUS_PUBLIC_HOST=%s\nNEXUS_PG_PASSWORD=%s\nNEXUS_APP_PASSWORD=%s\n' \
    'nexus.example.org' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > .env
)
export COMPOSE_FILE=compose.yaml:compose.public.yaml
export COMPOSE_PROJECT_NAME=nexushosted
docker compose config -q
docker compose build api
docker compose up --no-build --wait
docker compose ps
```

Repeat the two export commands in every new operator shell. Only the proxy should publish ports. Caddy automatically requests and renews a public certificate. Keep the public_certificates volume. Wait for certificate issuance and verify TLS without bypassing certificate checks.

```sh
curl --fail --show-error https://nexus.example.org/api/v1/health
docker compose run --rm --no-deps -T migrate python -m apps.api.admin invite
```

Visit the same HTTPS origin and create an account using the private one-hour code. Run a synthetic scan, confirm the live monitor reconnects after refresh and test sign-out. See the [administration guide](compose.md) for revoking unused codes and backups. The hosted override pins registration to invite. To suspend registration revoke all unused codes and stop issuing new ones.

## Build the extension for that server

Use Node 24 on a trusted workstation. Run these commands from the release root with your actual hostname.

```sh
npm ci --prefix apps/extension
node apps/extension/hosted.cjs nexus.example.org
```

Load the resulting apps/extension/dist-hosted/nexus.example.org directory in Chrome's developer mode. The generic extension artifact connects to loopback. Disable and unlink any previous extension before switching. Verify the destination in the popup before pairing. Origin-only browsing events are sent to this server after opt-in. The authenticated scanner sends the full submitted URL. Use the private check for sensitive links. The server operator controls the stored history.

## Operations and rollback

Each direct IPv4 address or IPv6 /64 shares a rolling budget of 30 authentication requests and 600 other API requests per minute. Users behind a NAT share the limit. These controls do not replace upstream abuse protection. The proxy overwrites the client header, the API has no published port and public WebSockets require the exact HTTPS origin. Do not expose the API directly.

Run `bash scripts/backup.sh /secure/path/nexus.dump` before upgrading. If a deployment fails, stop it with `docker compose down`, retain named volumes and restore the previous revision with the same project name and configuration. Restore a compatible backup into a separate project if needed. Never use down -v on a live deployment. Keep public DNS under your control until the service has been retired.

CI validates the public Caddy configuration and exercises HTTPS, invitations, replay protection, authenticated WebSocket delivery and deletion using a reserved test hostname and private CA. This does not verify public DNS, ACME issuance, operator readiness or Chrome's native permission prompt.
