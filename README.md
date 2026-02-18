# ZeroClaw Railway Template (Security-Hardened)

Deploy [ZeroClaw](https://github.com/openagen/zeroclaw) to Railway with a setup wizard and strict default security posture.

## What this template provides

- Setup UI at `/setup` (password-protected)
- Reverse proxy + WebSocket forwarding at `/`
- Persistent state and workspace under `/data`
- Post-setup lock mode (default on) to disable future setup changes
- Security audit logs for auth/setup/gateway lifecycle

## Architecture

- Wrapper process (`/Users/thegreataxios/projects/zclaw-railway-template/src/server.js`) runs on Railway `PORT` (default `8080`).
- Wrapper starts and manages `zeroclaw gateway` on `127.0.0.1:18789`.
- Wrapper proxies all non-setup traffic to local gateway.
- `HOME=/data` persists ZeroClaw state under `/data/.zeroclaw`.
- Workspace defaults to `/data/workspace`.

## Security controls included

- `SETUP_PASSWORD` required and must be at least 12 chars
- Auth cookie protections: `HttpOnly`, `SameSite=Strict`, optional `Secure`
- CSRF-style origin verification on setup writes
- Rate-limited setup auth attempts (anti brute-force)
- Setup command timeout
- Strict setup input validation
- Workspace path confinement to `/data` only
- API key redaction in command output/errors
- Lock-after-success mode (`SETUP_LOCK_AFTER_SUCCESS=true`) writes `/data/.zeroclaw/setup.lock`
- Structured audit logs prefixed with `[audit]`
- Tightened HTTP/proxy timeout and header limits
- Security headers and no-store cache policy

## Required Railway configuration

1. Create service from this repository/template.
2. Attach a Railway Volume mounted at `/data`.
3. Enable Public Networking HTTP on port `8080`.
4. Set variables:
   - Required:
     - `SETUP_PASSWORD` (long random secret)
   - Strongly recommended:
     - `PORT=8080`
     - `ZEROCLAW_GATEWAY_HOST=127.0.0.1`
     - `ZEROCLAW_GATEWAY_PORT=18789`
     - `ZEROCLAW_WORKSPACE_DIR=/data/workspace`
     - `SETUP_LOCK_AFTER_SUCCESS=true`
     - `COOKIE_SECURE=true`

## Secure setup runbook (recommended)

1. Deploy service with Public Networking enabled.
2. Immediately restrict inbound access to your own IP range if possible (WAF/firewall layer).
3. Open `https://<domain>/setup`, authenticate, and run setup once.
4. Confirm setup lock is active via `GET /setup/status` (`setupLocked: true`).
5. Keep setup locked in production.

If you need to re-run setup:

1. Temporarily set `SETUP_LOCK_AFTER_SUCCESS=false`.
2. Redeploy.
3. Perform setup.
4. Set `SETUP_LOCK_AFTER_SUCCESS=true` again.
5. Redeploy and verify lock returns.

## API endpoints

- `GET /setup`
- `GET /setup/status`
- `POST /setup/auth` with `{ "password": "..." }`
- `POST /setup/run` with `{ provider, apiKey, model?, workspace? }`
- `POST /setup/logout`
- `GET /healthz`

## Operations and monitoring

- Watch `[audit]` logs for:
  - `setup.auth_failed`
  - `setup.auth_rate_limited`
  - `setup.origin_rejected`
  - `setup.run_failed`
- Rotate `SETUP_PASSWORD` on any suspected exposure.
- Keep volume backups for `/data`.
- Avoid exposing `/setup` publicly long-term without additional access control.

## Local smoke test

```bash
docker build -t zeroclaw-railway-template .
docker run --rm -p 8080:8080 \
  -e PORT=8080 \
  -e SETUP_PASSWORD=change-me-now-123 \
  -e SETUP_LOCK_AFTER_SUCCESS=true \
  -e COOKIE_SECURE=false \
  -v "$(pwd)/.tmpdata:/data" \
  zeroclaw-railway-template
```

Then verify:

- `http://localhost:8080/setup`
- `http://localhost:8080/setup/status`
- `http://localhost:8080/healthz`

## CI security automation

- Dependency audit command: `npm run audit:deps`
- Security tests command: `npm test`
- GitHub Actions workflow:
  - `/Users/thegreataxios/projects/zclaw-railway-template/.github/workflows/security.yml`
- Dependabot config:
  - `/Users/thegreataxios/projects/zclaw-railway-template/.github/dependabot.yml`

## Troubleshooting

- `Missing required environment variable: SETUP_PASSWORD`
  - Set it in Railway variables.
- `SETUP_PASSWORD must be at least 12 characters`
  - Use longer secret and redeploy.
- `workspace must be under /data`
  - Only use `/data/...` paths.
- `Setup is locked after initial success`
  - Set `SETUP_LOCK_AFTER_SUCCESS=false` temporarily if reconfiguration is required.
- `ZeroClaw setup failed`
  - Inspect response `details` and deploy logs.
