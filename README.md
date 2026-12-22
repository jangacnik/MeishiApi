# MeishiApi

Kotlin / Vert.x 5 REST API for Meishi user accounts, backed by PostgreSQL (Flyway migrations).
Full route reference: [`openapi.yaml`](openapi.yaml).

## Run locally

```sh
docker compose up -d postgres
set -a; source .env.example; set +a   # dev-only values, never reuse them elsewhere
./gradlew run
```

The API listens on `HTTP_PORT` (8080). Migrations run at startup. On first start an `ADMIN` user is
seeded from `ADMIN_NICKNAME` / `ADMIN_PASSWORD` if no admin exists.

## Tests

```sh
./gradlew test
```

Handler tests use an in-memory repository; there are no database-backed tests yet.

## Configuration (environment)

| Variable | Default | Notes |
|---|---|---|
| `JWT_SECRET` | required | at least 32 bytes, not the old dev value |
| `ADMIN_PASSWORD` | required | must not be `admin` |
| `DB_PASSWORD` | required | |
| `ADMIN_NICKNAME` | `admin` | |
| `HTTP_PORT` | `8080` | |
| `DB_HOST` / `DB_PORT` / `DB_NAME` / `DB_USER` | `localhost` / `5432` / `meishi` / `meishi` | |
| `DB_POOL_SIZE` / `DB_CONNECT_TIMEOUT_MS` | `5` / `5000` | |
| `METRICS_PORT` | unset | serve Prometheus metrics on this port (cluster-internal, keep it out of the Service); unset = no metrics |
| `DB_SSL_MODE` | unset | `disable`, `allow`, `prefer`, `require`, `verify-ca`, `verify-full` |
| `DB_MIGRATION_USER` / `DB_MIGRATION_PASSWORD` | runtime credentials | optional separate DDL role; password required if user is set |
| `OAUTH_ENABLED` | `false` | master switch for `/api/oauth/*`; `true` needs at least one client in `OAUTH_CLIENTS`, anything but `true`/`false` fails at startup |
| `OAUTH_CLIENTS` | unset (no clients) | JSON array of hosted-login clients, see below; malformed values fail at startup |
| `OAUTH_ISSUER` | unset | Meishi's public address, the `iss` of app tokens; required when `OAUTH_ENABLED` is `true` |
| `OAUTH_SIGNING_KEY` | unset | RSA private key (PKCS#8 PEM, 2048 bits or more) that signs app tokens; required when `OAUTH_ENABLED` is `true`; make one with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072` |
| `LOG_LEVEL` | `INFO` | level of the `tcg.accumulator.meishiapi` loggers |
| `OTEL_TRACES_EXPORTER` | `none` | e.g. `logging` |

## Logging

Logs are one JSON object per line (logstash encoder). Every line written while handling a request carries `requestId`
in the MDC: the caller's `X-Request-Id` when it matches `[A-Za-z0-9-]{1,64}`, otherwise a new UUID, echoed in the
response header.

- `access`: one line per request with `method`, `route` (the registered template such as `/api/users/:id`, or
  `unmatched`; never the query string), `status`, `durationMs`, `userId` (or `anonymous`) and `role`. 5xx is `ERROR`,
  401/403/429 `WARN`, health checks `DEBUG`, the rest `INFO`.
- `security`: `login_succeeded`, `login_failed` (`reason`, `userId` or `nicknameHash`, `clientIp`), `account_locked`,
  `login_blocked`, `login_rate_limited`, `registered`, `registration_failed`, `password_changed`,
  `password_change_failed`.
- Admin mutations log `admin_action` (`actorId`, `action`, `targetId`), matching the `admin_audit_log` row.

Never logged: passwords, tokens, activation keys, secrets, request and response bodies, query strings, headers,
nicknames as typed, email, phone, names, addresses, Discord names. People are identified by user id. An unknown login
name is logged only as `nicknameHash` (first 8 hex chars of SHA-256 of the lower-cased name). Client IPs appear only in
security events. Exceptions are logged as class plus our first stack frame, without their message. `AppConfig.toString()`
omits every secret. `LogCanaryTest` fails if any of this leaks.

## Conventions

- Errors are `{"error": "<message>"}` with the HTTP status; messages are fixed strings.
- Roles: `USER`, `ADMIN`. `/api/users*` requires a valid token; everything except `/api/users/me*` and
  `/api/users/nicknames` additionally requires `ADMIN`. Role and status are read from the database on every request.
- Bodies are limited to 16 KiB.
- CORS: no CORS handler. Browsers are expected to reach the API through a same-origin reverse proxy.

## Hosted login (OAuth 2 authorization code with PKCE)

See `docs/adr-meishi-identity-provider.md`. Clients are first party and come from `OAUTH_CLIENTS`:

```json
[{"id": "omiyage", "name": "Omiyage",
  "redirectUris": ["https://omiyage.example/auth/callback"],
  "returnUris": ["https://omiyage.example/account"]}]
```

The routes `GET /api/oauth/client`, `GET /api/oauth/jwks`, `POST /api/oauth/authorize` and `POST /api/oauth/token` only exist while
`OAUTH_ENABLED=true`; otherwise they answer 404 `{"error":"oauth_disabled"}`, whatever `OAUTH_CLIENTS` holds. Each client
can also be switched off on its own with `"enabled": false` (default `true`): it then behaves like an unknown client.
Registering clients and turning the flow on are separate steps, so `OAUTH_CLIENTS` can be deployed ahead of time.
`/api/oauth/client` and `/api/oauth/token` allow 60 requests per minute per client IP (a bucket separate from
`/api/auth/login`; over the limit: 429 with `Retry-After` and a `login_rate_limited` security event). Authorize and
token responses carry `Cache-Control: no-store`.

URIs must be `https` (`http` only for `localhost`) with no fragment or user info, and are compared by exact string
equality. Codes live 60 seconds, work once and need the PKCE S256 verifier. The token is an app token
(below), capped at the expiry of the session that authorized it.

## Tokens

- **Meishi session** (login and registration): HS256 with `JWT_SECRET`, 24 h, claims `sub` (user UUID), `nickname`, `role`.
  Only MeishiApi holds the secret; never give it to an app. Changing it signs everyone out of Meishi.
- **App token** (`POST /api/oauth/token`): RS256 with `OAUTH_SIGNING_KEY`, the same claims plus `iss` (`OAUTH_ISSUER`),
  `aud` (the client id) and `exp`. An app checks it with the public key from `GET /api/oauth/jwks`, including `iss` and
  its own id in `aud`, and then starts its own session. MeishiApi does not accept app tokens.

## Deploy

CI builds the image on `master` and bumps the tag in `homelab-gitops`. `deploy/k8s` documents the manifest and the
`meishi-api-secrets` keys (`db-host`, `db-port`, `db-name`, `db-user`, `db-password`, `jwt-secret`, `oauth-signing-key`,
`admin-nickname`, `admin-password`; optional `db-ssl-mode`, `db-migration-user`, `db-migration-password`).
Probes: `GET /health/live`, `GET /health/ready`.
