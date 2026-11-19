# factory-board

Standalone CrateStack (`cratestack-pg 0.20.4`) + Authkestra (`0.15.3`, `rustls-no-provider` + `ring`) Kanban board and webhook state service for App Factory (`ADR 0073`).

Owns `Project`, `StorePreflight`, and `BoardCard` state (with 1:1 `thread_id` UUIDv7 linkage to `another-agentic-system` orchestrator threads), post-auth `Idempotency-Key` enforcement, GitHub/deploy webhook ingestion, and the generated TypeScript SDK at `sdk/ts/`.

## Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `DATABASE_URL` | Yes | — | Postgres connection string (`postgres://...`). Startup migrations run automatically before HTTP bind. |
| `LISTEN_ADDR` | No | `0.0.0.0:8090` | Socket address to bind (`PORT` is also supported if `LISTEN_ADDR` is unset). |
| `PORT` | No | `8090` | Port fallback when `LISTEN_ADDR` is unset. |
| `OIDC_ISSUER` | Conditional | — | Expected JWT `iss` claim (required unless only `OIDC_JWKS_URL` is provided; if `OIDC_JWKS_URL` is omitted, defaults to `{OIDC_ISSUER}/.well-known/jwks.json`). |
| `OIDC_JWKS_URL` | Conditional | — | JWKS endpoint URL (e.g. `http://mock-oidc:8080/jwks` or real OIDC provider JWKS URI). |
| `OIDC_AUDIENCE` | No | — | Comma-separated accepted JWT `aud` values (e.g. `dev-chat`). |
| `OIDC_REQUIRE_KID` | No | `true` | Require `kid` header in JWTs when selecting JWK (`true` / `false`). |
| `GITHUB_WEBHOOK_SECRET` | For GitHub webhooks | — | Shared secret for constant-time HMAC-SHA256 `X-Hub-Signature-256` verification on `POST /webhooks/github`. |
| `DEPLOY_WEBHOOK_SECRET` | For deploy webhooks | — | Shared secret for `X-Deploy-Signature-256` (HMAC-SHA256) or `Authorization: Bearer <secret>` on `POST /webhooks/deploy`. |
| `RUST_LOG` | No | `info` | `tracing-subscriber` filter level. |

## Endpoints

Routes are mounted at `/` so Caddy can strip `/board` via `handle_path /board/*` (or route directly via `boardOrigin`):

- `GET /healthz` — Unauthenticated liveness probe (`200 ok`).
- `GET /readyz` — Unauthenticated readiness probe verifying Postgres (`SELECT 1`) and OIDC JWKS readiness (`200 ready` or `503`).
- `GET /projects`, `GET /projects/{id}` — Authenticated project queries (Bearer JWT).
- `GET /store_preflights`, `GET /store_preflights/{id}` — Authenticated store preflight queries (Bearer JWT).
- `GET /board_cards`, `GET /board_cards/{id}` — Authenticated board card queries (Bearer JWT).
- `POST /$procs/createProject` — Create a project (post-auth `Idempotency-Key`).
- `POST /$procs/upsertStorePreflight` — Create/update `StorePreflight` and link `Project.storePreflightId` (post-auth `Idempotency-Key`).
- `POST /$procs/createCard` — Create a `BoardCard` and allocate `threadId` (`Uuid::now_v7()`) in Rust (post-auth `Idempotency-Key`).
- `POST /$procs/updateCard` — Update card fields (post-auth `Idempotency-Key`).
- `POST /$procs/moveCard` — Move card across `BoardColumn` (`backlog | ready | in_progress | in_review | done`) and update `position` (post-auth `Idempotency-Key`).
- `POST /$procs/deleteCard` — Delete a card (post-auth `Idempotency-Key`).
- `POST /webhooks/github` — Constant-time HMAC-SHA256 (`X-Hub-Signature-256`) verified GitHub webhook (`ping`, `pull_request`, `workflow_run`, `check_suite`).
- `POST /webhooks/deploy` — Constant-time HMAC-SHA256 (`X-Deploy-Signature-256`) or Bearer verified deploy/store status webhook.

## Schema, Migrations & TypeScript SDK (`sdk/ts/`)

- Schema: `schema/board.cstack` (`BoardCard.column` is mapped to SQL column `board_column` via `@map("board_column")`).
- Contract lock: `s.contracts.lock`
- Migrations: `migrations/postgres/` (applied before `TcpListener::bind`).
- TypeScript SDK: `sdk/ts/` (`@factory/board-sdk`), generated with CrateStack CLI `0.20.4`:

```bash
CRATESTACK_REQUIRE_VERSION=0.20.4 npx -y @cratestack/cli@0.20.4 check --schema schema/board.cstack
CRATESTACK_REQUIRE_VERSION=0.20.4 npx -y @cratestack/cli@0.20.4 contract check --schema schema/board.cstack --lock s.contracts.lock
CRATESTACK_REQUIRE_VERSION=0.20.4 npx -y @cratestack/cli@0.20.4 generate-typescript --schema schema/board.cstack --out sdk/ts --package-name @factory/board-sdk --check
```

At runtime in `web/` (note `CratestackRuntime` defaults `basePath` to `"/api"`, while `factory-board` mounts routes at `/`):

- When passing a direct `boardOrigin` as the constructor's `origin` argument, pass `{ basePath: "" }` in `CratestackClientOptions`.
- When routing via same-origin Caddy (`handle_path /board/*`), pass `window.location.origin` as `origin` and `{ basePath: "/board" }` in `CratestackClientOptions`.
- `sdk/ts/src/models.ts` depends on `decimal.js` (`dependencies` in `sdk/ts/package.json`); if M6 `web/` imports `sdk/ts/src` directly from source instead of a pre-built `dist/` package, include `decimal.js` in `web/package.json`.

## Build & Verification

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo tree -i aws-lc-rs -e features   # must be empty
cargo deny check
docker build -t factory-board:local -f Dockerfile .
```
