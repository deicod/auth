# Auth

[![Go Reference](https://pkg.go.dev/badge/github.com/deicod/auth.svg)](https://pkg.go.dev/github.com/deicod/auth)
[![Tests](https://github.com/deicod/auth/actions/workflows/tests.yml/badge.svg)](https://github.com/deicod/auth/actions/workflows/tests.yml)
[![Go Version](https://img.shields.io/github/go-mod/go-version/deicod/auth)](https://go.dev/doc/devel/release)
[![GitHub Release](https://img.shields.io/github/v/tag/deicod/auth)](https://github.com/deicod/auth/tags)
[![License](https://img.shields.io/github/license/deicod/auth)](LICENSE)

`github.com/deicod/auth` is a storage-agnostic authentication module that bundles the domain model, services and HTTP transport needed for user registration, login, email verification, password resets and email change flows. The package exposes an `auth.Service` interface while letting you pick the persistence layer (`mgo` for MongoDB, `pgx` for PostgreSQL or `sqlite` for SQLite) at runtime. All three backends also provide optional management and transaction capabilities.

## Highlights
- `auth.Service` defines the common authentication operations (register, login, forgot/reset password, email verification/change) for MongoDB, PostgreSQL and SQLite.
- `core` holds the shared commands, results, errors and user/session representations to keep handlers and services storage-neutral.
- Ready-to-use HTTP handlers (`handlers.AuthHandlers`) provide JSON endpoints for registration, login, sessions, email verification and resends, password resets and authenticated password changes.
- Security defaults baked in: Argon2id password hashing, opaque session tokens, short-lived verification/reset/email-change tokens and SMTP integrations for transactional emails.
- Rich configuration via `auth.Config` with sensible defaults plus knobs for session lifetime, token TTLs, Argon2 parameters and mail transport.
- PGX backend ships with embedded SQL migrations, while the Mongo backend wires collections, indexes and repositories for you.

## Management and shared transactions

`auth.NewManagementService` (or `NewManagementServiceWithMailer`) adds
verification email resends, authenticated password changes, sessionless password
verification, user-wide session revocation, and username and role updates on all
three backends. The existing `auth.Service` interface and factories retain their
signatures. Custom implementations of `auth.ManagementService` need the two
[new methods](docs/management.md#account-management).

SQL services expose `WithTx(ctx, tx)` for an existing `pgx.Tx` or `*sql.Tx`.
MongoDB exposes `WithTx(ctx)` for an active native session transaction; it requires
a replica set or sharded cluster. Every backend provides `InTx(ctx, callback)`
for a shared auth/application transaction. Bound token
completion methods take an explicit `core.MutationPolicy` checked before
credential changes or token consumption. See [the API and migration guide](docs/management.md)
for ownership, locking, examples and legacy username collision handling.
Use `./scripts/test-mongo.sh go test -race ./...` to run real PSMDB tests locally
with ephemeral Docker replica-set and standalone fixtures.

## Package Map

| Path | Description |
| --- | --- |
| `auth.go` | Backend switch + `auth.Service` interface definition. |
| `core/` | Domain layer: command DTOs, public models, shared errors and result structs. |
| `handlers/` | JSON HTTP handlers that wrap any `auth.Service`. |
| `mgo/` | MongoDB service implementation, repositories and configuration helpers. |
| `pgx/` | PostgreSQL (pgxpool) implementation with migrations and repositories. |
| `sqlite/` | SQLite implementation using `modernc.org/sqlite` (pure Go, no CGO) with migrations and repositories. |
| `config/` | Shared configuration structs for sessions, tokens, Argon2 and SMTP. |
| `email/` | SMTP sender implementation with a `NopSender` fallback. |

## Installation

```bash
go get github.com/deicod/auth
```

## Config Overview

Start with `auth.DefaultConfig()` and override what you need. Important fields:

| Field | Purpose | Default |
| --- | --- | --- |
| `Backend` | `auth.BackendMongo`, `auth.BackendPostgres` or `auth.BackendSQLite`. | `auth.BackendMongo` |
| `Mongo` | Pointer to `mgo.Config` (URI, db name, collection names, operation timeout). | `mgo.DefaultConfig()` |
| `Pgx` | Pointer to `pgx.Config` (DSN, pool sizing, health checks, timeouts). | `pgx.DefaultConfig()` |
| `Sqlite` | Pointer to `sqlite.Config` (DSN, connection pool settings). | `sqlite.DefaultConfig()` |
| `Session` | Controls session length (`config.Session`). | 30 days |
| `Tokens` | TTLs for verification/reset/email-change tokens (`config.Tokens`). | 48h/1h/24h |
| `Argon2` | Cost settings for Argon2id hashing (`config.Argon2`). | Time=3, Memory=64MiB |
| `Email` | SMTP transport (`config.Mail`). Empty `Host` disables email sending (uses `email.NopSender`). | See `config/mail.go` |

### Mongo Config (`mgo.Config`)
- `URI`: Mongo connection string.
- `Database`: database name.
- `{Users,Sessions,Verification,PasswordReset,EmailChange}Collection`: collection names (defaults provided).
- `OperationTimeout`: per call timeout for repository operations.
- The Mongo service ensures the essential indexes (unique `email`, case-insensitive unique `username`, unique `token_hash` values, TTL on `expires_at`) when it connects. Legacy username collisions block startup without rewriting accounts; see [the migration guide](docs/management.md#mongo-username-index-upgrade).

### PostgreSQL Config (`pgx.Config`)
- `DSN`: PostgreSQL connection string (e.g. `postgres://user:pass@localhost:5432/auth?sslmode=disable`).
- `MaxConns`, `MinConns`, `HealthCheckInterval`, `MaxConnLifetime`, `MaxConnIdleTime`: passed to `pgxpool`.
- `OperationTimeout`: context deadline used by repositories.
- Embedded migrations now create helper indexes on `expires_at` for sessions and token tables, so scheduled cleanup jobs (or `DELETE ... WHERE expires_at < now()`) stay efficient. PostgreSQL does not support TTL indexes natively, so you still need a periodic cleanup job if you want automatic removal.

> ℹ️ The pgx backend applies embedded SQL migrations automatically and expects PostgreSQL 18+ (for the `uuidv7()` default). If you're on an older version, replace the default in `pgx/migrations/0001_init.sql` or create the function manually.

### SQLite Config (`sqlite.Config`)
- `DSN`: SQLite connection string (e.g. `file:auth.db?_foreign_keys=on`). Use `:memory:` for in-memory.
- `MaxOpenConns`, `MaxIdleConns`, `ConnMaxLifetime`: Connection pool settings.
- `OperationTimeout`: Context deadline for queries.
- SQL migrations are embedded and applied automatically on connection.
- Uses `modernc.org/sqlite`, a pure-Go SQLite driver, so no CGO toolchain is required.

## Example: MongoDB Backend (`mgo`)

```go
package main

import (
    "context"
    "log"
    "net/http"

    "github.com/deicod/auth"
    "github.com/deicod/auth/handlers"
)

func main() {
    ctx := context.Background()

    cfg := auth.DefaultConfig()
    cfg.Backend = auth.BackendMongo
    cfg.Mongo.URI = "mongodb://localhost:27017"
    cfg.Mongo.Database = "auth_demo"

    svc, err := auth.NewService(ctx, cfg)
    if err != nil {
        log.Fatal(err)
    }
    defer closeService(ctx, svc)

    authHandlers := handlers.New(svc)
    mux := http.NewServeMux()
    mux.Handle("/auth/register", authHandlers.Register())
    mux.Handle("/auth/login", authHandlers.Login())
    mux.Handle("/auth/logout", authHandlers.Logout())
    mux.Handle("/auth/me", authHandlers.Me())
    mux.Handle("/auth/verify", authHandlers.VerifyEmail())
    mux.Handle("POST /auth/resend-verification", authHandlers.ResendVerificationEmail())
    mux.Handle("/auth/forgot", authHandlers.ForgotPassword())
    mux.Handle("/auth/reset", authHandlers.ResetPassword())
    mux.Handle("POST /auth/change-password", authHandlers.ChangePassword())
    mux.Handle("/auth/email-change", authHandlers.InitiateEmailChange())
    mux.Handle("/auth/email-confirm", authHandlers.ConfirmEmailChange())

    log.Println("auth API listening on :8080")
    log.Fatal(http.ListenAndServe(":8080", mux))
}

func closeService(ctx context.Context, svc auth.Service) {
    if closer, ok := svc.(interface{ Close(context.Context) error }); ok {
        _ = closer.Close(ctx)
    }
}
```

Sample request/response:

```bash
curl -X POST http://localhost:8080/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com","username":"alice","password":"Sup3rSecret"}'

# => {"user":{"id":"...","email":"alice@example.com","username":"alice"},"session":{"id":"...","expires_at":"..."},"token":"opaque-session-token"}
```

Configure `cfg.Email.Host` or supply a custom sender to deliver mail. The default no-op sender discards messages. Only token hashes are persisted.

## Example: PostgreSQL Backend (`pgx`)

```go
package main

import (
    "context"
    "log"
    "net/http"
    "time"

    "github.com/deicod/auth"
    "github.com/deicod/auth/handlers"
)

func main() {
    ctx := context.Background()

    cfg := auth.DefaultConfig()
    cfg.Backend = auth.BackendPostgres
    cfg.Pgx.DSN = "postgres://auth:auth@localhost:5432/auth?sslmode=disable"
    cfg.Pgx.MaxConns = 8
    cfg.Session.Length = 14 * 24 * time.Hour
    cfg.Tokens.ResetTTL = 15 * time.Minute

    svc, err := auth.NewService(ctx, cfg)
    if err != nil {
        log.Fatal(err)
    }
    defer closeService(ctx, svc)

    router := http.NewServeMux()
    authHandlers := handlers.New(svc)
    router.Handle("/auth/register", authHandlers.Register())
    router.Handle("/auth/login", authHandlers.Login())
    router.Handle("/auth/logout", authHandlers.Logout())
    router.Handle("/auth/me", authHandlers.Me())
    router.Handle("/auth/verify", authHandlers.VerifyEmail())
    router.Handle("POST /auth/resend-verification", authHandlers.ResendVerificationEmail())
    router.Handle("/auth/forgot", authHandlers.ForgotPassword())
    router.Handle("/auth/reset", authHandlers.ResetPassword())
    router.Handle("POST /auth/change-password", authHandlers.ChangePassword())
    router.Handle("/auth/email-change", authHandlers.InitiateEmailChange())
    router.Handle("/auth/email-confirm", authHandlers.ConfirmEmailChange())

    log.Fatal(http.ListenAndServe(":3000", router))
}

func closeService(ctx context.Context, svc auth.Service) {
    if closer, ok := svc.(interface{ Close(context.Context) error }); ok {
        _ = closer.Close(ctx)
    }
}
```

The pgx service automatically runs the embedded migration (`pgx/migrations/0001_init.sql`) when it connects. Ensure the configured database user can create tables and that the `uuid-ossp` extension or PostgreSQL 16+ UUID helpers are available.

## Example: SQLite Backend (`sqlite`)

```go
package main

import (
	"context"
	"log"
	"net/http"

	"github.com/deicod/auth"
	"github.com/deicod/auth/handlers"
)

func main() {
	ctx := context.Background()

	cfg := auth.DefaultConfig()
	cfg.Backend = auth.BackendSQLite
	cfg.Sqlite.DSN = "file:auth.db?_foreign_keys=on"

	svc, err := auth.NewManagementService(ctx, cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer svc.Close(ctx)

	h := handlers.New(svc)
	mux := http.NewServeMux()
	mux.Handle("POST /auth/register", h.Register())
	mux.Handle("POST /auth/login", h.Login())
	mux.Handle("POST /auth/verify", h.VerifyEmail())
	mux.Handle("POST /auth/resend-verification", h.ResendVerificationEmail())
	mux.Handle("POST /auth/change-password", h.ChangePassword())
	// Mount the remaining handlers as in the examples above.
	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

## HTTP Handlers & JSON Contracts

All handlers accept/return JSON and bubble up `core` errors with appropriate HTTP status codes.

| Handler | Method + Path | Request Body | Response | Rate Limit (per IP) |
| --- | --- | --- | --- | --- |
| `Register()` | `POST /auth/register` | `{email, username, password}` | `core.AuthResult` (user, session, token). | 5 req/min |
| `Login()` | `POST /auth/login` | `{email, password}` | `core.AuthResult`. | 5 req/min |
| `Logout()` | `POST /auth/logout` | Bearer token header | `204 No Content`. | 20 req/min |
| `Me()` | `GET /auth/me` | Bearer token header | `{user, session}`. | 60 req/min |
| `VerifyEmail()` | `POST /auth/verify` | `{token}` | `core.VerifyEmailResult`. | 5 req/min |
| `ResendVerificationEmail()` | `POST /auth/resend-verification` | `{email}` | `202 {"status":"email_sent"}`. | 5 req/min |
| `ForgotPassword()` | `POST /auth/forgot` | `{email}` | `{"status":"email_sent"}`. | 5 req/min |
| `ResetPassword()` | `POST /auth/reset` | `{token, new_password}` | `core.UserPublic`. | 5 req/min |
| `ChangePassword()` | `POST /auth/change-password` | Bearer token header and `{current_password, new_password}` | `200` with `core.UserPublic`. Sign in again. | 5 req/min |
| `InitiateEmailChange()` | `POST /auth/email-change` | `{user_id, password, new_email}` | `{"status":"email_sent"}`. | 5 req/min |
| `ConfirmEmailChange()` | `POST /auth/email-confirm` | `{token}` | `core.ChangeEmailResult`. | 5 req/min |

**Resend verification** accepts an email without a session. The response is the
same for unknown, verified and unverified addresses, even if delivery fails.
Only unverified accounts receive a fresh token. Existing links remain usable
until consumed or expired. Malformed JSON and addresses over 254 bytes return
`400`. A `202` response acknowledges the request without guaranteeing delivery.

**Change password** requires `Authorization: Bearer <token>`. The session
identifies the account. Supplying `user_id` in JSON returns `400`, as does a
new password that fails validation. An invalid session or incorrect current
password returns `401`. Success revokes all sessions, including the current one.

Both handlers work with the built-in services returned by `auth.NewService`
and the management factories. For custom services, `handlers.New` checks each
capability independently. A missing method gives `501` on that endpoint only.
Each endpoint has its own rate limit and returns `429` when exceeded.

Use the helpers in `core/errors.go` to distinguish conflicts, bad requests, unauthorized cases, etc., if you need to customize error rendering.

## Middleware Usage

`Register` and `Login` both return an opaque session token. Store it client-side and send it as `Authorization: Bearer <token>` on requests that hit your own APIs. The service exposes `AuthenticateSession`, and the `middleware` package wraps it for you:

```go
import (
    "net/http"

    "github.com/deicod/auth/middleware"
)

requireAuth := middleware.RequireAuth(svc)
mux.Handle("/profile", requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    if user, ok := middleware.UserFromContext(r.Context()); ok {
        respondJSON(w, http.StatusOK, user)
        return
    }
    http.Error(w, "user missing", http.StatusInternalServerError)
})))
```

`middleware.SessionFromContext` is also available if you need to inspect the active session (user agent, IP, expiry, etc.). No additional database wiring is required—the middleware simply calls `svc.AuthenticateSession`, which hashes the bearer token, fetches the session record via the configured backend and returns the associated user.

## Tokens, Sessions and Email

- Sessions store a hashed token plus metadata (IP, user-agent) and respect `config.Session.Length`.
- Password resets and authenticated password changes revoke all of the user's existing sessions to force fresh logins.
- Verification, password reset and email-change tokens are short-lived; customize TTLs through `cfg.Tokens`.
- Passwords use Argon2id (via `cfg.Argon2`). Raising `Memory` or `Time` enforces stronger hashing requirements.
- Set `cfg.Email` to an SMTP server (host, port, credentials, `UseSSL`) to enable automated verification/reset/email-change emails. With an empty host, the `email.NopSender` satisfies the interface so the flows still succeed in tests.
- When both `cfg.Email.User` and `cfg.Email.Pass` are set, the mailer requires SMTP AUTH and negotiates a supported authentication mechanism. Without a password, it retains anonymous relay behavior.
- Set `cfg.Email.VerificationURL` and `cfg.Email.PasswordResetURL` to your application's absolute HTTP(S) page URLs to include direct links alongside the original tokens. The mailer appends a URL-encoded `token` query parameter and preserves other query parameters. Leaving a URL empty keeps the token-only email. The application chooses its domain and routes; the library does not assume them. Configure your reverse proxy to omit query strings and referrers from access logs so tokens in links are not recorded.

### Custom Email Templates and Delivery

The authentication core is not tied to the built-in plaintext SMTP messages. Applications that need branded HTML, localized copy, their own template engine, or a different mail provider can implement the `email.Sender` interface:

```go
type Sender interface {
    SendVerification(ctx context.Context, user core.User, token string) error
    SendPasswordReset(ctx context.Context, user core.User, token string) error
    SendEmailChange(ctx context.Context, user core.User, newEmail, token string) error
    SendEmailChangeAlert(ctx context.Context, user core.User, newEmail string) error
}
```

Your implementation is responsible for rendering the desired subject/body/template and delivering the message. Pass it to the high-level factory with `auth.NewServiceWithMailer`:

```go
cfg := auth.DefaultConfig()
cfg.Backend = auth.BackendSQLite
cfg.Sqlite.DSN = "file:auth.db?_foreign_keys=on"

svc, err := auth.NewServiceWithMailer(ctx, cfg, myMailer)
```

The custom sender is used for verification, password-reset and email-change messages across all backends. Passing `nil` to `NewServiceWithMailer` is equivalent to `NewService`: the existing `cfg.Email` SMTP configuration is used, or `email.NopSender` when the SMTP host is empty. Existing `auth.Config` values and `auth.NewService(ctx, cfg)` callers therefore remain unchanged.

## Error Handling

Service methods return errors from `core/errors.go` (`ErrEmailExists`, `ErrInvalidCredentials`, `ErrTokenExpired`, etc.). The provided handlers already translate them to HTTP status codes, but you can wrap the service with your own transport knowing the error contracts are consistent across backends.

## Development Tips
- When switching backends, reuse the same handlers and only change `cfg.Backend` plus backend-specific config.
- For integration tests, inject a concurrency-safe `email.Sender` to capture verification and reset tokens. The database contains only hashes.
- The service implementations expose `Close(context.Context) error`; type-assert the returned `auth.Service` if you need to cleanly close Mongo clients or pgx pools at shutdown.
