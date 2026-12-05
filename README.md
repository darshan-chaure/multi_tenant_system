# multi_tenant_system

Multi-tenant User Management System: Go 1.24+ and PostgreSQL 13+, REST, JWT, RBAC.

## Run with Docker (easiest)
```bash
docker compose up --build
```
- Swagger UI: http://localhost:8080/swagger/ (needs internet in the browser for the UI assets)
- Health: http://localhost:8080/health
- PostgreSQL is exposed on host port **5433**.

## Run without Docker
1. Install Go 1.24+ and PostgreSQL 13+.
2. Create the database: `createdb -U postgres multi_tenant_system`
3. Copy the config: `cp .env.example .env` (Windows: `copy .env.example .env`), then set your DB password in `DATABASE_URL`.
4. Download the one dependency (this also creates `go.sum`): `go mod tidy`
5. Start: `go run ./cmd/server`

Tables and seed data are created automatically. To load SQL by hand instead, run
`psql -U postgres -d multi_tenant_system -f database.sql` on an **empty** database.

## Demo accounts (password `Password@123`)
| Email | tenant_code | Rights |
|---|---|---|
| super@platform.local | platform | platform administrator + tenant admin |
| admin@acme.local | acme | tenant admin |
| viewer@acme.local | acme | read-only |
| viewer@acme.local | globex | member with no roles (gets 403) |
| admin@globex.local | globex | tenant admin |

`SEED_DATA=true` re-adds missing demo rows at each start. Never use it in production.

## Try it
```bash
curl -s -X POST localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@acme.local","password":"Password@123","tenant_code":"acme"}'

curl -s "localhost:8080/api/v1/users?page=1&page_size=10&search=view" -H "Authorization: Bearer <access_token>"
```
In Swagger: run **login**, copy `access_token`, click **Authorize**, paste it.

## Tests
```bash
go test ./...                         # unit tests
createdb -U postgres mts_test         # disposable DB: its schema is dropped on each run
TEST_DATABASE_URL="postgres://postgres:postgres@localhost:5432/mts_test?sslmode=disable" \
  go test -tags=integration -count=1 -v ./tests/integration/...
```
PowerShell: set `$env:TEST_DATABASE_URL="..."` first, then run the `go test` line.

## Layout
```
cmd/server/            entry point, graceful shutdown
internal/app/          wiring, recovery and logging middleware
internal/config/       environment configuration
internal/{auth,tenant,user,role,permission,audit}/   handler -> service -> repository
internal/platform/     authz, cache, database, httpx, security
migrations/            versioned SQL (embedded) and seed.sql
docs/                  OpenAPI, ER diagram, design document
tests/integration/     end-to-end and cross-tenant tests
database.sql           full schema + seed in one file
```

## Assignment coverage
| Requirement | Where |
|---|---|
| Tenants: create/manage, unique code, active/suspended | `/api/v1/platform/tenants`, `internal/tenant` |
| Users: CRUD, soft delete, many tenants | `/api/v1/users`, `memberships` table |
| Roles per tenant, many per user | `/api/v1/roles`, `PUT /api/v1/users/{id}/roles` |
| resource:action permissions | `/api/v1/permissions`, `PUT /api/v1/roles/{id}/permissions` |
| Login, password hashing, access + refresh JWT | `internal/auth`, `platform/security` (PBKDF2-SHA256) |
| 401 vs 403 middleware | `platform/authz` |
| Tenant isolation, 404 across tenants | tenant from token only, composite FKs, integration tests |
| Audit logs | `/api/v1/audit-logs` |
| Validation, errors, pagination, filtering | `platform/httpx` and list endpoints |
| Pooling, indexes, cached permissions | `platform/database`, migrations, `platform/cache` |
| Swagger, Docker Compose, ER diagram, design doc | `/swagger/`, `docker-compose.yml`, `docs/` |

## Errors
```json
{"error":{"code":"validation_failed","message":"request validation failed","details":{"email":"must be a valid email address"}}}
```
400 malformed, 401 not authenticated, 403 missing permission, 404 not found or other tenant,
409 conflict, 422 validation.

## Submitting as a Git repository
```bash
git init && go mod tidy && git add . && git commit -m "Multi-tenant user management system"
```
Then add your GitHub or Bitbucket remote and push.
