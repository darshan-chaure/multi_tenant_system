# Design Document: Multi-Tenant User Management System

## 1. Architecture
A single stateless Go service over PostgreSQL. Each domain package (`auth`, `tenant`, `user`, `role`,
`permission`, `audit`) is layered **handler → service → repository**:

- **Handler:** HTTP decoding, path and query parameters, status codes.
- **Service:** validation, business rules, transactions, audit events, cache invalidation.
- **Repository:** SQL only. Accepts a `Querier`, so it runs inside or outside a transaction.

Shared concerns live in `internal/platform`. This is a pragmatic form of clean architecture: services
depend on concrete repositories rather than interfaces, which keeps the code small; interfaces are used
where a substitute is needed (`authz.Loader`). The only third-party module is the `lib/pq` driver.

## 2. Tenant isolation
Shared database and schema, with `tenant_id` on tenant-owned rows. Defence in layers:

1. The tenant comes **only from the verified JWT**. No tenant-scoped endpoint accepts a tenant id.
2. Every tenant-scoped query filters by `tenant_id`. Another tenant's id matches nothing, giving **404**,
   so existence is not disclosed.
3. Composite foreign keys (`user_roles`, `role_permissions`) make cross-tenant links impossible in the database.
4. Integration tests attempt cross-tenant reads, writes, deletes and assignments.

Platform endpoints (`/api/v1/platform/*`) are the deliberate exception: they require
`users.is_platform_admin`, which no API can set.

**Identity model.** `users` holds the global identity (unique email, password). `memberships` holds the
per-tenant profile and status. A tenant admin can therefore never change another tenant's view of a user,
or reset a shared password. Soft delete marks the membership, removes its roles and revokes its sessions;
the identity is soft-deleted only when no membership remains.

## 3. RBAC
`user → user_roles → role → role_permissions → permission(resource, action)`.
Roles belong to a tenant; the permission catalog is global because permissions are tied to code.
Each tenant gets an immutable `admin` role holding every permission. Guard rails:

- Callers can only grant, remove or act against permissions they hold themselves.
- A tenant always keeps at least one active admin (checked under a tenant row lock).
- **401** means the token is missing or invalid, or the user or tenant is no longer active.
  **403** means authenticated but lacking the permission.

## 4. Token design
| | Access | Refresh |
|---|---|---|
| Format | JWT HS256 | JWT HS256 |
| Lifetime | 15 min | 7 days |
| Claims | iss, sub, tid, typ, jti, iat, exp | same |
| Server state | none | `refresh_tokens` row per `jti` |

Both are scoped to one tenant; switching tenant means logging in again. Refresh tokens rotate on every use;
replaying a used token revokes the whole session family. Logout, password change, user removal and tenant
suspension revoke refresh sessions. Permissions are **not** embedded in the token, so changes apply without
re-login. Only the exact HS256 header is accepted. Passwords use salted PBKDF2-HMAC-SHA256 (600,000
iterations, Go standard library). Login returns one generic error and does equal hashing work for unknown accounts.

## 5. Audit logging
Actor, action, target, details and timestamp, written in the **same transaction** as the change.
Covers login (success and failure), logout, password, tenant, user, role, assignment and permission changes.
Failed logins for an unknown tenant code are not recorded, since there is no tenant to attach them to.

## 6. Scaling approach
- Stateless instances behind a load balancer.
- Connection pool with configurable limits; add PgBouncer when instance count grows.
- Composite indexes lead with `tenant_id`; page size is capped at 100.
- Principal and permissions are cached in memory per (tenant, user), 30 s TTL. A change invalidates the
  local cache at once; **other instances may serve old rights for up to the TTL**.
- Later: shared cache or `LISTEN/NOTIFY` invalidation, read replicas, partition `audit_logs` by month,
  PostgreSQL row-level security, sharding by `tenant_id` for very large tenants.

## 7. Key trade-offs
| Decision | Benefit | Cost |
|---|---|---|
| Shared schema | Cheap, one migration path | Isolation relies on disciplined queries |
| In-memory cache | No extra infrastructure | Bounded staleness across instances |
| Offset pagination with total | Simple for clients | Slow on deep pages; move audit logs to keyset |
| `ILIKE` search | No extensions | Scans within a tenant; add `pg_trgm` at volume |
| Standard-library JWT and PBKDF2 | Minimal dependencies | A vetted JWT library or Argon2id may be preferred |
| Adding an existing email links it directly | Simple multi-tenant membership | No consent from the user (see below) |

## 8. Known limitations and next steps
1. **Invitation flow.** Today the creating admin chooses a new user's first password, and any tenant can add
   an existing email without consent. If one admin created the identity and still knows its password, they
   could sign in to tenants that add it later. Replace with emailed invitations before production use.
2. Login rate limiting and account lockout; MFA.
3. Password reset by email.
4. Asymmetric signing keys with rotation (`kid`).
5. Cleanup job for expired refresh tokens; audit retention policy.
6. Metrics, tracing, TLS termination, secrets manager, load tests.
