// Package authz authenticates requests and enforces RBAC.
package authz

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"multi_tenant_system/internal/platform/cache"
	"multi_tenant_system/internal/platform/httpx"
	"multi_tenant_system/internal/platform/security"
)

// Principal is the authenticated caller. TenantID always comes from the verified token.
type Principal struct {
	UserID        string
	TenantID      string
	PlatformAdmin bool
	Permissions   map[string]bool
}

func (p Principal) Can(permission string) bool { return p.Permissions[permission] }

// Loader returns the current state of a user within a tenant.
// It returns sql.ErrNoRows when the user may no longer act there.
type Loader interface {
	LoadPrincipal(ctx context.Context, tenantID, userID string) (Principal, error)
}

type Authorizer struct {
	tokens *security.TokenManager
	loader Loader
	cache  *cache.Cache[Principal]
}

func New(tokens *security.TokenManager, loader Loader, ttl time.Duration) *Authorizer {
	return &Authorizer{tokens, loader, cache.New[Principal](ttl)}
}

// InvalidateTenant must be called after any change to a tenant's roles, memberships or status.
func (a *Authorizer) InvalidateTenant(tenantID string) { a.cache.InvalidatePrefix(tenantID + ":") }

// InvalidateAll is used when the global permission catalog changes.
func (a *Authorizer) InvalidateAll() { a.cache.InvalidatePrefix("") }

type ctxKey struct{}

// From returns the principal stored by Authenticate.
func From(ctx context.Context) Principal {
	p, _ := ctx.Value(ctxKey{}).(Principal)
	return p
}

func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// Authenticate answers 401 unless the request carries a valid access token of an active member.
func (a *Authorizer) Authenticate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			httpx.Fail(w, httpx.Unauthorized("missing bearer token"))
			return
		}
		claims, err := a.tokens.Parse(strings.TrimSpace(token), security.AccessToken)
		if err != nil {
			httpx.Fail(w, httpx.Unauthorized(err.Error()))
			return
		}
		p, err := a.cache.GetOrLoad(claims.TenantID+":"+claims.Subject, func() (Principal, error) {
			return a.loader.LoadPrincipal(r.Context(), claims.TenantID, claims.Subject)
		})
		if errors.Is(err, sql.ErrNoRows) {
			httpx.Fail(w, httpx.Unauthorized("account or tenant is no longer active"))
			return
		}
		if err != nil {
			httpx.Fail(w, err)
			return
		}
		next(w, r.WithContext(WithPrincipal(r.Context(), p)))
	}
}

// Require authenticates and then answers 403 unless the caller holds the permission.
func (a *Authorizer) Require(permission string, next http.HandlerFunc) http.HandlerFunc {
	return a.Authenticate(func(w http.ResponseWriter, r *http.Request) {
		if !From(r.Context()).Can(permission) {
			httpx.Fail(w, httpx.Forbidden("missing permission "+permission))
			return
		}
		next(w, r)
	})
}

// RequirePlatformAdmin guards cross-organization management endpoints.
func (a *Authorizer) RequirePlatformAdmin(next http.HandlerFunc) http.HandlerFunc {
	return a.Authenticate(func(w http.ResponseWriter, r *http.Request) {
		if !From(r.Context()).PlatformAdmin {
			httpx.Fail(w, httpx.Forbidden("platform administrator access required"))
			return
		}
		next(w, r)
	})
}

// SQLLoader reads the principal from PostgreSQL.
type SQLLoader struct{ DB *sql.DB }

func (l SQLLoader) LoadPrincipal(ctx context.Context, tenantID, userID string) (Principal, error) {
	p := Principal{UserID: userID, TenantID: tenantID, Permissions: map[string]bool{}}
	err := l.DB.QueryRowContext(ctx, `
		SELECT u.is_platform_admin
		FROM memberships m
		JOIN users u   ON u.id = m.user_id AND u.deleted_at IS NULL
		JOIN tenants t ON t.id = m.tenant_id AND t.status = 'active'
		WHERE m.tenant_id = $1 AND m.user_id = $2 AND m.deleted_at IS NULL AND m.status = 'active'`,
		tenantID, userID).Scan(&p.PlatformAdmin)
	if err != nil {
		return p, err
	}
	rows, err := l.DB.QueryContext(ctx, `
		SELECT DISTINCT pm.resource || ':' || pm.action
		FROM user_roles ur
		JOIN role_permissions rp ON rp.tenant_id = ur.tenant_id AND rp.role_id = ur.role_id
		JOIN permissions pm ON pm.id = rp.permission_id
		WHERE ur.tenant_id = $1 AND ur.user_id = $2`, tenantID, userID)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return p, err
		}
		p.Permissions[name] = true
	}
	return p, rows.Err()
}
