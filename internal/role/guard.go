package role

import (
	"context"

	"multi_tenant_system/internal/platform/authz"
	"multi_tenant_system/internal/platform/database"
	"multi_tenant_system/internal/platform/httpx"
)

// CanGrant stops privilege escalation: callers may only hand out (or take away)
// permissions that they hold themselves.
func CanGrant(actor authz.Principal, permissions []string) error {
	for _, p := range permissions {
		if !actor.Can(p) {
			return httpx.Forbidden("you cannot manage a permission you do not hold: " + p)
		}
	}
	return nil
}

// LockTenant serialises membership and role changes within one tenant.
func LockTenant(ctx context.Context, q database.Querier, tenantID string) error {
	var id string
	return q.QueryRowContext(ctx, `SELECT id FROM tenants WHERE id=$1 FOR UPDATE`, tenantID).Scan(&id)
}

// EnsureAdminRemains fails (rolling back the transaction) if no active admin is left.
func EnsureAdminRemains(ctx context.Context, q database.Querier, tenantID string) error {
	var n int
	err := q.QueryRowContext(ctx, `
		SELECT count(*) FROM user_roles ur
		JOIN roles r ON r.tenant_id = ur.tenant_id AND r.id = ur.role_id AND r.is_system
		JOIN memberships m ON m.tenant_id = ur.tenant_id AND m.user_id = ur.user_id
		WHERE ur.tenant_id=$1 AND m.deleted_at IS NULL AND m.status='active'`, tenantID).Scan(&n)
	if err != nil {
		return err
	}
	if n == 0 {
		return httpx.Conflict("a tenant must keep at least one active admin")
	}
	return nil
}
