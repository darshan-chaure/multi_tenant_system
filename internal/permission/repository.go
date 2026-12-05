package permission

import (
	"context"

	"multi_tenant_system/internal/platform/database"
)

type Repository struct{}

func (Repository) List(ctx context.Context, q database.Querier, resource string) ([]Permission, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, resource || ':' || action, description FROM permissions
		WHERE ($1 = '' OR resource = $1) ORDER BY resource, action`, resource)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Permission{}
	for rows.Next() {
		var p Permission
		if err := rows.Scan(&p.ID, &p.Name, &p.Description); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (Repository) Create(ctx context.Context, q database.Querier, resource, action, desc string) (p Permission, err error) {
	err = q.QueryRowContext(ctx, `
		INSERT INTO permissions (resource, action, description) VALUES ($1,$2,$3)
		RETURNING id, resource || ':' || action, description`, resource, action, desc).Scan(&p.ID, &p.Name, &p.Description)
	return
}

// GrantToSystemRoles gives a new permission to every tenant's built-in admin role.
func (Repository) GrantToSystemRoles(ctx context.Context, q database.Querier, permissionID string) error {
	_, err := q.ExecContext(ctx, `
		INSERT INTO role_permissions (tenant_id, role_id, permission_id)
		SELECT tenant_id, id, $1::uuid FROM roles WHERE is_system`, permissionID)
	return err
}
