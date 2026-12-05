package role

import (
	"context"
	"strings"

	"multi_tenant_system/internal/platform/database"
	"multi_tenant_system/internal/platform/httpx"
)

// Repository queries are always filtered by tenant_id.
type Repository struct{}

const columns = `id, name, description, is_system, created_at`

type scanner interface{ Scan(...any) error }

func scan(s scanner) (r Role, err error) {
	err = s.Scan(&r.ID, &r.Name, &r.Description, &r.IsSystem, &r.CreatedAt)
	return
}

func (Repository) Create(ctx context.Context, q database.Querier, tenantID, name, desc string, system bool) (Role, error) {
	return scan(q.QueryRowContext(ctx, `
		INSERT INTO roles (tenant_id, name, description, is_system) VALUES ($1,$2,$3,$4) RETURNING `+columns,
		tenantID, name, desc, system))
}

func (Repository) Get(ctx context.Context, q database.Querier, tenantID, id string) (Role, error) {
	return scan(q.QueryRowContext(ctx, `SELECT `+columns+` FROM roles WHERE tenant_id=$1 AND id=$2`, tenantID, id))
}

func (r Repository) List(ctx context.Context, q database.Querier, tenantID, search string, p httpx.Page) ([]Role, int, error) {
	const where = ` FROM roles WHERE tenant_id=$1 AND ($2 = '' OR name ILIKE $3)`
	args := []any{tenantID, search, httpx.Like(search)}
	var total int
	if err := q.QueryRowContext(ctx, `SELECT count(*)`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	out, err := r.collect(ctx, q, `SELECT `+columns+where+` ORDER BY name, id LIMIT $4 OFFSET $5`, append(args, p.Size, p.Offset())...)
	return out, total, err
}

func (Repository) collect(ctx context.Context, q database.Querier, query string, args ...any) ([]Role, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Role{}
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (Repository) Update(ctx context.Context, q database.Querier, tenantID, id, name, desc string) (Role, error) {
	return scan(q.QueryRowContext(ctx, `
		UPDATE roles SET name=$3, description=$4, updated_at=now() WHERE tenant_id=$1 AND id=$2 RETURNING `+columns,
		tenantID, id, name, desc))
}

func (Repository) Delete(ctx context.Context, q database.Querier, tenantID, id string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM roles WHERE tenant_id=$1 AND id=$2`, tenantID, id)
	return err
}

func stringsOf(ctx context.Context, q database.Querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Permissions returns the distinct permission names of the given roles.
func (Repository) Permissions(ctx context.Context, q database.Querier, tenantID string, roleIDs ...string) ([]string, error) {
	return stringsOf(ctx, q, `
		SELECT DISTINCT p.resource || ':' || p.action AS name
		FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id
		WHERE rp.tenant_id=$1 AND rp.role_id::text = ANY(string_to_array($2, ','))
		ORDER BY name`, tenantID, strings.Join(roleIDs, ","))
}

// ReplacePermissions sets the role's permissions and returns how many names matched the catalog.
func (Repository) ReplacePermissions(ctx context.Context, q database.Querier, tenantID, roleID string, names []string) (int64, error) {
	if _, err := q.ExecContext(ctx, `DELETE FROM role_permissions WHERE tenant_id=$1 AND role_id=$2`, tenantID, roleID); err != nil {
		return 0, err
	}
	res, err := q.ExecContext(ctx, `
		INSERT INTO role_permissions (tenant_id, role_id, permission_id)
		SELECT $1::uuid, $2::uuid, id FROM permissions WHERE resource || ':' || action = ANY(string_to_array($3, ','))`,
		tenantID, roleID, strings.Join(names, ","))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (Repository) GrantAll(ctx context.Context, q database.Querier, tenantID, roleID string) error {
	_, err := q.ExecContext(ctx, `
		INSERT INTO role_permissions (tenant_id, role_id, permission_id)
		SELECT $1::uuid, $2::uuid, id FROM permissions`, tenantID, roleID)
	return err
}

func (r Repository) UserRoles(ctx context.Context, q database.Querier, tenantID, userID string) ([]Role, error) {
	return r.collect(ctx, q, `
		SELECT r.id, r.name, r.description, r.is_system, r.created_at
		FROM user_roles ur JOIN roles r ON r.tenant_id = ur.tenant_id AND r.id = ur.role_id
		WHERE ur.tenant_id=$1 AND ur.user_id=$2 ORDER BY r.name`, tenantID, userID)
}

func (Repository) MemberExists(ctx context.Context, q database.Querier, tenantID, userID string) (ok bool, err error) {
	err = q.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM memberships WHERE tenant_id=$1 AND user_id=$2 AND deleted_at IS NULL)`,
		tenantID, userID).Scan(&ok)
	return
}

func (Repository) AddUserRole(ctx context.Context, q database.Querier, tenantID, userID, roleID string) error {
	_, err := q.ExecContext(ctx,
		`INSERT INTO user_roles (tenant_id, user_id, role_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`,
		tenantID, userID, roleID)
	return err
}

func (Repository) ClearUserRoles(ctx context.Context, q database.Querier, tenantID, userID string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM user_roles WHERE tenant_id=$1 AND user_id=$2`, tenantID, userID)
	return err
}
