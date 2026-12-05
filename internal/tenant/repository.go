package tenant

import (
	"context"

	"multi_tenant_system/internal/platform/database"
	"multi_tenant_system/internal/platform/httpx"
)

type Repository struct{}

const columns = `id, name, code, status, created_at, updated_at`

type scanner interface{ Scan(...any) error }

func scan(s scanner) (t Tenant, err error) {
	err = s.Scan(&t.ID, &t.Name, &t.Code, &t.Status, &t.CreatedAt, &t.UpdatedAt)
	return
}

func (Repository) Create(ctx context.Context, q database.Querier, name, code string) (Tenant, error) {
	return scan(q.QueryRowContext(ctx, `INSERT INTO tenants (name, code) VALUES ($1,$2) RETURNING `+columns, name, code))
}

func (Repository) Get(ctx context.Context, q database.Querier, id string) (Tenant, error) {
	return scan(q.QueryRowContext(ctx, `SELECT `+columns+` FROM tenants WHERE id=$1`, id))
}

func (Repository) Update(ctx context.Context, q database.Querier, id, name, status string) (Tenant, error) {
	return scan(q.QueryRowContext(ctx,
		`UPDATE tenants SET name=$2, status=$3, updated_at=now() WHERE id=$1 RETURNING `+columns, id, name, status))
}

func (Repository) RevokeSessions(ctx context.Context, q database.Querier, tenantID string) error {
	_, err := q.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at=now() WHERE tenant_id=$1 AND revoked_at IS NULL`, tenantID)
	return err
}

func (Repository) List(ctx context.Context, q database.Querier, f Filter, p httpx.Page) ([]Tenant, int, error) {
	const where = ` FROM tenants WHERE ($1 = '' OR status = $1) AND ($2 = '' OR name ILIKE $3 OR code ILIKE $3)`
	args := []any{f.Status, f.Search, httpx.Like(f.Search)}
	var total int
	if err := q.QueryRowContext(ctx, `SELECT count(*)`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := q.QueryContext(ctx, `SELECT `+columns+where+` ORDER BY created_at DESC, id LIMIT $4 OFFSET $5`,
		append(args, p.Size, p.Offset())...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Tenant
	for rows.Next() {
		t, err := scan(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, t)
	}
	return out, total, rows.Err()
}
