package user

import (
	"context"

	"multi_tenant_system/internal/platform/database"
	"multi_tenant_system/internal/platform/httpx"
)

type Repository struct{}

const selectUser = `SELECT u.id, u.email, m.full_name, m.status, m.created_at, m.updated_at`
const fromMembers = ` FROM memberships m JOIN users u ON u.id = m.user_id`

type scanner interface{ Scan(...any) error }

func scan(s scanner) (u User, err error) {
	err = s.Scan(&u.ID, &u.Email, &u.FullName, &u.Status, &u.CreatedAt, &u.UpdatedAt)
	return
}

// Upsert returns the global identity for email, creating it if needed.
// An existing password is never overwritten; a soft-deleted identity is revived.
func (Repository) Upsert(ctx context.Context, q database.Querier, email, passwordHash string) (id string, err error) {
	err = q.QueryRowContext(ctx, `
		INSERT INTO users (email, password_hash) VALUES ($1,$2)
		ON CONFLICT (email) DO UPDATE SET deleted_at = NULL, updated_at = now()
		RETURNING id`, email, passwordHash).Scan(&id)
	return
}

// AddMembership inserts or revives a membership. It affects 0 rows if already a member.
func (Repository) AddMembership(ctx context.Context, q database.Querier, tenantID, userID, fullName string) (int64, error) {
	res, err := q.ExecContext(ctx, `
		INSERT INTO memberships (tenant_id, user_id, full_name) VALUES ($1,$2,$3)
		ON CONFLICT (tenant_id, user_id) DO UPDATE
		SET full_name = EXCLUDED.full_name, status = 'active', deleted_at = NULL, created_at = now(), updated_at = now()
		WHERE memberships.deleted_at IS NOT NULL`, tenantID, userID, fullName)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (Repository) Get(ctx context.Context, q database.Querier, tenantID, userID string) (User, error) {
	return scan(q.QueryRowContext(ctx, selectUser+fromMembers+
		` WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.deleted_at IS NULL`, tenantID, userID))
}

func (Repository) List(ctx context.Context, q database.Querier, tenantID string, f Filter, p httpx.Page) ([]User, int, error) {
	where := fromMembers + ` WHERE m.tenant_id=$1 AND m.deleted_at IS NULL
		AND ($2 = '' OR m.status = $2)
		AND ($3 = '' OR u.email ILIKE $4 OR m.full_name ILIKE $4)`
	args := []any{tenantID, f.Status, f.Search, httpx.Like(f.Search)}
	var total int
	if err := q.QueryRowContext(ctx, `SELECT count(*)`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := q.QueryContext(ctx, selectUser+where+` ORDER BY m.created_at DESC, m.user_id LIMIT $5 OFFSET $6`,
		append(args, p.Size, p.Offset())...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scan(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, u)
	}
	return out, total, rows.Err()
}

func (Repository) Update(ctx context.Context, q database.Querier, tenantID, userID, fullName, status string) error {
	_, err := q.ExecContext(ctx, `
		UPDATE memberships SET full_name=$3, status=$4, updated_at=now()
		WHERE tenant_id=$1 AND user_id=$2 AND deleted_at IS NULL`, tenantID, userID, fullName, status)
	return err
}

// SoftDelete removes the user from this tenant only. The identity is soft-deleted
// when no membership remains anywhere.
func (Repository) SoftDelete(ctx context.Context, q database.Querier, tenantID, userID string) error {
	for _, stmt := range []string{
		`UPDATE memberships SET deleted_at=now(), updated_at=now() WHERE tenant_id=$1 AND user_id=$2`,
		`UPDATE refresh_tokens SET revoked_at=now() WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL`,
		`DELETE FROM user_roles WHERE tenant_id=$1 AND user_id=$2`,
	} {
		if _, err := q.ExecContext(ctx, stmt, tenantID, userID); err != nil {
			return err
		}
	}
	_, err := q.ExecContext(ctx, `
		UPDATE users SET deleted_at=now(), updated_at=now()
		WHERE id=$1 AND NOT is_platform_admin
		  AND NOT EXISTS (SELECT 1 FROM memberships WHERE user_id=$1 AND deleted_at IS NULL)`, userID)
	return err
}
