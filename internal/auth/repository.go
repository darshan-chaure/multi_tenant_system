package auth

import (
	"context"
	"time"

	"multi_tenant_system/internal/platform/database"
)

type Account struct{ UserID, PasswordHash string }

type Repository struct{}

// ActiveTenantID returns the id of an active tenant with this code.
func (Repository) ActiveTenantID(ctx context.Context, q database.Querier, code string) (id string, err error) {
	err = q.QueryRowContext(ctx, `SELECT id FROM tenants WHERE code = lower($1) AND status = 'active'`, code).Scan(&id)
	return
}

// Member returns credentials only if the user is an active member of the tenant.
func (Repository) Member(ctx context.Context, q database.Querier, tenantID, email string) (a Account, err error) {
	err = q.QueryRowContext(ctx, `
		SELECT u.id, u.password_hash FROM users u
		JOIN memberships m ON m.user_id = u.id AND m.tenant_id = $1 AND m.deleted_at IS NULL AND m.status = 'active'
		WHERE u.email = lower($2) AND u.deleted_at IS NULL`, tenantID, email).Scan(&a.UserID, &a.PasswordHash)
	return
}

func (Repository) PasswordHash(ctx context.Context, q database.Querier, userID string) (h string, err error) {
	err = q.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = $1 AND deleted_at IS NULL`, userID).Scan(&h)
	return
}

func (Repository) SetPassword(ctx context.Context, q database.Querier, userID, hash string) error {
	_, err := q.ExecContext(ctx, `UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1`, userID, hash)
	return err
}

func (Repository) SaveRefresh(ctx context.Context, q database.Querier, id, family, tenantID, userID string, expires time.Time) error {
	_, err := q.ExecContext(ctx, `
		INSERT INTO refresh_tokens (id, family_id, tenant_id, user_id, expires_at) VALUES ($1,$2,$3,$4,$5)`,
		id, family, tenantID, userID, expires.UTC().Format(time.RFC3339))
	return err
}

// ConsumeRefresh atomically revokes a still-valid token and returns its family.
func (Repository) ConsumeRefresh(ctx context.Context, q database.Querier, id, tenantID, userID string) (family string, err error) {
	err = q.QueryRowContext(ctx, `
		UPDATE refresh_tokens SET revoked_at = now()
		WHERE id = $1 AND tenant_id = $2 AND user_id = $3 AND revoked_at IS NULL AND expires_at > now()
		RETURNING family_id`, id, tenantID, userID).Scan(&family)
	return
}

func (Repository) Family(ctx context.Context, q database.Querier, id, tenantID, userID string) (family string, err error) {
	err = q.QueryRowContext(ctx,
		`SELECT family_id FROM refresh_tokens WHERE id = $1 AND tenant_id = $2 AND user_id = $3`,
		id, tenantID, userID).Scan(&family)
	return
}

func (Repository) RevokeFamily(ctx context.Context, q database.Querier, family string) error {
	_, err := q.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL`, family)
	return err
}

func (Repository) RevokeUser(ctx context.Context, q database.Querier, userID string) error {
	_, err := q.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	return err
}

// StillMember reports whether the user may still act in the tenant.
func (Repository) StillMember(ctx context.Context, q database.Querier, tenantID, userID string) (ok bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM memberships m
		JOIN tenants t ON t.id = m.tenant_id AND t.status = 'active'
		JOIN users u ON u.id = m.user_id AND u.deleted_at IS NULL
		WHERE m.tenant_id = $1 AND m.user_id = $2 AND m.deleted_at IS NULL AND m.status = 'active')`,
		tenantID, userID).Scan(&ok)
	return
}
