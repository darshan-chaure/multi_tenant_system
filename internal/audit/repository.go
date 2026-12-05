package audit

import (
	"context"
	"database/sql"

	"multi_tenant_system/internal/platform/httpx"
)

type Repository struct{ db *sql.DB }

func NewRepository(db *sql.DB) *Repository { return &Repository{db} }

func (r *Repository) List(ctx context.Context, tenantID string, f Filter, p httpx.Page) ([]Entry, int, error) {
	const where = ` FROM audit_logs
		WHERE tenant_id = $1
		  AND ($2 = '' OR action = $2)
		  AND (NULLIF($3,'') IS NULL OR actor_id = NULLIF($3,'')::uuid)
		  AND ($4 = '' OR target_type = $4)
		  AND ($5 = '' OR target_id = $5)
		  AND (NULLIF($6,'') IS NULL OR created_at >= NULLIF($6,'')::timestamptz)
		  AND (NULLIF($7,'') IS NULL OR created_at <= NULLIF($7,'')::timestamptz)`
	args := []any{tenantID, f.Action, f.ActorID, f.TargetType, f.TargetID, f.From, f.To}
	var total int
	if err := r.db.QueryRowContext(ctx, `SELECT count(*)`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, tenant_id, COALESCE(actor_id::text,''), action, target_type, COALESCE(target_id,''), details::text, created_at`+
		where+` ORDER BY created_at DESC, id DESC LIMIT $8 OFFSET $9`, append(args, p.Size, p.Offset())...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var details string
		if err := rows.Scan(&e.ID, &e.TenantID, &e.ActorID, &e.Action, &e.TargetType, &e.TargetID, &details, &e.CreatedAt); err != nil {
			return nil, 0, err
		}
		e.Details = []byte(details)
		out = append(out, e)
	}
	return out, total, rows.Err()
}
