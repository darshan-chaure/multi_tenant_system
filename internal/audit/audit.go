// Package audit records and lists security-relevant changes.
package audit

import (
	"context"
	"encoding/json"
	"time"

	"multi_tenant_system/internal/platform/database"
	"multi_tenant_system/internal/platform/httpx"
)

type Entry struct {
	ID         int64           `json:"id"`
	TenantID   string          `json:"tenant_id"`
	ActorID    string          `json:"actor_id,omitempty"`
	Action     string          `json:"action"`
	TargetType string          `json:"target_type"`
	TargetID   string          `json:"target_id,omitempty"`
	Details    json.RawMessage `json:"details"`
	CreatedAt  time.Time       `json:"created_at"`
}

// Event is a change to be recorded.
type Event struct {
	TenantID, ActorID, Action, TargetType, TargetID string
	Details                                         map[string]any
}

// Record writes the event. Pass the surrounding transaction so the change and
// its audit row commit (or roll back) together.
func Record(ctx context.Context, q database.Querier, e Event) error {
	if e.Details == nil {
		e.Details = map[string]any{}
	}
	details, err := json.Marshal(e.Details)
	if err != nil {
		return err
	}
	_, err = q.ExecContext(ctx, `
		INSERT INTO audit_logs (tenant_id, actor_id, action, target_type, target_id, details)
		VALUES ($1, NULLIF($2,'')::uuid, $3, $4, NULLIF($5,''), $6::jsonb)`,
		e.TenantID, e.ActorID, e.Action, e.TargetType, e.TargetID, string(details))
	return err
}

type Filter struct {
	Action, ActorID, TargetType, TargetID string
	From, To                              string // RFC3339
}

func (f Filter) Validate() error {
	v := httpx.Validator{}
	v.Check(f.ActorID == "" || httpx.IsUUID(f.ActorID), "actor_id", "must be a UUID")
	for name, val := range map[string]string{"from": f.From, "to": f.To} {
		_, err := time.Parse(time.RFC3339, val)
		v.Check(val == "" || err == nil, name, "must be an RFC3339 timestamp")
	}
	return v.Err()
}
