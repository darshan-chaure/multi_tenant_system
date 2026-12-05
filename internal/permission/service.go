package permission

import (
	"context"
	"database/sql"

	"multi_tenant_system/internal/audit"
	"multi_tenant_system/internal/platform/authz"
	"multi_tenant_system/internal/platform/database"
	"multi_tenant_system/internal/platform/httpx"
)

type Service struct {
	db    *sql.DB
	repo  Repository
	authz *authz.Authorizer
}

func NewService(db *sql.DB, a *authz.Authorizer) *Service { return &Service{db: db, authz: a} }

func (s *Service) List(ctx context.Context, resource string) ([]Permission, error) {
	return s.repo.List(ctx, s.db, resource)
}

func (s *Service) Create(ctx context.Context, actor authz.Principal, in CreateInput) (Permission, error) {
	var out Permission
	if err := in.Validate(); err != nil {
		return out, err
	}
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		resource, action := in.Parts()
		var err error
		if out, err = s.repo.Create(ctx, tx, resource, action, in.Description); err != nil {
			return err
		}
		if err := s.repo.GrantToSystemRoles(ctx, tx, out.ID); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{TenantID: actor.TenantID, ActorID: actor.UserID,
			Action: "permission.created", TargetType: "permission", TargetID: out.ID, Details: map[string]any{"name": out.Name}})
	})
	if database.IsUniqueViolation(err) {
		return out, httpx.Conflict("permission already exists")
	}
	if err == nil {
		s.authz.InvalidateAll()
	}
	return out, err
}
