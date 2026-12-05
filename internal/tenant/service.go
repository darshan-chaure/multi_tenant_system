package tenant

import (
	"context"
	"database/sql"
	"errors"

	"multi_tenant_system/internal/audit"
	"multi_tenant_system/internal/platform/authz"
	"multi_tenant_system/internal/platform/database"
	"multi_tenant_system/internal/platform/httpx"
	"multi_tenant_system/internal/platform/security"
	"multi_tenant_system/internal/role"
	"multi_tenant_system/internal/user"
)

type Service struct {
	db     *sql.DB
	repo   Repository
	users  user.Repository
	roles  role.Repository
	hasher security.Hasher
	authz  *authz.Authorizer
}

func NewService(db *sql.DB, h security.Hasher, a *authz.Authorizer) *Service {
	return &Service{db: db, hasher: h, authz: a}
}

func mapErr(err error) error {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return httpx.NotFound()
	case database.IsUniqueViolation(err):
		return httpx.Conflict("tenant code already exists")
	}
	return err
}

// Create provisions a tenant, its admin role and its first admin user atomically.
func (s *Service) Create(ctx context.Context, a authz.Principal, in CreateInput) (out Tenant, err error) {
	if err := in.Validate(); err != nil {
		return out, err
	}
	hash, err := s.hasher.Hash(in.Admin.Password)
	if err != nil {
		return out, err
	}
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if out, err = s.repo.Create(ctx, tx, in.Name, in.Code); err != nil {
			return err
		}
		r, err := s.roles.Create(ctx, tx, out.ID, role.AdminRole, "Full access within the tenant", true)
		if err != nil {
			return err
		}
		if err := s.roles.GrantAll(ctx, tx, out.ID, r.ID); err != nil {
			return err
		}
		userID, err := s.users.Upsert(ctx, tx, in.Admin.Email, hash)
		if err != nil {
			return err
		}
		if _, err := s.users.AddMembership(ctx, tx, out.ID, userID, in.Admin.FullName); err != nil {
			return err
		}
		if err := s.roles.AddUserRole(ctx, tx, out.ID, userID, r.ID); err != nil {
			return err
		}
		// Logged in the new tenant (its history) and the actor's tenant (platform trail).
		for _, tenantID := range []string{out.ID, a.TenantID} {
			if err := audit.Record(ctx, tx, audit.Event{TenantID: tenantID, ActorID: a.UserID, Action: "tenant.created",
				TargetType: "tenant", TargetID: out.ID, Details: map[string]any{"code": out.Code, "admin_user_id": userID}}); err != nil {
				return err
			}
		}
		return nil
	})
	return out, mapErr(err)
}

func (s *Service) Get(ctx context.Context, id string) (Tenant, error) {
	out, err := s.repo.Get(ctx, s.db, id)
	return out, mapErr(err)
}

func (s *Service) List(ctx context.Context, f Filter, p httpx.Page) ([]Tenant, int, error) {
	if f.Status != "" && !validStatus(f.Status) {
		return nil, 0, httpx.BadRequest("status must be active or suspended")
	}
	return s.repo.List(ctx, s.db, f, p)
}

// Update renames, suspends or reactivates a tenant. Suspension ends its sessions.
func (s *Service) Update(ctx context.Context, a authz.Principal, id string, in UpdateInput) (out Tenant, err error) {
	if err := in.Validate(); err != nil {
		return out, err
	}
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := role.LockTenant(ctx, tx, id); err != nil {
			return err
		}
		cur, err := s.repo.Get(ctx, tx, id)
		if err != nil {
			return err
		}
		if in.Name != nil {
			cur.Name = *in.Name
		}
		if in.Status != nil {
			if *in.Status == "suspended" && id == a.TenantID {
				return httpx.Conflict("you cannot suspend the tenant you are signed in to")
			}
			cur.Status = *in.Status
		}
		if out, err = s.repo.Update(ctx, tx, id, cur.Name, cur.Status); err != nil {
			return err
		}
		if out.Status == "suspended" {
			if err := s.repo.RevokeSessions(ctx, tx, id); err != nil {
				return err
			}
		}
		return audit.Record(ctx, tx, audit.Event{TenantID: id, ActorID: a.UserID, Action: "tenant.updated",
			TargetType: "tenant", TargetID: id, Details: map[string]any{"name": out.Name, "status": out.Status}})
	})
	if err == nil {
		s.authz.InvalidateTenant(id)
	}
	return out, mapErr(err)
}
