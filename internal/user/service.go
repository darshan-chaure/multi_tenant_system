package user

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
)

type Service struct {
	db     *sql.DB
	repo   Repository
	roles  role.Repository
	hasher security.Hasher
	authz  *authz.Authorizer
}

func NewService(db *sql.DB, h security.Hasher, a *authz.Authorizer) *Service {
	return &Service{db: db, hasher: h, authz: a}
}

func mapErr(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return httpx.NotFound()
	}
	return err
}

func record(ctx context.Context, tx *sql.Tx, a authz.Principal, action, userID string, details map[string]any) error {
	return audit.Record(ctx, tx, audit.Event{TenantID: a.TenantID, ActorID: a.UserID, Action: action,
		TargetType: "user", TargetID: userID, Details: details})
}

func (s *Service) write(ctx context.Context, tenantID string, fn func(tx *sql.Tx) error) error {
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := role.LockTenant(ctx, tx, tenantID); err != nil {
			return err
		}
		return fn(tx)
	})
	if err == nil {
		s.authz.InvalidateTenant(tenantID)
	}
	return mapErr(err)
}

// Create adds a user to the caller's tenant, reusing the identity if the email already exists.
func (s *Service) Create(ctx context.Context, a authz.Principal, in CreateInput) (out User, err error) {
	if err := in.Validate(); err != nil {
		return out, err
	}
	hash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return out, err
	}
	err = s.write(ctx, a.TenantID, func(tx *sql.Tx) error {
		id, err := s.repo.Upsert(ctx, tx, in.Email, hash)
		if err != nil {
			return err
		}
		n, err := s.repo.AddMembership(ctx, tx, a.TenantID, id, in.FullName)
		if err != nil {
			return err
		}
		if n == 0 {
			return httpx.Conflict("user already belongs to this tenant")
		}
		if out, err = s.repo.Get(ctx, tx, a.TenantID, id); err != nil {
			return err
		}
		return record(ctx, tx, a, "user.created", id, map[string]any{"email": in.Email})
	})
	return out, err
}

func (s *Service) Get(ctx context.Context, tenantID, id string) (User, error) {
	out, err := s.repo.Get(ctx, s.db, tenantID, id)
	return out, mapErr(err)
}

func (s *Service) List(ctx context.Context, tenantID string, f Filter, p httpx.Page) ([]User, int, error) {
	if err := f.Validate(); err != nil {
		return nil, 0, err
	}
	return s.repo.List(ctx, s.db, tenantID, f, p)
}

// protect stops a caller from disabling or removing someone with more rights than themselves.
func (s *Service) protect(ctx context.Context, tx *sql.Tx, a authz.Principal, userID string) error {
	roles, err := s.roles.UserRoles(ctx, tx, a.TenantID, userID)
	if err != nil {
		return err
	}
	ids := make([]string, len(roles))
	for i, r := range roles {
		ids[i] = r.ID
	}
	perms, err := s.roles.Permissions(ctx, tx, a.TenantID, ids...)
	if err != nil {
		return err
	}
	return role.CanGrant(a, perms)
}

func (s *Service) Update(ctx context.Context, a authz.Principal, id string, in UpdateInput) (out User, err error) {
	if err := in.Validate(); err != nil {
		return out, err
	}
	err = s.write(ctx, a.TenantID, func(tx *sql.Tx) error {
		cur, err := s.repo.Get(ctx, tx, a.TenantID, id)
		if err != nil {
			return err
		}
		if in.FullName != nil {
			cur.FullName = *in.FullName
		}
		statusChanged := in.Status != nil && *in.Status != cur.Status
		if statusChanged {
			if id == a.UserID {
				return httpx.Conflict("you cannot change your own status")
			}
			if err := s.protect(ctx, tx, a, id); err != nil {
				return err
			}
			cur.Status = *in.Status
		}
		if err := s.repo.Update(ctx, tx, a.TenantID, id, cur.FullName, cur.Status); err != nil {
			return err
		}
		if statusChanged {
			if err := role.EnsureAdminRemains(ctx, tx, a.TenantID); err != nil {
				return err
			}
		}
		if out, err = s.repo.Get(ctx, tx, a.TenantID, id); err != nil {
			return err
		}
		return record(ctx, tx, a, "user.updated", id, map[string]any{"full_name": out.FullName, "status": out.Status})
	})
	return out, err
}

func (s *Service) Delete(ctx context.Context, a authz.Principal, id string) error {
	return s.write(ctx, a.TenantID, func(tx *sql.Tx) error {
		if _, err := s.repo.Get(ctx, tx, a.TenantID, id); err != nil {
			return err
		}
		if id == a.UserID {
			return httpx.Conflict("you cannot delete yourself")
		}
		if err := s.protect(ctx, tx, a, id); err != nil {
			return err
		}
		if err := s.repo.SoftDelete(ctx, tx, a.TenantID, id); err != nil {
			return err
		}
		if err := role.EnsureAdminRemains(ctx, tx, a.TenantID); err != nil {
			return err
		}
		return record(ctx, tx, a, "user.deleted", id, nil)
	})
}
