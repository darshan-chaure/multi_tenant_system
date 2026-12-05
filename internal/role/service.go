package role

import (
	"context"
	"database/sql"
	"errors"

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

func mapErr(err error) error {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return httpx.NotFound() // also covers ids that belong to another tenant
	case database.IsUniqueViolation(err):
		return httpx.Conflict("a role with this name already exists")
	}
	return err
}

// write runs fn in a tenant-locked transaction and then drops cached permissions.
func (s *Service) write(ctx context.Context, tenantID string, fn func(tx *sql.Tx) error) error {
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := LockTenant(ctx, tx, tenantID); err != nil {
			return err
		}
		return fn(tx)
	})
	if err == nil {
		s.authz.InvalidateTenant(tenantID)
	}
	return mapErr(err)
}

func record(ctx context.Context, tx *sql.Tx, a authz.Principal, action, targetType, targetID string, details map[string]any) error {
	return audit.Record(ctx, tx, audit.Event{TenantID: a.TenantID, ActorID: a.UserID, Action: action,
		TargetType: targetType, TargetID: targetID, Details: details})
}

func (s *Service) Create(ctx context.Context, a authz.Principal, in Input) (out Role, err error) {
	if err := in.Validate(); err != nil {
		return out, err
	}
	err = s.write(ctx, a.TenantID, func(tx *sql.Tx) error {
		if out, err = s.repo.Create(ctx, tx, a.TenantID, in.Name, in.Description, false); err != nil {
			return err
		}
		return record(ctx, tx, a, "role.created", "role", out.ID, map[string]any{"name": out.Name})
	})
	return out, err
}

func (s *Service) Get(ctx context.Context, tenantID, id string) (Role, error) {
	out, err := s.repo.Get(ctx, s.db, tenantID, id)
	if err != nil {
		return out, mapErr(err)
	}
	out.Permissions, err = s.repo.Permissions(ctx, s.db, tenantID, id)
	return out, err
}

func (s *Service) List(ctx context.Context, tenantID, search string, p httpx.Page) ([]Role, int, error) {
	return s.repo.List(ctx, s.db, tenantID, search, p)
}

// editable loads a role and rejects changes to the built-in admin role.
func (s *Service) editable(ctx context.Context, tx *sql.Tx, tenantID, id string) error {
	r, err := s.repo.Get(ctx, tx, tenantID, id)
	if err != nil {
		return err
	}
	if r.IsSystem {
		return httpx.Conflict("system roles cannot be modified")
	}
	return nil
}

func (s *Service) Update(ctx context.Context, a authz.Principal, id string, in Input) (out Role, err error) {
	if err := in.Validate(); err != nil {
		return out, err
	}
	err = s.write(ctx, a.TenantID, func(tx *sql.Tx) error {
		if err := s.editable(ctx, tx, a.TenantID, id); err != nil {
			return err
		}
		if out, err = s.repo.Update(ctx, tx, a.TenantID, id, in.Name, in.Description); err != nil {
			return err
		}
		return record(ctx, tx, a, "role.updated", "role", id, map[string]any{"name": out.Name})
	})
	return out, err
}

func (s *Service) Delete(ctx context.Context, a authz.Principal, id string) error {
	return s.write(ctx, a.TenantID, func(tx *sql.Tx) error {
		if err := s.editable(ctx, tx, a.TenantID, id); err != nil {
			return err
		}
		perms, err := s.repo.Permissions(ctx, tx, a.TenantID, id)
		if err != nil {
			return err
		}
		if err := CanGrant(a, perms); err != nil {
			return err
		}
		if err := s.repo.Delete(ctx, tx, a.TenantID, id); err != nil {
			return err
		}
		return record(ctx, tx, a, "role.deleted", "role", id, nil)
	})
}

// SetPermissions replaces the permissions mapped to a role.
func (s *Service) SetPermissions(ctx context.Context, a authz.Principal, id string, in PermissionsInput) error {
	if in.Permissions == nil {
		return httpx.BadRequest("permissions is required (use [] to remove all)")
	}
	names := Unique(in.Permissions)
	return s.write(ctx, a.TenantID, func(tx *sql.Tx) error {
		if err := s.editable(ctx, tx, a.TenantID, id); err != nil {
			return err
		}
		before, err := s.repo.Permissions(ctx, tx, a.TenantID, id)
		if err != nil {
			return err
		}
		n, err := s.repo.ReplacePermissions(ctx, tx, a.TenantID, id, names)
		if err != nil {
			return err
		}
		if n != int64(len(names)) {
			return httpx.BadRequest("one or more permissions do not exist")
		}
		// Checked after the write; a failure rolls the transaction back.
		if err := CanGrant(a, append(append([]string{}, before...), names...)); err != nil {
			return err
		}
		return record(ctx, tx, a, "role.permissions_changed", "role", id, map[string]any{"before": before, "after": names})
	})
}

func (s *Service) UserRoles(ctx context.Context, tenantID, userID string) ([]Role, error) {
	ok, err := s.repo.MemberExists(ctx, s.db, tenantID, userID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, httpx.NotFound()
	}
	return s.repo.UserRoles(ctx, s.db, tenantID, userID)
}

// AssignRoles replaces the roles a user holds in the caller's tenant.
func (s *Service) AssignRoles(ctx context.Context, a authz.Principal, userID string, in AssignInput) error {
	if in.RoleIDs == nil {
		return httpx.BadRequest("role_ids is required (use [] to remove all)")
	}
	ids := Unique(in.RoleIDs)
	for _, id := range ids {
		if !httpx.IsUUID(id) {
			return httpx.NotFound()
		}
	}
	return s.write(ctx, a.TenantID, func(tx *sql.Tx) error {
		ok, err := s.repo.MemberExists(ctx, tx, a.TenantID, userID)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		old, err := s.repo.UserRoles(ctx, tx, a.TenantID, userID)
		if err != nil {
			return err
		}
		before := []string{}
		had := map[string]bool{}
		for _, r := range old {
			before = append(before, r.ID)
			had[r.ID] = true
		}
		// Only roles being added or removed need to be within the caller's own rights.
		changed := []string{}
		keep := map[string]bool{}
		for _, id := range ids {
			if _, err := s.repo.Get(ctx, tx, a.TenantID, id); err != nil {
				return err
			}
			keep[id] = true
			if !had[id] {
				changed = append(changed, id)
			}
		}
		for _, id := range before {
			if !keep[id] {
				changed = append(changed, id)
			}
		}
		perms, err := s.repo.Permissions(ctx, tx, a.TenantID, changed...)
		if err != nil {
			return err
		}
		if err := CanGrant(a, perms); err != nil {
			return err
		}
		if err := s.repo.ClearUserRoles(ctx, tx, a.TenantID, userID); err != nil {
			return err
		}
		for _, id := range ids {
			if err := s.repo.AddUserRole(ctx, tx, a.TenantID, userID, id); err != nil {
				return err
			}
		}
		if err := EnsureAdminRemains(ctx, tx, a.TenantID); err != nil {
			return err
		}
		return record(ctx, tx, a, "user.roles_assigned", "user", userID, map[string]any{"before": before, "after": ids})
	})
}
