package auth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"multi_tenant_system/internal/audit"
	"multi_tenant_system/internal/platform/authz"
	"multi_tenant_system/internal/platform/database"
	"multi_tenant_system/internal/platform/httpx"
	"multi_tenant_system/internal/platform/security"
)

type Service struct {
	db                    *sql.DB
	repo                  Repository
	hasher                security.Hasher
	tokens                *security.TokenManager
	accessTTL, refreshTTL time.Duration
	dummyHash             string
}

func NewService(db *sql.DB, h security.Hasher, t *security.TokenManager, accessTTL, refreshTTL time.Duration) (*Service, error) {
	dummy, err := h.Hash("timing-equaliser")
	return &Service{db: db, hasher: h, tokens: t, accessTTL: accessTTL, refreshTTL: refreshTTL, dummyHash: dummy}, err
}

var errBadLogin = httpx.Unauthorized("invalid email, password or tenant")

// Login issues tokens scoped to one tenant. Every failure looks the same to the caller.
func (s *Service) Login(ctx context.Context, in LoginInput, ip string) (Tokens, error) {
	var out Tokens
	if err := in.Validate(); err != nil {
		return out, err
	}
	tenantID, err := s.repo.ActiveTenantID(ctx, s.db, in.TenantCode)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	var acc Account
	if tenantID != "" {
		acc, err = s.repo.Member(ctx, s.db, tenantID, in.Email)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return out, err
		}
	}
	hash := acc.PasswordHash
	if hash == "" {
		hash = s.dummyHash // spend the same time for unknown accounts
	}
	if !s.hasher.Verify(in.Password, hash) || acc.UserID == "" {
		if tenantID != "" {
			if err := audit.Record(ctx, s.db, audit.Event{TenantID: tenantID, ActorID: acc.UserID, Action: "auth.login_failed",
				TargetType: "user", TargetID: acc.UserID,
				Details: map[string]any{"email": strings.ToLower(in.Email), "ip": ip}}); err != nil {
				return out, err
			}
		}
		return out, errBadLogin
	}
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if out, err = s.issue(ctx, tx, tenantID, acc.UserID, security.NewUUID()); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{TenantID: tenantID, ActorID: acc.UserID, Action: "auth.login",
			TargetType: "user", TargetID: acc.UserID, Details: map[string]any{"ip": ip}})
	})
	return out, err
}

func (s *Service) issue(ctx context.Context, q database.Querier, tenantID, userID, family string) (Tokens, error) {
	access, _, err := s.tokens.Issue(userID, tenantID, security.AccessToken, s.accessTTL)
	if err != nil {
		return Tokens{}, err
	}
	refresh, claims, err := s.tokens.Issue(userID, tenantID, security.RefreshToken, s.refreshTTL)
	if err != nil {
		return Tokens{}, err
	}
	if err := s.repo.SaveRefresh(ctx, q, claims.ID, family, tenantID, userID, time.Unix(claims.Expires, 0)); err != nil {
		return Tokens{}, err
	}
	return Tokens{access, refresh, "Bearer", int(s.accessTTL.Seconds()), tenantID}, nil
}

var errBadRefresh = httpx.Unauthorized("invalid or expired refresh token")

// Refresh rotates the refresh token. Re-using an old one revokes the whole session.
func (s *Service) Refresh(ctx context.Context, token string) (Tokens, error) {
	var out Tokens
	c, err := s.tokens.Parse(token, security.RefreshToken)
	if err != nil {
		return out, errBadRefresh
	}
	reused := false
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		family, err := s.repo.ConsumeRefresh(ctx, tx, c.ID, c.TenantID, c.Subject)
		if errors.Is(err, sql.ErrNoRows) {
			reused = true
			return nil
		}
		if err != nil {
			return err
		}
		ok, err := s.repo.StillMember(ctx, tx, c.TenantID, c.Subject)
		if err != nil {
			return err
		}
		if !ok {
			return errBadRefresh
		}
		out, err = s.issue(ctx, tx, c.TenantID, c.Subject, family)
		return err
	})
	if err != nil || !reused {
		return out, err
	}
	family, err := s.repo.Family(ctx, s.db, c.ID, c.TenantID, c.Subject)
	if errors.Is(err, sql.ErrNoRows) {
		return out, errBadRefresh
	}
	if err != nil {
		return out, err
	}
	if err := s.repo.RevokeFamily(ctx, s.db, family); err != nil {
		return out, err
	}
	return out, errBadRefresh
}

// Logout revokes the session that the refresh token belongs to.
func (s *Service) Logout(ctx context.Context, token string) error {
	c, err := s.tokens.Parse(token, security.RefreshToken)
	if err != nil {
		return errBadRefresh
	}
	family, err := s.repo.Family(ctx, s.db, c.ID, c.TenantID, c.Subject)
	if errors.Is(err, sql.ErrNoRows) {
		return errBadRefresh
	}
	if err != nil {
		return err
	}
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := s.repo.RevokeFamily(ctx, tx, family); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{TenantID: c.TenantID, ActorID: c.Subject, Action: "auth.logout",
			TargetType: "user", TargetID: c.Subject})
	})
}

// ChangePassword lets a user change their own password and ends all refresh sessions.
func (s *Service) ChangePassword(ctx context.Context, p authz.Principal, in ChangePasswordInput) error {
	if err := in.Validate(); err != nil {
		return err
	}
	current, err := s.repo.PasswordHash(ctx, s.db, p.UserID)
	if err != nil {
		return err
	}
	if !s.hasher.Verify(in.CurrentPassword, current) {
		return httpx.BadRequest("current password is incorrect")
	}
	hash, err := s.hasher.Hash(in.NewPassword)
	if err != nil {
		return err
	}
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := s.repo.SetPassword(ctx, tx, p.UserID, hash); err != nil {
			return err
		}
		if err := s.repo.RevokeUser(ctx, tx, p.UserID); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{TenantID: p.TenantID, ActorID: p.UserID, Action: "user.password_changed",
			TargetType: "user", TargetID: p.UserID})
	})
}
