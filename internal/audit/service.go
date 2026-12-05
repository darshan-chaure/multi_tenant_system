package audit

import (
	"context"

	"multi_tenant_system/internal/platform/httpx"
)

type Service struct{ repo *Repository }

func NewService(repo *Repository) *Service { return &Service{repo} }

func (s *Service) List(ctx context.Context, tenantID string, f Filter, p httpx.Page) ([]Entry, int, error) {
	if err := f.Validate(); err != nil {
		return nil, 0, err
	}
	return s.repo.List(ctx, tenantID, f, p)
}
