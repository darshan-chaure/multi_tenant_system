package audit

import (
	"net/http"

	"multi_tenant_system/internal/platform/authz"
	"multi_tenant_system/internal/platform/httpx"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc} }

func (h *Handler) Routes(mux *http.ServeMux, a *authz.Authorizer) {
	mux.HandleFunc("GET /api/v1/audit-logs", a.Require("audit:read", h.list))
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := httpx.ParsePage(r)
	f := Filter{q.Get("action"), q.Get("actor_id"), q.Get("target_type"), q.Get("target_id"), q.Get("from"), q.Get("to")}
	items, total, err := h.svc.List(r.Context(), authz.From(r.Context()).TenantID, f, page)
	if err != nil {
		httpx.Fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, httpx.NewList(items, page, total))
}
