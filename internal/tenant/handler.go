package tenant

import (
	"net/http"

	"multi_tenant_system/internal/platform/authz"
	"multi_tenant_system/internal/platform/httpx"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc} }

func (h *Handler) Routes(mux *http.ServeMux, a *authz.Authorizer) {
	// Platform administrators manage all organizations.
	mux.HandleFunc("POST /api/v1/platform/tenants", a.RequirePlatformAdmin(h.create))
	mux.HandleFunc("GET /api/v1/platform/tenants", a.RequirePlatformAdmin(h.list))
	mux.HandleFunc("GET /api/v1/platform/tenants/{id}", a.RequirePlatformAdmin(h.get))
	mux.HandleFunc("PATCH /api/v1/platform/tenants/{id}", a.RequirePlatformAdmin(h.update))
	// Members read their own organization; the id comes from the token.
	mux.HandleFunc("GET /api/v1/tenant", a.Require("tenant:read", h.current))
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	var in CreateInput
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Fail(w, err)
		return
	}
	out, err := h.svc.Create(r.Context(), authz.From(r.Context()), in)
	if err != nil {
		httpx.Fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, out)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	page := httpx.ParsePage(r)
	f := Filter{Search: r.URL.Query().Get("search"), Status: r.URL.Query().Get("status")}
	out, total, err := h.svc.List(r.Context(), f, page)
	if err != nil {
		httpx.Fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, httpx.NewList(out, page, total))
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		httpx.Fail(w, err)
		return
	}
	out, err := h.svc.Get(r.Context(), id)
	if err != nil {
		httpx.Fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

func (h *Handler) current(w http.ResponseWriter, r *http.Request) {
	out, err := h.svc.Get(r.Context(), authz.From(r.Context()).TenantID)
	if err != nil {
		httpx.Fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

func (h *Handler) update(w http.ResponseWriter, r *http.Request) {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		httpx.Fail(w, err)
		return
	}
	var in UpdateInput
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Fail(w, err)
		return
	}
	out, err := h.svc.Update(r.Context(), authz.From(r.Context()), id, in)
	if err != nil {
		httpx.Fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}
