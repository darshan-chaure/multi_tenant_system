package role

import (
	"net/http"

	"multi_tenant_system/internal/platform/authz"
	"multi_tenant_system/internal/platform/httpx"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc} }

func (h *Handler) Routes(mux *http.ServeMux, a *authz.Authorizer) {
	mux.HandleFunc("POST /api/v1/roles", a.Require("role:create", h.create))
	mux.HandleFunc("GET /api/v1/roles", a.Require("role:read", h.list))
	mux.HandleFunc("GET /api/v1/roles/{id}", a.Require("role:read", h.get))
	mux.HandleFunc("PUT /api/v1/roles/{id}", a.Require("role:update", h.update))
	mux.HandleFunc("DELETE /api/v1/roles/{id}", a.Require("role:delete", h.delete))
	mux.HandleFunc("PUT /api/v1/roles/{id}/permissions", a.Require("permission:assign", h.setPermissions))
	mux.HandleFunc("GET /api/v1/users/{id}/roles", a.Require("role:read", h.userRoles))
	mux.HandleFunc("PUT /api/v1/users/{id}/roles", a.Require("role:assign", h.assign))
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	var in Input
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
	out, total, err := h.svc.List(r.Context(), authz.From(r.Context()).TenantID, r.URL.Query().Get("search"), page)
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
	out, err := h.svc.Get(r.Context(), authz.From(r.Context()).TenantID, id)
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
	var in Input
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

func (h *Handler) delete(w http.ResponseWriter, r *http.Request) {
	id, err := httpx.PathID(r, "id")
	if err == nil {
		err = h.svc.Delete(r.Context(), authz.From(r.Context()), id)
	}
	if err != nil {
		httpx.Fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) setPermissions(w http.ResponseWriter, r *http.Request) {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		httpx.Fail(w, err)
		return
	}
	var in PermissionsInput
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Fail(w, err)
		return
	}
	if err := h.svc.SetPermissions(r.Context(), authz.From(r.Context()), id, in); err != nil {
		httpx.Fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) userRoles(w http.ResponseWriter, r *http.Request) {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		httpx.Fail(w, err)
		return
	}
	out, err := h.svc.UserRoles(r.Context(), authz.From(r.Context()).TenantID, id)
	if err != nil {
		httpx.Fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"data": out})
}

func (h *Handler) assign(w http.ResponseWriter, r *http.Request) {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		httpx.Fail(w, err)
		return
	}
	var in AssignInput
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Fail(w, err)
		return
	}
	if err := h.svc.AssignRoles(r.Context(), authz.From(r.Context()), id, in); err != nil {
		httpx.Fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
