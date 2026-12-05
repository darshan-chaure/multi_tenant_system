package user

import (
	"net/http"

	"multi_tenant_system/internal/platform/authz"
	"multi_tenant_system/internal/platform/httpx"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc} }

func (h *Handler) Routes(mux *http.ServeMux, a *authz.Authorizer) {
	mux.HandleFunc("POST /api/v1/users", a.Require("user:create", h.create))
	mux.HandleFunc("GET /api/v1/users", a.Require("user:read", h.list))
	mux.HandleFunc("GET /api/v1/users/{id}", a.Require("user:read", h.get))
	mux.HandleFunc("PATCH /api/v1/users/{id}", a.Require("user:update", h.update))
	mux.HandleFunc("DELETE /api/v1/users/{id}", a.Require("user:delete", h.delete))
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
	out, total, err := h.svc.List(r.Context(), authz.From(r.Context()).TenantID, f, page)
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
