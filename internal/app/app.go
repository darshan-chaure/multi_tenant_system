// Package app wires repositories, services and handlers together.
package app

import (
	"database/sql"
	"log/slog"
	"net/http"
	"runtime/debug"
	"time"

	"multi_tenant_system/docs"
	"multi_tenant_system/internal/audit"
	"multi_tenant_system/internal/auth"
	"multi_tenant_system/internal/config"
	"multi_tenant_system/internal/permission"
	"multi_tenant_system/internal/platform/authz"
	"multi_tenant_system/internal/platform/httpx"
	"multi_tenant_system/internal/platform/security"
	"multi_tenant_system/internal/role"
	"multi_tenant_system/internal/tenant"
	"multi_tenant_system/internal/user"
)

func New(cfg config.Config, db *sql.DB) (http.Handler, error) {
	hasher := security.Hasher{Iterations: cfg.HashIterations}
	tokens := security.NewTokenManager(cfg.JWTSecret)
	az := authz.New(tokens, authz.SQLLoader{DB: db}, cfg.PermCacheTTL)

	authSvc, err := auth.NewService(db, hasher, tokens, cfg.AccessTTL, cfg.RefreshTTL)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	auth.NewHandler(authSvc).Routes(mux, az)
	tenant.NewHandler(tenant.NewService(db, hasher, az)).Routes(mux, az)
	user.NewHandler(user.NewService(db, hasher, az)).Routes(mux, az)
	role.NewHandler(role.NewService(db, az)).Routes(mux, az)
	permission.NewHandler(permission.NewService(db, az)).Routes(mux, az)
	audit.NewHandler(audit.NewService(audit.NewRepository(db))).Routes(mux, az)

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		if err := db.PingContext(r.Context()); err != nil {
			httpx.JSON(w, http.StatusServiceUnavailable, map[string]string{"status": "database unavailable"})
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	docs.Routes(mux)

	return logging(recoverer(mux)), nil
}

func recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				slog.Error("panic", "value", v, "stack", string(debug.Stack()))
				httpx.Fail(w, httpx.NewError(500, "internal_error", "something went wrong"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{w, http.StatusOK}
		next.ServeHTTP(sw, r)
		slog.Info("request", "method", r.Method, "path", r.URL.Path, "status", sw.status, "ms", time.Since(start).Milliseconds())
	})
}
