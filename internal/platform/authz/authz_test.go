package authz

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"multi_tenant_system/internal/platform/security"
)

type fakeLoader map[string]Principal

func (f fakeLoader) LoadPrincipal(_ context.Context, tenantID, userID string) (Principal, error) {
	p, ok := f[tenantID+userID]
	if !ok {
		return p, sql.ErrNoRows
	}
	return p, nil
}

func Test401Versus403(t *testing.T) {
	tokens := security.NewTokenManager("0123456789012345678901234567890123")
	a := New(tokens, fakeLoader{"t1u1": {Permissions: map[string]bool{"user:read": true}}}, time.Minute)
	token := func(tenant, user, typ string) string {
		s, _, _ := tokens.Issue(user, tenant, typ, time.Minute)
		return "Bearer " + s
	}
	cases := []struct {
		name, header, permission string
		want                     int
	}{
		{"no token", "", "user:read", 401},
		{"garbage", "Bearer abc", "user:read", 401},
		{"refresh token", token("t1", "u1", security.RefreshToken), "user:read", 401},
		{"not a member", token("t2", "u1", security.AccessToken), "user:read", 401},
		{"lacks permission", token("t1", "u1", security.AccessToken), "user:delete", 403},
		{"allowed", token("t1", "u1", security.AccessToken), "user:read", 200},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", c.header)
		rec := httptest.NewRecorder()
		a.Require(c.permission, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: got %d want %d", c.name, rec.Code, c.want)
		}
	}
}
