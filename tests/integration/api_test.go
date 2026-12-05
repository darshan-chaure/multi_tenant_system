//go:build integration

// Integration tests run the real HTTP handler against PostgreSQL.
// TEST_DATABASE_URL must point to a disposable database whose name contains "test":
// its public schema is DROPPED on every run.
package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"multi_tenant_system/internal/app"
	"multi_tenant_system/internal/config"
	"multi_tenant_system/internal/platform/database"
	"multi_tenant_system/migrations"
)

const (
	password = "Password@123"
	acmeID   = "22222222-2222-2222-2222-222222222222"
)

var server *httptest.Server

func TestMain(m *testing.M) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	u, err := url.Parse(dsn)
	if err != nil || !strings.Contains(u.Path, "test") {
		println("set TEST_DATABASE_URL to a disposable database whose name contains \"test\"")
		os.Exit(1)
	}
	ctx := context.Background()
	db, err := database.Open(ctx, dsn, 10, 5)
	must(err)
	_, err = db.ExecContext(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`)
	must(err)
	must(database.Migrate(ctx, db, migrations.Files))
	must(database.Migrate(ctx, db, migrations.Files)) // second run must be a no-op
	_, err = db.ExecContext(ctx, migrations.Seed)
	must(err)
	handler, err := app.New(config.Config{
		JWTSecret: "integration-test-secret-0123456789", AccessTTL: time.Minute, RefreshTTL: time.Hour,
		PermCacheTTL: time.Minute, HashIterations: 1000,
	}, db)
	must(err)
	server = httptest.NewServer(handler)
	code := m.Run()
	server.Close()
	db.Close()
	os.Exit(code)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

type obj = map[string]any

// call performs a request, asserts the status and returns the decoded body.
func call(t *testing.T, method, path, token string, body any, want int) obj {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		must(err)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, server.URL+path, r)
	must(err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	must(err)
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != want {
		t.Fatalf("%s %s: got %d want %d: %s", method, path, res.StatusCode, want, raw)
	}
	out := obj{}
	_ = json.Unmarshal(raw, &out)
	return out
}

func login(t *testing.T, email, tenant string) (access, refresh string) {
	t.Helper()
	out := call(t, "POST", "/api/v1/auth/login", "", obj{"email": email, "password": password, "tenant_code": tenant}, 200)
	return out["access_token"].(string), out["refresh_token"].(string)
}

func find(t *testing.T, token, path, field, value string) string {
	t.Helper()
	for _, item := range call(t, "GET", path, token, nil, 200)["data"].([]any) {
		if m := item.(obj); m[field] == value {
			return m["id"].(string)
		}
	}
	t.Fatalf("%s=%s not found in %s", field, value, path)
	return ""
}

func TestAuthentication(t *testing.T) {
	bad := obj{"email": "admin@acme.local", "password": "wrong-password", "tenant_code": "acme"}
	call(t, "POST", "/api/v1/auth/login", "", bad, 401)
	call(t, "POST", "/api/v1/auth/login", "", obj{"email": "admin@acme.local", "password": password, "tenant_code": "globex"}, 401)
	call(t, "POST", "/api/v1/auth/login", "", obj{"email": "x"}, 422)
	call(t, "GET", "/api/v1/users", "", nil, 401)

	access, refresh := login(t, "admin@acme.local", "acme")
	if me := call(t, "GET", "/api/v1/auth/me", access, nil, 200); me["tenant_id"] != acmeID {
		t.Fatalf("wrong tenant: %v", me)
	}
	call(t, "GET", "/api/v1/users", refresh, nil, 401)

	next := call(t, "POST", "/api/v1/auth/refresh", "", obj{"refresh_token": refresh}, 200)["refresh_token"].(string)
	// Re-using the old token revokes the whole session, including the new token.
	call(t, "POST", "/api/v1/auth/refresh", "", obj{"refresh_token": refresh}, 401)
	call(t, "POST", "/api/v1/auth/refresh", "", obj{"refresh_token": next}, 401)

	_, r := login(t, "admin@acme.local", "acme")
	call(t, "POST", "/api/v1/auth/logout", "", obj{"refresh_token": r}, 204)
	call(t, "POST", "/api/v1/auth/refresh", "", obj{"refresh_token": r}, 401)
}

func TestCrossTenantAccessReturns404(t *testing.T) {
	acme, _ := login(t, "admin@acme.local", "acme")
	globex, _ := login(t, "admin@globex.local", "globex")

	acmeUser := find(t, acme, "/api/v1/users", "email", "admin@acme.local")
	acmeRole := find(t, acme, "/api/v1/roles", "name", "viewer")
	globexRole := find(t, globex, "/api/v1/roles", "name", "admin")

	call(t, "GET", "/api/v1/users/"+acmeUser, globex, nil, 404)
	call(t, "PATCH", "/api/v1/users/"+acmeUser, globex, obj{"full_name": "Hacked"}, 404)
	call(t, "DELETE", "/api/v1/users/"+acmeUser, globex, nil, 404)
	call(t, "GET", "/api/v1/users/"+acmeUser+"/roles", globex, nil, 404)
	call(t, "PUT", "/api/v1/users/"+acmeUser+"/roles", globex, obj{"role_ids": []string{globexRole}}, 404)
	call(t, "GET", "/api/v1/roles/"+acmeRole, globex, nil, 404)
	call(t, "PUT", "/api/v1/roles/"+acmeRole, globex, obj{"name": "stolen"}, 404)
	call(t, "DELETE", "/api/v1/roles/"+acmeRole, globex, nil, 404)
	call(t, "PUT", "/api/v1/roles/"+acmeRole+"/permissions", globex, obj{"permissions": []string{}}, 404)
	// A role from another tenant cannot be assigned to a local user.
	globexUser := find(t, globex, "/api/v1/users", "email", "admin@globex.local")
	call(t, "PUT", "/api/v1/users/"+globexUser+"/roles", globex, obj{"role_ids": []string{acmeRole}}, 404)

	// Tenant cannot be overridden by the client.
	list := call(t, "GET", "/api/v1/users?tenant_id="+acmeID, globex, nil, 200)
	for _, u := range list["data"].([]any) {
		if u.(obj)["email"] == "admin@acme.local" {
			t.Fatal("leaked another tenant's user")
		}
	}
	for _, e := range call(t, "GET", "/api/v1/audit-logs?page_size=100", globex, nil, 200)["data"].([]any) {
		if e.(obj)["tenant_id"] == acmeID {
			t.Fatal("leaked another tenant's audit log")
		}
	}
}

func TestSharedUserHasPerTenantRights(t *testing.T) {
	inAcme, _ := login(t, "viewer@acme.local", "acme")
	inGlobex, _ := login(t, "viewer@acme.local", "globex")
	call(t, "GET", "/api/v1/users", inAcme, nil, 200)
	call(t, "GET", "/api/v1/users", inGlobex, nil, 403)
	call(t, "POST", "/api/v1/users", inAcme, obj{"email": "a@b.com", "full_name": "No Right", "password": password}, 403)
	call(t, "GET", "/api/v1/platform/tenants", inAcme, nil, 403)
}

func TestUserRoleLifecycle(t *testing.T) {
	admin, _ := login(t, "admin@acme.local", "acme")
	body := obj{"email": "Jane@Acme.local", "full_name": "Jane Doe", "password": password}
	id := call(t, "POST", "/api/v1/users", admin, body, 201)["id"].(string)
	call(t, "POST", "/api/v1/users", admin, body, 409)
	jane, janeRefresh := login(t, "jane@acme.local", "acme")
	call(t, "GET", "/api/v1/users", jane, nil, 403)

	role := call(t, "POST", "/api/v1/roles", admin, obj{"name": "manager"}, 201)["id"].(string)
	call(t, "POST", "/api/v1/roles", admin, obj{"name": "MANAGER"}, 409)
	reader := call(t, "POST", "/api/v1/roles", admin, obj{"name": "reader"}, 201)["id"].(string)
	call(t, "PUT", "/api/v1/roles/"+role+"/permissions", admin, obj{"permissions": []string{"nope:nope"}}, 400)
	call(t, "PUT", "/api/v1/roles/"+role+"/permissions", admin, obj{"permissions": []string{"role:assign", "role:read"}}, 204)
	call(t, "PUT", "/api/v1/roles/"+reader+"/permissions", admin, obj{"permissions": []string{"user:read"}}, 204)
	call(t, "PUT", "/api/v1/users/"+id+"/roles", admin, obj{"role_ids": []string{role, reader}}, 204)
	// Cached permissions are invalidated immediately.
	call(t, "GET", "/api/v1/users?search=jane&status=active&page_size=1", jane, nil, 200)

	// No privilege escalation.
	adminRole := find(t, admin, "/api/v1/roles", "name", "admin")
	call(t, "PUT", "/api/v1/users/"+id+"/roles", jane, obj{"role_ids": []string{role, reader, adminRole}}, 403)
	// System role is immutable and the last admin cannot be removed.
	call(t, "DELETE", "/api/v1/roles/"+adminRole, admin, nil, 409)
	self := find(t, admin, "/api/v1/users", "email", "admin@acme.local")
	call(t, "PUT", "/api/v1/users/"+self+"/roles", admin, obj{"role_ids": []string{}}, 409)
	call(t, "DELETE", "/api/v1/users/"+self, admin, nil, 409)

	call(t, "PATCH", "/api/v1/users/"+id, admin, obj{"full_name": "Jane D"}, 200)
	call(t, "PATCH", "/api/v1/users/"+id, admin, obj{"status": "inactive"}, 200)
	call(t, "GET", "/api/v1/users", jane, nil, 401)
	call(t, "PATCH", "/api/v1/users/"+id, admin, obj{"status": "active"}, 200)
	call(t, "DELETE", "/api/v1/users/"+id, admin, nil, 204)
	call(t, "GET", "/api/v1/users/"+id, admin, nil, 404)
	call(t, "GET", "/api/v1/users", jane, nil, 401)
	call(t, "POST", "/api/v1/auth/refresh", "", obj{"refresh_token": janeRefresh}, 401)
	call(t, "POST", "/api/v1/users", admin, body, 201) // re-adding revives the soft-deleted user
	call(t, "DELETE", "/api/v1/roles/"+reader, admin, nil, 204)

	for _, action := range []string{"auth.login", "user.created", "user.updated", "user.deleted", "role.created",
		"role.deleted", "role.permissions_changed", "user.roles_assigned"} {
		if call(t, "GET", "/api/v1/audit-logs?action="+action, admin, nil, 200)["total"].(float64) < 1 {
			t.Errorf("no audit entry for %s", action)
		}
	}
	call(t, "GET", "/api/v1/audit-logs?from=yesterday", admin, nil, 422)
}

func TestTenantManagement(t *testing.T) {
	super, _ := login(t, "super@platform.local", "platform")
	body := obj{"name": "Initech", "code": "initech",
		"admin": obj{"email": "boss@initech.local", "full_name": "The Boss", "password": password}}
	id := call(t, "POST", "/api/v1/platform/tenants", super, body, 201)["id"].(string)
	call(t, "POST", "/api/v1/platform/tenants", super, body, 409)
	boss, refresh := login(t, "boss@initech.local", "initech")
	call(t, "GET", "/api/v1/tenant", boss, nil, 200)

	call(t, "POST", "/api/v1/platform/permissions", super, obj{"name": "report:export"}, 201)
	me := call(t, "GET", "/api/v1/auth/me", boss, nil, 200)
	if !strings.Contains(strings.Join(toStrings(me["permissions"]), ","), "report:export") {
		t.Fatal("admin role did not receive the new permission")
	}

	call(t, "PATCH", "/api/v1/platform/tenants/"+id, super, obj{"status": "suspended"}, 200)
	call(t, "GET", "/api/v1/tenant", boss, nil, 401)
	call(t, "POST", "/api/v1/auth/refresh", "", obj{"refresh_token": refresh}, 401)
	call(t, "POST", "/api/v1/auth/login", "", obj{"email": "boss@initech.local", "password": password, "tenant_code": "initech"}, 401)
	call(t, "PATCH", "/api/v1/platform/tenants/"+id, super, obj{"status": "active"}, 200)
	login(t, "boss@initech.local", "initech")
	call(t, "GET", "/api/v1/platform/tenants?search=ini&status=active", super, nil, 200)
	call(t, "GET", "/api/v1/platform/tenants/not-a-uuid", super, nil, 404)
}

func TestChangePassword(t *testing.T) {
	access, refresh := login(t, "admin@globex.local", "globex")
	change := func(from, to string) {
		call(t, "POST", "/api/v1/auth/change-password", access, obj{"current_password": from, "new_password": to}, 204)
	}
	change(password, "NewPassword@456")
	call(t, "POST", "/api/v1/auth/refresh", "", obj{"refresh_token": refresh}, 401)
	change("NewPassword@456", password)
}

func toStrings(v any) (out []string) {
	for _, s := range v.([]any) {
		out = append(out, s.(string))
	}
	return
}
