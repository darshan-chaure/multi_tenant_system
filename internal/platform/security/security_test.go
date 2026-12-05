package security

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHash(t *testing.T) {
	h := Hasher{Iterations: 1000}
	a, err := h.Hash("Password@123")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := h.Hash("Password@123")
	if a == b {
		t.Fatal("salt must differ between hashes")
	}
	if !h.Verify("Password@123", a) || h.Verify("wrong", a) || h.Verify("x", "garbage") {
		t.Fatal("verify returned wrong result")
	}
}

func TestTokens(t *testing.T) {
	m := NewTokenManager("0123456789012345678901234567890123")
	tok, _, err := m.Issue("user-1", "tenant-1", AccessToken, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c, err := m.Parse(tok, AccessToken)
	if err != nil || c.Subject != "user-1" || c.TenantID != "tenant-1" {
		t.Fatalf("parse: %v %+v", err, c)
	}
	expired, _, _ := m.Issue("user-1", "tenant-1", AccessToken, -time.Minute)
	parts := strings.Split(tok, ".")
	none := b64.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + "."
	other, _, _ := NewTokenManager("another-secret-another-secret-123").Issue("user-1", "tenant-1", AccessToken, time.Minute)
	for name, bad := range map[string]string{
		"expired": expired, "alg none": none, "wrong key": other,
		"tampered": parts[0] + "." + parts[1] + "x." + parts[2], "empty": "",
	} {
		if _, err := m.Parse(bad, AccessToken); err == nil {
			t.Errorf("%s token was accepted", name)
		}
	}
	if _, err := m.Parse(tok, RefreshToken); err == nil {
		t.Error("access token accepted as refresh token")
	}
}
