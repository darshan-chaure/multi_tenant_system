package role

import (
	"testing"

	"multi_tenant_system/internal/platform/authz"
)

func TestCanGrantBlocksEscalation(t *testing.T) {
	actor := authz.Principal{Permissions: map[string]bool{"user:read": true}}
	if CanGrant(actor, []string{"user:read"}) != nil {
		t.Fatal("holder should be able to grant")
	}
	if CanGrant(actor, []string{"user:read", "user:delete"}) == nil {
		t.Fatal("must not grant a permission the actor lacks")
	}
}
