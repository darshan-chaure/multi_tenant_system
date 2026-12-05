// Package role manages tenant-specific roles, their permissions and user assignments.
package role

import (
	"strings"
	"time"

	"multi_tenant_system/internal/platform/httpx"
)

// AdminRole is the built-in, immutable role created with every tenant.
const AdminRole = "admin"

type Role struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	IsSystem    bool      `json:"is_system"`
	Permissions []string  `json:"permissions,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type Input struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type PermissionsInput struct {
	Permissions []string `json:"permissions"`
}

type AssignInput struct {
	RoleIDs []string `json:"role_ids"`
}

func (in *Input) Validate() error {
	in.Name = strings.TrimSpace(in.Name)
	v := httpx.Validator{}
	v.Length("name", in.Name, 2, 50)
	v.Check(len(in.Description) <= 255, "description", "max 255 characters")
	return v.Err()
}

// Unique removes duplicates, preserving order.
func Unique(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
