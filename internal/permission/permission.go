// Package permission manages the global catalog of resource:action permissions.
package permission

import (
	"regexp"
	"strings"

	"multi_tenant_system/internal/platform/httpx"
)

type Permission struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type CreateInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,49}:[a-z][a-z0-9_]{1,49}$`)

func (in CreateInput) Validate() error {
	v := httpx.Validator{}
	v.Check(nameRe.MatchString(in.Name), "name", "must look like resource:action, e.g. report:export")
	v.Check(len(in.Description) <= 255, "description", "max 255 characters")
	return v.Err()
}

func (in CreateInput) Parts() (resource, action string) {
	resource, action, _ = strings.Cut(in.Name, ":")
	return
}
