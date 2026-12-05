// Package tenant manages organizations.
package tenant

import (
	"regexp"
	"strings"
	"time"

	"multi_tenant_system/internal/platform/httpx"
	"multi_tenant_system/internal/user"
)

type Tenant struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Code      string    `json:"code"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type CreateInput struct {
	Name  string           `json:"name"`
	Code  string           `json:"code"`
	Admin user.CreateInput `json:"admin"`
}

type UpdateInput struct {
	Name   *string `json:"name"`
	Status *string `json:"status"`
}

type Filter struct{ Search, Status string }

var codeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,49}$`)

func validStatus(s string) bool { return s == "active" || s == "suspended" }

func (in *CreateInput) Validate() error {
	in.Name = strings.TrimSpace(in.Name)
	in.Code = strings.ToLower(strings.TrimSpace(in.Code))
	v := httpx.Validator{}
	v.Length("name", in.Name, 2, 150)
	v.Check(codeRe.MatchString(in.Code), "code", "2-50 characters: a-z, 0-9 and hyphen")
	if err := in.Admin.Validate(); err != nil {
		if e, ok := err.(*httpx.Error); ok {
			for field, msg := range e.Details {
				v["admin."+field] = msg
			}
		}
	}
	return v.Err()
}

func (in *UpdateInput) Validate() error {
	v := httpx.Validator{}
	v.Check(in.Name != nil || in.Status != nil, "body", "provide name and/or status")
	if in.Name != nil {
		*in.Name = strings.TrimSpace(*in.Name)
		v.Length("name", *in.Name, 2, 150)
	}
	if in.Status != nil {
		v.Check(validStatus(*in.Status), "status", "must be active or suspended")
	}
	return v.Err()
}
