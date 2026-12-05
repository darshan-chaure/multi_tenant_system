// Package user manages users within the caller's tenant.
// An identity (email, password) is global; profile and status live on the per-tenant membership.
package user

import (
	"strings"
	"time"

	"multi_tenant_system/internal/platform/httpx"
)

type User struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	FullName  string    `json:"full_name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type CreateInput struct {
	Email    string `json:"email"`
	FullName string `json:"full_name"`
	Password string `json:"password"` // used only when the email is new to the platform
}

type UpdateInput struct {
	FullName *string `json:"full_name"`
	Status   *string `json:"status"`
}

type Filter struct{ Search, Status string }

func (in *CreateInput) Validate() error {
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	in.FullName = strings.TrimSpace(in.FullName)
	v := httpx.Validator{}
	v.Email("email", in.Email)
	v.Length("full_name", in.FullName, 2, 100)
	v.Check(len(in.Password) >= 8 && len(in.Password) <= 128, "password", "must be 8-128 characters")
	return v.Err()
}

func validStatus(s string) bool { return s == "active" || s == "inactive" }

func (in *UpdateInput) Validate() error {
	v := httpx.Validator{}
	v.Check(in.FullName != nil || in.Status != nil, "body", "provide full_name and/or status")
	if in.FullName != nil {
		*in.FullName = strings.TrimSpace(*in.FullName)
		v.Length("full_name", *in.FullName, 2, 100)
	}
	if in.Status != nil {
		v.Check(validStatus(*in.Status), "status", "must be active or inactive")
	}
	return v.Err()
}

func (f Filter) Validate() error {
	v := httpx.Validator{}
	v.Check(f.Status == "" || validStatus(f.Status), "status", "must be active or inactive")
	return v.Err()
}
