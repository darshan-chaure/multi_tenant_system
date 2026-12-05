// Package auth handles login, refresh-token rotation, logout and password changes.
package auth

import "multi_tenant_system/internal/platform/httpx"

type LoginInput struct {
	Email      string `json:"email"`
	Password   string `json:"password"`
	TenantCode string `json:"tenant_code"`
}

type RefreshInput struct {
	RefreshToken string `json:"refresh_token"`
}

type ChangePasswordInput struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type Tokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	TenantID     string `json:"tenant_id"`
}

func (in LoginInput) Validate() error {
	v := httpx.Validator{}
	v.Email("email", in.Email)
	v.Check(in.Password != "" && len(in.Password) <= 128, "password", "is required (max 128 characters)")
	v.Length("tenant_code", in.TenantCode, 2, 50)
	return v.Err()
}

func (in ChangePasswordInput) Validate() error {
	v := httpx.Validator{}
	v.Check(in.CurrentPassword != "" && len(in.CurrentPassword) <= 128, "current_password", "is required")
	v.Check(len(in.NewPassword) >= 8 && len(in.NewPassword) <= 128, "new_password", "must be 8-128 characters")
	return v.Err()
}
