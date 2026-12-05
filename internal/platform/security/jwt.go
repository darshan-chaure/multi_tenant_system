package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	AccessToken  = "access"
	RefreshToken = "refresh"
	issuer       = "multi_tenant_system"
)

// Claims binds a token to exactly one user and one tenant.
type Claims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	TenantID string `json:"tid"`
	Type     string `json:"typ"`
	ID       string `json:"jti"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

var ErrInvalidToken = errors.New("invalid or expired token")

type TokenManager struct{ secret []byte }

func NewTokenManager(secret string) *TokenManager { return &TokenManager{[]byte(secret)} }

var b64 = base64.RawURLEncoding

// Only this exact header is accepted, which rules out "alg":"none" and algorithm confusion.
var header = b64.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))

func (m *TokenManager) sign(data string) string {
	h := hmac.New(sha256.New, m.secret)
	h.Write([]byte(data))
	return b64.EncodeToString(h.Sum(nil))
}

// Issue creates a signed token and returns it with its claims.
func (m *TokenManager) Issue(userID, tenantID, typ string, ttl time.Duration) (string, Claims, error) {
	now := time.Now()
	c := Claims{issuer, userID, tenantID, typ, NewUUID(), now.Unix(), now.Add(ttl).Unix()}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", c, err
	}
	data := header + "." + b64.EncodeToString(payload)
	return data + "." + m.sign(data), c, nil
}

// Parse verifies signature, issuer, expiry and token type.
func (m *TokenManager) Parse(token, typ string) (Claims, error) {
	var c Claims
	p := strings.Split(token, ".")
	if len(p) != 3 || p[0] != header || !hmac.Equal([]byte(p[2]), []byte(m.sign(p[0]+"."+p[1]))) {
		return c, ErrInvalidToken
	}
	raw, err := b64.DecodeString(p[1])
	if err != nil || json.Unmarshal(raw, &c) != nil {
		return c, ErrInvalidToken
	}
	if c.Issuer != issuer || c.Type != typ || c.Subject == "" || c.TenantID == "" || time.Now().Unix() >= c.Expires {
		return c, ErrInvalidToken
	}
	return c, nil
}

// NewUUID returns a random (version 4) UUID.
func NewUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails on Go 1.24+
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
