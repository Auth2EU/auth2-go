package verify

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// AccessToken is the verified content of an access token.
type AccessToken struct {
	Subject  uuid.UUID // the user who approved the grant
	TenantID uuid.UUID
	ClientID string // the application the token was issued to
	GrantID  uuid.UUID
	Scopes   []string
	// Email is the token's email claim (lowercased), present when the email
	// scope was granted.
	Email string
}

// HasScope reports whether the token grants scope.
func (t *AccessToken) HasScope(scope string) bool { return slices.Contains(t.Scopes, scope) }

// scopeClaim accepts the RFC 9068 space-separated string, and an array.
type scopeClaim []string

func (s *scopeClaim) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err == nil {
		*s = strings.Fields(str)
		return nil
	}
	var arr []string
	if err := json.Unmarshal(b, &arr); err != nil {
		return errors.New("scope must be a string")
	}
	*s = arr
	return nil
}

type claims struct {
	Scope    scopeClaim `json:"scope"`
	ClientID string     `json:"client_id"`
	TenantID string     `json:"tid"`
	GrantID  string     `json:"grant_id"`
	Email    string     `json:"email"`
	jwt.RegisteredClaims
}

// KeySource returns the public key for a key id; *JWKS implements it.
type KeySource interface {
	Key(ctx context.Context, kid string) (ed25519.PublicKey, error)
}

// Verifier validates access tokens.
type Verifier struct {
	// Issuer is the tenant's issuer identifier, e.g.
	// https://id.auth2.eu/t/example, without a trailing slash.
	Issuer string
	// Audience is the identifier of this API (the resource registered in
	// Auth2); the token's aud claim must contain it.
	Audience string
	Keys     KeySource
	// TenantID, when set, is the Auth2 tenant the token's tid claim must
	// name. The issuer check already separates tenants; this pins it.
	TenantID uuid.UUID
}

// ErrWrongTenant means the token is for another Auth2 tenant.
var ErrWrongTenant = errors.New("token is for another tenant")

const leeway = 30 * time.Second

// Verify checks the token's signature, type, issuer, audience, lifetime and
// tenant and returns its content. An error wrapping ErrKeysUnavailable means
// the token could not be judged; any other error means it is invalid.
func (v *Verifier) Verify(ctx context.Context, raw string) (*AccessToken, error) {
	var c claims
	_, err := jwt.ParseWithClaims(raw, &c, func(t *jwt.Token) (any, error) {
		typ, _ := t.Header["typ"].(string)
		if !strings.EqualFold(typ, "at+jwt") && !strings.EqualFold(typ, "application/at+jwt") {
			return nil, errors.New("not an access token")
		}
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("token has no key id")
		}
		return v.Keys.Key(ctx, kid)
	},
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithIssuer(v.Issuer),
		jwt.WithAudience(v.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(leeway),
	)
	if err != nil {
		return nil, err
	}

	t := &AccessToken{ClientID: c.ClientID, Scopes: c.Scope, Email: strings.ToLower(strings.TrimSpace(c.Email))}
	if t.Subject, err = uuid.Parse(c.Subject); err != nil {
		return nil, errors.New("invalid sub claim")
	}
	if t.TenantID, err = uuid.Parse(c.TenantID); err != nil {
		return nil, errors.New("invalid tid claim")
	}
	if t.GrantID, err = uuid.Parse(c.GrantID); err != nil {
		return nil, errors.New("invalid grant_id claim")
	}
	if t.ClientID == "" {
		return nil, errors.New("missing client_id claim")
	}
	if v.TenantID != uuid.Nil && t.TenantID != v.TenantID {
		return nil, ErrWrongTenant
	}
	return t, nil
}
