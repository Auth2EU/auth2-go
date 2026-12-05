package verify

import (
	"context"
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
	// GrantID is the user's grant the token was issued under. It is uuid.Nil
	// for a machine token (client credentials), which has no user: see
	// IsMachine.
	GrantID uuid.UUID
	Scopes  []string
	// Email is the token's email claim (lowercased), present when the email
	// scope was granted.
	Email string
	// Expires is when the token expires.
	Expires time.Time
	// Alg is the algorithm the token was signed with.
	Alg string
}

// IsMachine reports whether the token was issued to an application for
// itself (the client credentials grant) rather than for a user. Such a token
// has no grant, and its Subject is the application's client id.
func (t *AccessToken) IsMachine() bool {
	return t.GrantID == uuid.Nil && t.Subject.String() == t.ClientID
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
	Key(ctx context.Context, kid string) (PublicKey, error)
}

// Verifier validates access tokens (RFC 9068).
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
	// Algorithms are the signature algorithms accepted; empty means
	// DefaultAlgorithms. An API that has chosen ML-DSA in Auth2 can list only
	// that algorithm, so a token signed any other way is refused.
	Algorithms []string
}

// ErrWrongTenant means the token is for another Auth2 tenant.
var ErrWrongTenant = errors.New("token is for another tenant")

const leeway = 30 * time.Second

// MaxTokenSize is the longest token accepted, in bytes. An ML-DSA-87
// signature alone is over 6 kB once encoded.
const MaxTokenSize = 16 << 10

// keyFunc looks up the token's key and checks that the key is for the
// algorithm the token names, so that a key can never be used with another
// algorithm than its own.
func keyFunc(ctx context.Context, keys KeySource, typeOK func(string) bool) jwt.Keyfunc {
	return func(t *jwt.Token) (any, error) {
		typ, isString := t.Header["typ"].(string)
		if (!isString && t.Header["typ"] != nil) || !typeOK(typ) {
			return nil, errors.New("wrong token type")
		}
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("token has no key id")
		}
		if keys == nil {
			return nil, errors.New("verifier has no key source")
		}
		k, err := keys.Key(ctx, kid)
		if err != nil {
			return nil, err
		}
		if k.Alg != t.Method.Alg() {
			return nil, errors.New("the key is for another algorithm")
		}
		if _, ours := t.Method.(*SigningMethodMLDSA); IsMLDSA(k.Alg) && !ours {
			// Another package registered this name; only our method is
			// known to check the parameter set.
			return nil, errors.New("the key is for another algorithm")
		}
		return k.Key, nil
	}
}

// isAccessTokenType reports whether typ is the RFC 9068 access token type.
func isAccessTokenType(typ string) bool {
	return strings.EqualFold(typ, "at+jwt") || strings.EqualFold(typ, "application/at+jwt")
}

// Verify checks the token's signature, type, issuer, audience, lifetime and
// tenant and returns its content. An error wrapping ErrKeysUnavailable means
// the token could not be judged; any other error means it is invalid.
func (v *Verifier) Verify(ctx context.Context, raw string) (*AccessToken, error) {
	if len(raw) > MaxTokenSize {
		return nil, errors.New("token is too long")
	}
	if v.Issuer == "" || v.Audience == "" {
		return nil, errors.New("verifier has no issuer or audience")
	}
	var c claims
	tok, err := jwt.ParseWithClaims(raw, &c, keyFunc(ctx, v.Keys, isAccessTokenType),
		jwt.WithValidMethods(algorithms(v.Algorithms)),
		jwt.WithIssuer(v.Issuer),
		jwt.WithAudience(v.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(leeway),
	)
	if err != nil {
		return nil, err
	}

	t := &AccessToken{ClientID: c.ClientID, Scopes: c.Scope, Email: strings.ToLower(strings.TrimSpace(c.Email)),
		Expires: c.ExpiresAt.Time, Alg: tok.Method.Alg()}
	if t.Subject, err = uuid.Parse(c.Subject); err != nil {
		return nil, errors.New("invalid sub claim")
	}
	if t.TenantID, err = uuid.Parse(c.TenantID); err != nil {
		return nil, errors.New("invalid tid claim")
	}
	if t.ClientID == "" {
		return nil, errors.New("missing client_id claim")
	}
	if c.GrantID != "" {
		if t.GrantID, err = uuid.Parse(c.GrantID); err != nil || t.GrantID == uuid.Nil {
			return nil, errors.New("invalid grant_id claim")
		}
	} else if t.Subject.String() != t.ClientID {
		// Only a machine token, whose subject is the client itself, comes
		// without a grant.
		return nil, errors.New("missing grant_id claim")
	}
	if v.TenantID != uuid.Nil && t.TenantID != v.TenantID {
		return nil, ErrWrongTenant
	}
	return t, nil
}
