package verify

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// IDToken is the verified content of an OpenID Connect ID token.
type IDToken struct {
	// Subject identifies the user at the issuer; it never changes. Together
	// with the issuer it is the user's identity: key accounts on both.
	Subject  string
	Issuer   string
	Audience []string
	Expires  time.Time
	IssuedAt time.Time
	// AuthTime is when the user signed in; zero when the token does not say.
	AuthTime time.Time
	Nonce    string
	// TenantID is Auth2's tid claim: the tenant that owns the application.
	TenantID string
	// AMR lists how the user signed in (RFC 8176), e.g. "pop" for a passkey.
	AMR []string
	// ACR is the authentication context class, e.g. "phr" for a
	// phishing-resistant sign-in.
	ACR string
	// Alg is the algorithm the token was signed with.
	Alg string

	payload []byte
}

// Claims decodes all the token's claims into v, for claims this type does
// not have, such as name, email or roles.
func (t *IDToken) Claims(v any) error {
	return json.Unmarshal(t.payload, v)
}

type idClaims struct {
	Nonce    string   `json:"nonce"`
	AZP      string   `json:"azp"`
	AuthTime *float64 `json:"auth_time"`
	TenantID string   `json:"tid"`
	AMR      []string `json:"amr"`
	ACR      string   `json:"acr"`
	jwt.RegisteredClaims
}

// IDTokenVerifier validates ID tokens (OpenID Connect Core §3.1.3.7) for one
// application.
type IDTokenVerifier struct {
	// Issuer is the tenant's issuer identifier, exactly as in its discovery
	// document.
	Issuer string
	// ClientID is the application's client_id; the token must be for it.
	ClientID string
	Keys     KeySource
	// Algorithms are the signature algorithms accepted; empty means
	// DefaultAlgorithms. An application that has chosen one algorithm in
	// Auth2 can list only that one.
	Algorithms []string
}

// ErrNonce means the token's nonce is not the one the sign-in sent.
var ErrNonce = errors.New("ID token nonce does not match")

// isIDTokenType accepts an ID token's typ: absent or "JWT". Access tokens
// (at+jwt) and other typed JWTs are refused, so one kind of token cannot be
// passed off as the other.
func isIDTokenType(typ string) bool {
	return typ == "" || strings.EqualFold(typ, "JWT")
}

// Verify checks the token's signature, type, issuer, audience, authorized
// party, lifetime and nonce, and returns its content. nonce is the value the
// application sent in the authentication request; the token must carry it.
// Pass "" only for an ID token that was not the answer to such a request
// (for example one from a refresh), which must then carry no nonce either.
func (v *IDTokenVerifier) Verify(ctx context.Context, raw, nonce string) (*IDToken, error) {
	if len(raw) > MaxTokenSize {
		return nil, errors.New("token is too long")
	}
	if v.Issuer == "" || v.ClientID == "" {
		return nil, errors.New("verifier has no issuer or client id")
	}
	var c idClaims
	tok, err := jwt.ParseWithClaims(raw, &c, keyFunc(ctx, v.Keys, isIDTokenType),
		jwt.WithValidMethods(algorithms(v.Algorithms)),
		jwt.WithIssuer(v.Issuer),
		jwt.WithAudience(v.ClientID),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(leeway),
	)
	if err != nil {
		return nil, err
	}
	if c.IssuedAt == nil {
		return nil, errors.New("ID token has no iat claim")
	}
	if c.Subject == "" {
		return nil, errors.New("ID token has no sub claim")
	}
	// With more than one audience the authorized party must be this
	// application; when present at all it must be.
	if (len(c.Audience) > 1 || c.AZP != "") && c.AZP != v.ClientID {
		return nil, errors.New("ID token azp is not this application")
	}
	if subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 {
		return nil, ErrNonce
	}

	parts := strings.Split(raw, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("ID token payload is not base64url")
	}
	t := &IDToken{
		Subject:  c.Subject,
		Issuer:   c.Issuer,
		Audience: slices.Clone([]string(c.Audience)),
		Expires:  c.ExpiresAt.Time,
		IssuedAt: c.IssuedAt.Time,
		Nonce:    c.Nonce,
		TenantID: c.TenantID,
		AMR:      c.AMR,
		ACR:      c.ACR,
		Alg:      tok.Method.Alg(),
		payload:  payload,
	}
	if c.AuthTime != nil {
		t.AuthTime = time.Unix(int64(*c.AuthTime), 0)
	}
	return t, nil
}
