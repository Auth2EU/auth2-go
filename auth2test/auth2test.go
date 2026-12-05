// Package auth2test is a fake Auth2 tenant for tests: it publishes signing
// keys and issues access tokens like Auth2 does.
package auth2test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Issuer is a fake authorization server with a JWKS endpoint.
type Issuer struct {
	URL      string // the issuer identifier, also the JWKS base URL
	Audience string
	Server   *httptest.Server

	TenantID uuid.UUID

	mu      sync.Mutex
	keys    []ed25519.PrivateKey
	fetches int
	gate    chan struct{}
	failing bool
}

// Hold makes JWKS requests wait until the returned function is called (or
// the test ends), like an authorization server that is slow to answer.
func (is *Issuer) Hold(t testing.TB) (release func()) {
	gate := make(chan struct{})
	is.mu.Lock()
	is.gate = gate
	is.mu.Unlock()
	var once sync.Once
	release = func() {
		once.Do(func() {
			is.mu.Lock()
			is.gate = nil
			is.mu.Unlock()
			close(gate)
		})
	}
	t.Cleanup(release)
	return release
}

// Fail makes JWKS requests answer 503 (or work again).
func (is *Issuer) Fail(failing bool) {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.failing = failing
}

// Retire withdraws every key but the current one from the JWKS.
func (is *Issuer) Retire() {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.keys = is.keys[:1]
}

// Fetches returns how often the JWKS was fetched.
func (is *Issuer) Fetches() int {
	is.mu.Lock()
	defer is.mu.Unlock()
	return is.fetches
}

// New starts an issuer with one signing key. Its Audience can be changed
// before the first token is signed.
func New(t testing.TB) *Issuer {
	t.Helper()
	is := &Issuer{Audience: "https://api.example.test", TenantID: uuid.New()}
	is.Rotate()
	is.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/.well-known/jwks.json") {
			http.NotFound(w, r)
			return
		}
		is.mu.Lock()
		is.fetches++
		gate := is.gate
		is.mu.Unlock()
		if gate != nil {
			<-gate
		}
		is.mu.Lock()
		if is.failing {
			is.mu.Unlock()
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		var keys []map[string]string
		for _, k := range is.keys {
			pub := k.Public().(ed25519.PublicKey)
			keys = append(keys, map[string]string{
				"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
				"kid": KeyID(pub), "x": base64.RawURLEncoding.EncodeToString(pub),
			})
		}
		is.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	t.Cleanup(is.Server.Close)
	is.URL = is.Server.URL + "/t/example"
	return is
}

// JWKSURL is where the issuer publishes its keys.
func (is *Issuer) JWKSURL() string { return is.URL + "/.well-known/jwks.json" }

// KeyID derives a key id the way Auth2 does (RFC 7638 thumbprint).
func KeyID(pub ed25519.PublicKey) string {
	x := base64.RawURLEncoding.EncodeToString(pub)
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Rotate adds a new current signing key (older keys stay published).
func (is *Issuer) Rotate() ed25519.PrivateKey {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	is.mu.Lock()
	defer is.mu.Unlock()
	is.keys = append([]ed25519.PrivateKey{priv}, is.keys...)
	return priv
}

// Claims are the access token claims; zero values get sensible defaults.
type Claims struct {
	Subject  uuid.UUID
	GrantID  uuid.UUID
	ClientID string
	Scope    string
	// Email is added as the email claim when set.
	Email    string
	Audience []string
	Issuer   string
	Expires  time.Time
	Type     string
	// Mutate can change the claims map before signing.
	Mutate func(map[string]any)
	// Key signs instead of the current key.
	Key ed25519.PrivateKey
}

// Token signs an access token.
func (is *Issuer) Token(c Claims) string {
	is.mu.Lock()
	key := is.keys[0]
	is.mu.Unlock()
	if c.Key != nil {
		key = c.Key
	}
	now := time.Now()
	if c.Subject == uuid.Nil {
		c.Subject = uuid.New()
	}
	if c.GrantID == uuid.Nil {
		c.GrantID = uuid.New()
	}
	if c.ClientID == "" {
		c.ClientID = uuid.NewString()
	}
	if c.Audience == nil {
		c.Audience = []string{is.Audience}
	}
	if c.Issuer == "" {
		c.Issuer = is.URL
	}
	if c.Expires.IsZero() {
		c.Expires = now.Add(15 * time.Minute)
	}
	if c.Type == "" {
		c.Type = "at+jwt"
	}
	claims := jwt.MapClaims{
		"iss": c.Issuer, "sub": c.Subject.String(), "aud": c.Audience,
		"exp": c.Expires.Unix(), "iat": now.Unix(), "nbf": now.Unix(), "jti": uuid.NewString(),
		"scope": c.Scope, "client_id": c.ClientID, "tid": is.TenantID.String(), "grant_id": c.GrantID.String(),
	}
	if c.Email != "" {
		claims["email"] = c.Email
	}
	if c.Mutate != nil {
		c.Mutate(claims)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = KeyID(key.Public().(ed25519.PublicKey))
	tok.Header["typ"] = c.Type
	s, err := tok.SignedString(key)
	if err != nil {
		panic(err)
	}
	return s
}
