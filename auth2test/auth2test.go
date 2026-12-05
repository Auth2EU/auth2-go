// Package auth2test is a fake Auth2 tenant for tests: it publishes a
// discovery document and signing keys (Ed25519, and on request RSA and
// ML-DSA) and issues access and ID tokens like Auth2 does. Tests add the
// endpoints they need (token, userinfo) to Mux.
package auth2test

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/Auth2EU/auth2-go/verify"
)

// Issuer is a fake authorization server.
type Issuer struct {
	URL      string // the issuer identifier, also the base URL of its endpoints
	Audience string
	Server   *httptest.Server
	// Mux serves every request that is not for the discovery document or
	// the key set. Register handlers for the endpoints a test needs, such as
	// TokenEndpoint() or UserInfoEndpoint().
	Mux *http.ServeMux

	TenantID uuid.UUID

	mu      sync.Mutex
	keys    []ed25519.PrivateKey
	rsaKey  *rsa.PrivateKey
	mldsa   *mldsa.PrivateKey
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

// Retire withdraws every Ed25519 key but the current one from the JWKS.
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

// New starts an issuer with one Ed25519 signing key. Its Audience can be
// changed before the first token is signed.
func New(t testing.TB) *Issuer {
	t.Helper()
	is := &Issuer{Audience: "https://api.example.test", TenantID: uuid.New(), Mux: http.NewServeMux()}
	is.Rotate()
	is.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/.well-known/jwks.json"):
			is.serveJWKS(w)
		case r.URL.Path == strings.TrimPrefix(is.URL, is.Server.URL)+"/.well-known/openid-configuration":
			is.serveDiscovery(w)
		default:
			is.Mux.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(is.Server.Close)
	is.URL = is.Server.URL + "/t/example"
	return is
}

func (is *Issuer) serveJWKS(w http.ResponseWriter) {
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
	enc := base64.RawURLEncoding
	var keys []map[string]string
	for _, k := range is.keys {
		pub := k.Public().(ed25519.PublicKey)
		keys = append(keys, map[string]string{
			"kty": "OKP", "crv": "Ed25519", "alg": verify.AlgEdDSA, "use": "sig",
			"kid": KeyID(pub), "x": enc.EncodeToString(pub),
		})
	}
	if is.rsaKey != nil {
		pub := &is.rsaKey.PublicKey
		keys = append(keys, map[string]string{
			"kty": "RSA", "alg": verify.AlgRS256, "use": "sig", "kid": RSAKeyID(pub),
			"n": enc.EncodeToString(pub.N.Bytes()), "e": enc.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		})
	}
	// ML-DSA keys come last, as Auth2 publishes them.
	if is.mldsa != nil {
		pub := is.mldsa.PublicKey()
		keys = append(keys, map[string]string{
			"kty": "AKP", "alg": pub.Parameters().String(), "use": "sig", "kid": MLDSAKeyID(pub),
			"pub": enc.EncodeToString(pub.Bytes()),
		})
	}
	is.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
}

func (is *Issuer) serveDiscovery(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                         is.URL,
		"authorization_endpoint":                         is.URL + "/auth",
		"token_endpoint":                                 is.TokenEndpoint(),
		"userinfo_endpoint":                              is.UserInfoEndpoint(),
		"jwks_uri":                                       is.JWKSURL(),
		"device_authorization_endpoint":                  is.URL + "/device_authorization",
		"revocation_endpoint":                            is.URL + "/revoke",
		"end_session_endpoint":                           is.URL + "/end_session",
		"response_types_supported":                       []string{"code"},
		"code_challenge_methods_supported":               []string{"S256"},
		"scopes_supported":                               []string{"openid", "profile", "email", "offline_access"},
		"id_token_signing_alg_values_supported":          verify.DefaultAlgorithms(),
		"authorization_response_iss_parameter_supported": true,
	})
}

// JWKSURL is where the issuer publishes its keys.
func (is *Issuer) JWKSURL() string { return is.URL + "/.well-known/jwks.json" }

// TokenEndpoint is the token endpoint named in the discovery document. Its
// path is the pattern to register a handler for in Mux.
func (is *Issuer) TokenEndpoint() string { return is.URL + "/token" }

// UserInfoEndpoint is the userinfo endpoint named in the discovery document.
func (is *Issuer) UserInfoEndpoint() string { return is.URL + "/auth/userinfo" }

// Path returns the path of one of the issuer's URLs, for registering a
// handler in Mux.
func (is *Issuer) Path(url string) string { return strings.TrimPrefix(url, is.Server.URL) }

// KeyID derives a key id the way Auth2 does (RFC 7638 thumbprint).
func KeyID(pub ed25519.PublicKey) string {
	x := base64.RawURLEncoding.EncodeToString(pub)
	return thumbprint(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`)
}

// RSAKeyID is the RFC 7638 thumbprint of an RSA key.
func RSAKeyID(pub *rsa.PublicKey) string {
	enc := base64.RawURLEncoding
	return thumbprint(`{"e":"` + enc.EncodeToString(big.NewInt(int64(pub.E)).Bytes()) + `","kty":"RSA","n":"` + enc.EncodeToString(pub.N.Bytes()) + `"}`)
}

// MLDSAKeyID is the RFC 7638 thumbprint of an ML-DSA key (RFC 9964 §6).
func MLDSAKeyID(pub *mldsa.PublicKey) string {
	return thumbprint(`{"alg":"` + pub.Parameters().String() + `","kty":"AKP","pub":"` + base64.RawURLEncoding.EncodeToString(pub.Bytes()) + `"}`)
}

func thumbprint(canonical string) string {
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Rotate adds a new current Ed25519 signing key (older keys stay
// published).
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

// EnableRS256 gives the issuer an RSA key (published from now on) and
// returns it.
func (is *Issuer) EnableRS256() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	is.mu.Lock()
	defer is.mu.Unlock()
	is.rsaKey = key
	return key
}

// EnableMLDSA gives the issuer an ML-DSA key for alg (verify.AlgMLDSA44,
// 65 or 87), published from now on, and returns it.
func (is *Issuer) EnableMLDSA(alg string) *mldsa.PrivateKey {
	var params mldsa.Parameters
	switch alg {
	case verify.AlgMLDSA44:
		params = mldsa.MLDSA44()
	case verify.AlgMLDSA65:
		params = mldsa.MLDSA65()
	case verify.AlgMLDSA87:
		params = mldsa.MLDSA87()
	default:
		panic("auth2test: not an ML-DSA algorithm: " + alg)
	}
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		panic(err)
	}
	is.mu.Lock()
	defer is.mu.Unlock()
	is.mldsa = key
	return key
}

// sign signs claims with the issuer's key for alg ("" is EdDSA); edKey
// replaces the current Ed25519 key when set.
func (is *Issuer) sign(alg, typ string, edKey ed25519.PrivateKey, claims jwt.MapClaims) string {
	is.mu.Lock()
	var (
		method jwt.SigningMethod
		key    any
		kid    string
	)
	switch {
	case alg == "" || alg == verify.AlgEdDSA:
		k := is.keys[0]
		if edKey != nil {
			k = edKey
		}
		method, key, kid = jwt.SigningMethodEdDSA, k, KeyID(k.Public().(ed25519.PublicKey))
	case alg == verify.AlgRS256:
		if is.rsaKey == nil {
			is.mu.Unlock()
			panic("auth2test: call EnableRS256 first")
		}
		method, key, kid = jwt.SigningMethodRS256, is.rsaKey, RSAKeyID(&is.rsaKey.PublicKey)
	case verify.IsMLDSA(alg):
		if is.mldsa == nil || is.mldsa.PublicKey().Parameters().String() != alg {
			is.mu.Unlock()
			panic("auth2test: call EnableMLDSA(" + alg + ") first")
		}
		method, key, kid = jwt.GetSigningMethod(alg), is.mldsa, MLDSAKeyID(is.mldsa.PublicKey())
	default:
		is.mu.Unlock()
		panic("auth2test: unknown algorithm " + alg)
	}
	is.mu.Unlock()
	tok := jwt.NewWithClaims(method, claims)
	tok.Header["kid"] = kid
	if typ != "" {
		tok.Header["typ"] = typ
	}
	s, err := tok.SignedString(key)
	if err != nil {
		panic(err)
	}
	return s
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
	// Alg is the signature algorithm; "" is EdDSA. RS256 and ML-DSA need
	// EnableRS256 or EnableMLDSA first.
	Alg string
	// Machine makes a client credentials token, as Auth2 issues to an
	// application for itself: no grant_id, and the subject is the client id.
	Machine bool
	// Mutate can change the claims map before signing.
	Mutate func(map[string]any)
	// Key signs instead of the current Ed25519 key.
	Key ed25519.PrivateKey
}

// Token signs an access token.
func (is *Issuer) Token(c Claims) string {
	now := time.Now()
	if c.Machine {
		if c.ClientID == "" {
			c.ClientID = uuid.NewString()
		}
		c.Subject = uuid.MustParse(c.ClientID)
	}
	if c.Subject == uuid.Nil {
		c.Subject = uuid.New()
	}
	if c.GrantID == uuid.Nil && !c.Machine {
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
		"scope": c.Scope, "client_id": c.ClientID, "tid": is.TenantID.String(),
	}
	if !c.Machine {
		claims["grant_id"] = c.GrantID.String()
	}
	if c.Email != "" {
		claims["email"] = c.Email
	}
	if c.Mutate != nil {
		c.Mutate(claims)
	}
	return is.sign(c.Alg, c.Type, c.Key, claims)
}

// IDClaims are the ID token claims; zero values get sensible defaults.
type IDClaims struct {
	// Subject defaults to a new UUID.
	Subject string
	// ClientID is the audience and authorized party (required).
	ClientID string
	Nonce    string
	Issuer   string
	Expires  time.Time
	// Type is the typ header; "" sends "JWT" as Auth2 does.
	Type string
	// Alg is the signature algorithm; "" is EdDSA.
	Alg string
	// Extra claims, such as name, email or birthdate.
	Extra map[string]any
	// Mutate can change the claims map before signing.
	Mutate func(map[string]any)
}

// IDToken signs an ID token as Auth2 does.
func (is *Issuer) IDToken(c IDClaims) string {
	now := time.Now()
	if c.Subject == "" {
		c.Subject = uuid.NewString()
	}
	if c.Issuer == "" {
		c.Issuer = is.URL
	}
	if c.Expires.IsZero() {
		c.Expires = now.Add(time.Hour)
	}
	if c.Type == "" {
		c.Type = "JWT"
	}
	claims := jwt.MapClaims{
		"iss": c.Issuer, "sub": c.Subject, "aud": []string{c.ClientID}, "azp": c.ClientID,
		"exp": c.Expires.Unix(), "iat": now.Unix(), "nbf": now.Unix(), "tid": is.TenantID.String(),
	}
	if c.Nonce != "" {
		claims["nonce"] = c.Nonce
	}
	for k, v := range c.Extra {
		claims[k] = v
	}
	if c.Mutate != nil {
		c.Mutate(claims)
	}
	return is.sign(c.Alg, c.Type, nil, claims)
}
