package auth2

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// A machine client is an application that acts for itself, without a user: a
// backend that calls an API or Auth2's Management API. It gets access tokens
// with the client credentials grant and authenticates with private_key_jwt
// (RFC 7523): a short-lived JWT signed with its own Ed25519 key, of which
// Auth2 knows only the public half. There is no client secret.

const (
	clientCredentialsGrant = "client_credentials"
	clientAssertionType    = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// clientAssertionTyp is the typ header Auth2 requires of a client
	// assertion.
	clientAssertionTyp = "client-authentication+jwt"
	// assertionLifetime is how long a client assertion is valid. Each is
	// used for one request, so a minute is plenty; Auth2 allows five.
	assertionLifetime = time.Minute
)

// MachineClient gets access tokens for a machine client. It is safe for
// concurrent use; set its fields before the first call.
type MachineClient struct {
	// Client names the tenant (Issuer) and the machine client (ClientID).
	// Its Resource is not used: every token request names its own.
	Client *Client
	// Key is the client's private key. Its public half is registered for
	// the client in Auth2.
	Key ed25519.PrivateKey
	// Now is the clock; nil means time.Now.
	Now func() time.Time

	mu     sync.Mutex
	tokens map[string]cachedToken // by resource and scope
}

type cachedToken struct {
	token   string
	expires time.Time
}

func (m *MachineClient) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// ParseEd25519PrivateKey reads an Ed25519 private key in PEM (PKCS #8, as
// "openssl genpkey -algorithm ed25519" writes it). Any other key is refused.
func ParseEd25519PrivateKey(pemBytes []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("auth2: the key must be a PEM block of type PRIVATE KEY (PKCS #8)")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("auth2: the key is not a PKCS #8 private key")
	}
	ed, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("auth2: the key must be an Ed25519 key")
	}
	return ed, nil
}

// KeyID returns the RFC 7638 thumbprint of an Ed25519 public key: the kid
// Auth2 knows the key by.
func KeyID(pub ed25519.PublicKey) string {
	x := base64.RawURLEncoding.EncodeToString(pub)
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// assertion signs a client assertion for the tenant.
func (m *MachineClient) assertion() (string, error) {
	if len(m.Key) != ed25519.PrivateKeySize {
		return "", errors.New("auth2: the machine client has no Ed25519 key")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	now := m.now()
	header, _ := json.Marshal(map[string]string{
		"alg": "EdDSA", "typ": clientAssertionTyp, "kid": KeyID(m.Key.Public().(ed25519.PublicKey)),
	})
	claims, _ := json.Marshal(map[string]any{
		"iss": m.Client.ClientID,
		"sub": m.Client.ClientID,
		// The issuer identifier, and nothing else, is the audience.
		"aud": strings.TrimRight(m.Client.Issuer, "/"),
		"jti": hex.EncodeToString(id[:]),
		"iat": now.Unix(),
		"exp": now.Add(assertionLifetime).Unix(),
	})
	enc := base64.RawURLEncoding
	signed := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	return signed + "." + enc.EncodeToString(ed25519.Sign(m.Key, []byte(signed))), nil
}

// Token asks Auth2 for an access token for resource (the identifier of the
// API it is for) with the given scopes; with none, Auth2 grants every scope
// the client is allowed for that resource.
func (m *MachineClient) Token(ctx context.Context, resource string, scopes ...string) (*Token, error) {
	meta, err := m.Client.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	assertion, err := m.assertion()
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":            {clientCredentialsGrant},
		"client_assertion_type": {clientAssertionType},
		"client_assertion":      {assertion},
		"resource":              {resource},
	}
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}
	var tok Token
	if err := m.Client.post(ctx, meta.TokenEndpoint, form, &tok); err != nil {
		return nil, fmt.Errorf("client credentials: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, errors.New("client credentials: the answer has no access token")
	}
	return &tok, nil
}

// Access returns a valid access token for resource and scopes, asking for a
// new one shortly before the cached one expires. force asks for a new one
// regardless, for use after the API answered 401.
func (m *MachineClient) Access(ctx context.Context, force bool, resource string, scopes ...string) (string, error) {
	key := resource + " " + strings.Join(scopes, " ")
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.tokens[key]; ok && !force && m.now().Add(30*time.Second).Before(c.expires) {
		return c.token, nil
	}
	tok, err := m.Token(ctx, resource, scopes...)
	if err != nil {
		return "", err
	}
	expires := tok.ExpiresIn
	if expires <= 0 {
		expires = 60
	}
	if m.tokens == nil {
		m.tokens = map[string]cachedToken{}
	}
	m.tokens[key] = cachedToken{token: tok.AccessToken, expires: m.now().Add(time.Duration(expires) * time.Second)}
	return tok.AccessToken, nil
}
