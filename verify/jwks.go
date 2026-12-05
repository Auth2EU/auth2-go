// Package verify verifies access tokens issued by Auth2, for the APIs
// (resource servers) that receive them: it loads the tenant's signing keys
// and checks a token's signature, type, issuer, audience, lifetime and
// tenant.
//
//	v := &verify.Verifier{
//		Issuer:   "https://id.auth2.eu/t/example",
//		Audience: "https://api.example.com",
//		Keys:     verify.NewJWKS(verify.JWKSURL("https://id.auth2.eu/t/example")),
//	}
//	tok, err := v.Verify(ctx, bearer)
//
// What the scopes mean is up to the API.
package verify

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// JWKS fetches and caches the authorization server's Ed25519 signing keys.
//
//   - A key that is cached is returned at once; no request waits for Auth2.
//     Once the keys are older than TTL they are refetched in the background.
//   - An unknown key id triggers a fetch, so key rotation at Auth2 needs no
//     restart here. Fetches start at most once per MinRefresh, whether the
//     last one worked or not, and all requests waiting for keys share one
//     fetch.
//   - A fetch runs on its own context with its own timeout. A caller that
//     goes away (anyone can send a token with a made-up key id and hang up)
//     neither cancels it nor holds a lock.
//   - Keys that could not be refreshed for MaxAge are no longer trusted.
type JWKS struct {
	URL        string
	Client     *http.Client
	TTL        time.Duration // age at which cached keys are refetched in the background
	MinRefresh time.Duration // minimum time between the starts of two fetches
	MaxAge     time.Duration // age at which cached keys are no longer trusted
	// FetchTimeout bounds one fetch.
	FetchTimeout time.Duration

	mu       sync.Mutex
	keys     map[string]ed25519.PublicKey
	fetched  time.Time // when keys were fetched
	tried    time.Time // when the last fetch started
	lastErr  error     // why the last finished fetch failed; nil when it worked
	inflight *fetchCall
}

// fetchCall is a fetch in progress, shared by everyone waiting for it.
type fetchCall struct {
	done chan struct{}
	err  error
}

// JWKSURL is where the tenant with this issuer publishes its signing keys.
func JWKSURL(issuer string) string {
	return strings.TrimRight(issuer, "/") + "/.well-known/jwks.json"
}

// NewJWKS returns a cache for the key set at url.
func NewJWKS(url string) *JWKS {
	return &JWKS{
		URL:          url,
		Client:       &http.Client{Timeout: 10 * time.Second},
		TTL:          time.Hour,
		MinRefresh:   30 * time.Second,
		MaxAge:       24 * time.Hour,
		FetchTimeout: 10 * time.Second,
	}
}

// ErrUnknownKey means the key set is loaded and current, and the token's key
// id is not in it: the token is invalid.
var ErrUnknownKey = errors.New("unknown signing key")

// ErrKeysUnavailable means the signing keys could not be loaded, so nothing
// can be said about the token. It is a fault on our side or Auth2's, not the
// caller's.
var ErrKeysUnavailable = errors.New("signing keys are unavailable")

// Key returns the public key with id kid. It fails with ErrUnknownKey when
// the loaded key set does not have it, and with an error wrapping
// ErrKeysUnavailable when the keys cannot be loaded.
func (j *JWKS) Key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	j.mu.Lock()
	now := time.Now()
	usable := j.keys != nil && (j.MaxAge <= 0 || now.Sub(j.fetched) <= j.MaxAge)
	if usable {
		if key, ok := j.keys[kid]; ok {
			if now.Sub(j.fetched) > j.TTL {
				j.refreshLocked(now) // in the background; this request does not wait
			}
			j.mu.Unlock()
			return key, nil
		}
	}
	// The key is unknown, or there are no keys to trust: only a fetch can
	// tell whether the token is good.
	call := j.refreshLocked(now)
	if call == nil {
		// A fetch started less than MinRefresh ago and has finished.
		lastErr := j.lastErr
		j.mu.Unlock()
		if usable && lastErr == nil {
			return nil, ErrUnknownKey
		}
		if lastErr == nil {
			lastErr = errors.New("the keys are too old")
		}
		return nil, fmt.Errorf("%w: %w", ErrKeysUnavailable, lastErr)
	}
	j.mu.Unlock()

	select {
	case <-call.done:
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", ErrKeysUnavailable, ctx.Err())
	}
	if call.err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeysUnavailable, call.err)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if key, ok := j.keys[kid]; ok {
		return key, nil
	}
	return nil, ErrUnknownKey
}

// refreshLocked returns the fetch in progress, starting one unless the last
// one started less than MinRefresh ago; then it returns nil. The caller
// holds j.mu.
func (j *JWKS) refreshLocked(now time.Time) *fetchCall {
	if j.inflight != nil {
		return j.inflight
	}
	if !j.tried.IsZero() && now.Sub(j.tried) < j.MinRefresh {
		return nil
	}
	call := &fetchCall{done: make(chan struct{})}
	j.inflight, j.tried = call, now
	go func() {
		timeout := j.FetchTimeout
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		// Not the context of the request that happened to start it.
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		keys, err := j.fetch(ctx)

		j.mu.Lock()
		if err == nil {
			j.keys, j.fetched = keys, time.Now()
		}
		// On a failed fetch the keys we have stay in use, until MaxAge.
		j.lastErr, j.inflight, call.err = err, nil, err
		j.mu.Unlock()
		close(call.done)
	}()
	return call
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Use string `json:"use"`
	Alg string `json:"alg"`
}

func (j *JWKS) fetch(ctx context.Context) (map[string]ed25519.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := j.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch jwks: status %d", res.StatusCode)
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			continue
		}
		keys[k.Kid] = ed25519.PublicKey(x)
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks has no Ed25519 signing keys")
	}
	return keys, nil
}
