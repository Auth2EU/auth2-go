package verify_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Auth2EU/auth2-go/auth2test"
	"github.com/Auth2EU/auth2-go/verify"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func newVerifier(is *auth2test.Issuer) (*verify.Verifier, *verify.JWKS) {
	jwks := verify.NewJWKS(is.JWKSURL())
	jwks.MinRefresh = 0
	return &verify.Verifier{Issuer: is.URL, Audience: is.Audience, Keys: jwks}, jwks
}

func TestVerifyValidToken(t *testing.T) {
	is := auth2test.New(t)
	v, _ := newVerifier(is)
	grant, sub := uuid.New(), uuid.New()
	p, err := v.Verify(context.Background(), is.Token(auth2test.Claims{
		Subject: sub, GrantID: grant, ClientID: "c1", Scope: "offline_access shop:connect",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if p.GrantID != grant || p.Subject != sub || p.TenantID != is.TenantID || p.ClientID != "c1" {
		t.Errorf("principal = %+v", p)
	}
	if !p.HasScope("shop:connect") || p.HasScope("dashboard:access") {
		t.Errorf("scopes = %v", p.Scopes)
	}
}

// With a pinned tenant, a token whose tid names another one is refused
// (security review I-6).
func TestVerifyTenant(t *testing.T) {
	is := auth2test.New(t)
	v, _ := newVerifier(is)
	tok := is.Token(auth2test.Claims{})
	v.TenantID = is.TenantID
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("the pinned tenant: %v", err)
	}
	v.TenantID = uuid.New()
	if _, err := v.Verify(context.Background(), tok); !errors.Is(err, verify.ErrWrongTenant) {
		t.Fatalf("another tenant: %v", err)
	}
}

func TestVerifyEmail(t *testing.T) {
	is := auth2test.New(t)
	v, _ := newVerifier(is)
	p, err := v.Verify(context.Background(), is.Token(auth2test.Claims{Email: " Kari@Example.NO "}))
	if err != nil || p.Email != "kari@example.no" {
		t.Fatalf("email = %q, %v", p.Email, err)
	}
	p, err = v.Verify(context.Background(), is.Token(auth2test.Claims{}))
	if err != nil || p.Email != "" {
		t.Fatalf("no email = %q, %v", p.Email, err)
	}
}

func TestVerifyScopeArray(t *testing.T) {
	is := auth2test.New(t)
	v, _ := newVerifier(is)
	p, err := v.Verify(context.Background(), is.Token(auth2test.Claims{Mutate: func(m map[string]any) {
		m["scope"] = []string{"shop:connect"}
	}}))
	if err != nil || !p.HasScope("shop:connect") {
		t.Fatalf("scope array: %v %v", p, err)
	}
}

func TestVerifyRejects(t *testing.T) {
	is := auth2test.New(t)
	v, _ := newVerifier(is)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	cases := map[string]string{
		"wrong audience":   is.Token(auth2test.Claims{Audience: []string{"https://other.example"}}),
		"issuer audience":  is.Token(auth2test.Claims{Audience: []string{is.URL, "client"}}),
		"wrong issuer":     is.Token(auth2test.Claims{Issuer: "https://evil.example/t/example"}),
		"expired":          is.Token(auth2test.Claims{Expires: time.Now().Add(-time.Minute)}),
		"id token":         is.Token(auth2test.Claims{Type: "JWT"}),
		"unknown key":      is.Token(auth2test.Claims{Key: otherKey}),
		"no grant":         is.Token(auth2test.Claims{Mutate: func(m map[string]any) { delete(m, "grant_id") }}),
		"nil grant":        is.Token(auth2test.Claims{Mutate: func(m map[string]any) { m["grant_id"] = uuid.Nil.String() }}),
		"machine, bad sub": is.Token(auth2test.Claims{Machine: true, Mutate: func(m map[string]any) { m["sub"] = uuid.NewString() }}),
		"bad tenant":       is.Token(auth2test.Claims{Mutate: func(m map[string]any) { m["tid"] = "x" }}),
		"no client":        is.Token(auth2test.Claims{Mutate: func(m map[string]any) { delete(m, "client_id") }}),
		"no exp":           is.Token(auth2test.Claims{Mutate: func(m map[string]any) { delete(m, "exp") }}),
		"garbage":          "not.a.token",
		"tampered payload": tamper(is.Token(auth2test.Claims{})),
	}
	// HS256 signed with the public key bytes: the classic algorithm confusion.
	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"iss": is.URL, "aud": is.Audience, "exp": time.Now().Add(time.Hour).Unix()})
	hs.Header["typ"] = "at+jwt"
	hs.Header["kid"] = "x"
	cases["hs256"], _ = hs.SignedString([]byte("secret"))
	none := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{"iss": is.URL, "aud": is.Audience, "exp": time.Now().Add(time.Hour).Unix()})
	none.Header["typ"] = "at+jwt"
	cases["alg none"], _ = none.SignedString(jwt.UnsafeAllowNoneSignatureType)

	for name, tok := range cases {
		if _, err := v.Verify(context.Background(), tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func tamper(tok string) string {
	parts := strings.Split(tok, ".")
	parts[1] = parts[1][:len(parts[1])-2] + "AA"
	return strings.Join(parts, ".")
}

func TestJWKSRefreshOnRotation(t *testing.T) {
	is := auth2test.New(t)
	v, jwks := newVerifier(is)
	jwks.MinRefresh = time.Hour
	if _, err := v.Verify(context.Background(), is.Token(auth2test.Claims{})); err != nil {
		t.Fatal(err)
	}
	if n := is.Fetches(); n != 1 {
		t.Fatalf("fetches = %d", n)
	}
	// Cached: no new fetch.
	if _, err := v.Verify(context.Background(), is.Token(auth2test.Claims{})); err != nil || is.Fetches() != 1 {
		t.Fatalf("cached verify: %v, fetches %d", err, is.Fetches())
	}
	// A new key is only fetched once MinRefresh allows it.
	is.Rotate()
	if _, err := v.Verify(context.Background(), is.Token(auth2test.Claims{})); err == nil {
		t.Fatal("new key accepted before refresh was allowed")
	}
	jwks.MinRefresh = 0
	if _, err := v.Verify(context.Background(), is.Token(auth2test.Claims{})); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	if n := is.Fetches(); n != 2 {
		t.Errorf("fetches = %d, want 2", n)
	}
}

func TestJWKSUnavailable(t *testing.T) {
	jwks := verify.NewJWKS("http://127.0.0.1:1/jwks.json")
	jwks.Client.Timeout = time.Second
	if _, err := jwks.Key(context.Background(), "x"); !errors.Is(err, verify.ErrKeysUnavailable) {
		t.Fatalf("err = %v, want ErrKeysUnavailable", err)
	}
}

// within fails the test when fn takes longer than a second: it must not wait
// for the authorization server.
func within(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("%s waited for the JWKS fetch", what)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// releaseAfterFetch lets fetch number n go on shortly after it arrived, so
// that other requests have time to pile up behind it.
func releaseAfterFetch(is *auth2test.Issuer, n int, release func()) {
	for is.Fetches() < n {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	release()
}

// A caller that goes away must not cancel the fetch: otherwise anyone could
// keep the API from ever learning a rotated key, by sending tokens with a
// made-up key id and hanging up (security review R-3).
func TestJWKSFetchSurvivesItsCaller(t *testing.T) {
	is := auth2test.New(t)
	v, jwks := newVerifier(is)
	jwks.MinRefresh = time.Hour
	if _, err := v.Verify(context.Background(), is.Token(auth2test.Claims{})); err != nil {
		t.Fatal(err)
	}
	jwks.MinRefresh = 0
	_, forgedKey, _ := ed25519.GenerateKey(rand.Reader)
	forged := is.Token(auth2test.Claims{Key: forgedKey})
	is.Rotate()
	rotated := is.Token(auth2test.Claims{})

	release := is.Hold(t)
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { _, err := v.Verify(ctx, forged); errc <- err }()
	waitFor(t, "the fetch to start", func() bool { return is.Fetches() == 2 })
	jwks.MinRefresh = time.Hour // no second fetch for the rest of the test
	cancel()
	select {
	case err := <-errc:
		// Not knowing the keys is not the same as an invalid token.
		if !errors.Is(err, verify.ErrKeysUnavailable) {
			t.Fatalf("cancelled caller: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the cancelled caller kept waiting")
	}
	release()
	// The fetch the attacker started and abandoned still delivers the key.
	if _, err := v.Verify(context.Background(), rotated); err != nil {
		t.Fatalf("rotated key after an abandoned fetch: %v", err)
	}
	if n := is.Fetches(); n != 2 {
		t.Errorf("fetches = %d, want 2", n)
	}
}

// Tokens signed with a cached key are verified without waiting for a fetch
// that is in progress, and stale keys are refreshed in the background.
func TestJWKSServesCachedKeysDuringFetch(t *testing.T) {
	is := auth2test.New(t)
	v, jwks := newVerifier(is)
	valid := is.Token(auth2test.Claims{})
	if _, err := v.Verify(context.Background(), valid); err != nil {
		t.Fatal(err)
	}
	_, forgedKey, _ := ed25519.GenerateKey(rand.Reader)
	forged := is.Token(auth2test.Claims{Key: forgedKey})

	release := is.Hold(t)
	forgedDone := make(chan error, 1)
	go func() { _, err := v.Verify(context.Background(), forged); forgedDone <- err }()
	waitFor(t, "the fetch to start", func() bool { return is.Fetches() == 2 })
	within(t, "a token with a cached key", func() {
		if _, err := v.Verify(context.Background(), valid); err != nil {
			t.Errorf("valid token during a fetch: %v", err)
		}
	})
	release()
	// Keys loaded, key id not among them: the token is invalid.
	if err := <-forgedDone; !errors.Is(err, verify.ErrUnknownKey) || errors.Is(err, verify.ErrKeysUnavailable) {
		t.Fatalf("forged token: %v", err)
	}

	// Past the TTL the keys are refetched, without making the request wait.
	jwks.TTL = 0
	release = is.Hold(t)
	within(t, "a token with a stale cached key", func() {
		if _, err := v.Verify(context.Background(), valid); err != nil {
			t.Errorf("valid token with stale keys: %v", err)
		}
	})
	waitFor(t, "the background refresh", func() bool { return is.Fetches() == 3 })
	release()
}

// While no keys are loaded, all waiting requests share one fetch, and a
// failed fetch is not repeated before MinRefresh.
func TestJWKSSingleFlight(t *testing.T) {
	is := auth2test.New(t)
	v, jwks := newVerifier(is)
	jwks.MinRefresh = time.Hour
	tok := is.Token(auth2test.Claims{})
	all := func() []error {
		errs := make([]error, 20)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() { _, errs[i] = v.Verify(context.Background(), tok) })
		}
		wg.Wait()
		return errs
	}

	is.Fail(true)
	release := is.Hold(t)
	go releaseAfterFetch(is, 1, release)
	for _, err := range all() {
		if !errors.Is(err, verify.ErrKeysUnavailable) {
			t.Fatalf("with a failing JWKS: %v", err)
		}
	}
	// Still failing, and asked again at once: no new fetch.
	for _, err := range all() {
		if !errors.Is(err, verify.ErrKeysUnavailable) {
			t.Fatalf("after a failed fetch: %v", err)
		}
	}
	if n := is.Fetches(); n != 1 {
		t.Fatalf("fetches with a failing JWKS = %d, want 1", n)
	}

	is.Fail(false)
	jwks.MinRefresh = 0
	release = is.Hold(t)
	go releaseAfterFetch(is, 2, release)
	for _, err := range all() {
		if err != nil {
			t.Fatalf("once the JWKS works: %v", err)
		}
	}
	if n := is.Fetches(); n != 2 {
		t.Errorf("fetches = %d, want 2 (one shared by 20 requests)", n)
	}
}

// Keys that cannot be refreshed are not trusted for ever, and a key the
// authorization server withdrew is dropped at the next refresh.
func TestJWKSMaxAgeAndWithdrawnKeys(t *testing.T) {
	is := auth2test.New(t)
	v, jwks := newVerifier(is)
	old := is.Token(auth2test.Claims{})
	if _, err := v.Verify(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	// Auth2 is unreachable: the cached keys keep working ...
	is.Fail(true)
	jwks.TTL = 0
	if _, err := v.Verify(context.Background(), old); err != nil {
		t.Fatalf("cached key while the JWKS is down: %v", err)
	}
	// ... until they reach their maximum age.
	jwks.MaxAge = 20 * time.Millisecond
	time.Sleep(40 * time.Millisecond)
	waitFor(t, "the keys to expire", func() bool {
		_, err := v.Verify(context.Background(), old)
		return errors.Is(err, verify.ErrKeysUnavailable)
	})

	// Back up, with the old key withdrawn.
	is.Fail(false)
	jwks.TTL, jwks.MaxAge = time.Hour, 24*time.Hour
	is.Rotate()
	is.Retire()
	if _, err := v.Verify(context.Background(), is.Token(auth2test.Claims{})); err != nil {
		t.Fatalf("new key: %v", err)
	}
	if _, err := v.Verify(context.Background(), old); !errors.Is(err, verify.ErrUnknownKey) {
		t.Fatalf("token signed with a withdrawn key: %v", err)
	}
}

// A client credentials token has no grant, and its subject is the client.
func TestVerifyMachineToken(t *testing.T) {
	is := auth2test.New(t)
	v, _ := newVerifier(is)
	client := uuid.NewString()
	p, err := v.Verify(context.Background(), is.Token(auth2test.Claims{Machine: true, ClientID: client, Scope: "reports:read"}))
	if err != nil {
		t.Fatal(err)
	}
	if !p.IsMachine() || p.GrantID != uuid.Nil || p.Subject.String() != client {
		t.Fatalf("got %+v", p)
	}
	user, err := v.Verify(context.Background(), is.Token(auth2test.Claims{}))
	if err != nil || user.IsMachine() {
		t.Fatalf("user token: %v machine=%v", err, user != nil && user.IsMachine())
	}
}
