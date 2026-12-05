package auth2_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/Auth2EU/auth2-go"
)

// server is a fake Auth2 tenant: discovery plus scripted answers of the
// device authorization, token and revocation endpoints.
type server struct {
	t   *testing.T
	srv *httptest.Server

	mu          sync.Mutex
	discoveries int
	discoverErr bool // discovery answers 503
	noRevoke    bool // discovery has no revocation endpoint
	device      map[string]any
	answers     []answer // token endpoint answers, in order; the last one repeats
	forms       []url.Values
	revoked     []url.Values
}

type answer struct {
	status int
	body   map[string]any
}

func newServer(t *testing.T) (*server, *auth2.Client) {
	t.Helper()
	s := &server{t: t}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	c := &auth2.Client{
		Issuer: s.srv.URL + "/t/example/", ClientID: "client-1", Resource: "https://api.example.test", UserAgent: "auth2-test/1",
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	return s, c
}

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.UserAgent() != "auth2-test/1" {
		s.t.Errorf("%s: User-Agent %q", r.URL.Path, r.UserAgent())
	}
	_ = r.ParseForm()
	base := s.srv.URL + "/t/example"
	write := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch r.URL.Path {
	case "/t/example/.well-known/openid-configuration":
		s.discoveries++
		if s.discoverErr {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		m := map[string]string{"issuer": base, "token_endpoint": base + "/token", "device_authorization_endpoint": base + "/device_authorization"}
		if !s.noRevoke {
			m["revocation_endpoint"] = base + "/revoke"
		}
		write(200, m)
	case "/t/example/device_authorization":
		s.forms = append(s.forms, r.PostForm)
		write(200, s.device)
	case "/t/example/token":
		s.forms = append(s.forms, r.PostForm)
		a := s.answers[0]
		if len(s.answers) > 1 {
			s.answers = s.answers[1:]
		}
		write(a.status, a.body)
	case "/t/example/revoke":
		s.revoked = append(s.revoked, r.PostForm)
		w.WriteHeader(200)
	default:
		http.NotFound(w, r)
	}
}

func oauthErr(code string) answer { return answer{400, map[string]any{"error": code}} }

func tokens(access, refresh string) answer {
	return answer{200, map[string]any{"access_token": access, "refresh_token": refresh, "expires_in": 300, "scope": "offline_access example:read"}}
}

func TestDeviceFlow(t *testing.T) {
	s, c := newServer(t)
	s.device = map[string]any{"device_code": "dev-1", "user_code": "ABCD-EFGH", "verification_uri": "https://id.example/activate"}
	s.answers = []answer{oauthErr("authorization_pending"), oauthErr("slow_down"), tokens("at-1", "rt-1")}
	var waits []time.Duration
	c.Sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }

	d, err := c.StartDevice(context.Background(), auth2.DeviceRequest{Scope: "offline_access example:read", DeviceName: "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	// Missing fields get the defaults of RFC 8628.
	if d.UserCode != "ABCD-EFGH" || d.VerificationURIComplete != d.VerificationURI || d.Interval != 5 || d.ExpiresIn != 600 {
		t.Errorf("device authorization = %+v", d)
	}
	if f := s.forms[0]; f.Get("client_id") != "client-1" || f.Get("scope") != "offline_access example:read" || f.Get("resource") != "https://api.example.test" || f.Get("device_name") != "laptop" {
		t.Errorf("device request = %v", f)
	}

	tok, err := c.PollDevice(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "at-1" || tok.RefreshToken != "rt-1" || tok.ExpiresIn != 300 || tok.Scope != "offline_access example:read" {
		t.Errorf("token = %+v", tok)
	}
	if f := s.forms[1]; f.Get("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" || f.Get("device_code") != "dev-1" || f.Get("client_id") != "client-1" {
		t.Errorf("token request = %v", f)
	}
	// slow_down adds five seconds to every later wait.
	if len(waits) != 3 || waits[0] != 5*time.Second || waits[1] != 5*time.Second || waits[2] != 10*time.Second {
		t.Errorf("waits = %v", waits)
	}
	if s.discoveries != 1 {
		t.Errorf("discovery was fetched %d times", s.discoveries)
	}
}

func TestPollDeviceEnds(t *testing.T) {
	s, c := newServer(t)
	d := &auth2.DeviceAuth{DeviceCode: "dev-1", Interval: 1, ExpiresIn: 600}

	for _, code := range []string{auth2.CodeAccessDenied, auth2.CodeExpiredToken, "invalid_client"} {
		s.answers = []answer{oauthErr(code)}
		if _, err := c.PollDevice(context.Background(), d); !auth2.IsCode(err, code) {
			t.Errorf("%s: %v", code, err)
		}
	}

	// The code's own lifetime ends the polling too, even when the server
	// keeps answering authorization_pending.
	s.answers = []answer{oauthErr("authorization_pending")}
	if _, err := c.PollDevice(context.Background(), &auth2.DeviceAuth{DeviceCode: "dev-1", Interval: 1, ExpiresIn: -1}); !auth2.IsCode(err, auth2.CodeExpiredToken) {
		t.Errorf("expired locally: %v", err)
	}

	// A cancelled context stops the waiting.
	stop := errors.New("stopped")
	c.Sleep = func(context.Context, time.Duration) error { return stop }
	if _, err := c.PollDevice(context.Background(), d); !errors.Is(err, stop) {
		t.Errorf("cancelled: %v", err)
	}

	c.Sleep = func(context.Context, time.Duration) error { return nil }
	s.answers = []answer{{200, map[string]any{"token_type": "Bearer"}}}
	if _, err := c.PollDevice(context.Background(), d); err == nil {
		t.Error("an answer without an access token was accepted")
	}
}

// Network errors while polling are retried: the user may still approve.
func TestPollDeviceRetriesNetworkErrors(t *testing.T) {
	s, c := newServer(t)
	s.answers = []answer{tokens("at-1", "rt-1")}
	if _, err := c.Metadata(context.Background()); err != nil {
		t.Fatal(err)
	}
	failures := 2
	c.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if failures > 0 {
			failures--
			return nil, errors.New("connection reset")
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	tok, err := c.PollDevice(context.Background(), &auth2.DeviceAuth{DeviceCode: "dev-1", Interval: 1, ExpiresIn: 600})
	if err != nil || tok.AccessToken != "at-1" || failures != 0 {
		t.Fatalf("token %+v, %v, %d failures left", tok, err, failures)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRefreshAndRevoke(t *testing.T) {
	s, c := newServer(t)
	s.answers = []answer{tokens("at-2", "rt-2")}
	tok, err := c.Refresh(context.Background(), "rt-1")
	if err != nil || tok.AccessToken != "at-2" || tok.RefreshToken != "rt-2" {
		t.Fatalf("refresh = %+v, %v", tok, err)
	}
	if f := s.forms[0]; f.Get("grant_type") != "refresh_token" || f.Get("refresh_token") != "rt-1" || f.Get("client_id") != "client-1" || f.Get("resource") != "https://api.example.test" {
		t.Errorf("refresh request = %v", f)
	}

	s.answers = []answer{{400, map[string]any{"error": "invalid_grant", "error_description": "the grant was revoked"}}}
	_, err = c.Refresh(context.Background(), "rt-old")
	var oe *auth2.Error
	if !errors.As(err, &oe) || oe.Code != auth2.CodeInvalidGrant || oe.Status != 400 || oe.Error() != "authorization server: invalid_grant: the grant was revoked" {
		t.Errorf("invalid grant: %v", err)
	}
	// An error answer that is not OAuth's JSON.
	s.answers = []answer{{502, nil}}
	if _, err = c.Refresh(context.Background(), "rt-1"); !auth2.IsCode(err, "invalid_response") || err.Error() != "authorization server: invalid_response (HTTP 502)" {
		t.Errorf("bad gateway: %v", err)
	}

	if err := c.Revoke(context.Background(), "rt-2"); err != nil {
		t.Fatal(err)
	}
	if len(s.revoked) != 1 || s.revoked[0].Get("token") != "rt-2" || s.revoked[0].Get("token_type_hint") != "refresh_token" || s.revoked[0].Get("client_id") != "client-1" {
		t.Errorf("revocation = %v", s.revoked)
	}
}

// Without a resource the parameter is left out, and a server without a
// revocation endpoint is not asked to revoke.
func TestOptionalParts(t *testing.T) {
	s, c := newServer(t)
	s.noRevoke = true
	c.Resource = ""
	s.answers = []answer{tokens("at-2", "")}
	if _, err := c.Refresh(context.Background(), "rt-1"); err != nil {
		t.Fatal(err)
	}
	if s.forms[0].Has("resource") {
		t.Errorf("refresh request = %v", s.forms[0])
	}
	if err := c.Revoke(context.Background(), "rt-1"); err != nil || len(s.revoked) != 0 {
		t.Errorf("revoke: %v, %v", err, s.revoked)
	}
}

// A failed discovery is tried again on the next call; a successful one is
// kept.
func TestDiscoveryRetries(t *testing.T) {
	s, c := newServer(t)
	s.discoverErr = true
	if _, err := c.Refresh(context.Background(), "rt-1"); err == nil {
		t.Fatal("refresh without discovery worked")
	}
	s.mu.Lock()
	s.discoverErr = false
	s.mu.Unlock()
	s.answers = []answer{tokens("at-2", "rt-2")}
	for range 2 {
		if _, err := c.Refresh(context.Background(), "rt-1"); err != nil {
			t.Fatal(err)
		}
	}
	if s.discoveries != 2 {
		t.Errorf("discovery was fetched %d times", s.discoveries)
	}
	m, err := c.Metadata(context.Background())
	if err != nil || m.Issuer != s.srv.URL+"/t/example" || m.TokenEndpoint == "" {
		t.Errorf("metadata = %+v, %v", m, err)
	}
}

func TestTokenSource(t *testing.T) {
	s, c := newServer(t)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var saved []auth2.Tokens
	src := auth2.NewTokenSource(c, auth2.Tokens{}, func(tok auth2.Tokens) error { saved = append(saved, tok); return nil })
	src.Now = func() time.Time { return now }
	ctx := context.Background()

	if _, err := src.Access(ctx, false); !errors.Is(err, auth2.ErrNoRefreshToken) {
		t.Fatalf("before signing in: %v", err)
	}

	// Signing in: the tokens are taken over, not saved.
	got := src.Set(&auth2.Token{AccessToken: "at-1", RefreshToken: "rt-1", ExpiresIn: 300})
	if got.RefreshToken != "rt-1" || !got.AccessExpires.Equal(now.Add(5*time.Minute)) || got != src.Tokens() || len(saved) != 0 {
		t.Fatalf("after signing in: %+v, saved %v", got, saved)
	}
	if tok, err := src.Access(ctx, false); err != nil || tok != "at-1" || len(s.forms) != 0 {
		t.Fatalf("fresh token: %q, %v, %d requests", tok, err, len(s.forms))
	}

	// Within 30 seconds of expiry it is refreshed, and the rotated refresh
	// token is saved.
	now = now.Add(5*time.Minute - 20*time.Second)
	s.answers = []answer{tokens("at-2", "rt-2")}
	if tok, err := src.Access(ctx, false); err != nil || tok != "at-2" {
		t.Fatalf("refreshed token: %q, %v", tok, err)
	}
	if len(saved) != 1 || saved[0].RefreshToken != "rt-2" || saved[0].AccessToken != "at-2" || s.forms[0].Get("refresh_token") != "rt-1" {
		t.Fatalf("saved %+v, request %v", saved, s.forms)
	}

	// force refreshes a token that has not expired; a server that does not
	// rotate leaves the refresh token as it was.
	s.answers = []answer{{200, map[string]any{"access_token": "at-3"}}}
	if tok, err := src.Access(ctx, true); err != nil || tok != "at-3" {
		t.Fatalf("forced refresh: %q, %v", tok, err)
	}
	if got := src.Tokens(); got.RefreshToken != "rt-2" || !got.AccessExpires.Equal(now.Add(5*time.Minute)) {
		t.Errorf("after a refresh without rotation: %+v", got)
	}

	// The login is gone.
	s.answers = []answer{oauthErr("invalid_grant")}
	if _, err := src.Access(ctx, true); !auth2.IsCode(err, auth2.CodeInvalidGrant) {
		t.Errorf("revoked: %v", err)
	}
}

// A refresh that cannot be saved fails: the old refresh token is used up.
func TestTokenSourceSaveFails(t *testing.T) {
	s, c := newServer(t)
	s.answers = []answer{tokens("at-2", "rt-2")}
	full := errors.New("disk full")
	src := auth2.NewTokenSource(c, auth2.Tokens{RefreshToken: "rt-1"}, func(auth2.Tokens) error { return full })
	if _, err := src.Access(context.Background(), false); !errors.Is(err, full) {
		t.Fatalf("err = %v", err)
	}
	// Without Save the tokens stay in memory.
	src = auth2.NewTokenSource(c, auth2.Tokens{RefreshToken: "rt-1"}, nil)
	if tok, err := src.Access(context.Background(), false); err != nil || tok != "at-2" {
		t.Fatalf("in memory: %q, %v", tok, err)
	}
}

// Concurrent callers share one refresh.
func TestTokenSourceConcurrent(t *testing.T) {
	s, c := newServer(t)
	s.answers = []answer{tokens("at-2", "rt-2")}
	src := auth2.NewTokenSource(c, auth2.Tokens{RefreshToken: "rt-1"}, nil)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if tok, err := src.Access(context.Background(), false); err != nil || tok != "at-2" {
				t.Errorf("token %q, %v", tok, err)
			}
		})
	}
	wg.Wait()
	if len(s.forms) != 1 {
		t.Errorf("%d refreshes", len(s.forms))
	}
}
