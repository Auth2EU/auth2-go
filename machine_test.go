package auth2

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeTenant is an Auth2 tenant that knows one machine client. It checks
// client assertions by Auth2's rules and serves a small Management API.
type fakeTenant struct {
	t        *testing.T
	srv      *httptest.Server
	issuer   string
	clientID string
	pub      ed25519.PublicKey

	mu       sync.Mutex
	seen     map[string]bool   // jti
	tokens   map[string]string // access token -> scope
	issued   int
	requests []string // "METHOD path?query" of Management API calls
	members  []Member
	// rejectTokens makes the Management API answer 401 to tokens issued
	// before the counter reached this value.
	invalidBefore int
	now           func() time.Time
	tokenSeq      map[string]int
}

func newFakeTenant(t *testing.T) (*fakeTenant, *MachineClient) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeTenant{t: t, clientID: "0199c0de-0000-7000-8000-000000000001", pub: pub,
		seen: map[string]bool{}, tokens: map[string]string{}, tokenSeq: map[string]int{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/t/acme/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Metadata{Issuer: f.issuer, TokenEndpoint: f.issuer + "/token"})
	})
	mux.HandleFunc("/t/acme/token", f.token)
	mux.HandleFunc("/t/acme/manage/v1/", f.manage)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	f.issuer = f.srv.URL + "/t/acme"
	return f, &MachineClient{Client: &Client{Issuer: f.issuer, ClientID: f.clientID}, Key: priv}
}

// clock is the tenant's time; tests that move the client's clock move it too.
func (f *fakeTenant) clock() time.Time {
	if f.now != nil {
		return f.now()
	}
	return time.Now()
}

func (f *fakeTenant) fail(w http.ResponseWriter, why string) {
	f.t.Helper()
	f.t.Errorf("client assertion: %s", why)
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
}

func (f *fakeTenant) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("client_assertion_type") != clientAssertionType {
		f.fail(w, "wrong grant or assertion type")
		return
	}
	if r.Form.Get("client_secret") != "" || r.Header.Get("Authorization") != "" {
		f.fail(w, "a secret was sent")
		return
	}
	parts := strings.Split(r.Form.Get("client_assertion"), ".")
	if len(parts) != 3 {
		f.fail(w, "not a JWT")
		return
	}
	dec := func(s string, v any) {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil || json.Unmarshal(b, v) != nil {
			f.t.Errorf("bad JWT part %q", s)
		}
	}
	var header map[string]string
	var claims struct {
		Iss, Sub, Aud, Jti string
		Iat, Exp           int64
	}
	dec(parts[0], &header)
	dec(parts[1], &claims)
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	now := f.clock().Unix()
	switch {
	case header["alg"] != "EdDSA" || header["typ"] != "client-authentication+jwt" || header["kid"] != KeyID(f.pub):
		f.fail(w, "header "+parts[0])
	case !ed25519.Verify(f.pub, []byte(parts[0]+"."+parts[1]), sig):
		f.fail(w, "signature")
	case claims.Iss != f.clientID || claims.Sub != f.clientID:
		f.fail(w, "iss/sub")
	case claims.Aud != f.issuer:
		f.fail(w, "aud "+claims.Aud)
	case claims.Jti == "" || claims.Exp <= now || claims.Exp-claims.Iat > 300 || claims.Iat > now+30:
		f.fail(w, "jti/iat/exp")
	default:
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.seen[claims.Jti] {
			f.fail(w, "jti used twice")
			return
		}
		f.seen[claims.Jti] = true
		if r.Form.Get("resource") != f.issuer+"/manage" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_target", "error_description": "unknown resource"})
			return
		}
		f.issued++
		tok := "token-" + string(rune('0'+f.issued))
		f.tokens[tok] = r.Form.Get("scope")
		f.tokenSeq[tok] = f.issued
		_ = json.NewEncoder(w).Encode(Token{AccessToken: tok, ExpiresIn: 300, Scope: r.Form.Get("scope")})
	}
}

func (f *fakeTenant) manage(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	scope, ok := f.tokens[tok]
	if !ok || f.tokenSeq[tok] < f.invalidBefore {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(ManagementError{Code: "invalid_token", Message: "no"})
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/t/acme/manage/v1")
	call := r.Method + " " + path
	if r.URL.RawQuery != "" {
		call += "?" + r.URL.RawQuery
	}
	f.requests = append(f.requests, call+" ["+scope+"]")
	switch {
	case r.Method == http.MethodGet && path == "/members":
		out := []Member{}
		for _, m := range f.members {
			if s := r.URL.Query().Get("status"); s == "" || s == m.Status {
				out = append(out, m)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"members": out})
	case strings.HasPrefix(path, "/members/unknown"):
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(ManagementError{Code: "not_found", Message: "The user is not a member of this tenant"})
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/confirm"):
		_ = json.NewEncoder(w).Encode(Member{UserID: "u2", Email: "b@example.com", Status: MemberActive})
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/members/"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && path == "/invitations":
		var body struct {
			Email     string `json:"email"`
			SendEmail *bool  `json:"send_email"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.SendEmail == nil || *body.SendEmail {
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(ManagementError{Code: "rate_limited", Message: "wait"})
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(Invitation{ID: "i1", Email: body.Email, InvitationURL: "https://id.example/invitations/t"})
	default:
		http.NotFound(w, r)
	}
}

func TestMachineClientToken(t *testing.T) {
	f, m := newFakeTenant(t)
	ctx := context.Background()
	tok, err := m.Token(ctx, f.issuer+"/manage", ScopeMembersRead, ScopeMembersWrite)
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken == "" || tok.Scope != "members:read members:write" {
		t.Fatalf("token = %+v", tok)
	}
	// Every request signs a new assertion (the fake refuses a jti twice).
	if _, err := m.Token(ctx, f.issuer+"/manage"); err != nil {
		t.Fatal(err)
	}
	_, err = m.Token(ctx, "https://other.example")
	if !IsCode(err, "invalid_target") {
		t.Fatalf("unknown resource: %v", err)
	}
	if _, err := (&MachineClient{Client: m.Client}).Token(ctx, f.issuer+"/manage"); err == nil {
		t.Fatal("a client without a key got a token")
	}
}

func TestMachineClientAccessCachesPerResourceAndScope(t *testing.T) {
	f, m := newFakeTenant(t)
	ctx := context.Background()
	now := time.Now()
	m.Now = func() time.Time { return now }
	f.now = m.Now
	res := f.issuer + "/manage"
	a, err := m.Access(ctx, false, res, ScopeMembersRead)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := m.Access(ctx, false, res, ScopeMembersRead); b != a {
		t.Error("a valid token was not reused")
	}
	if c, _ := m.Access(ctx, false, res, ScopeMembersWrite); c == a {
		t.Error("the token for another scope is the same")
	}
	if d, _ := m.Access(ctx, true, res, ScopeMembersRead); d == a {
		t.Error("force did not get a new token")
	}
	now = now.Add(5 * time.Minute)
	before := f.issued
	if _, err := m.Access(ctx, false, res, ScopeMembersRead); err != nil || f.issued != before+1 {
		t.Errorf("an expired token was reused (issued %d -> %d, %v)", before, f.issued, err)
	}
}

func TestManagement(t *testing.T) {
	f, m := newFakeTenant(t)
	ctx := context.Background()
	mg := &Management{Machine: m}
	until := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	f.members = []Member{
		{UserID: "u1", Email: "a@example.com", Status: MemberActive, Roles: []string{"viewer"}},
		{UserID: "u2", Email: "b@example.com", Status: MemberPending, PendingUntil: &until},
	}

	all, err := mg.Members(ctx, "")
	if err != nil || len(all) != 2 {
		t.Fatalf("members = %+v, %v", all, err)
	}
	pending, err := mg.Members(ctx, MemberPending)
	if err != nil || len(pending) != 1 || pending[0].UserID != "u2" || !pending[0].PendingUntil.Equal(until) {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	if got, err := mg.ConfirmMember(ctx, "u2"); err != nil || got.Email != "b@example.com" || got.Status != MemberActive {
		t.Fatalf("confirmed = %+v, %v", got, err)
	}
	if _, err := mg.ConfirmMember(ctx, "unknown"); !errors.Is(err, ErrNotMember) {
		t.Fatalf("confirm unknown: %v", err)
	}
	if err := mg.RemoveMember(ctx, "u1", true); err != nil {
		t.Fatal(err)
	}
	if err := mg.RemoveMember(ctx, "u1", false); err != nil {
		t.Fatal(err)
	}
	if err := mg.RemoveMember(ctx, "unknown", true); !errors.Is(err, ErrNotMember) {
		t.Fatalf("remove unknown: %v", err)
	}
	inv, err := mg.Invite(ctx, "new@example.com", false)
	if err != nil || inv.Email != "new@example.com" || inv.InvitationURL == "" {
		t.Fatalf("invitation = %+v, %v", inv, err)
	}
	var me *ManagementError
	if _, err := mg.Invite(ctx, "new@example.com", true); !errors.As(err, &me) || me.Status != http.StatusTooManyRequests || me.Code != "rate_limited" {
		t.Fatalf("emailed invitation: %v", err)
	}

	// Each call asked for a token with only the scope it needs.
	want := []string{
		"GET /members [members:read]",
		"GET /members?status=pending [members:read]",
		"POST /members/u2/confirm [members:write]",
		"POST /members/unknown/confirm [members:write]",
		"DELETE /members/u1?rejoin=allowed [members:write]",
		"DELETE /members/u1 [members:write]",
		"DELETE /members/unknown?rejoin=allowed [members:write]",
		"POST /invitations [invitations:write]",
		"POST /invitations [invitations:write]",
	}
	if strings.Join(f.requests, "\n") != strings.Join(want, "\n") {
		t.Errorf("requests:\n%s\nwant:\n%s", strings.Join(f.requests, "\n"), strings.Join(want, "\n"))
	}
	if f.issued != 3 {
		t.Errorf("%d tokens issued for three scopes", f.issued)
	}
}

// A token the API no longer accepts is replaced once, and the call repeated.
func TestManagementRetriesAfter401(t *testing.T) {
	f, m := newFakeTenant(t)
	ctx := context.Background()
	mg := &Management{Machine: m}
	if _, err := mg.Members(ctx, ""); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.invalidBefore = f.issued + 1
	f.mu.Unlock()
	if _, err := mg.Members(ctx, ""); err != nil {
		t.Fatalf("after the token was invalidated: %v", err)
	}
	if f.issued != 2 {
		t.Errorf("%d tokens issued", f.issued)
	}
	// When the new token is refused too, the error is returned.
	f.mu.Lock()
	f.invalidBefore = 1000
	f.mu.Unlock()
	var me *ManagementError
	if _, err := mg.Members(ctx, ""); !errors.As(err, &me) || me.Status != http.StatusUnauthorized {
		t.Fatalf("err = %v", err)
	}
}

func TestParseEd25519PrivateKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	good := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	key, err := ParseEd25519PrivateKey(good)
	if err != nil || !key.Equal(priv) {
		t.Fatalf("key %v, %v", key, err)
	}
	if len(KeyID(pub)) != 43 {
		t.Errorf("kid = %q", KeyID(pub))
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(pub)
	for name, in := range map[string][]byte{
		"empty":        nil,
		"not PEM":      []byte("hello"),
		"a public key": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}),
		"garbage":      pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("nope")}),
	} {
		if _, err := ParseEd25519PrivateKey(in); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
