package signin_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Auth2EU/auth2-go"
	"github.com/Auth2EU/auth2-go/auth2test"
	"github.com/Auth2EU/auth2-go/signin"
	"github.com/Auth2EU/auth2-go/verify"
)

const clientID = "app-1"

// fake is an Auth2 tenant that remembers authorization requests by code.
type fake struct {
	is *auth2test.Issuer

	mu       sync.Mutex
	requests map[string]url.Values // by code
	idAlg    string
	idMutate func(map[string]any)
	userSub  string
	forms    []url.Values
}

func newFake(t *testing.T) *fake {
	f := &fake{is: auth2test.New(t), requests: map[string]url.Values{}}
	f.is.Mux.HandleFunc("POST "+f.is.Path(f.is.TokenEndpoint()), f.token)
	f.is.Mux.HandleFunc("GET "+f.is.Path(f.is.UserInfoEndpoint()), func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at-1" {
			http.Error(w, "no", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		f.mu.Lock()
		defer f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": f.userSub, "birthdate": "2000-01-02"})
	})
	return f
}

func (f *fake) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forms = append(f.forms, r.PostForm)
	req, ok := f.requests[r.PostForm.Get("code")]
	delete(f.requests, r.PostForm.Get("code"))
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != req.Get("code_challenge") ||
		r.PostForm.Get("redirect_uri") != req.Get("redirect_uri") || r.PostForm.Get("client_id") != clientID {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	idt := f.is.IDToken(auth2test.IDClaims{Subject: "user-1", ClientID: clientID, Nonce: req.Get("nonce"), Alg: f.idAlg,
		Extra: map[string]any{"name": "Kari"}, Mutate: f.idMutate})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at-1", "token_type": "Bearer", "expires_in": 300, "id_token": idt})
}

// authorize plays Auth2's authorization endpoint: it approves the request
// at u and returns the callback query.
func (f *fake) authorize(t *testing.T, u string) url.Values {
	t.Helper()
	loc, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	code := "code-" + q.Get("state")[:8]
	f.mu.Lock()
	f.requests[code] = q
	f.mu.Unlock()
	return url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {f.is.URL}}
}

type browser struct {
	cookies map[string]*http.Cookie
}

func (b *browser) do(t *testing.T, h func(http.ResponseWriter, *http.Request), target string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("GET", target, nil)
	for _, c := range b.cookies {
		r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	w := httptest.NewRecorder()
	h(w, r)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	return w
}

func setup(t *testing.T, redirect string) (*fake, *signin.SignIn, *browser) {
	f := newFake(t)
	s, err := signin.New(signin.Config{
		Client:      &auth2.Client{Issuer: f.is.URL, ClientID: clientID},
		RedirectURL: redirect,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f, s, &browser{cookies: map[string]*http.Cookie{}}
}

func start(t *testing.T, s *signin.SignIn, b *browser, req signin.Request) string {
	t.Helper()
	w := b.do(t, func(w http.ResponseWriter, r *http.Request) {
		if err := s.Start(w, r, req); err != nil {
			t.Fatal(err)
		}
	}, "/auth/login")
	if w.Code != http.StatusFound {
		t.Fatalf("start: %d", w.Code)
	}
	return w.Header().Get("Location")
}

func finish(t *testing.T, s *signin.SignIn, b *browser, q url.Values) (*signin.Result, error) {
	t.Helper()
	var res *signin.Result
	var err error
	b.do(t, func(w http.ResponseWriter, r *http.Request) { res, err = s.Finish(w, r) }, "/auth/callback?"+q.Encode())
	return res, err
}

func TestSignIn(t *testing.T) {
	for _, alg := range []string{verify.AlgEdDSA, verify.AlgRS256, verify.AlgMLDSA65} {
		t.Run(alg, func(t *testing.T) {
			f, s, b := setup(t, "https://app.example/auth/callback")
			switch {
			case alg == verify.AlgRS256:
				f.is.EnableRS256()
			case verify.IsMLDSA(alg):
				f.is.EnableMLDSA(alg)
			}
			f.idAlg = alg
			loc := start(t, s, b, signin.Request{ReturnTo: "/garage?x=1", Prompt: "select_account", UILocales: "nb en"})
			u, _ := url.Parse(loc)
			q := u.Query()
			if !strings.HasPrefix(loc, f.is.URL+"/auth?") || q.Get("code_challenge_method") != "S256" || q.Get("scope") != "openid profile email" ||
				q.Get("prompt") != "select_account" || q.Get("ui_locales") != "nb en" || q.Get("client_id") != clientID || q.Get("nonce") == "" {
				t.Fatalf("authorization request: %s", loc)
			}
			for name, c := range b.cookies {
				if !strings.HasPrefix(name, "__Host-auth2_signin-") || !c.HttpOnly || !c.Secure || c.Path != "/" || c.SameSite != http.SameSiteLaxMode {
					t.Errorf("flow cookie: %+v", c)
				}
			}
			res, err := finish(t, s, b, f.authorize(t, loc))
			if err != nil {
				t.Fatal(err)
			}
			var claims struct{ Name string }
			_ = res.IDToken.Claims(&claims)
			if res.IDToken.Subject != "user-1" || res.ReturnTo != "/garage?x=1" || claims.Name != "Kari" || res.IDToken.Alg != alg {
				t.Errorf("result: %+v %+v", res.IDToken, res)
			}
			if len(b.cookies) != 0 {
				t.Errorf("flow cookie left: %v", b.cookies)
			}
		})
	}
}

func TestSignInRefuses(t *testing.T) {
	cases := map[string]func(q url.Values){
		"no state":     func(q url.Values) { q.Del("state") },
		"other state":  func(q url.Values) { q.Set("state", "x"+q.Get("state")) },
		"no iss":       func(q url.Values) { q.Del("iss") },
		"other iss":    func(q url.Values) { q.Set("iss", "https://evil.example") },
		"no code":      func(q url.Values) { q.Del("code") },
		"unknown code": func(q url.Values) { q.Set("code", "nope") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f, s, b := setup(t, "http://localhost/auth/callback")
			q := f.authorize(t, start(t, s, b, signin.Request{}))
			mutate(q)
			if _, err := finish(t, s, b, q); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Run("replay", func(t *testing.T) {
		f, s, b := setup(t, "http://localhost/auth/callback")
		q := f.authorize(t, start(t, s, b, signin.Request{}))
		if _, err := finish(t, s, b, q); err != nil {
			t.Fatal(err)
		}
		if _, err := finish(t, s, b, q); !errors.Is(err, signin.ErrNoFlow) {
			t.Fatalf("second use: %v", err)
		}
	})
	t.Run("other browser", func(t *testing.T) {
		f, s, b := setup(t, "http://localhost/auth/callback")
		q := f.authorize(t, start(t, s, b, signin.Request{}))
		if _, err := finish(t, s, &browser{cookies: map[string]*http.Cookie{}}, q); !errors.Is(err, signin.ErrNoFlow) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("wrong nonce", func(t *testing.T) {
		f, s, b := setup(t, "http://localhost/auth/callback")
		f.idMutate = func(m map[string]any) { m["nonce"] = "other" }
		q := f.authorize(t, start(t, s, b, signin.Request{}))
		if _, err := finish(t, s, b, q); !errors.Is(err, verify.ErrNonce) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("error answer", func(t *testing.T) {
		f, s, b := setup(t, "http://localhost/auth/callback")
		loc := start(t, s, b, signin.Request{ReturnTo: "/x"})
		u, _ := url.Parse(loc)
		q := url.Values{"error": {"access_denied"}, "error_description": {"not invited"}, "state": {u.Query().Get("state")}, "iss": {f.is.URL}}
		_, err := finish(t, s, b, q)
		var e *signin.Error
		if !errors.As(err, &e) || e.Code != "access_denied" || e.ReturnTo != "/x" {
			t.Fatalf("got %v", err)
		}
	})
}

// Sign-ins started in two tabs can both finish, in either order.
func TestSignInParallel(t *testing.T) {
	f, s, b := setup(t, "http://localhost/auth/callback")
	q1 := f.authorize(t, start(t, s, b, signin.Request{ReturnTo: "/one"}))
	q2 := f.authorize(t, start(t, s, b, signin.Request{ReturnTo: "/two"}))
	if r, err := finish(t, s, b, q2); err != nil || r.ReturnTo != "/two" {
		t.Fatalf("second: %v", err)
	}
	if r, err := finish(t, s, b, q1); err != nil || r.ReturnTo != "/one" {
		t.Fatalf("first: %v", err)
	}
}

// At most MaxFlows sign-ins are kept; the oldest go first.
func TestSignInMaxFlows(t *testing.T) {
	_, s, b := setup(t, "http://localhost/auth/callback")
	for i := 0; i < 8; i++ {
		start(t, s, b, signin.Request{})
	}
	if len(b.cookies) != 5 {
		t.Fatalf("%d flow cookies", len(b.cookies))
	}
}

func TestUserInfo(t *testing.T) {
	f, s, b := setup(t, "http://localhost/auth/callback")
	res, err := finish(t, s, b, f.authorize(t, start(t, s, b, signin.Request{})))
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Birthdate string }
	f.userSub = "user-1"
	if err := s.UserInfo(context.Background(), res, &v); err != nil || v.Birthdate != "2000-01-02" {
		t.Fatalf("userinfo: %v %v", v, err)
	}
	f.userSub = "user-2"
	if err := s.UserInfo(context.Background(), res, &v); !errors.Is(err, signin.ErrUserInfoSubject) {
		t.Fatalf("other user: %v", err)
	}
}

func TestLogoutURL(t *testing.T) {
	f, s, _ := setup(t, "http://localhost/auth/callback")
	u, err := s.LogoutURL(context.Background(), signin.Logout{IDTokenHint: "idt", PostLogoutRedirect: "http://localhost/", State: "st"})
	if err != nil {
		t.Fatal(err)
	}
	want := f.is.URL + "/end_session?client_id=app-1&id_token_hint=idt&post_logout_redirect_uri=http%3A%2F%2Flocalhost%2F&state=st"
	if u != want {
		t.Errorf("got %s", u)
	}
}

func TestSafeReturnTo(t *testing.T) {
	for in, want := range map[string]string{
		"/garage":           "/garage",
		"/a?b=c#d":          "/a?b=c#d",
		"":                  "/f",
		"garage":            "/f",
		"//evil.example":    "/f",
		"/\\evil.example":   "/f",
		"https://evil":      "/f",
		"/a\nb":             "/f",
		"/%0d%0aSet-Cookie": "/%0d%0aSet-Cookie",
	} {
		if got := signin.SafeReturnTo(in, "/f"); got != want {
			t.Errorf("%q: got %q", in, got)
		}
	}
}

func TestNewChecksConfig(t *testing.T) {
	c := &auth2.Client{Issuer: "https://id.example/t/x", ClientID: "a"}
	for _, redirect := range []string{"", "/auth/callback", "javascript:alert(1)", "https://app.example/cb#x"} {
		if _, err := signin.New(signin.Config{Client: c, RedirectURL: redirect}); err == nil {
			t.Errorf("%q accepted", redirect)
		}
	}
	for _, name := range []string{"bad name;", "a=b", "é"} {
		if _, err := signin.New(signin.Config{Client: c, RedirectURL: "https://app.example/cb", CookieName: name}); err == nil {
			t.Errorf("cookie name %q accepted", name)
		}
	}
}

// A sign-in that asked for max_age needs an ID token with a recent
// auth_time, whatever the user did to the request on the way.
func TestSignInMaxAge(t *testing.T) {
	f, s, b := setup(t, "https://app.example/auth/callback")
	for name, authTime := range map[string]any{"missing": nil, "too old": time.Now().Add(-time.Hour).Unix()} {
		f.mu.Lock()
		f.idMutate = func(m map[string]any) {
			delete(m, "auth_time")
			if authTime != nil {
				m["auth_time"] = authTime
			}
		}
		f.mu.Unlock()
		q := f.authorize(t, start(t, s, b, signin.Request{MaxAge: 5 * time.Minute}))
		if _, err := finish(t, s, b, q); !errors.Is(err, signin.ErrAuthTime) {
			t.Errorf("%s: %v", name, err)
		}
	}
	f.mu.Lock()
	f.idMutate = func(m map[string]any) { m["auth_time"] = time.Now().Add(-time.Minute).Unix() }
	f.mu.Unlock()
	u := start(t, s, b, signin.Request{MaxAge: 5 * time.Minute})
	if q, _ := url.Parse(u); q.Query().Get("max_age") != "300" {
		t.Fatalf("max_age: %s", u)
	}
	if _, err := finish(t, s, b, f.authorize(t, u)); err != nil {
		t.Fatal(err)
	}
}

// Flow cookies stay small, whatever ReturnTo holds.
func TestFlowCookieSize(t *testing.T) {
	_, s, b := setup(t, "https://app.example/auth/callback")
	for _, ret := range []string{"/" + strings.Repeat("&", 1023), "/" + strings.Repeat("ø", 511)} {
		w := b.do(t, func(w http.ResponseWriter, r *http.Request) {
			if err := s.Start(w, r, signin.Request{ReturnTo: ret}); err != nil {
				t.Fatal(err)
			}
		}, "/auth/login")
		if n := len(w.Header().Get("Set-Cookie")); n > 2300 {
			t.Errorf("Set-Cookie of %d bytes", n)
		}
	}
}
