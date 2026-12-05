package verify_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Auth2EU/auth2-go/auth2test"
	"github.com/Auth2EU/auth2-go/verify"
)

func TestMiddleware(t *testing.T) {
	is := auth2test.New(t)
	v, _ := newVerifier(is)
	var seen *verify.AccessToken
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = verify.FromContext(r.Context()) })
	mw := &verify.Middleware{Verifier: v, Realm: "example"}
	h := mw.Handler(verify.RequireScope("read")(ok))

	do := func(h http.Handler, auth ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/x", nil)
		for _, a := range auth {
			r.Header.Add("Authorization", a)
		}
		w := httptest.NewRecorder()
		seen = nil
		h.ServeHTTP(w, r)
		return w
	}
	good := is.Token(auth2test.Claims{Scope: "read write"})
	if w := do(h, "Bearer "+good); w.Code != 200 || seen == nil || !seen.HasScope("write") {
		t.Fatalf("good token: %d %v", w.Code, seen)
	}
	if w := do(h, "bearer  "+good); w.Code != 200 {
		t.Errorf("scheme is case-insensitive: %d", w.Code)
	}
	cases := []struct {
		name      string
		auth      []string
		status    int
		challenge string
	}{
		{"none", nil, 401, `Bearer realm="example"`},
		{"basic", []string{"Basic dTpw"}, 400, `Bearer realm="example", error="invalid_request"`},
		{"two headers", []string{"Bearer " + good, "Bearer " + good}, 400, `error="invalid_request"`},
		{"bad characters", []string{"Bearer a b"}, 400, `error="invalid_request"`},
		{"invalid", []string{"Bearer abc.def.ghi"}, 401, `error="invalid_token"`},
		{"too few scopes", []string{"Bearer " + is.Token(auth2test.Claims{Scope: "write"})}, 403, `error="insufficient_scope", scope="read"`},
	}
	for _, c := range cases {
		w := do(h, c.auth...)
		if w.Code != c.status || !strings.Contains(w.Header().Get("WWW-Authenticate"), c.challenge) {
			t.Errorf("%s: %d %q", c.name, w.Code, w.Header().Get("WWW-Authenticate"))
		}
		if seen != nil {
			t.Errorf("%s: handler ran", c.name)
		}
	}

	// Optional lets requests without a token through, but still checks one.
	opt := (&verify.Middleware{Verifier: v, Optional: true}).Handler(ok)
	if w := do(opt); w.Code != 200 || seen != nil {
		t.Errorf("optional, no token: %d %v", w.Code, seen)
	}
	if w := do(opt, "Bearer abc.def.ghi"); w.Code != 401 {
		t.Errorf("optional, bad token: %d", w.Code)
	}

	// Keys that cannot be loaded are our fault, not the caller's.
	is.Fail(true)
	is.Rotate()
	if w := do(h, "Bearer "+is.Token(auth2test.Claims{Scope: "read"})); w.Code != 503 {
		t.Errorf("keys unavailable: %d", w.Code)
	}
}

func TestChallengeQuoting(t *testing.T) {
	if got := verify.Challenge(`a"b\c`+"\n", "", ""); got != `Bearer realm="a\"b\\c"` {
		t.Errorf("got %q", got)
	}
}
