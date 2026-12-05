package verify

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

// Middleware verifies the bearer token (RFC 6750) of every request before
// passing it on, and answers for the API when there is none or it is
// invalid:
//
//   - no token: 401 with a WWW-Authenticate challenge and no error code
//   - a malformed Authorization header: 400, error="invalid_request"
//   - an invalid or expired token: 401, error="invalid_token"
//   - the signing keys cannot be loaded: 503 (the token could not be judged)
//
// Tokens are taken from the Authorization header only, never from the query
// string or a form body. The verified token is on the request's context; see
// FromContext.
//
//	mw := &verify.Middleware{Verifier: v, Realm: "example"}
//	mux.Handle("/v1/", mw.Handler(verify.RequireScope("example:read")(api)))
type Middleware struct {
	Verifier *Verifier
	// Realm is sent in the WWW-Authenticate challenge when set.
	Realm string
	// Optional, when true, passes requests without an Authorization header
	// on unauthenticated (FromContext returns nil); a token that is sent is
	// still verified.
	Optional bool
	// OnError, when set, is told why a token was refused or could not be
	// judged, for logging. It must not write the response.
	OnError func(r *http.Request, err error)
}

type ctxKey struct{}

// WithToken returns a context carrying t, as Middleware leaves it. Tests of
// handlers use it to stand in for the middleware.
func WithToken(ctx context.Context, t *AccessToken) context.Context {
	return context.WithValue(ctx, ctxKey{}, t)
}

// FromContext returns the verified access token of the request, or nil.
func FromContext(ctx context.Context) *AccessToken {
	t, _ := ctx.Value(ctxKey{}).(*AccessToken)
	return t
}

// errMalformed means the Authorization header is not a usable bearer
// credential.
var errMalformed = errors.New("malformed Authorization header")

// BearerToken returns the bearer token of the request's Authorization
// header: "" with no header, and an error when the header is not one bearer
// credential.
func BearerToken(r *http.Request) (string, error) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return "", nil
	}
	if len(values) > 1 {
		return "", errMalformed
	}
	scheme, tok, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", errMalformed
	}
	tok = strings.TrimLeft(tok, " ")
	if tok == "" || !isToken68(tok) {
		return "", errMalformed
	}
	return tok, nil
}

// isToken68 reports whether s has the b64token syntax of RFC 6750 §2.1.
func isToken68(s string) bool {
	body := strings.TrimRight(s, "=")
	if body == "" {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '-', c == '.', c == '_', c == '~', c == '+', c == '/':
		default:
			return false
		}
	}
	return true
}

// Handler wraps next. It panics if m has no Verifier, so that the mistake
// shows at start-up rather than on the first request.
func (m *Middleware) Handler(next http.Handler) http.Handler {
	if m.Verifier == nil {
		panic("verify: Middleware has no Verifier")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := BearerToken(r)
		switch {
		case err != nil:
			m.refuse(w, r, http.StatusBadRequest, "invalid_request", "", err)
			return
		case raw == "" && m.Optional:
			next.ServeHTTP(w, r)
			return
		case raw == "":
			m.refuse(w, r, http.StatusUnauthorized, "", "", nil)
			return
		}
		tok, err := m.Verifier.Verify(r.Context(), raw)
		if errors.Is(err, ErrKeysUnavailable) {
			if m.OnError != nil {
				m.OnError(r, err)
			}
			w.Header().Set("Retry-After", "5")
			http.Error(w, "the token cannot be checked right now", http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			m.refuse(w, r, http.StatusUnauthorized, "invalid_token", "", err)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithToken(r.Context(), tok)))
	})
}

func (m *Middleware) refuse(w http.ResponseWriter, r *http.Request, status int, code, scope string, err error) {
	if err != nil && m.OnError != nil {
		m.OnError(r, err)
	}
	w.Header().Set("WWW-Authenticate", Challenge(m.Realm, code, scope))
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, http.StatusText(status), status)
}

// Challenge builds a Bearer WWW-Authenticate challenge (RFC 6750 §3). Empty
// arguments are left out.
func Challenge(realm, code, scope string) string {
	var params []string
	if realm != "" {
		params = append(params, `realm="`+quote(realm)+`"`)
	}
	if code != "" {
		params = append(params, `error="`+quote(code)+`"`)
	}
	if scope != "" {
		params = append(params, `scope="`+quote(scope)+`"`)
	}
	if len(params) == 0 {
		return "Bearer"
	}
	return "Bearer " + strings.Join(params, ", ")
}

// quote escapes a quoted-string's content and drops characters it may not
// hold.
func quote(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteRune(c)
		case c >= 0x20 && c < 0x7f:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// RequireScope passes on only requests whose verified token (see
// Middleware) grants every one of scopes. Others get 403 with
// error="insufficient_scope" and the scopes needed; a request with no token
// on its context gets 401.
func RequireScope(scopes ...string) func(http.Handler) http.Handler {
	need := strings.Join(scopes, " ")
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := FromContext(r.Context())
			if tok == nil {
				w.Header().Set("WWW-Authenticate", Challenge("", "", ""))
				http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			}
			for _, s := range scopes {
				if !tok.HasScope(s) {
					w.Header().Set("WWW-Authenticate", Challenge("", "insufficient_scope", need))
					http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
