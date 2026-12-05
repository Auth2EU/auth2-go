// Package signin signs users in to a web application with Auth2, on the
// server: the OpenID Connect authorization code flow with PKCE, run by the
// application's backend (the "backend for frontend" pattern). The browser
// never holds a token; the application keeps its own session, usually an
// HttpOnly cookie, once Finish has told it who signed in.
//
//	s, err := signin.New(signin.Config{
//		Client:      &auth2.Client{Issuer: "https://id.auth2.eu/t/example", ClientID: "…"},
//		RedirectURL: "https://app.example.com/auth/callback",
//	})
//
//	// GET /auth/login
//	err := s.Start(w, r, signin.Request{ReturnTo: r.URL.Query().Get("return_to")})
//
//	// GET /auth/callback
//	res, err := s.Finish(w, r)
//	// res.IDToken.Subject is the user; start the application's session,
//	// then redirect to res.ReturnTo.
//
// What is checked: state (CSRF), the issuer of the response (RFC 9207, mix-up
// defence), PKCE (S256), and the ID token's signature (EdDSA, RS256 or
// ML-DSA), issuer, audience, lifetime and nonce.
//
// A sign-in in progress is kept in a short-lived HttpOnly cookie of its own,
// named after its state, so sign-ins started in several tabs (or finished in
// another tab, as an emailed sign-in link is) do not overwrite each other.
package signin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Auth2EU/auth2-go"
	"github.com/Auth2EU/auth2-go/verify"
)

// Config configures sign-in for one application.
type Config struct {
	// Client names the tenant (Issuer) and the application (ClientID); its
	// Resource, when set, is asked for in every sign-in.
	Client *auth2.Client
	// RedirectURL is the application's callback URL, absolute, exactly as
	// registered in Auth2. The flow cookie is Secure when it is https.
	RedirectURL string
	// Scopes asked for; nil means openid, profile and email. openid is
	// always asked for.
	Scopes []string
	// IDTokenAlgorithms narrows the ID token signature algorithms accepted;
	// empty accepts every algorithm Auth2 signs with.
	IDTokenAlgorithms []string
	// FlowTTL is how long a sign-in may take; zero means 30 minutes (Auth2
	// keeps a sign-in request for 15 minutes, and 15 more when the user asks
	// for an emailed link).
	FlowTTL time.Duration
	// CookieName is the prefix of the flow cookies: letters, digits, "_",
	// "-" and "."; empty means "auth2_signin". Over https the cookies get the
	// __Host- prefix. They have Path=/ (which __Host- requires), so they go
	// with every request to the site while a sign-in is in progress.
	//
	// Over plain http (development on localhost) there is no prefix, and
	// another host of the same site can set a flow cookie for this one.
	CookieName string
	// MaxFlows is how many sign-ins may be in progress in one browser;
	// starting another drops the oldest. Zero means 5.
	MaxFlows int
}

// SignIn runs sign-ins for one application. It is safe for concurrent use.
type SignIn struct {
	cfg    Config
	secure bool

	mu  sync.Mutex
	idv *verify.IDTokenVerifier
}

// New checks the configuration and returns a SignIn. It does not contact
// Auth2; discovery happens on first use.
func New(cfg Config) (*SignIn, error) {
	if cfg.Client == nil || cfg.Client.Issuer == "" || cfg.Client.ClientID == "" {
		return nil, errors.New("signin: Client with Issuer and ClientID is required")
	}
	u, err := url.Parse(cfg.RedirectURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Fragment != "" {
		return nil, errors.New("signin: RedirectURL must be an absolute http(s) URL without a fragment")
	}
	if cfg.Scopes == nil {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	if !slices.Contains(cfg.Scopes, "openid") {
		cfg.Scopes = append([]string{"openid"}, cfg.Scopes...)
	}
	if cfg.FlowTTL <= 0 {
		cfg.FlowTTL = 30 * time.Minute
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "auth2_signin"
	}
	for _, c := range cfg.CookieName {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return nil, errors.New("signin: CookieName may only have letters, digits, _, - and .")
		}
	}
	if cfg.MaxFlows <= 0 {
		cfg.MaxFlows = 5
	}
	return &SignIn{cfg: cfg, secure: u.Scheme == "https"}, nil
}

// Request is what to ask Auth2 for when starting a sign-in. Every field is
// optional.
type Request struct {
	// ReturnTo is where the application sends the user after signing in. It
	// is kept with the sign-in and handed back by Finish, after SafeReturnTo.
	ReturnTo string
	// Prompt is the OpenID Connect prompt: "select_account" to ask which
	// account to use, "login" to sign in again, "create" for the sign-up
	// page, "none" for a sign-in without any page.
	Prompt string
	// UILocales are the preferred languages of Auth2's pages, in order,
	// e.g. "nb en".
	UILocales string
	// LoginHint is the address the user is expected to sign in with.
	LoginHint string
	// Scopes are asked for in addition to Config.Scopes.
	Scopes []string
	// Resource is the API the access token is for (RFC 8707); empty means
	// Client.Resource.
	Resource string
	// MaxAge asks for a sign-in no older than this (rounded down to whole
	// seconds); zero leaves it to Auth2. Finish refuses an ID token whose
	// auth_time is missing or older (ErrAuthTime), since the user could
	// remove max_age from the request.
	MaxAge time.Duration
}

// flow is a sign-in in progress, kept in its cookie.
type flow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	ReturnTo string `json:"r"`
	Resource string `json:"a,omitempty"`
	MaxAge   int64  `json:"m,omitempty"` // seconds
	Started  int64  `json:"t"`
}

// maxFlowCookie is the longest flow cookie value set. Browsers keep cookies
// of up to about 4 kB; the flow has to stay well below that, and every flow
// cookie goes with every request while it lives.
const maxFlowCookie = 2048

// encode returns the cookie value of the flow. A ReturnTo too long to fit is
// dropped rather than lose the sign-in.
func (f flow) encode() string {
	for {
		var b strings.Builder
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		_ = e.Encode(f)
		v := base64.RawURLEncoding.EncodeToString([]byte(strings.TrimSuffix(b.String(), "\n")))
		if len(v) <= maxFlowCookie || f.ReturnTo == "" {
			return v
		}
		f.ReturnTo = ""
	}
}

func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *SignIn) cookiePrefix() string {
	if s.secure {
		return "__Host-" + s.cfg.CookieName + "-"
	}
	return s.cfg.CookieName + "-"
}

// cookieName names the cookie of the sign-in with this state.
func (s *SignIn) cookieName(state string) string {
	sum := sha256.Sum256([]byte(state))
	return s.cookiePrefix() + base64.RawURLEncoding.EncodeToString(sum[:12])
}

func (s *SignIn) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: s.secure,
		// Lax: the cookie must come along on the top-level redirect back
		// from Auth2, which is a cross-site navigation.
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *SignIn) decodeFlow(value string) (*flow, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, false
	}
	var f flow
	if json.Unmarshal(raw, &f) != nil || f.State == "" || f.Verifier == "" || f.Nonce == "" {
		return nil, false
	}
	return &f, true
}

// Begin starts a sign-in: it sets the flow cookie and returns the URL of
// Auth2's authorization endpoint to send the browser to. Start does the same
// and redirects.
func (s *SignIn) Begin(w http.ResponseWriter, r *http.Request, req Request) (string, error) {
	meta, err := s.cfg.Client.Metadata(r.Context())
	if err != nil {
		return "", err
	}
	if meta.AuthorizationEndpoint == "" {
		return "", errors.New("signin: the authorization server has no authorization endpoint")
	}
	auth, err := url.Parse(meta.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("signin: authorization endpoint: %w", err)
	}

	f := flow{
		State: randomString(32), Nonce: randomString(32), Verifier: randomString(32),
		ReturnTo: SafeReturnTo(req.ReturnTo, ""), Started: time.Now().Unix(),
	}
	resource := req.Resource
	if resource == "" {
		resource = s.cfg.Client.Resource
	}
	f.Resource = resource
	challenge := sha256.Sum256([]byte(f.Verifier))

	scopes := slices.Clone(s.cfg.Scopes)
	for _, sc := range req.Scopes {
		if !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	q := auth.Query()
	q.Set("response_type", "code")
	q.Set("client_id", s.cfg.Client.ClientID)
	q.Set("redirect_uri", s.cfg.RedirectURL)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", f.State)
	q.Set("nonce", f.Nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	q.Set("code_challenge_method", "S256")
	for k, v := range map[string]string{
		"prompt": req.Prompt, "ui_locales": req.UILocales, "login_hint": req.LoginHint, "resource": resource,
	} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if req.MaxAge > 0 {
		f.MaxAge = int64(req.MaxAge / time.Second)
		q.Set("max_age", fmt.Sprint(f.MaxAge))
	}
	auth.RawQuery = q.Encode()

	s.dropOldFlows(w, r)
	s.setCookie(w, s.cookieName(f.State), f.encode(), int(s.cfg.FlowTTL/time.Second))
	return auth.String(), nil
}

// dropOldFlows deletes the oldest flow cookies of the request so that, with
// the one about to be set, at most MaxFlows remain.
func (s *SignIn) dropOldFlows(w http.ResponseWriter, r *http.Request) {
	type entry struct {
		name    string
		started int64
	}
	var flows []entry
	for _, c := range r.Cookies() {
		if !strings.HasPrefix(c.Name, s.cookiePrefix()) {
			continue
		}
		e := entry{name: c.Name}
		if f, ok := s.decodeFlow(c.Value); ok {
			e.started = f.Started
		}
		flows = append(flows, e)
	}
	if len(flows) < s.cfg.MaxFlows {
		return
	}
	slices.SortFunc(flows, func(a, b entry) int { return int(a.started - b.started) })
	for _, e := range flows[:len(flows)-s.cfg.MaxFlows+1] {
		s.setCookie(w, e.name, "", -1)
	}
}

// Start starts a sign-in and redirects the browser to Auth2 (302).
func (s *SignIn) Start(w http.ResponseWriter, r *http.Request, req Request) error {
	u, err := s.Begin(w, r, req)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u, http.StatusFound)
	return nil
}

// Errors of Finish. Each means the response cannot be trusted or used; send
// the user to sign in again.
var (
	// ErrNoFlow: no sign-in with this state is in progress in this browser
	// (never started here, finished already, or expired).
	ErrNoFlow = errors.New("signin: no sign-in in progress for this response")
	// ErrIssuer: the response does not come from the configured issuer
	// (RFC 9207).
	ErrIssuer = errors.New("signin: the response is from another issuer")
	// ErrAuthTime: the sign-in asked for MaxAge, and the ID token does not
	// show a sign-in that recent.
	ErrAuthTime = errors.New("signin: the sign-in is older than MaxAge asked")
)

// Error is an error answer of Auth2 to the authorization request, such as
// access_denied (the user declined, or is not allowed in) or
// login_required (after prompt=none).
type Error struct {
	Code        string
	Description string
	// ReturnTo is the sign-in's ReturnTo, for an application that sends the
	// user back where they were.
	ReturnTo string
}

func (e *Error) Error() string {
	if e.Description != "" {
		return "signin: " + e.Code + ": " + e.Description
	}
	return "signin: " + e.Code
}

// Result is a finished sign-in.
type Result struct {
	// IDToken says who signed in. Key the application's account on its
	// Issuer and Subject.
	IDToken *verify.IDToken
	// Token holds the raw tokens: the access token (for the userinfo
	// endpoint, or for the API named by Resource), the refresh token when
	// offline_access was granted, and the raw ID token, which is the
	// id_token_hint for LogoutURL.
	Token *auth2.Token
	// ReturnTo is the sign-in's ReturnTo after SafeReturnTo; "" when none
	// was given.
	ReturnTo string
}

// Finish completes a sign-in on the callback request: it checks the
// response, redeems the code and verifies the ID token. The flow cookie is
// removed in any case. An *Error is Auth2's answer to the request (such as
// access_denied); any other error means the response is not usable.
func (s *SignIn) Finish(w http.ResponseWriter, r *http.Request) (*Result, error) {
	ctx := r.Context()
	q := r.URL.Query()
	state := q.Get("state")
	if state == "" || len(state) > 512 {
		return nil, ErrNoFlow
	}
	name := s.cookieName(state)
	c, err := r.Cookie(name)
	if err != nil {
		return nil, ErrNoFlow
	}
	s.setCookie(w, name, "", -1)
	f, ok := s.decodeFlow(c.Value)
	if !ok || subtle.ConstantTimeCompare([]byte(f.State), []byte(state)) != 1 ||
		time.Since(time.Unix(f.Started, 0)) > s.cfg.FlowTTL {
		return nil, ErrNoFlow
	}

	meta, err := s.cfg.Client.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	// RFC 9207: a response naming another issuer is refused; one naming
	// none is refused when the issuer always names itself.
	if q.Has("iss") {
		if q.Get("iss") != meta.Issuer {
			return nil, ErrIssuer
		}
	} else if meta.IssParameterSupported {
		return nil, ErrIssuer
	}
	if code := q.Get("error"); code != "" {
		return nil, &Error{Code: code, Description: q.Get("error_description"), ReturnTo: f.ReturnTo}
	}
	code := q.Get("code")
	if code == "" {
		return nil, errors.New("signin: the response has no code")
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tok, err := s.cfg.Client.ExchangeCode(ctx, auth2.CodeExchange{
		Code: code, Verifier: f.Verifier, RedirectURI: s.cfg.RedirectURL, Resource: f.Resource,
	})
	if err != nil {
		return nil, fmt.Errorf("signin: code exchange: %w", err)
	}
	if tok.IDToken == "" {
		return nil, errors.New("signin: the token answer has no ID token")
	}
	idv, err := s.idVerifier(ctx)
	if err != nil {
		return nil, err
	}
	idt, err := idv.Verify(ctx, tok.IDToken, f.Nonce)
	if err != nil {
		return nil, fmt.Errorf("signin: ID token: %w", err)
	}
	if f.MaxAge > 0 {
		// OpenID Connect Core §3.1.3.7, step 11, with the leeway the
		// token's other times get.
		if idt.AuthTime.IsZero() || time.Since(idt.AuthTime) > time.Duration(f.MaxAge)*time.Second+30*time.Second {
			return nil, ErrAuthTime
		}
	}
	return &Result{IDToken: idt, Token: tok, ReturnTo: f.ReturnTo}, nil
}

// idVerifier returns the ID token verifier, built on first use from the
// discovery document's key set.
func (s *SignIn) idVerifier(ctx context.Context) (*verify.IDTokenVerifier, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.idv != nil {
		return s.idv, nil
	}
	meta, err := s.cfg.Client.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	jwksURL := meta.JWKSURI
	if jwksURL == "" {
		jwksURL = verify.JWKSURL(meta.Issuer)
	}
	jwks := verify.NewJWKS(jwksURL)
	if s.cfg.Client.HTTP != nil {
		jwks.Client = s.cfg.Client.HTTP
	}
	s.idv = &verify.IDTokenVerifier{
		Issuer: meta.Issuer, ClientID: s.cfg.Client.ClientID, Keys: jwks, Algorithms: s.cfg.IDTokenAlgorithms,
	}
	return s.idv, nil
}

// ErrUserInfoSubject means the userinfo answer is about another user than
// the ID token.
var ErrUserInfoSubject = errors.New("signin: userinfo is about another user")

// UserInfo fetches the signed-in user's claims from Auth2's userinfo
// endpoint with the sign-in's access token, checks they are about the same
// user as the ID token, and decodes them into v. Useful for claims the ID
// token does not carry. The access token must be for userinfo: a sign-in
// that named a Resource got one for that API instead.
func (s *SignIn) UserInfo(ctx context.Context, res *Result, v any) error {
	var raw json.RawMessage
	if err := s.cfg.Client.UserInfo(ctx, res.Token.AccessToken, &raw); err != nil {
		return err
	}
	var sub struct {
		Subject string `json:"sub"`
	}
	if err := json.Unmarshal(raw, &sub); err != nil {
		return err
	}
	if sub.Subject == "" || sub.Subject != res.IDToken.Subject {
		return ErrUserInfoSubject
	}
	return json.Unmarshal(raw, v)
}

// Logout is what to send with a sign-out at Auth2. Every field is optional.
type Logout struct {
	// IDTokenHint is the raw ID token of the sign-in
	// (Result.Token.IDToken), if kept.
	IDTokenHint string
	// PostLogoutRedirect is where Auth2 sends the browser afterwards; it
	// must be registered for the application in Auth2.
	PostLogoutRedirect string
	// State is handed back to PostLogoutRedirect.
	State string
}

// LogoutURL returns where to send the browser to end the user's Auth2
// session too (OpenID Connect RP-Initiated Logout). Without an end-session
// endpoint it returns "".
func (s *SignIn) LogoutURL(ctx context.Context, l Logout) (string, error) {
	meta, err := s.cfg.Client.Metadata(ctx)
	if err != nil {
		return "", err
	}
	if meta.EndSessionEndpoint == "" {
		return "", nil
	}
	u, err := url.Parse(meta.EndSessionEndpoint)
	if err != nil {
		return "", fmt.Errorf("signin: end session endpoint: %w", err)
	}
	q := u.Query()
	q.Set("client_id", s.cfg.Client.ClientID)
	for k, v := range map[string]string{"id_token_hint": l.IDTokenHint, "post_logout_redirect_uri": l.PostLogoutRedirect, "state": l.State} {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// SafeReturnTo returns p when it is a path on this site ("/garage?x=1"), and
// fallback otherwise: absolute URLs, scheme-relative ("//host") and
// backslash tricks, and control characters are refused, so a return address
// cannot send the user to another site (open redirect).
func SafeReturnTo(p, fallback string) string {
	if p == "" || len(p) > 1024 || p[0] != '/' || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\") {
		return fallback
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return fallback
		}
	}
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return fallback
	}
	return p
}
