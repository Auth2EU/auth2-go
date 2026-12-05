// Package auth2 is a client for the Auth2 authorization server, for
// applications that sign users in with it: discovery, the device
// authorization grant (RFC 8628), the authorization code grant with PKCE,
// userinfo, refreshing and revoking tokens, a TokenSource that keeps an
// access token fresh, machine clients (client credentials with
// private_key_jwt, RFC 7523) and Auth2's Management API.
//
//	c := &auth2.Client{
//		Issuer:   "https://id.auth2.eu/t/example",
//		ClientID: "…",
//		Resource: "https://api.example.com",
//	}
//	dev, err := c.StartDevice(ctx, auth2.DeviceRequest{Scope: "offline_access example:read"})
//	// show dev.UserCode and dev.VerificationURIComplete to the user
//	tok, err := c.PollDevice(ctx, dev)
//
// It knows nothing about the application. APIs that receive the tokens verify
// them with the verify package; web applications sign users in with the
// signin package, which builds on this one.
package auth2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code"

// Error codes of the authorization server that callers commonly handle.
const (
	// CodeAccessDenied: the user refused the request.
	CodeAccessDenied = "access_denied"
	// CodeExpiredToken: the device code expired before it was approved.
	CodeExpiredToken = "expired_token"
	// CodeInvalidGrant: the refresh token has expired or was revoked; the
	// user has to sign in again.
	CodeInvalidGrant = "invalid_grant"
)

// Client talks to one Auth2 tenant on behalf of one application (a public
// client). It is safe for concurrent use; set its fields before the first
// call.
type Client struct {
	// Issuer is the tenant's issuer identifier, e.g.
	// https://id.auth2.eu/t/example.
	Issuer string
	// ClientID is the application's id in Auth2.
	ClientID string
	// Resource is the identifier of the API the tokens are for (RFC 8707).
	// Empty leaves the parameter out.
	Resource string
	// HTTP is used for the requests; nil means a client with a 30 s timeout.
	HTTP *http.Client
	// UserAgent is sent with every request when set.
	UserAgent string
	// Sleep waits between polls of the device grant; nil waits on a timer.
	// Tests replace it.
	Sleep func(context.Context, time.Duration) error

	mu   sync.Mutex
	meta *Metadata
}

// Metadata is the part of the tenant's discovery document this package uses.
type Metadata struct {
	Issuer                      string   `json:"issuer"`
	AuthorizationEndpoint       string   `json:"authorization_endpoint"`
	TokenEndpoint               string   `json:"token_endpoint"`
	UserInfoEndpoint            string   `json:"userinfo_endpoint"`
	JWKSURI                     string   `json:"jwks_uri"`
	DeviceAuthorizationEndpoint string   `json:"device_authorization_endpoint"`
	RevocationEndpoint          string   `json:"revocation_endpoint"`
	EndSessionEndpoint          string   `json:"end_session_endpoint"`
	ScopesSupported             []string `json:"scopes_supported"`
	IDTokenSigningAlgs          []string `json:"id_token_signing_alg_values_supported"`
	// IssParameterSupported: the server names itself in every authorization
	// response (RFC 9207). Auth2 does.
	IssParameterSupported bool `json:"authorization_response_iss_parameter_supported"`
}

// IssuerID is the issuer identifier the client expects: Issuer without a
// trailing slash.
func (c *Client) IssuerID() string { return strings.TrimRight(c.Issuer, "/") }

// Error is an error answer of the authorization server (RFC 6749 §5.2).
type Error struct {
	Status      int    // the HTTP status
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *Error) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("authorization server: %s: %s", e.Code, e.Description)
	}
	return fmt.Sprintf("authorization server: %s (HTTP %d)", e.Code, e.Status)
}

// IsCode reports whether err is (or wraps) an *Error with this code.
func IsCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Metadata returns the tenant's discovery document, fetching it on first
// use. A failed fetch is not remembered: the next call tries again.
func (c *Client) Metadata(ctx context.Context) (*Metadata, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.meta != nil {
		return c.meta, nil
	}
	u := c.IssuerID() + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	res, err := c.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery: %s answered HTTP %d", u, res.StatusCode)
	}
	var m Metadata
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&m); err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	// The document must be about the issuer that was asked for (OpenID
	// Connect Discovery §4.3), or tokens would be checked against another.
	if m.Issuer != c.IssuerID() {
		return nil, fmt.Errorf("discovery: %s names issuer %q, not %q", u, m.Issuer, c.IssuerID())
	}
	if m.TokenEndpoint == "" {
		return nil, fmt.Errorf("discovery: %s has no token endpoint", u)
	}
	c.meta = &m
	return c.meta, nil
}

// post sends a form and decodes the JSON answer into v (on 200) or returns
// an *Error.
func (c *Client) post(ctx context.Context, endpoint string, form url.Values, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	res, err := c.client().Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		e := &Error{}
		if json.Unmarshal(body, e) != nil || e.Code == "" {
			e = &Error{Code: "invalid_response"}
		}
		e.Status = res.StatusCode
		return e
	}
	if v == nil {
		return nil
	}
	return json.Unmarshal(body, v)
}

// form starts a request form with the client id and, when set, the resource.
func (c *Client) form(withResource bool) url.Values {
	f := url.Values{"client_id": {c.ClientID}}
	if withResource && c.Resource != "" {
		f.Set("resource", c.Resource)
	}
	return f
}

// DeviceRequest is what to ask for when starting the device grant.
type DeviceRequest struct {
	// Scope is the space-separated scopes to request. Include
	// offline_access to receive a refresh token.
	Scope string
	// DeviceName tells the user which device or installation is asking; Auth2
	// shows it on the approval page. Optional.
	DeviceName string
	// LoginHint is the email address the device expects its user to have;
	// Auth2 fills in its sign-in and sign-up forms with it. Optional.
	LoginHint string
	// SignUp sends a user who is not signed in to Auth2 to its sign-up page
	// instead of the sign-in page (prompt=create).
	SignUp bool
}

// DeviceAuth is a started device authorization: show UserCode and
// VerificationURIComplete to the user, then call PollDevice.
type DeviceAuth struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"` // VerificationURI when the server sent none
	ExpiresIn               int    `json:"expires_in"`                // seconds
	Interval                int    `json:"interval"`                  // seconds between polls
}

// StartDevice starts the device authorization grant.
func (c *Client) StartDevice(ctx context.Context, r DeviceRequest) (*DeviceAuth, error) {
	meta, err := c.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	if meta.DeviceAuthorizationEndpoint == "" {
		return nil, errors.New("discovery: the authorization server has no device authorization endpoint")
	}
	form := c.form(true)
	if r.Scope != "" {
		form.Set("scope", r.Scope)
	}
	if r.DeviceName != "" {
		form.Set("device_name", r.DeviceName)
	}
	if r.LoginHint != "" {
		form.Set("login_hint", r.LoginHint)
	}
	if r.SignUp {
		form.Set("prompt", "create")
	}
	var d DeviceAuth
	if err := c.post(ctx, meta.DeviceAuthorizationEndpoint, form, &d); err != nil {
		return nil, err
	}
	if d.DeviceCode == "" || d.UserCode == "" || d.VerificationURI == "" {
		return nil, errors.New("authorization server: the device authorization answer is incomplete")
	}
	if d.VerificationURIComplete == "" {
		d.VerificationURIComplete = d.VerificationURI
	}
	if d.Interval < 1 {
		d.Interval = 5
	}
	if d.ExpiresIn < 1 {
		d.ExpiresIn = 600
	}
	return &d, nil
}

// Token is the token endpoint's answer.
type Token struct {
	AccessToken string `json:"access_token"`
	// TokenType is "Bearer".
	TokenType string `json:"token_type"`
	// IDToken is the raw ID token, in the answer to an authorization code
	// (and to a refresh, when the openid scope was granted). Verify it
	// before use; the signin package does.
	IDToken string `json:"id_token"`
	// RefreshToken is empty when the server issued none. Auth2 rotates
	// refresh tokens: after a refresh, the new one replaces the old.
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"` // lifetime of the access token in seconds
	Scope        string `json:"scope"`
}

// PollDevice waits until the user approved the device code and returns the
// tokens. It fails with an *Error with CodeAccessDenied when the user
// refused and CodeExpiredToken when the code expired first; network errors
// are retried until then.
func (c *Client) PollDevice(ctx context.Context, d *DeviceAuth) (*Token, error) {
	meta, err := c.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	interval := time.Duration(d.Interval) * time.Second
	deadline := time.Now().Add(time.Duration(d.ExpiresIn) * time.Second)
	form := c.form(false)
	form.Set("grant_type", deviceGrant)
	form.Set("device_code", d.DeviceCode)
	for {
		if err := c.sleep(ctx, interval); err != nil {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, &Error{Code: CodeExpiredToken, Description: "the device code expired before it was approved"}
		}
		var tok Token
		err := c.post(ctx, meta.TokenEndpoint, form, &tok)
		var oe *Error
		switch {
		case err == nil && tok.AccessToken != "":
			return &tok, nil
		case err == nil:
			return nil, errors.New("authorization server: the token answer has no access token")
		case !errors.As(err, &oe):
			// A network error: keep trying until the code expires.
		case oe.Code == "authorization_pending":
		case oe.Code == "slow_down":
			interval += 5 * time.Second
		default:
			return nil, err
		}
	}
}

// Refresh exchanges a refresh token for a new access token. It fails with
// an *Error with CodeInvalidGrant when the refresh token has expired or was
// revoked.
func (c *Client) Refresh(ctx context.Context, refreshToken string) (*Token, error) {
	meta, err := c.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	form := c.form(true)
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	var tok Token
	if err := c.post(ctx, meta.TokenEndpoint, form, &tok); err != nil {
		return nil, err
	}
	if tok.AccessToken == "" {
		return nil, errors.New("authorization server: the token answer has no access token")
	}
	return &tok, nil
}

// Revoke revokes a refresh token (RFC 7009), which ends its grant. It does
// nothing when the server has no revocation endpoint.
func (c *Client) Revoke(ctx context.Context, refreshToken string) error {
	meta, err := c.Metadata(ctx)
	if err != nil {
		return err
	}
	if meta.RevocationEndpoint == "" {
		return nil
	}
	form := c.form(false)
	form.Set("token", refreshToken)
	form.Set("token_type_hint", "refresh_token")
	return c.post(ctx, meta.RevocationEndpoint, form, nil)
}

// CodeExchange is an authorization code to redeem, with what the
// authorization request that got it named.
type CodeExchange struct {
	Code string
	// Verifier is the PKCE code verifier (RFC 7636).
	Verifier string
	// RedirectURI must be the one the authorization request named.
	RedirectURI string
	// Resource is the API the request named (RFC 8707); "" leaves it out,
	// whatever the client's Resource.
	Resource string
}

// ExchangeCode redeems an authorization code (RFC 6749 §4.1.3). The client
// authenticates as a public client (client_id only), as Auth2's interactive
// applications do.
//
// The ID token in the answer is not verified here; see the signin package.
func (c *Client) ExchangeCode(ctx context.Context, x CodeExchange) (*Token, error) {
	meta, err := c.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	form := c.form(false)
	if x.Resource != "" {
		form.Set("resource", x.Resource)
	}
	form.Set("grant_type", "authorization_code")
	form.Set("code", x.Code)
	form.Set("code_verifier", x.Verifier)
	form.Set("redirect_uri", x.RedirectURI)
	var tok Token
	if err := c.post(ctx, meta.TokenEndpoint, form, &tok); err != nil {
		return nil, err
	}
	if tok.AccessToken == "" {
		return nil, errors.New("authorization server: the token answer has no access token")
	}
	if tok.TokenType != "" && !strings.EqualFold(tok.TokenType, "Bearer") {
		return nil, fmt.Errorf("authorization server: unexpected token type %q", tok.TokenType)
	}
	return &tok, nil
}

// UserInfo fetches the claims of the user an access token was issued for
// from the userinfo endpoint and decodes them into v. Callers must check
// that the answer's sub is the user they expect (the signin package does).
func (c *Client) UserInfo(ctx context.Context, accessToken string, v any) error {
	meta, err := c.Metadata(ctx)
	if err != nil {
		return err
	}
	if meta.UserInfoEndpoint == "" {
		return errors.New("discovery: the authorization server has no userinfo endpoint")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, meta.UserInfoEndpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	res, err := c.client().Do(req)
	if err != nil {
		return fmt.Errorf("userinfo: %w", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("userinfo: HTTP %d", res.StatusCode)
	}
	if ct := res.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		return fmt.Errorf("userinfo: unexpected content type %q", ct)
	}
	return json.Unmarshal(body, v)
}
