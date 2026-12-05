# auth2-go

Go SDK for [Auth2](https://auth2.eu), a passwordless OpenID Connect and OAuth 2.1 provider.

```
go get github.com/Auth2EU/auth2-go
```

Requires Go 1.27 or later (ML-DSA comes from the standard library's `crypto/mldsa`).
Dependencies: `github.com/golang-jwt/jwt/v5` and `github.com/google/uuid`.

| Package | For | Standards |
|---|---|---|
| `auth2` | Discovery, device authorization grant, authorization code exchange, userinfo, refresh, revoke, `TokenSource`; machine clients (client credentials with `private_key_jwt`); the Management API | RFC 8414, 8628, 6749, 7636, 7009, 7523, 8707 |
| `signin` | Signing users in to a web application from its backend (authorization code + PKCE, ID token, issuer check) | OIDC Core, RFC 7636, 9207, OIDC RP-Initiated Logout |
| `verify` | APIs: verifying access tokens, with a cached key set and an `http.Handler` middleware; ID token verification | RFC 9068, 6750, 7517, 8037, 9964 |
| `auth2test` | Tests: a fake Auth2 tenant that publishes keys and signs tokens | |

## Signature algorithms

Auth2 lets each application (ID tokens) and each API (access tokens) choose how its tokens are signed:
EdDSA (Ed25519, the default), RS256, or post-quantum ML-DSA-44, -65 or -87 (FIPS 204, RFC 9964).
`verify` accepts all of them by default, each key only with its own algorithm.
Set `Algorithms` on a verifier to accept only the one you chose.

ML-DSA access tokens are about 5 kB; check the header size limits of any proxy in front of your API before switching.

## Signing in from the backend

Sign-in runs on the server and the browser only ever gets your own session cookie.
This is the recommended pattern for web applications (a "backend for frontend"): no token is reachable from JavaScript.

```go
s, err := signin.New(signin.Config{
	Client:      &auth2.Client{Issuer: "https://id.auth2.eu/t/example", ClientID: "…"},
	RedirectURL: "https://app.example.com/auth/callback",
})

mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) {
	if err := s.Start(w, r, signin.Request{ReturnTo: r.URL.Query().Get("return_to")}); err != nil {
		http.Error(w, "sign-in is unavailable", http.StatusServiceUnavailable)
	}
})

mux.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) {
	res, err := s.Finish(w, r)
	if err != nil {
		// *signin.Error is Auth2's answer (e.g. access_denied); anything else: sign in again.
		http.Redirect(w, r, "/signin?error=1", http.StatusFound)
		return
	}
	// res.IDToken.Issuer + res.IDToken.Subject identify the user.
	// Start your own session (HttpOnly, Secure, SameSite cookie), then:
	http.Redirect(w, r, signin.SafeReturnTo(res.ReturnTo, "/"), http.StatusFound)
})
```

The frontend needs no Auth2 code: a link to `/auth/login`, and a `POST` to your own logout route.
For logout from Auth2 too, redirect to `s.LogoutURL(ctx, signin.Logout{...})`.

## Protecting an API

```go
v := &verify.Verifier{
	Issuer:   "https://id.auth2.eu/t/example",
	Audience: "https://api.example.com",
	Keys:     verify.NewJWKS(verify.JWKSURL("https://id.auth2.eu/t/example")),
}
mw := &verify.Middleware{Verifier: v, Realm: "example"}
mux.Handle("/v1/", mw.Handler(verify.RequireScope("example:read")(api)))

// In a handler:
tok := verify.FromContext(r.Context()) // tok.Subject, tok.Scopes, tok.ClientID …
// Machine tokens (client credentials) have no GrantID; tok.IsMachine() tells them apart.
```

## Command-line tools and devices

```go
c := &auth2.Client{Issuer: "https://id.auth2.eu/t/example", ClientID: "…", Resource: "https://api.example.com"}
dev, err := c.StartDevice(ctx, auth2.DeviceRequest{Scope: "offline_access example:read"})
// show dev.UserCode and dev.VerificationURIComplete
tok, err := c.PollDevice(ctx, dev)
```

## Versioning

Releases are semver tags. The API may change between `v0.x` minor versions until `v1.0.0`.

## License

Apache-2.0. See [LICENSE](LICENSE).
