package auth2

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Tokens is what an application keeps between runs to stay signed in. The
// JSON names are a suggestion; applications may store the fields their own
// way.
type Tokens struct {
	RefreshToken  string    `json:"refreshToken"`
	AccessToken   string    `json:"accessToken,omitempty"`
	AccessExpires time.Time `json:"accessExpires,omitempty"`
}

// ErrNoRefreshToken means there is no refresh token to get an access token
// with: the user has to sign in.
var ErrNoRefreshToken = errors.New("auth2: no refresh token")

// TokenSource hands out access tokens, refreshing them shortly before they
// expire. It is safe for concurrent use.
type TokenSource struct {
	Client *Client
	// Save stores the tokens after every refresh. Auth2 rotates refresh
	// tokens, so a refresh that is not saved loses the login: when Save
	// fails, Access fails. Nil keeps the tokens in memory only.
	Save func(Tokens) error
	// Now is the clock; nil means time.Now.
	Now func() time.Time

	mu     sync.Mutex
	tokens Tokens
}

// NewTokenSource returns a source that starts with the stored tokens (the
// zero value when there are none yet; see Set).
func NewTokenSource(c *Client, stored Tokens, save func(Tokens) error) *TokenSource {
	return &TokenSource{Client: c, Save: save, tokens: stored}
}

func (s *TokenSource) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Tokens returns the current tokens.
func (s *TokenSource) Tokens() Tokens {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokens
}

// Set takes over the tokens of a token endpoint answer, such as the one
// PollDevice returns after signing in, and returns the result. It does not
// call Save.
func (s *TokenSource) Set(tok *Token) Tokens {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.set(tok)
	return s.tokens
}

func (s *TokenSource) set(tok *Token) {
	s.tokens.AccessToken = tok.AccessToken
	expires := tok.ExpiresIn
	if expires <= 0 {
		expires = 300
	}
	s.tokens.AccessExpires = s.now().Add(time.Duration(expires) * time.Second)
	if tok.RefreshToken != "" {
		s.tokens.RefreshToken = tok.RefreshToken
	}
}

// Access returns a valid access token. force refreshes even when the
// current one has not expired, for use after an API answered 401.
//
// It fails with ErrNoRefreshToken when there is nothing to refresh with, and
// with an *Error with CodeInvalidGrant when the login has expired or was
// revoked.
func (s *TokenSource) Access(ctx context.Context, force bool) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !force && s.tokens.AccessToken != "" && s.now().Add(30*time.Second).Before(s.tokens.AccessExpires) {
		return s.tokens.AccessToken, nil
	}
	if s.tokens.RefreshToken == "" {
		return "", ErrNoRefreshToken
	}
	tok, err := s.Client.Refresh(ctx, s.tokens.RefreshToken)
	if err != nil {
		return "", err
	}
	s.set(tok)
	if s.Save != nil {
		if err := s.Save(s.tokens); err != nil {
			return "", fmt.Errorf("saving the refreshed token: %w", err)
		}
	}
	return tok.AccessToken, nil
}
