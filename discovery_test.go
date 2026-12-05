package auth2_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Auth2EU/auth2-go"
)

// A discovery document about another issuer is refused (OpenID Connect
// Discovery §4.3).
func TestDiscoveryIssuerMustMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "https://evil.example", "token_endpoint": "https://evil.example/token"})
	}))
	defer srv.Close()
	c := &auth2.Client{Issuer: srv.URL + "/t/x", ClientID: "a"}
	if _, err := c.Metadata(context.Background()); err == nil || !strings.Contains(err.Error(), "names issuer") {
		t.Fatalf("got %v", err)
	}
}

func TestExchangeCode(t *testing.T) {
	s, c := newServer(t)
	s.answers = []answer{{200, map[string]any{"access_token": "a", "token_type": "Bearer", "id_token": "i", "expires_in": 60}}}
	tok, err := c.ExchangeCode(context.Background(), auth2.CodeExchange{
		Code: "code-1", Verifier: "verifier-1", RedirectURI: "https://app/cb", Resource: "https://api.example.test"})
	if err != nil || tok.IDToken != "i" {
		t.Fatalf("%v %v", tok, err)
	}
	f := s.forms[0]
	if f.Get("grant_type") != "authorization_code" || f.Get("code") != "code-1" || f.Get("code_verifier") != "verifier-1" ||
		f.Get("redirect_uri") != "https://app/cb" || f.Get("client_id") != "client-1" || f.Get("resource") != "https://api.example.test" {
		t.Errorf("form = %v", f)
	}
	s.answers = []answer{{200, map[string]any{"access_token": "a", "token_type": "DPoP"}}}
	if _, err := c.ExchangeCode(context.Background(), auth2.CodeExchange{Code: "c", Verifier: "v", RedirectURI: "https://app/cb"}); err == nil {
		t.Error("accepted a DPoP token type")
	}
	if s.forms[1].Has("resource") {
		t.Error("resource sent when none was asked for")
	}
}
