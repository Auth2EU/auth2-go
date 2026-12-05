package verify_test

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/Auth2EU/auth2-go/auth2test"
	"github.com/Auth2EU/auth2-go/verify"
)

// Every algorithm Auth2 signs with verifies, and a verifier that names its
// algorithms refuses the others.
func TestVerifyAlgorithms(t *testing.T) {
	is := auth2test.New(t)
	is.EnableRS256()
	for _, alg := range []string{verify.AlgEdDSA, verify.AlgRS256, verify.AlgMLDSA44, verify.AlgMLDSA65, verify.AlgMLDSA87} {
		t.Run(alg, func(t *testing.T) {
			if verify.IsMLDSA(alg) {
				is.EnableMLDSA(alg)
			}
			v, _ := newVerifier(is)
			tok := is.Token(auth2test.Claims{Alg: alg, Scope: "a"})
			p, err := v.Verify(context.Background(), tok)
			if err != nil {
				t.Fatal(err)
			}
			if p.Alg != alg || !p.HasScope("a") {
				t.Errorf("token = %+v", p)
			}
			v.Algorithms = []string{alg}
			if _, err := v.Verify(context.Background(), tok); err != nil {
				t.Errorf("only %s: %v", alg, err)
			}
			v.Algorithms = []string{verify.AlgEdDSA}
			if alg != verify.AlgEdDSA {
				if _, err := v.Verify(context.Background(), tok); err == nil {
					t.Errorf("EdDSA only accepted %s", alg)
				}
			}
		})
	}
}

// A token cannot make a key be used with another algorithm than its own:
// not RS256 against an Ed25519 key id, nor one ML-DSA parameter set against
// a key of another.
func TestVerifyKeyAlgorithmConfusion(t *testing.T) {
	is := auth2test.New(t)
	rsaKey := is.EnableRS256()
	ml := is.EnableMLDSA(verify.AlgMLDSA44)
	v, _ := newVerifier(is)
	edKid := auth2test.KeyID(is.Rotate().Public().(ed25519.PublicKey))
	claims := func() jwt.MapClaims {
		return jwt.MapClaims{
			"iss": is.URL, "aud": is.Audience, "sub": uuid.NewString(), "tid": is.TenantID.String(),
			"grant_id": uuid.NewString(), "client_id": "c", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		}
	}
	sign := func(m jwt.SigningMethod, key any, kid string) string {
		tok := jwt.NewWithClaims(m, claims())
		tok.Header["typ"] = "at+jwt"
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	cases := map[string]string{
		"RS256 naming an Ed25519 key":       sign(jwt.SigningMethodRS256, rsaKey, edKid),
		"ML-DSA-65 naming an ML-DSA-44 key": sign(verify.SigningMethodMLDSA65, mustMLDSA(t, mldsa.MLDSA65()), auth2test.MLDSAKeyID(ml.PublicKey())),
		"ML-DSA-44 naming the RSA key":      sign(verify.SigningMethodMLDSA44, ml, auth2test.RSAKeyID(&rsaKey.PublicKey)),
		"HS256 with the RSA key id":         sign(jwt.SigningMethodHS256, []byte("secret"), auth2test.RSAKeyID(&rsaKey.PublicKey)),
		"none":                              sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, edKid),
	}
	for name, tok := range cases {
		if _, err := v.Verify(context.Background(), tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func mustMLDSA(t *testing.T, p mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// serveKeys serves a fixed key set.
func serveKeys(t *testing.T, keys ...map[string]string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// Keys that are too weak, malformed, for another use, or that share a key id
// are not used.
func TestJWKSSkipsUnusableKeys(t *testing.T) {
	enc := base64.RawURLEncoding
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	good, _ := rsa.GenerateKey(rand.Reader, 2048)
	ml := mustMLDSA(t, mldsa.MLDSA65())
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	rsaJWK := func(k *rsa.PublicKey, kid string) map[string]string {
		return map[string]string{"kty": "RSA", "kid": kid, "n": enc.EncodeToString(k.N.Bytes()), "e": enc.EncodeToString(big.NewInt(int64(k.E)).Bytes())}
	}
	okp := map[string]string{"kty": "OKP", "crv": "Ed25519", "kid": "ed", "x": enc.EncodeToString(pub)}
	url := serveKeys(t,
		rsaJWK(&small.PublicKey, "small"),
		rsaJWK(&good.PublicKey, "good"),
		map[string]string{"kty": "RSA", "kid": "enc", "use": "enc", "n": enc.EncodeToString(good.N.Bytes()), "e": "AQAB"},
		map[string]string{"kty": "RSA", "kid": "ps256", "alg": "PS256", "n": enc.EncodeToString(good.N.Bytes()), "e": "AQAB"},
		map[string]string{"kty": "AKP", "kid": "ml", "alg": verify.AlgMLDSA65, "pub": enc.EncodeToString(ml.PublicKey().Bytes())},
		map[string]string{"kty": "AKP", "kid": "ml-wrong-size", "alg": verify.AlgMLDSA44, "pub": enc.EncodeToString(ml.PublicKey().Bytes())},
		map[string]string{"kty": "AKP", "kid": "ml-no-alg", "pub": enc.EncodeToString(ml.PublicKey().Bytes())},
		okp,
		map[string]string{"kty": "OKP", "crv": "Ed25519", "kid": "dup", "x": enc.EncodeToString(pub)},
		map[string]string{"kty": "OKP", "crv": "Ed25519", "kid": "dup", "x": enc.EncodeToString(pub)},
		map[string]string{"kty": "EC", "crv": "P-256", "kid": "ec", "x": "AA", "y": "AA"},
	)
	jwks := verify.NewJWKS(url)
	jwks.MinRefresh = time.Hour
	for kid, want := range map[string]string{"good": verify.AlgRS256, "ml": verify.AlgMLDSA65, "ed": verify.AlgEdDSA} {
		k, err := jwks.Key(context.Background(), kid)
		if err != nil || k.Alg != want {
			t.Errorf("%s: %v %v", kid, k.Alg, err)
		}
	}
	for _, kid := range []string{"small", "enc", "ps256", "ml-wrong-size", "ml-no-alg", "dup", "ec"} {
		if _, err := jwks.Key(context.Background(), kid); !errors.Is(err, verify.ErrUnknownKey) {
			t.Errorf("%s: %v, want ErrUnknownKey", kid, err)
		}
	}
}

func newIDVerifier(is *auth2test.Issuer, clientID string) *verify.IDTokenVerifier {
	jwks := verify.NewJWKS(is.JWKSURL())
	jwks.MinRefresh = 0
	return &verify.IDTokenVerifier{Issuer: is.URL, ClientID: clientID, Keys: jwks}
}

func TestIDToken(t *testing.T) {
	is := auth2test.New(t)
	is.EnableMLDSA(verify.AlgMLDSA65)
	v := newIDVerifier(is, "app")
	raw := is.IDToken(auth2test.IDClaims{Subject: "u1", ClientID: "app", Nonce: "n1", Alg: verify.AlgMLDSA65,
		Extra: map[string]any{"name": "Kari", "auth_time": time.Now().Unix(), "amr": []string{"pop"}}})
	tok, err := v.Verify(context.Background(), raw, "n1")
	if err != nil {
		t.Fatal(err)
	}
	var extra struct {
		Name string `json:"name"`
	}
	if err := tok.Claims(&extra); err != nil || extra.Name != "Kari" {
		t.Errorf("claims: %v %v", extra, err)
	}
	if tok.Subject != "u1" || tok.TenantID != is.TenantID.String() || tok.AuthTime.IsZero() || len(tok.AMR) != 1 || tok.Alg != verify.AlgMLDSA65 {
		t.Errorf("token = %+v", tok)
	}
}

func TestIDTokenRejects(t *testing.T) {
	is := auth2test.New(t)
	v := newIDVerifier(is, "app")
	cases := map[string]struct {
		raw   string
		nonce string
	}{
		"wrong nonce":      {is.IDToken(auth2test.IDClaims{ClientID: "app", Nonce: "a"}), "b"},
		"missing nonce":    {is.IDToken(auth2test.IDClaims{ClientID: "app"}), "b"},
		"unexpected nonce": {is.IDToken(auth2test.IDClaims{ClientID: "app", Nonce: "a"}), ""},
		"other app":        {is.IDToken(auth2test.IDClaims{ClientID: "other", Nonce: "n"}), "n"},
		"other issuer":     {is.IDToken(auth2test.IDClaims{ClientID: "app", Nonce: "n", Issuer: "https://evil.example"}), "n"},
		"expired":          {is.IDToken(auth2test.IDClaims{ClientID: "app", Nonce: "n", Expires: time.Now().Add(-time.Hour)}), "n"},
		"access token typ": {is.IDToken(auth2test.IDClaims{ClientID: "app", Nonce: "n", Type: "at+jwt"}), "n"},
		"azp of another app": {is.IDToken(auth2test.IDClaims{ClientID: "app", Nonce: "n", Mutate: func(m map[string]any) {
			m["aud"] = []string{"app", "other"}
			m["azp"] = "other"
		}}), "n"},
		"no iat": {is.IDToken(auth2test.IDClaims{ClientID: "app", Nonce: "n", Mutate: func(m map[string]any) { delete(m, "iat") }}), "n"},
		"no sub": {is.IDToken(auth2test.IDClaims{ClientID: "app", Nonce: "n", Mutate: func(m map[string]any) { delete(m, "sub") }}), "n"},
	}
	for name, c := range cases {
		if _, err := v.Verify(context.Background(), c.raw, c.nonce); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An ID token is not an access token, and the other way round.
	av, _ := newVerifier(is)
	idt := is.IDToken(auth2test.IDClaims{ClientID: is.Audience})
	if _, err := av.Verify(context.Background(), idt); err == nil {
		t.Error("access verifier accepted an ID token")
	}
	at := is.Token(auth2test.Claims{Audience: []string{"app"}})
	if _, err := v.Verify(context.Background(), at, ""); err == nil || !strings.Contains(err.Error(), "type") {
		t.Errorf("ID token verifier and an access token: %v", err)
	}
}
