package verify

import (
	"crypto/mldsa"
	"slices"

	"github.com/golang-jwt/jwt/v5"
)

// Signature algorithms (JWS "alg") Auth2 signs tokens with. Which one a token
// uses is chosen per application (ID tokens) and per API (access tokens).
const (
	// AlgEdDSA is Ed25519 (RFC 8037), Auth2's default.
	AlgEdDSA = "EdDSA"
	// AlgRS256 is RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518), for relying
	// parties that verify nothing else.
	AlgRS256 = "RS256"
	// AlgMLDSA44, AlgMLDSA65 and AlgMLDSA87 are the post-quantum ML-DSA
	// parameter sets (FIPS 204) as JOSE uses them (RFC 9964).
	AlgMLDSA44 = "ML-DSA-44"
	AlgMLDSA65 = "ML-DSA-65"
	AlgMLDSA87 = "ML-DSA-87"
)

// DefaultAlgorithms returns the algorithms accepted when a verifier names
// none: every algorithm Auth2 signs with. Keys still come only from the
// issuer's key set, and each key is used only with its own algorithm.
func DefaultAlgorithms() []string {
	return []string{AlgEdDSA, AlgRS256, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87}
}

// algorithms returns the allowed list, or DefaultAlgorithms when empty.
func algorithms(allowed []string) []string {
	if len(allowed) == 0 {
		return DefaultAlgorithms()
	}
	return slices.Clone(allowed)
}

// mldsaParams maps the ML-DSA algorithm names to their parameter sets.
func mldsaParams(alg string) (mldsa.Parameters, bool) {
	switch alg {
	case AlgMLDSA44:
		return mldsa.MLDSA44(), true
	case AlgMLDSA65:
		return mldsa.MLDSA65(), true
	case AlgMLDSA87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// IsMLDSA reports whether alg is one of the ML-DSA algorithms.
func IsMLDSA(alg string) bool {
	_, ok := mldsaParams(alg)
	return ok
}

// SigningMethodMLDSA signs and verifies JWTs with ML-DSA as RFC 9964 §4
// specifies it for JOSE: pure ML-DSA (not HashML-DSA) over the JWS signing
// input, with an empty context. golang-jwt has no ML-DSA method of its own;
// this package registers one per parameter set.
type SigningMethodMLDSA struct {
	alg    string
	params mldsa.Parameters
}

// The registered ML-DSA methods, one per parameter set.
var (
	SigningMethodMLDSA44 = &SigningMethodMLDSA{AlgMLDSA44, mldsa.MLDSA44()}
	SigningMethodMLDSA65 = &SigningMethodMLDSA{AlgMLDSA65, mldsa.MLDSA65()}
	SigningMethodMLDSA87 = &SigningMethodMLDSA{AlgMLDSA87, mldsa.MLDSA87()}
)

// init registers the ML-DSA methods with golang-jwt, unless the program has
// registered methods of those names already. Verification does not depend on
// the registry's choice: a key is used only if the token's method is an
// *SigningMethodMLDSA of the key's parameter set (see keyFunc).
func init() {
	for _, m := range []*SigningMethodMLDSA{SigningMethodMLDSA44, SigningMethodMLDSA65, SigningMethodMLDSA87} {
		if jwt.GetSigningMethod(m.alg) == nil {
			jwt.RegisterSigningMethod(m.alg, func() jwt.SigningMethod { return m })
		}
	}
}

// Alg is the JWS algorithm name.
func (m *SigningMethodMLDSA) Alg() string { return m.alg }

// Sign signs with a *mldsa.PrivateKey of the method's parameter set.
func (m *SigningMethodMLDSA) Sign(signingString string, key any) ([]byte, error) {
	sk, ok := key.(*mldsa.PrivateKey)
	if !ok || sk == nil {
		return nil, jwt.ErrInvalidKeyType
	}
	if sk.PublicKey().Parameters() != m.params {
		return nil, jwt.ErrInvalidKey
	}
	return sk.Sign(nil, []byte(signingString), &mldsa.Options{})
}

// Verify verifies with a *mldsa.PublicKey of the method's parameter set, so a
// token cannot name one parameter set and be checked with a key of another.
func (m *SigningMethodMLDSA) Verify(signingString string, sig []byte, key any) error {
	pk, ok := key.(*mldsa.PublicKey)
	if !ok || pk == nil {
		return jwt.ErrInvalidKeyType
	}
	if pk.Parameters() != m.params {
		return jwt.ErrInvalidKey
	}
	if err := mldsa.Verify(pk, []byte(signingString), sig, &mldsa.Options{}); err != nil {
		return jwt.ErrSignatureInvalid
	}
	return nil
}
