package oidcprovider

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"slices"
)

// GenerateOpaqueToken creates a URL-safe 32-byte random token.
func GenerateOpaqueToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// HashToken returns a deterministic SHA-256 hex digest for high-entropy secrets and codes.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// VerifySecretHash compares a plaintext secret against a stored SHA-256 hex digest in constant time.
func VerifySecretHash(rawSecret, storedHash string) bool {
	if rawSecret == "" || storedHash == "" {
		return false
	}
	got := HashToken(rawSecret)
	return subtle.ConstantTimeCompare([]byte(got), []byte(storedHash)) == 1
}

// VerifyPKCES256 validates an RFC 7636 S256 code_verifier against code_challenge.
func VerifyPKCES256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || challenge == "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

// IsExactRedirectURIAllowed enforces exact string equality (no wildcards or prefix matches).
func IsExactRedirectURIAllowed(allowed []string, candidate string) bool {
	if candidate == "" {
		return false
	}
	return slices.Contains(allowed, candidate)
}
