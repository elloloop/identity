package oidcprovider

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestVerifyPKCES256(t *testing.T) {
	verifier := strings.Repeat("a", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	if !VerifyPKCES256(verifier, challenge) {
		t.Fatal("expected valid PKCE S256 verifier to pass")
	}
	if VerifyPKCES256(verifier+"x", challenge) {
		t.Fatal("expected tampered verifier to fail")
	}
	if VerifyPKCES256("too-short", challenge) {
		t.Fatal("expected verifier shorter than 43 chars to fail")
	}
	if VerifyPKCES256(verifier, "") {
		t.Fatal("expected empty challenge to fail")
	}
}

func TestVerifySecretHash(t *testing.T) {
	hash := HashToken("client-secret-123")
	if !VerifySecretHash("client-secret-123", hash) {
		t.Fatal("expected matching secret to verify")
	}
	if VerifySecretHash("wrong-secret", hash) {
		t.Fatal("expected mismatched secret to fail")
	}
	if VerifySecretHash("", hash) || VerifySecretHash("client-secret-123", "") {
		t.Fatal("expected empty inputs to fail")
	}
}

func TestIsExactRedirectURIAllowed(t *testing.T) {
	allowed := []string{"https://grafana.example.com/login/generic_oauth"}
	if !IsExactRedirectURIAllowed(allowed, "https://grafana.example.com/login/generic_oauth") {
		t.Fatal("expected exact match to pass")
	}
	if IsExactRedirectURIAllowed(allowed, "https://grafana.example.com/login/generic_oauth?next=/") {
		t.Fatal("expected extra query string to fail")
	}
	if IsExactRedirectURIAllowed(allowed, "https://grafana.example.com/login/generic_oauth/extra") {
		t.Fatal("expected prefix match to fail")
	}
	if IsExactRedirectURIAllowed(allowed, "") {
		t.Fatal("expected empty URI to fail")
	}
}

func TestGenerateOpaqueToken(t *testing.T) {
	a, err := GenerateOpaqueToken()
	if err != nil {
		t.Fatalf("GenerateOpaqueToken: %v", err)
	}
	b, err := GenerateOpaqueToken()
	if err != nil {
		t.Fatalf("GenerateOpaqueToken: %v", err)
	}
	if len(a) < 40 || a == b {
		t.Fatalf("expected distinct high-entropy tokens, got %q and %q", a, b)
	}
}
