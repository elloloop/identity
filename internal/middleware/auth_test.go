package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// testSigner builds an in-memory signer for tests.
func testSigner(t *testing.T) *jwttest.Signer {
	t.Helper()
	return jwttest.NewSigner(t, "test-kid")
}

func TestExtractBearerToken_Valid(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer my-token-123")

	got := extractBearerToken(req)
	assert.Equal(t, "my-token-123", got)
}

func TestExtractBearerToken_NoBearer(t *testing.T) {
	tests := []struct {
		name   string
		header string
	}{
		{"empty", ""},
		{"basic auth", "Basic dXNlcjpwYXNz"},
		{"bearer lowercase", "bearer my-token"},
		{"no space", "BearerNoSpace"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			got := extractBearerToken(req)
			assert.Empty(t, got)
		})
	}
}
