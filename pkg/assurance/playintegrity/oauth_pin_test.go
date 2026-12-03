package playintegrity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elloloop/identity/pkg/netguard"
)

func keyFileJSON(t *testing.T, tokenURI string) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	sa, err := json.Marshal(map[string]string{
		"client_email": "svc@test-project.iam.gserviceaccount.com",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"token_uri":    tokenURI,
	})
	if err != nil {
		t.Fatalf("marshal sa: %v", err)
	}
	return sa
}

// A service-account key can come from a project, and the server posts a
// signed assertion to the key's token_uri, so any endpoint but Google's is
// refused when the verifier is built and never called.
func TestNewTokenSourcePinsTokenURI(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()

	for name, tokenURI := range map[string]string{
		"another host":     "https://token.example.test/token",
		"loopback":         srv.URL + "/token",
		"metadata service": "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
		"google lookalike": "https://oauth2.googleapis.com.example.test/token",
		"another path":     "https://oauth2.googleapis.com/other",
		"plain http":       "http://oauth2.googleapis.com/token",
		"empty":            "",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newTokenSource(keyFileJSON(t, tokenURI), "", &http.Client{}, time.Now)
			if err == nil {
				t.Fatal("newTokenSource accepted a token_uri that is not Google's")
			}
			if !strings.Contains(err.Error(), googleTokenURI) {
				t.Errorf("error %q does not name the required endpoint", err)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatal("a refused key still reached its token endpoint")
	}

	ts, err := newTokenSource(keyFileJSON(t, googleTokenURI), "", &http.Client{}, time.Now)
	if err != nil {
		t.Fatalf("Google's own token endpoint: %v", err)
	}
	if ts.tokenURL != googleTokenURI {
		t.Fatalf("tokenURL = %q, want %q", ts.tokenURL, googleTokenURI)
	}
}

// The verifier's default client is the guarded one: a token endpoint on a
// non-global address is refused without a request, even where the endpoint
// was set in code.
func TestNewDefaultClientRefusesNonGlobalTokenEndpoint(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()

	v, err := New(Config{
		PackageName:        "com.example.app",
		CertSHA256Digests:  []string{"digest"},
		ServiceAccountJSON: keyFileJSON(t, googleTokenURI),
		TokenURL:           srv.URL + "/token",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.tokens.get(context.Background())
	if !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("token exchange = %v, want ErrBlocked", err)
	}
	if hits.Load() != 0 {
		t.Fatal("the token request reached a loopback server")
	}
}
