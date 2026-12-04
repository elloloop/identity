package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/samlidp"
)

const (
	samlHTTPDefaultProject = "proj_default"
	samlHTTPIssuer         = "https://id.example.test"
)

func samlHTTPConfig() *config.Config {
	return &config.Config{SAMLIDPEnabled: true, DefaultProjectID: samlHTTPDefaultProject, JWTIssuer: samlHTTPIssuer}
}

func samlHTTPMux(t *testing.T, cfg *config.Config) *http.ServeMux {
	t.Helper()
	key, cert := samlTestKeyCert(t)
	iss, err := samlidp.NewRSAIssuer(samlidp.Options{KeyPEM: []byte(key), CertPEM: []byte(cert)})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	resolver := service.NewSAMLIDPResolver(cfg, iss, service.NewProjectSecretVault([]byte("0123456789abcdef0123456789abcdef")))
	(&samlHandler{resolver: resolver, logger: zap.NewNop()}).register(mux)
	return mux
}

func getSAMLMetadata(mux http.Handler, scope *service.ProjectScope) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, samlidp.MetadataPath, nil)
	req = req.WithContext(service.WithProjectScope(context.Background(), scope))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestSAMLHandler_DisabledMountsNothing(t *testing.T) {
	mux := http.NewServeMux()
	(&samlHandler{
		resolver: service.NewSAMLIDPResolver(&config.Config{}, samlidp.NewNoopIssuer(), nil),
		logger:   zap.NewNop(),
	}).register(mux)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, samlidp.MetadataPath, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled IdP must 404, got %d", rec.Code)
	}
}

func TestSAMLHandler_EnabledServesMetadata(t *testing.T) {
	mux := samlHTTPMux(t, samlHTTPConfig())

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, samlidp.MetadataPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/samlmetadata+xml" {
		t.Fatalf("content-type = %q", ct)
	}
	if !strings.Contains(rec.Body.String(), `entityID="`+samlHTTPIssuer+samlidp.MetadataPath+`"`) {
		t.Fatalf("default project's entityID is not derived from the issuer origin: %s", rec.Body.String())
	}
}

func TestSAMLHandler_MetadataRejectsNonGET(t *testing.T) {
	mux := samlHTTPMux(t, samlHTTPConfig())

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, samlidp.MetadataPath, nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
}

// TestSAMLHandler_ProjectsServeOnlyTheirOwnIdentity is the regression for the
// one server-wide entityID: every project's host used to publish it. Now a
// project publishes its own, and only after it opted in.
func TestSAMLHandler_ProjectsServeOnlyTheirOwnIdentity(t *testing.T) {
	mux := samlHTTPMux(t, samlHTTPConfig())
	a := &service.ProjectScope{ProjectID: "proj_a", PrimaryAuthDomain: "auth.a.example.test", SAMLIDP: service.ProjectSAMLIDPConfig{Enabled: true, KeySource: service.IntegrationSourceHostDefault}}
	b := &service.ProjectScope{ProjectID: "proj_b", PrimaryAuthDomain: "auth.b.example.test", SAMLIDP: service.ProjectSAMLIDPConfig{Enabled: true, KeySource: service.IntegrationSourceHostDefault}}
	off := &service.ProjectScope{ProjectID: "proj_c", PrimaryAuthDomain: "auth.c.example.test"}

	for _, tc := range []struct {
		scope        *service.ProjectScope
		want, forbid string
	}{
		{a, "https://auth.a.example.test/saml/metadata", "auth.b.example.test"},
		{b, "https://auth.b.example.test/saml/metadata", "auth.a.example.test"},
	} {
		rec := getSAMLMetadata(mux, tc.scope)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d", tc.scope.ProjectID, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `entityID="`+tc.want+`"`) || strings.Contains(body, tc.forbid) || strings.Contains(body, samlHTTPIssuer) {
			t.Errorf("%s: metadata names another identity: %s", tc.scope.ProjectID, body)
		}
	}
	if rec := getSAMLMetadata(mux, off); rec.Code != http.StatusNotFound {
		t.Fatalf("a project that did not opt in served metadata: %d", rec.Code)
	}
}

// TestSAMLMetadata_ServedThroughFullChain asserts the public metadata document
// is reachable through the served middleware chain without a JWT: an SP that
// imports the IdP's certificate holds no identity session.
func TestSAMLMetadata_ServedThroughFullChain(t *testing.T) {
	key, cert := samlTestKeyCert(t)
	cfg := newTestConfig()
	cfg.SAMLIDPEnabled = true
	cfg.JWTIssuer = samlHTTPIssuer
	cfg.SAMLSigningKey = key
	cfg.SAMLSigningCert = cert
	handler, _, stop := buildTestApp(t, cfg)
	defer stop()

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, samlidp.MetadataPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("metadata: status = %d body=%s, want 200", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "EntityDescriptor") {
		t.Fatalf("metadata body is not an EntityDescriptor: %s", rec.Body.String())
	}
}

// A project that serves SAML on its own key but whose key cannot be read is
// answered 503, not 404 (it does serve) and never with the host's key.
func TestSAMLHandler_AProjectWithNoReadableKeyFailsClosed(t *testing.T) {
	mux := samlHTTPMux(t, samlHTTPConfig())
	broken := &service.ProjectScope{
		ProjectID:         "proj_a",
		PrimaryAuthDomain: "auth.a.example.test",
		SAMLIDP:           service.ProjectSAMLIDPConfig{Enabled: true, KeySource: service.IntegrationSourceProject, SigningKeyEnc: "not a ciphertext"},
	}
	rec := getSAMLMetadata(mux, broken)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "X509Certificate") {
		t.Fatalf("a failed key served a certificate: %s", rec.Body.String())
	}
}

// A project that opted in to SAML but chose no key source is not served the
// host's key: it answers as a project that does not serve SAML.
func TestSAMLHandler_AProjectWithoutAKeySourceIsNotServedTheHostKey(t *testing.T) {
	mux := samlHTTPMux(t, samlHTTPConfig())
	scope := &service.ProjectScope{ProjectID: "proj_a", PrimaryAuthDomain: "auth.a.example.test", SAMLIDP: service.ProjectSAMLIDPConfig{Enabled: true}}
	if rec := getSAMLMetadata(mux, scope); rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}
