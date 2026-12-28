package app

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

func newTestConfig() *config.Config {
	// #nosec G101 -- passkey relying-party settings are public WebAuthn metadata.
	return &config.Config{
		DefaultTenantID:   "tenant",
		ProjectSecretsKey: base64.StdEncoding.EncodeToString([]byte(hostSecretKey)),
		// Open the env default project so the full-stack app tests exercise the
		// handler chain, not the access gate (default-DENY without this).
		DefaultProjectAccessMode:   service.AccessModeOpen,
		AuthAllowLocal:             true,
		PasswordSignupEnabled:      true,
		PasswordResetEnabled:       true,
		AllowedOrigins:             "http://localhost:9002",
		JWTExpirySeconds:           900,
		RefreshExpirySeconds:       604800,
		LoginMaxFailedAttempts:     5,
		LoginLockoutSeconds:        900,
		PasskeyRPID:                "localhost",
		PasskeyRPName:              "Identity Test",
		PasskeyOrigin:              "http://localhost:9002",
		QRLoginExpirySeconds:       300,
		PasswordResetExpirySeconds: 3600,
	}
}

func buildTestApp(tb testing.TB, cfg *config.Config) (http.Handler, *prometheus.Registry, func()) {
	tb.Helper()

	signer := jwttest.NewSigner(tb, "otel-test")
	pkSvc, err := passkeys.NewWebAuthnService(passkeys.Config{
		RPID:   "localhost",
		RPName: "Identity Test",
		Origin: "http://localhost:9002",
	})
	if err != nil {
		tb.Fatalf("NewWebAuthnService: %v", err)
	}
	reg := prometheus.NewRegistry()

	deps, _ := onDatabase(tb, Deps{
		Config:             cfg,
		Logger:             zap.NewNop(),
		Signer:             signer,
		Passkeys:           pkSvc,
		TOTPKey:            []byte("01234567890123456789012345678901"),
		TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		MetricsRegistry:    reg,
	})
	built, err := New(tb.Context(), deps)
	if err != nil {
		tb.Fatalf("New: %v", err)
	}
	built.Start()
	return built.Handler, reg, func() { stopped(tb, built) }
}
