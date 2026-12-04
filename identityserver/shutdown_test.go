package identityserver

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// newOwnRepoServer builds a server that builds its own repository (SQLite on a
// temporary file), as cmd/identity does, rather than one the embedder passes.
func newOwnRepoServer(t *testing.T) *Server {
	t.Helper()
	cfg := config.Config{ // #nosec G101 -- passkey relying-party settings are public WebAuthn metadata.
		RepoDriver:                    "sqlite",
		SQLitePath:                    filepath.Join(t.TempDir(), "identity.db"),
		SQLiteMaxConns:                2,
		DefaultProjectID:              "default",
		DefaultTenantID:               "tenant",
		DefaultProjectAccessMode:      "open",
		AuthAllowLocal:                true,
		PasswordSignupEnabled:         true,
		AllowedOrigins:                "http://localhost:9002",
		JWTExpirySeconds:              900,
		RefreshExpirySeconds:          604800,
		LoginMaxFailedAttempts:        5,
		LoginLockoutSeconds:           900,
		LoginChallengeExpirySeconds:   300,
		PasskeyRPID:                   "localhost",
		PasskeyRPName:                 "ShutdownTest",
		PasskeyOrigin:                 "http://localhost:9002",
		PasskeyChallengeExpirySeconds: 300,
		QRLoginBaseURL:                "http://localhost:9002",
		QRLoginExpirySeconds:          300,
		TOTPIssuer:                    "ShutdownTest",
		PasswordResetExpirySeconds:    3600,
	}
	srv, err := New(context.Background(), Options{Config: cfg, Signer: jwttest.NewSigner(t, "shutdown-test")})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return srv
}

// Shutdown releases the repository New built, so a process that builds and
// shuts down servers keeps no connection pool of each: before it did, a test
// suite of a hundred such servers exhausted a database's connections. The
// repository is no longer there to answer after Shutdown, where before it
// kept answering.
func TestShutdown_ClosesTheRepositoryNewBuilt(t *testing.T) {
	srv := newOwnRepoServer(t)
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)
	client := identityconnectgen.NewIdentityServiceClient(httpSrv.Client(), httpSrv.URL)
	signup := func(address string) error {
		_, err := client.PasswordSignup(context.Background(), connect.NewRequest(&identitypb.PasswordSignupRequest{
			Email: address, Password: "Password-12345678a",
		}))
		return err
	}

	if err := signup("before@example.com"); err != nil {
		t.Fatalf("a sign-up before Shutdown: %v", err)
	}
	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := signup("after@example.com"); err == nil {
		t.Fatal("a sign-up after Shutdown succeeded: the repository's pool was not closed")
	}
	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("a second Shutdown: %v", err)
	}
}
