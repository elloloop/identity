package identityserver

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnect "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

func TestGuardianPolicy_DefaultHTTPAndNativeGRPCCannotBypass(t *testing.T) {
	cfg := config.Load()
	cfg.DefaultProjectID = "strict-default"
	cfg.DefaultProjectAccessMode = "open"
	cfg.AgeGateEnabled = true
	cfg.AgeGateChildMaxAge = 12
	cfg.AgeGateAdultAge = 18
	cfg.GuardianStepUpAllowNoPassword = true
	signer := jwttest.NewSigner(t, "guardian-policy")
	pk, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: "localhost", RPName: "Example", Origin: "http://localhost:9002"})
	if err != nil {
		t.Fatal(err)
	}
	deps, _ := onDatabase(t, app.Deps{Config: cfg, Logger: zap.NewNop(), Signer: signer, Passkeys: pk, TOTPKey: []byte("01234567890123456789012345678901"), TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH")})
	db, kept := databaseOf(t, deps.Repo, cfg.DefaultProjectID)
	if _, err := db.Exec(kept, `UPDATE projects SET config_json = config_json ||
		'{"guardian":{"source":"host_default","require_step_up":true,"require_adult_profile":true}}'::jsonb WHERE id = $1`,
		cfg.DefaultProjectID); err != nil {
		t.Fatal(err)
	}
	built, err := app.New(t.Context(), deps)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	parent := humanIn(t, deps.Repo, cfg.DefaultProjectID, "parent", "parent@example.test", time.Now().AddDate(-35, 0, 0).UnixMilli())
	// The passkey makes the parent somebody who may be a guardian. What is asked here is that they use it once more.
	if _, err := store.NewPasskeys(db).Insert(kept, store.Passkey{
		ID: "parent-passkey", ProjectID: cfg.DefaultProjectID, CredentialID: "parent-credential", UserID: parent,
		PublicKey: "a-public-key", CreatedAtMs: time.Now().UnixMilli(), Eligible: true,
	}); err != nil {
		t.Fatal(err)
	}
	req := &identitypb.CreateManagedChildAccountRequest{Username: "kid.one", DateOfBirthMs: time.Now().AddDate(-8, 0, 0).UnixMilli(), Password: "Strong-child-password-42!", PolicyVersion: "policy-v1"}
	bridge := overGRPC(t, built.Handler)
	token := sessionOf(t, deps, cfg.DefaultProjectID, parent, identity.UserKindHuman)
	if _, err := bridge.CreateManagedChildAccount(signedIn(token), req); status.Code(err) != codes.Unauthenticated ||
		!strings.Contains(err.Error(), "the step-up password or passkey did not") {
		t.Fatalf("native passwordless bypass: %v", err)
	}
	server := httptest.NewServer(built.Handler)
	t.Cleanup(server.Close)
	call := connect.NewRequest(req)
	call.Header().Set("Authorization", "Bearer "+token)
	client := identityconnect.NewIdentityServiceClient(server.Client(), server.URL)
	if _, err := client.CreateManagedChildAccount(ctx, call); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("HTTP default pin bypass: %v", err)
	}
	var accounts int
	if err := db.QueryRow(kept, `SELECT count(*) FROM users WHERE id <> $1`, parent).Scan(&accounts); err != nil || accounts != 0 {
		t.Fatalf("child created before fresh proof: %d accounts, %v", accounts, err)
	}
}
