package identityserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/app"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

const (
	nativeChildProject = "native-child-project"
	nativeChildKey     = "ck_native.fixture-secret"
)

type nativeChildProjects struct{}

func (nativeChildProjects) ResolveByCredential(_ context.Context, key string) (*service.ResolvedProject, error) {
	switch key {
	case "pk_native":
		return &service.ResolvedProject{
			ID:      nativeChildProject,
			Passkey: service.ProjectPasskeyConfig{Source: service.IntegrationSourceHostDefault},
			AgeGate: service.ProjectAgeGateConfig{Source: service.IntegrationSourceHostDefault},
		}, nil
	case "pk_other":
		return &service.ResolvedProject{ID: otherProject}, nil
	case "pk_error":
		return nil, errors.New("fixture unavailable")
	case "pk_empty":
		return &service.ResolvedProject{}, nil
	default:
		return nil, nil
	}
}

func (nativeChildProjects) ResolveByHostname(context.Context, string) (*service.ResolvedProject, error) {
	return nil, nil
}

func (p nativeChildProjects) ResolveByID(ctx context.Context, id string) (*service.ResolvedProject, error) {
	switch id {
	case nativeChildProject:
		return p.ResolveByCredential(ctx, "pk_native")
	case otherProject:
		return p.ResolveByCredential(ctx, "pk_other")
	default:
		return nil, nil
	}
}

// nativeChildFixture is a child and the child's guardian in a project of their own, what its server was made of, and a client
// that reaches it over native gRPC.
func nativeChildFixture(t *testing.T) (identitypb.IdentityServiceClient, app.Deps, *identitypb.GetManagedChildAuthorizationRequest) {
	t.Helper()
	cfg := config.Load()
	cfg.DefaultProjectID = nativeChildProject
	cfg.AgeGateEnabled = true
	cfg.AgeGateChildMaxAge = 12
	cfg.AgeGateAdultAge = 18
	pk, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: "localhost", RPName: "Example", Origin: "http://localhost:9002"})
	if err != nil {
		t.Fatal(err)
	}
	deps, kept := onDatabase(t, app.Deps{Config: cfg, Logger: zap.NewNop(), Signer: jwttest.NewSigner(t, "native-child"), Passkeys: pk, TOTPKey: []byte("01234567890123456789012345678901"), TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"), ProjectResolver: nativeChildProjects{}})
	// The project that another key names, and whose caller the fixture's keys are not for.
	_, err = kept.ProjectStore.EnsureDefaultProject(t.Context(), otherProject, otherProject, "Other Project")
	require.NoError(t, err)
	sum := sha256.Sum256([]byte("fixture-secret"))
	for publicID, kind := range map[string]string{
		"ck_native": service.CredentialKindManagedChildReader,
		"ak_native": service.CredentialKindAccountClassifier,
	} {
		_, err = kept.ProjectStore.CreateProjectCredential(t.Context(), &service.AdminProjectCredential{
			ProjectID: nativeChildProject, Kind: kind, PublicID: publicID, SecretHash: hex.EncodeToString(sum[:]),
		})
		require.NoError(t, err)
	}
	built, err := app.New(t.Context(), deps)
	if err != nil {
		t.Fatal(err)
	}
	child := humanIn(t, deps.Repo, nativeChildProject, "child", "", time.Now().AddDate(-8, 0, 0).UnixMilli())
	guardian := humanIn(t, deps.Repo, nativeChildProject, "guardian", "guardian@example.test", time.Now().AddDate(-35, 0, 0).UnixMilli())
	db, ctx := databaseOf(t, deps.Repo, nativeChildProject)
	_, err = store.NewGuardians(db).Add(ctx, guardian, child, time.Now().UnixMilli())
	require.NoError(t, err)
	return overGRPC(t, built.Handler), deps, &identitypb.GetManagedChildAuthorizationRequest{ChildUserId: child, GuardianUserId: guardian}
}

func TestManagedChildAuthorization_NativeGRPCLiveProof(t *testing.T) {
	client, deps, req := nativeChildFixture(t)
	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-project-key", "pk_native", "x-managed-child-key", nativeChildKey))
	proof, err := client.GetManagedChildAuthorization(ctx, req)
	if err != nil || !proof.GetAuthorized() {
		t.Fatalf("valid native proof: %v %v", proof, err)
	}
	db, kept := databaseOf(t, deps.Repo, nativeChildProject)
	was, err := store.NewGuardians(db).Remove(kept, req.GuardianUserId, req.ChildUserId)
	require.NoError(t, err)
	require.True(t, was)
	proof, err = client.GetManagedChildAuthorization(ctx, req)
	if err != nil || proof.GetAuthorized() {
		t.Fatalf("revoked native proof: %v %v", proof, err)
	}
}

func TestManagedChildAuthorization_NativeGRPCProjectDenials(t *testing.T) {
	client, _, req := nativeChildFixture(t)
	for _, test := range []struct {
		name, key string
		code      codes.Code
	}{
		// Without a key a call is of the server's own project, as it is over HTTP. Here that is the project of the reader's key.
		{"none", "", codes.OK},
		{"invalid", "pk_missing", codes.Unauthenticated},
		{"empty project", "pk_empty", codes.NotFound},
		{"other project", "pk_other", codes.Unauthenticated},
		{"unavailable", "pk_error", codes.Unavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-project-key", test.key, "x-managed-child-key", nativeChildKey))
			if _, err := client.GetManagedChildAuthorization(ctx, req); status.Code(err) != test.code {
				t.Fatalf("code=%v want=%v (%v)", status.Code(err), test.code, err)
			}
		})
	}
}
