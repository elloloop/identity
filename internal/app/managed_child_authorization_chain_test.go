package app

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

type managedChildChainResolver struct{}

func (managedChildChainResolver) ResolveByCredential(context.Context, string) (*service.ResolvedProject, error) {
	return nil, nil
}

func (managedChildChainResolver) ResolveByHostname(context.Context, string) (*service.ResolvedProject, error) {
	return &service.ResolvedProject{ID: chainDirectoryProject}, nil
}

func (managedChildChainResolver) ResolveByID(_ context.Context, projectID string) (*service.ResolvedProject, error) {
	if projectID != chainDirectoryProject {
		return nil, nil
	}
	return &service.ResolvedProject{ID: chainDirectoryProject}, nil
}

func newAccountProofChainApp(t *testing.T, cfg *config.Config, resolver service.ProjectResolver, kind string) (http.Handler, service.Repository) {
	t.Helper()
	pk, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: "localhost", RPName: "Identity Test", Origin: "http://localhost:9002"})
	if err != nil {
		t.Fatalf("NewWebAuthnService: %v", err)
	}
	deps, kept := onDatabase(t, Deps{
		Config:             cfg,
		Logger:             zap.NewNop(),
		Signer:             jwttest.NewSigner(t, "directory-chain"),
		Passkeys:           pk,
		TOTPKey:            []byte("01234567890123456789012345678901"),
		TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
	})
	deps.ProjectResolver = resolver // The test's own, or none.
	chainKeeps(t, kept, kind)
	built, err := New(t.Context(), deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	built.Start()
	stops(t, built)
	return built.Handler, deps.Repo
}

func TestManagedChildKey_GrantsNoOtherRPC(t *testing.T) {
	cfg := newTestConfig()
	cfg.DefaultProjectID = chainDirectoryProject
	h, _ := newAccountProofChainApp(t, cfg, managedChildChainResolver{}, service.CredentialKindManagedChildReader)
	headers := map[string]string{identityconnect.ManagedChildKeyHeader: chainDirectoryKey, "Authorization": "Bearer " + chainDirectoryKey}
	methods := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService").Methods()
	for i := 0; i < methods.Len(); i++ {
		name := string(methods.Get(i).Name())
		if name == "GetManagedChildAuthorization" {
			continue
		}
		path := "/identity.v1.IdentityService/" + name
		without := postRPC(t, h, path, `{}`, nil)
		with := postRPC(t, h, path, `{}`, headers)
		if with.Code != without.Code {
			t.Errorf("%s: machine credential changed authorization %d -> %d", name, without.Code, with.Code)
		}
	}
}

// A server that cannot find the project of a request does not start, so it serves no authorization at all.
func TestManagedChildAuthorization_NoProjectResolverIsUnavailable(t *testing.T) {
	cfg := newTestConfig()
	cfg.DefaultProjectID = chainDirectoryProject
	deps, kept := onDatabase(t, Deps{Config: cfg, Logger: zap.NewNop(), Signer: jwttest.NewSigner(t, "directory-chain")})
	deps.ProjectResolver = nil
	chainKeeps(t, kept, service.CredentialKindManagedChildReader)
	_, err := New(t.Context(), deps)
	require.ErrorContains(t, err, "Deps.ProjectResolver")
}
