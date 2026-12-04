package connect

import (
	"context"
	"sort"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
)

// nativeProductStore holds which known project claimed each selector.
type nativeProductStore struct {
	mu       sync.Mutex
	projects map[string]bool
	claims   map[string]string
}

func newNativeProductStore(projects ...string) *nativeProductStore {
	s := &nativeProductStore{projects: map[string]bool{}, claims: map[string]string{}}
	for _, p := range projects {
		s.projects[p] = true
	}
	return s
}

func (s *nativeProductStore) ProjectIDForNativeProduct(_ context.Context, product string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.claims[product]
	return id, ok, nil
}

func (s *nativeProductStore) ClaimNativeProduct(_ context.Context, projectID, product string, _ int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.projects[projectID] {
		return false, service.ErrNotFound
	}
	if holder, ok := s.claims[product]; ok {
		if holder != projectID {
			return false, service.ErrAlreadyExists
		}
		return false, nil
	}
	s.claims[product] = projectID
	return true, nil
}

func (s *nativeProductStore) ReleaseNativeProduct(_ context.Context, projectID, product string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.claims[product] != projectID {
		return service.ErrNotFound
	}
	delete(s.claims, product)
	return nil
}

func (s *nativeProductStore) ListNativeProducts(_ context.Context, projectID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []string{}
	for product, holder := range s.claims {
		if holder == projectID {
			out = append(out, product)
		}
	}
	sort.Strings(out)
	return out, nil
}

// The operator claims, lists and releases a project's native product
// selectors; one another project holds is refused.
func TestNativeProductRPCs_OperatorClaimsListsAndReleases(t *testing.T) {
	ctx := context.Background()
	f := newSecretsConsole(ctx, t, true)
	f.h.controlAdmin.WithNativeProducts(newNativeProductStore(usersTestProject, consoleTestProject))

	_, err := f.h.AdminClaimNativeProduct(ctx, withAdminSecret(&identitypb.AdminClaimNativeProductRequest{ProjectId: usersTestProject, Product: "files"}, consoleTestSecret))
	require.NoError(t, err)
	_, err = f.h.AdminClaimNativeProduct(ctx, withAdminSecret(&identitypb.AdminClaimNativeProductRequest{ProjectId: consoleTestProject, Product: "files"}, consoleTestSecret))
	requireCode(t, err, connect.CodeAlreadyExists)
	_, err = f.h.AdminClaimNativeProduct(ctx, withAdminSecret(&identitypb.AdminClaimNativeProductRequest{ProjectId: usersTestProject, Product: "files"}, "wrong-secret"))
	requireCode(t, err, connect.CodePermissionDenied)

	listed, err := f.h.AdminListNativeProducts(ctx, withAdminSecret(&identitypb.AdminListNativeProductsRequest{ProjectId: usersTestProject}, consoleTestSecret))
	require.NoError(t, err)
	assert.Equal(t, []string{"files"}, listed.Msg.GetProducts())

	_, err = f.h.AdminReleaseNativeProduct(ctx, withAdminSecret(&identitypb.AdminReleaseNativeProductRequest{ProjectId: consoleTestProject, Product: "files"}, consoleTestSecret))
	requireCode(t, err, connect.CodeNotFound)
	_, err = f.h.AdminReleaseNativeProduct(ctx, withAdminSecret(&identitypb.AdminReleaseNativeProductRequest{ProjectId: usersTestProject, Product: "files"}, consoleTestSecret))
	require.NoError(t, err)
	listed, err = f.h.AdminListNativeProducts(ctx, withAdminSecret(&identitypb.AdminListNativeProductsRequest{ProjectId: usersTestProject}, consoleTestSecret))
	require.NoError(t, err)
	assert.Empty(t, listed.Msg.GetProducts())
}

// Where the server keeps no selectors the calls are unimplemented, and an
// unauthorized caller is still refused first.
func TestNativeProductRPCs_Unwired(t *testing.T) {
	ctx := context.Background()
	f := newSecretsConsole(ctx, t, true)
	_, err := f.h.AdminListNativeProducts(ctx, withAdminSecret(&identitypb.AdminListNativeProductsRequest{ProjectId: usersTestProject}, consoleTestSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = f.h.AdminReleaseNativeProduct(ctx, withAdminSecret(&identitypb.AdminReleaseNativeProductRequest{ProjectId: usersTestProject, Product: "files"}, consoleTestSecret))
	requireCode(t, err, connect.CodeUnimplemented)
}

// The operator rotates a project's SAML signing key; a second rotation while
// the first one's overlap runs is refused unless it drops the previous key.
func TestRotateProjectSAMLKeyRPC(t *testing.T) {
	ctx := context.Background()
	f := newSecretsConsole(ctx, t, true)
	secrets := service.NewProjectSecrets(f.store, service.NewProjectSecretVault(handlerSecretsKey()), nil)
	f.h.controlAdmin.WithSAMLSigningKeys(service.NewSAMLSigningKeys(secrets, nil))

	first, err := f.h.AdminRotateProjectSAMLKey(ctx, withAdminSecret(&identitypb.AdminRotateProjectSAMLKeyRequest{ProjectId: usersTestProject}, consoleTestSecret))
	require.NoError(t, err)
	assert.NotEmpty(t, first.Msg.GetCertificateSha256())
	assert.NotZero(t, first.Msg.GetNotAfterMs())

	second, err := f.h.AdminRotateProjectSAMLKey(ctx, withAdminSecret(&identitypb.AdminRotateProjectSAMLKeyRequest{ProjectId: usersTestProject, OverlapSeconds: 3600}, consoleTestSecret))
	require.NoError(t, err)
	assert.NotEqual(t, first.Msg.GetCertificateSha256(), second.Msg.GetCertificateSha256())
	assert.NotZero(t, second.Msg.GetPreviousPublishedUntilMs(), "the replaced key is published for the overlap")

	_, err = f.h.AdminRotateProjectSAMLKey(ctx, withAdminSecret(&identitypb.AdminRotateProjectSAMLKeyRequest{ProjectId: usersTestProject}, consoleTestSecret))
	requireCode(t, err, connect.CodeFailedPrecondition)
	_, err = f.h.AdminRotateProjectSAMLKey(ctx, withAdminSecret(&identitypb.AdminRotateProjectSAMLKeyRequest{ProjectId: usersTestProject, DropPrevious: true}, consoleTestSecret))
	require.NoError(t, err)
	_, err = f.h.AdminRotateProjectSAMLKey(ctx, withAdminSecret(&identitypb.AdminRotateProjectSAMLKeyRequest{ProjectId: usersTestProject}, "wrong-secret"))
	requireCode(t, err, connect.CodePermissionDenied)
}

func TestNativeProductAndSAMLKeyRPCs_OperatorSurfaceOff(t *testing.T) {
	ctx := context.Background()
	h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, testConfig())
	for _, call := range []func() error{
		func() error {
			_, err := h.AdminClaimNativeProduct(ctx, withAdminSecret(&identitypb.AdminClaimNativeProductRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
		func() error {
			_, err := h.AdminReleaseNativeProduct(ctx, withAdminSecret(&identitypb.AdminReleaseNativeProductRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
		func() error {
			_, err := h.AdminListNativeProducts(ctx, withAdminSecret(&identitypb.AdminListNativeProductsRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
		func() error {
			_, err := h.AdminRotateProjectSAMLKey(ctx, withAdminSecret(&identitypb.AdminRotateProjectSAMLKeyRequest{ProjectId: "p"}, consoleTestSecret))
			return err
		},
	} {
		requireCode(t, call(), connect.CodeUnimplemented)
	}
}
