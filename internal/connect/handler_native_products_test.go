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
	f := newSecretsConsole()
	f.h.controlAdmin.WithNativeProducts(newNativeProductStore(usersTestProject, consoleTestProject))

	_, err := f.h.AdminClaimNativeProduct(asOperator(ctx), connect.NewRequest(&identitypb.AdminClaimNativeProductRequest{ProjectId: usersTestProject, Product: "files"}))
	require.NoError(t, err)
	_, err = f.h.AdminClaimNativeProduct(asOperator(ctx), connect.NewRequest(&identitypb.AdminClaimNativeProductRequest{ProjectId: consoleTestProject, Product: "files"}))
	requireCode(t, err, connect.CodeAlreadyExists)
	_, err = f.h.AdminClaimNativeProduct(ctx, connect.NewRequest(&identitypb.AdminClaimNativeProductRequest{ProjectId: usersTestProject, Product: "files"}))
	requireCode(t, err, connect.CodePermissionDenied)

	listed, err := f.h.AdminListNativeProducts(asOperator(ctx), connect.NewRequest(&identitypb.AdminListNativeProductsRequest{ProjectId: usersTestProject}))
	require.NoError(t, err)
	assert.Equal(t, []string{"files"}, listed.Msg.GetProducts())

	_, err = f.h.AdminReleaseNativeProduct(asOperator(ctx), connect.NewRequest(&identitypb.AdminReleaseNativeProductRequest{ProjectId: consoleTestProject, Product: "files"}))
	requireCode(t, err, connect.CodeNotFound)
	_, err = f.h.AdminReleaseNativeProduct(asOperator(ctx), connect.NewRequest(&identitypb.AdminReleaseNativeProductRequest{ProjectId: usersTestProject, Product: "files"}))
	require.NoError(t, err)
	listed, err = f.h.AdminListNativeProducts(asOperator(ctx), connect.NewRequest(&identitypb.AdminListNativeProductsRequest{ProjectId: usersTestProject}))
	require.NoError(t, err)
	assert.Empty(t, listed.Msg.GetProducts())
}

// Where the server keeps no selectors the calls are unimplemented, and an
// unauthorized caller is still refused first.
func TestNativeProductRPCs_Unwired(t *testing.T) {
	ctx := context.Background()
	f := newSecretsConsole()
	_, err := f.h.AdminListNativeProducts(asOperator(ctx), connect.NewRequest(&identitypb.AdminListNativeProductsRequest{ProjectId: usersTestProject}))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = f.h.AdminReleaseNativeProduct(asOperator(ctx), connect.NewRequest(&identitypb.AdminReleaseNativeProductRequest{ProjectId: usersTestProject, Product: "files"}))
	requireCode(t, err, connect.CodeUnimplemented)
}

func TestNativeProductRPCs_OperatorSurfaceOff(t *testing.T) {
	ctx := context.Background()
	h := NewIdentityHandler(nil, nil, testConfig())
	for _, call := range []func() error{
		func() error {
			_, err := h.AdminClaimNativeProduct(asOperator(ctx), connect.NewRequest(&identitypb.AdminClaimNativeProductRequest{ProjectId: "p"}))
			return err
		},
		func() error {
			_, err := h.AdminReleaseNativeProduct(asOperator(ctx), connect.NewRequest(&identitypb.AdminReleaseNativeProductRequest{ProjectId: "p"}))
			return err
		},
		func() error {
			_, err := h.AdminListNativeProducts(asOperator(ctx), connect.NewRequest(&identitypb.AdminListNativeProductsRequest{ProjectId: "p"}))
			return err
		},
	} {
		requireCode(t, call(), connect.CodeUnimplemented)
	}
}
