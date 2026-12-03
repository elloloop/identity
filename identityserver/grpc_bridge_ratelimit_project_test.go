package identityserver

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

const (
	throttleTestPath    = "/identity.v1.IdentityService/PasswordLogin"
	throttleTestTag     = "login"
	throttleTestClient  = "198.51.100.7"
	throttleTestCeiling = 3
)

// countingResolver resolves the project keys it holds and counts every lookup,
// so a test can tell when the bridge looked a project up.
type countingResolver struct {
	mu       sync.Mutex
	projects map[string]string
	lookups  int
}

func (r *countingResolver) ResolveByCredential(_ context.Context, key string) (*service.ResolvedProject, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lookups++
	id, ok := r.projects[key]
	if !ok {
		return nil, nil
	}
	return &service.ResolvedProject{ID: id, StorageScopeID: id}, nil
}

func (r *countingResolver) ResolveByHostname(context.Context, string) (*service.ResolvedProject, error) {
	return nil, nil
}

func (r *countingResolver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lookups
}

func throttleBridge(resolver service.ProjectResolver, hostWide int) (*grpcBridge, middleware.PathLimit) {
	window := time.Minute
	limit := middleware.PathLimit{
		PathPrefix: throttleTestPath, Tag: throttleTestTag, Surface: service.RateLimitSurfaceLogin,
		Limiter:  middleware.NewFixedWindowLimiter(window, throttleTestCeiling, 0),
		HostWide: middleware.NewFixedWindowLimiter(window, hostWide, 0),
	}
	return &grpcBridge{projectResolver: resolver, defaultProjectID: "default", logger: zap.NewNop()}, limit
}

// callFrom is a call from client carrying projectKey, as the bridge sees it.
func callFrom(client, projectKey string) context.Context {
	ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(client), Port: 40000}})
	if projectKey == "" {
		return ctx
	}
	return metadata.NewIncomingContext(ctx, metadata.Pairs(middleware.ProjectKeyHeader, projectKey))
}

// A project's calls spend that project's budget: one project being flooded
// over gRPC never spends another's, as over HTTP.
func TestGRPCThrottle_OneProjectsFloodDoesNotThrottleAnother(t *testing.T) {
	resolver := &countingResolver{projects: map[string]string{"pk_acme": "acme", "pk_globex": "globex"}}
	bridge, limit := throttleBridge(resolver, 1000)

	for range throttleTestCeiling {
		require.NoError(t, bridge.throttle(callFrom(throttleTestClient, "pk_acme"), limit))
	}
	assert.Equal(t, codes.ResourceExhausted, status.Code(bridge.throttle(callFrom(throttleTestClient, "pk_acme"), limit)), "acme is flooded")
	for range throttleTestCeiling {
		require.NoError(t, bridge.throttle(callFrom(throttleTestClient, "pk_globex"), limit), "globex has a budget of its own")
	}
}

// One address cannot multiply its calls by spreading them across projects: the
// host-wide ceiling counts it across all of them.
func TestGRPCThrottle_HostWideCeilingHoldsAnAddressAcrossProjects(t *testing.T) {
	const hostWide = 5
	keys := map[string]string{}
	for _, id := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		keys["pk_"+id] = id
	}
	bridge, limit := throttleBridge(&countingResolver{projects: keys}, hostWide)

	admitted := 0
	for key := range keys {
		if bridge.throttle(callFrom(throttleTestClient, key), limit) == nil {
			admitted++
		}
	}
	assert.Equal(t, hostWide, admitted, "one address makes at most the host-wide ceiling of calls over all projects")
	assert.NoError(t, bridge.throttle(callFrom("198.51.100.8", "pk_a"), limit), "another address is unaffected")
}

// An address over its host-wide ceiling is refused before any project is
// looked up for it, so a flood of calls with unknown keys cannot make the
// server do an unbounded number of lookups.
func TestGRPCThrottle_AnAddressOverItsCeilingCostsNoLookup(t *testing.T) {
	const hostWide = 2
	resolver := &countingResolver{projects: map[string]string{"pk_acme": "acme"}}
	bridge, limit := throttleBridge(resolver, hostWide)

	for i := range 50 {
		err := bridge.throttle(callFrom(throttleTestClient, "pk_unknown_"+string(rune('a'+i%26))), limit)
		if i >= hostWide {
			require.Equal(t, codes.ResourceExhausted, status.Code(err), "call %d is over the ceiling", i+1)
		}
	}
	assert.Equal(t, hostWide, resolver.count(), "only the calls within the ceiling were looked up")
}

// A call that already carries its project (the caller was verified against
// it) is charged to it without another lookup, and one that names none is
// charged to the default project as HTTP pins it.
func TestGRPCThrottle_UsesTheScopeTheCallCarriesAndTheDefaultProject(t *testing.T) {
	resolver := &countingResolver{projects: map[string]string{"pk_acme": "acme"}}
	bridge, limit := throttleBridge(resolver, 1000)

	carried := service.WithProjectScope(callFrom(throttleTestClient, "pk_acme"), &service.ProjectScope{ProjectID: "acme"})
	require.NoError(t, bridge.throttle(carried, limit))
	assert.Zero(t, resolver.count(), "no lookup for a call that carries its project")

	for range throttleTestCeiling {
		require.NoError(t, bridge.throttle(callFrom(throttleTestClient, ""), limit))
	}
	assert.Equal(t, codes.ResourceExhausted, status.Code(bridge.throttle(callFrom(throttleTestClient, ""), limit)), "the default project's own budget")
	assert.NoError(t, bridge.throttle(callFrom(throttleTestClient, "pk_acme"), limit), "acme's budget is not the default project's")
}
