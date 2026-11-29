//go:build integration

package integration

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
	"github.com/stretchr/testify/require"
)

func TestNonHumanIdentityCreationRetryLifecycleOverHTTP(t *testing.T) {
	ctx := context.Background()
	h := StartServer(t, WithConfig(func(c *config.Config) { c.NonHumanIdentitiesEnabled = true; c.NonHumanIdentitiesMaxPerOwner = 1 }))
	access, _, _ := signupViaClient(t, h, "non-human-identity-retry-owner@example.com")
	client := h.AuthedClient(access)
	create := func(name, key string) (*connect.Response[identitypb.CreateNonHumanIdentityResponse], error) {
		return client.CreateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.CreateNonHumanIdentityRequest{Name: name, ClientRequestId: key}))
	}
	first, err := create("Helper", "lost-response")
	require.NoError(t, err)
	replay, err := create(" Helper ", "lost-response")
	require.NoError(t, err)
	require.Equal(t, first.Msg.NonHumanIdentity.Id, replay.Msg.NonHumanIdentity.Id)
	_, err = create("Different", "lost-response")
	require.Equal(t, connect.CodeAlreadyExists, connect.CodeOf(err))
	_, err = create("Helper", "")
	require.Equal(t, connect.CodeResourceExhausted, connect.CodeOf(err))
	_, err = client.DeactivateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.DeactivateNonHumanIdentityRequest{NonHumanIdentityId: first.Msg.NonHumanIdentity.Id}))
	require.NoError(t, err)
	_, err = client.ReactivateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.ReactivateNonHumanIdentityRequest{NonHumanIdentityId: first.Msg.NonHumanIdentity.Id}))
	require.NoError(t, err)
	_, err = create("Helper", "lost-response")
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
}
