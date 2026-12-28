package connect

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// A client learns before signing up whether the project sends email, and the
// answer is never cached, since an operator can change it at any time.
func TestHandler_GetProjectEmailDelivery_IsNeverCached(t *testing.T) {
	h := newHarness(t)

	res, err := h.client.GetProjectEmailDelivery(context.Background(), withClientHeaders(connect.NewRequest(&identitypb.GetProjectEmailDeliveryRequest{})))
	require.NoError(t, err)
	assert.False(t, res.Msg.Disabled, "the harness project sends email")
	assert.Equal(t, "no-store", res.Header().Get("Cache-Control"))
}
