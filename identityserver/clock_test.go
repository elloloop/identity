package identityserver_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
)

func TestGRPCBridgeReadsTheClockOfTheHost(t *testing.T) {
	t.Parallel()

	t.Run("a budget is free again when the clock moves past the window", func(t *testing.T) {
		t.Parallel()
		const window = 45 * time.Second
		start := time.Date(2040, time.March, 4, 5, 6, 7, 0, time.UTC)
		var moved atomic.Int64
		client := serveGRPC(t, newTestServerWith(t, func(c *config.Config) {
			c.RateLimitDirectoryPerIP = 1
			c.RateLimitWindowSeconds = int(window / time.Second)
		}, func(o *identityserver.Options) {
			o.Clock = func() time.Time { return start.Add(time.Duration(moved.Load())) }
		}))
		look := func() codes.Code {
			_, err := client.LookupUsers(context.Background(), lookupRequest())
			return status.Code(err)
		}

		// The call carries no credential, so what the limit lets through is Unauthenticated.
		require.Equal(t, codes.Unauthenticated, look(), "the first call")
		require.Equal(t, codes.ResourceExhausted, look(), "the budget is spent")
		moved.Store(int64(window - time.Second))
		require.Equal(t, codes.ResourceExhausted, look(), "a second before the window ends")
		moved.Store(int64(window))
		require.Equal(t, codes.Unauthenticated, look(), "the window has passed")
	})
}
