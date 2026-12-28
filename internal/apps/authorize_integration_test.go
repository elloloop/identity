package apps

import (
	"fmt"
	"net/url"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/store"
)

func TestTooManyRequestsAtOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newRequestBench(t, insideMost(10))
	b.d.Limits.Requests = store.RequestLimits{PerClient: 5, PerRequester: 3}
	app := b.app(ctx, t, "")

	// comes sends a browser from a network, and says whether its request waits. One that does not goes back to the app.
	comes := func(network string) (bool, error) {
		next, err := b.Start(ctx, &app, requestGood(requestFrom(network)), requestBack)
		if err != nil {
			return false, err
		}
		address, err := url.Parse(next)
		if err != nil {
			return false, err
		}
		query := address.Query()
		if query.Has("request_id") {
			return true, nil
		}
		if word := query.Get("error"); word != "temporarily_unavailable" {
			return false, fmt.Errorf("the app hears %q", word)
		}
		return false, nil
	}
	waits := func(network string, want bool, why string) {
		t.Helper()
		kept, err := comes(network)
		require.NoError(t, err)
		require.Equal(t, want, kept, why)
	}
	const third = "203.0.113.5"

	for range 3 {
		waits(insideNetwork, true, "a network has three")
	}
	waits(insideNetwork, false, "and no fourth")
	waits(requestElsewhere, true, "which is no matter to another network")
	waits(requestElsewhere, true, "the fifth of the app")
	waits(third, false, "is the last")
	assert.Equal(t, 5, b.requestsOf(ctx, t, app))

	b.later(requestLastsMs - 1)
	waits(third, false, "they wait for ten minutes")
	b.later(1)
	for _, network := range []string{insideNetwork, requestElsewhere, third} {
		waits(network, true, "nobody waits for a sweep")
	}
	assert.Equal(t, 8, b.requestsOf(ctx, t, app))

	const many = 10
	kept, faults := make([]bool, many), make([]error, many)
	browsers := make([]func(), many)
	for i := range browsers {
		browsers[i] = func() { kept[i], faults[i] = comes("203.0.113." + strconv.Itoa(100+i)) }
	}
	insideAtOnce(browsers...)
	in := 0
	for i := range many {
		require.NoError(t, faults[i])
		if kept[i] {
			in++
		}
	}
	assert.Equal(t, 2, in, "there were two places left")
	assert.Equal(t, 10, b.requestsOf(ctx, t, app))
}
