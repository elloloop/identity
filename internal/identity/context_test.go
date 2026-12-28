package identity

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWhatAContextHolds(t *testing.T) {
	t.Parallel()
	assert.Zero(t, ProjectOf(t.Context()), "work for no project has the one every table refuses")
	assert.Zero(t, CallerOf(t.Context()), "work nobody asked for has no caller")

	ctx := WithCaller(WithProject(t.Context(), Project{ID: "acme"}), Caller{UserID: "ann", ProjectID: "staff"})
	assert.Equal(t, "acme", ProjectOf(ctx).ID)
	assert.Equal(t, Caller{UserID: "ann", ProjectID: "staff"}, CallerOf(ctx))
}

// What a row says of who did something.
func TestCallerBy(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "ann", Caller{UserID: "ann"}.By())
	assert.Equal(t, "ann", Caller{UserID: "ann", Credential: "sync"}.By())
	assert.Equal(t, "credential:sync", Caller{Credential: "sync"}.By())
	assert.Equal(t, "system", Caller{}.By())
	assert.Equal(t, "system", Caller{Network: "192.0.2.1"}.By())
}
