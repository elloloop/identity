package app

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
)

// errandHeld leaves an errand that runs until the function returned with it is called.
func errandHeld(ctx context.Context, t *testing.T, e *errands) (finish func()) {
	t.Helper()
	held := make(chan struct{})
	require.True(t, e.Later(ctx, func(context.Context) { <-held }))
	return func() { close(held) }
}

func TestLater(t *testing.T) {
	t.Parallel()

	t.Run("runs", func(t *testing.T) {
		t.Parallel()
		e := newErrands(zap.NewNop(), 1)
		ran := false
		require.True(t, e.Later(t.Context(), func(context.Context) { ran = true }))
		require.NoError(t, e.wait(t.Context()))
		assert.True(t, ran)
	})

	t.Run("does not hold up the call, and outlives it", func(t *testing.T) {
		t.Parallel()
		e := newErrands(zap.NewNop(), 1)
		ctx, end := context.WithCancelCause(identity.WithProject(t.Context(), identity.Project{ID: "acme"}))
		answered := make(chan struct{})
		var ended error
		var projectID string
		require.True(t, e.Later(ctx, func(ctx context.Context) {
			<-answered
			ended, projectID = ctx.Err(), identity.ProjectOf(ctx).ID
		}))
		end(errors.New("the caller left"))
		close(answered)
		require.NoError(t, e.wait(t.Context()))
		require.NoError(t, ended)
		assert.Equal(t, "acme", projectID, "it is in the project of the call")
	})

	t.Run("no room", func(t *testing.T) {
		t.Parallel()
		e := newErrands(zap.NewNop(), 2)
		first, second := errandHeld(t.Context(), t, e), errandHeld(t.Context(), t, e)
		assert.False(t, e.Later(t.Context(), func(context.Context) { t.Error("it has no place and must not run") }))
		first()
		second()
		require.NoError(t, e.wait(t.Context()))

		ran := false
		require.True(t, e.Later(t.Context(), func(context.Context) { ran = true }), "a place is free again")
		require.NoError(t, e.wait(t.Context()))
		assert.True(t, ran)
	})

	t.Run("a panic gives the place back and says no more than where it was", func(t *testing.T) {
		t.Parallel()
		core, logs := observer.New(zapcore.InfoLevel)
		e := newErrands(zap.New(core), 1)
		ctx := identity.WithCaller(t.Context(), identity.Caller{Procedure: "/identity.v1.AuthService/StartProof"})
		require.True(t, e.Later(ctx, func(context.Context) { panic("no such address: alice@acme.example") }))
		require.NoError(t, e.wait(t.Context()))

		require.Equal(t, 1, logs.Len())
		line := logs.All()[0]
		assert.Equal(t, "errand_failed", line.Message)
		assert.Equal(t, zapcore.ErrorLevel, line.Level)
		assert.Equal(t, "/identity.v1.AuthService/StartProof", line.ContextMap()["procedure"])
		assert.Contains(t, line.ContextMap()["stack"], "TestLater")
		assert.NotContains(t, fmt.Sprint(line.ContextMap()), "alice")

		require.True(t, e.Later(t.Context(), func(context.Context) {}))
		require.NoError(t, e.wait(t.Context()))
		assert.Equal(t, 1, logs.Len(), "an errand that goes well writes nothing")
	})
}

func TestErrandsWait(t *testing.T) {
	t.Parallel()

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, newErrands(zap.NewNop(), 1).wait(t.Context()))
	})

	t.Run("one that runs", func(t *testing.T) {
		t.Parallel()
		e := newErrands(zap.NewNop(), 2)
		first, second := errandHeld(t.Context(), t, e), errandHeld(t.Context(), t, e)
		waited := make(chan error, 1)
		go func() { waited <- e.wait(t.Context()) }()
		first()
		assert.Empty(t, waited, "the second runs still")
		second()
		require.NoError(t, <-waited)
	})

	t.Run("the time to wait ends first", func(t *testing.T) {
		t.Parallel()
		e := newErrands(zap.NewNop(), 1)
		finish := errandHeld(t.Context(), t, e)
		ctx, end := context.WithCancel(t.Context())
		end()
		require.ErrorIs(t, e.wait(ctx), context.Canceled)

		finish()
		require.NoError(t, e.wait(t.Context()), "it was not stopped, and is waited for again")
	})

	t.Run("while calls leave more", func(t *testing.T) {
		t.Parallel()
		e := newErrands(zap.NewNop(), errandsMost)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range 500 {
				e.Later(t.Context(), func(context.Context) {})
			}
		}()
		for range 500 {
			require.NoError(t, e.wait(t.Context()))
		}
		<-done
		require.NoError(t, e.wait(t.Context()))
	})
}
