package app

import (
	"context"
	"testing"
)

// stopped ends the timers of a server and fails the test where something was left.
func stopped(tb testing.TB, built *Built) {
	tb.Helper()
	if err := built.Stop(context.WithoutCancel(tb.Context())); err != nil {
		tb.Errorf("Stop: %v", err)
	}
}

// stops ends the timers of a server when the test is over.
func stops(tb testing.TB, built *Built) {
	tb.Helper()
	tb.Cleanup(func() { stopped(tb, built) })
}
