package appgate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"
)

func TestAbout(t *testing.T) {
	t.Parallel()

	t.Run("a new session and a fresh answer", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(time.Hour))

		// Somebody who just came in has no cookie yet, and is known by the id of the session alone.
		found, ok := b.about(answer{SessionID: "s1"}, gateDesk)
		require.True(t, ok)
		assert.Equal(t, alice.UserID, found.UserID)
		assert.True(t, found.Open)

		b.clock.pass(59 * time.Second)
		again, ok := b.about(alice, gateDesk)
		require.True(t, ok)
		assert.Equal(t, found, again)
		assert.Equal(t, 1, b.service.asks())
		assert.Empty(t, b.logs.All())
	})

	t.Run("a minute old", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(time.Hour))
		b.inside(t, alice, gateDesk)

		b.clock.pass(time.Minute)
		b.service.ends("s1")
		b.outside(t, alice, gateDesk)
		assert.Equal(t, 2, b.service.asks())
		line := b.onlyLine(t, zapcore.InfoLevel, "app_session_closed")
		assert.Equal(t, map[string]any{"tool": "reports", "app_session_id": "s1", "user_id": alice.UserID}, line.ContextMap())

		// The no is kept for as long as the cookie could be shown.
		b.clock.pass(58 * time.Minute)
		b.outside(t, alice, gateDesk)
		assert.Equal(t, 2, b.service.asks())
		assert.Len(t, b.logs.All(), 1)
	})

	t.Run("it is asked before the session ends", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(10*time.Second))
		b.inside(t, alice, gateDesk)
		b.clock.pass(10 * time.Second)
		b.service.ends("s1")
		b.outside(t, alice, gateDesk)
	})

	t.Run("two at once ask once", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(time.Hour))
		asked, answers := make(chan struct{}), make(chan struct{})
		b.service.before = func(context.Context) {
			close(asked)
			<-answers
		}
		const together = 20
		var ready, done sync.WaitGroup
		begin := make(chan struct{})
		inside := make([]bool, together)
		for i := range together {
			ready.Add(1)
			done.Go(func() {
				ready.Done()
				<-begin
				found, ok := b.about(alice, gateDesk)
				inside[i] = ok && found.Open
			})
		}
		ready.Wait()
		close(begin)
		<-asked
		close(answers)
		done.Wait()
		assert.Equal(t, 1, b.service.asks())
		assert.NotContains(t, inside, false)
	})

	t.Run("one that is asked about holds up no other", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(time.Hour))
		bob := b.service.opens("s2", b.clock.in(time.Hour))
		b.inside(t, bob, gateDesk)
		asked, answers := make(chan struct{}), make(chan struct{})
		b.service.before = func(context.Context) {
			close(asked)
			<-answers
		}
		var done sync.WaitGroup
		done.Go(func() { b.about(alice, gateDesk) })
		<-asked
		b.inside(t, bob, gateDesk)
		b.answers.forget("reports", "s1", alice.ExpiresAtMs)
		close(answers)
		done.Wait()
		// The question was on its way when the person signed out, and its yes opens nothing.
		b.outside(t, alice, gateDesk)
	})

	t.Run("away with a last answer", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(time.Hour))
		b.inside(t, alice, gateDesk)
		b.service.goes(errGateAway)

		b.clock.pass(time.Minute)
		b.inside(t, alice, gateDesk)
		assert.Equal(t, 2, b.service.asks())
		b.clock.pass(askPause - time.Millisecond)
		b.inside(t, alice, gateDesk)
		assert.Equal(t, 2, b.service.asks(), "it is not asked again in the pause")
		b.clock.pass(time.Millisecond)
		b.inside(t, alice, gateDesk)
		assert.Equal(t, 3, b.service.asks())
		b.onlyLine(t, zapcore.WarnLevel, "identity_service_away")

		b.service.goes(nil)
		b.service.ends("s1")
		b.clock.pass(askPause)
		b.outside(t, alice, gateDesk)
		assert.Equal(t, 1, b.logs.FilterMessage("identity_service_back").Len())
	})

	t.Run("away past the end of the session", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(3*time.Second))
		b.inside(t, alice, gateDesk)
		b.service.goes(errGateAway)
		b.clock.pass(3 * time.Second)
		_, ok := b.about(alice, gateDesk)
		assert.False(t, ok)
	})

	t.Run("a pause ends with the session", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(3*time.Second))
		b.service.goes(errGateAway)
		b.inside(t, alice, gateDesk)
		b.clock.pass(3 * time.Second)
		_, ok := b.about(alice, gateDesk)
		assert.False(t, ok)
	})

	t.Run("away and never asked", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(time.Hour))
		b.service.goes(errGateAway)
		found, ok := b.about(alice, gateDesk)
		require.True(t, ok)
		assert.True(t, found.Open, "the cookie says what a gate was told")
		assert.Equal(t, alice.Address, found.Address)
		_, ok = b.about(answer{SessionID: "s2"}, gateDesk)
		assert.False(t, ok, "nothing is known of a session that is only a name")

		// What the cookie said is no answer of the service: the next one is.
		b.service.goes(nil)
		b.service.ends("s1")
		b.clock.pass(askPause)
		b.outside(t, alice, gateDesk)
	})

	t.Run("a no and then away stays no", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(time.Hour))
		b.service.ends("s1")
		b.outside(t, alice, gateDesk)
		b.service.goes(errGateAway)
		b.clock.pass(30 * time.Minute)
		b.outside(t, alice, gateDesk)
		b.outside(t, alice, gateCafe)
	})

	t.Run("another network is asked about by itself", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(time.Hour))
		b.service.refusesFrom(gateCafe)
		b.inside(t, alice, gateDesk)
		b.outside(t, alice, gateCafe)
		b.inside(t, alice, gateDesk)
		b.inside(t, alice, "192.0.2.7")
		assert.Equal(t, 3, b.service.asks())

		// While nothing answers, a network that was never asked about gets the no that was heard, and the desk its yes.
		b.service.goes(errGateAway)
		b.outside(t, alice, "192.0.2.8")
		b.inside(t, alice, gateDesk)
		b.service.goes(nil)
		b.clock.pass(askPause)
		b.inside(t, alice, "192.0.2.8")
	})

	t.Run("another tool is asked about by itself", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(time.Hour))
		b.inside(t, alice, gateDesk)
		_, ok := b.answers.about(t.Context(), gateConfig().Tools[1], alice, gateDesk, b.clock.now())
		require.True(t, ok)
		assert.Equal(t, 2, b.service.asks())
	})

	t.Run("a wrong secret closes", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(time.Hour))
		b.inside(t, alice, gateDesk)
		b.service.goes(connect.NewError(connect.CodeUnauthenticated, errors.New("no such app, or not its secret")))
		b.clock.pass(time.Minute)
		b.outside(t, alice, gateDesk)
		b.outside(t, alice, gateDesk)
		assert.Equal(t, 1, b.logs.FilterMessage("app_not_known").FilterLevelExact(zapcore.ErrorLevel).Len())
	})

	t.Run("an app that is switched off closes for the last of many as for the first", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice, bob := b.service.opens("s1", b.clock.in(time.Hour)), b.service.opens("s2", b.clock.in(time.Hour))
		b.inside(t, alice, gateDesk)
		b.inside(t, bob, gateDesk)
		b.clock.pass(time.Minute)
		b.service.goes(connect.NewError(connect.CodeUnauthenticated, errors.New("no such app, or not its secret")))
		b.outside(t, alice, gateDesk)
		b.service.goes(connect.NewError(connect.CodeResourceExhausted, errors.New("too many tries; wait a while")))
		b.outside(t, bob, gateDesk)
	})

	t.Run("a browser that hangs up ends no question", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		alice := b.service.opens("s1", b.clock.in(time.Hour))
		b.inside(t, alice, gateDesk)
		b.service.ends("s1")
		b.clock.pass(time.Minute)
		var failed error
		var waits time.Duration
		b.service.before = func(ctx context.Context) {
			until, set := ctx.Deadline()
			require.True(t, set)
			failed, waits = ctx.Err(), time.Until(until)
		}
		gone, hangUp := context.WithCancel(t.Context())
		hangUp()
		found, ok := b.answers.about(gone, gateConfig().Tools[0], alice, gateDesk, b.clock.now())
		require.True(t, ok)
		assert.False(t, found.Open)
		require.NoError(t, failed)
		assert.LessOrEqual(t, waits, askWaits)
	})
}

func TestMayGoOn(t *testing.T) {
	t.Parallel()
	codes := map[connect.Code]bool{
		connect.CodeCanceled:           true,
		connect.CodeUnknown:            true,
		connect.CodeDeadlineExceeded:   true,
		connect.CodeAborted:            true,
		connect.CodeInternal:           true,
		connect.CodeUnavailable:        true,
		connect.CodeDataLoss:           true,
		connect.CodeInvalidArgument:    false,
		connect.CodeNotFound:           false,
		connect.CodeAlreadyExists:      false,
		connect.CodePermissionDenied:   false,
		connect.CodeFailedPrecondition: false,
		connect.CodeOutOfRange:         false,
		connect.CodeUnimplemented:      false,
		connect.CodeUnauthenticated:    false,
		connect.CodeResourceExhausted:  false,
	}
	for code := connect.CodeCanceled; code <= connect.CodeUnauthenticated; code++ {
		want, listed := codes[code]
		require.True(t, listed, code)
		err := connect.NewError(code, errors.New("why"))
		assert.Equal(t, want, mayGoOn(err), code)
		assert.Equal(t, want, mayGoOn(fmt.Errorf("asking: %w", err)), code)
	}
	for name, err := range map[string]error{
		"a connection refused": &url.Error{Op: "Post", URL: "https://login.example.com", Err: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}},
		"out of time":          fmt.Errorf("asking: %w", context.DeadlineExceeded),
		"hung up":              context.Canceled,
		"any other":            errors.New("broken"),
	} {
		assert.True(t, mayGoOn(err), name)
	}
}

func TestForget(t *testing.T) {
	t.Parallel()
	b := newGateBench(t)
	first := b.service.opens("s1", b.clock.in(time.Hour))
	second := b.service.opens("s2", b.clock.in(time.Hour))
	b.inside(t, first, gateDesk)
	b.inside(t, first, gateCafe)
	b.inside(t, second, gateDesk)

	b.answers.forget("reports", "s1", first.ExpiresAtMs)
	asks := b.service.asks()
	for _, network := range []string{gateDesk, gateCafe, "192.0.2.9"} {
		b.outside(t, first, network)
	}
	b.inside(t, second, gateDesk)
	found, ok := b.answers.about(t.Context(), gateConfig().Tools[1], first, gateDesk, b.clock.now())
	require.True(t, ok)
	assert.True(t, found.Open, "another tool's session of the same name is another one")
	assert.Equal(t, asks+1, b.service.asks(), "only the other tool's was asked about")

	b.service.goes(errGateAway)
	b.clock.pass(30 * time.Minute)
	b.outside(t, first, gateDesk)
	b.inside(t, second, gateDesk)
}

func TestForgetOneNeverAskedAbout(t *testing.T) {
	t.Parallel()
	b := newGateBench(t)
	alice := b.service.opens("s1", b.clock.in(time.Hour))
	b.answers.forget("reports", "s1", alice.ExpiresAtMs)
	b.outside(t, alice, gateDesk)
	assert.Zero(t, b.service.asks())
}

func TestRoom(t *testing.T) {
	t.Parallel()
	const now = 1_000_000
	key := func(i int) answerKey { return answerKey{tool: "reports", session: strconv.Itoa(i), network: gateDesk} }
	// full returns a full memory in which each answer is to be asked again a millisecond after the one before it.
	full := func(ends func(i int) int64) *answers {
		a := newAnswers(nil, nil)
		for i := range maxKept {
			a.kept[key(i)] = &kept{asked: true, answer: answer{Open: true, ExpiresAtMs: ends(i), AskAgainMs: now + int64(i)}}
		}
		return a
	}
	has := func(a *answers, i int) bool { return a.kept[key(i)] != nil }

	t.Run("under the most", func(t *testing.T) {
		t.Parallel()
		a := full(func(int) int64 { return now - 1 })
		delete(a.kept, key(0))
		a.room(now)
		assert.Equal(t, maxKept-1, len(a.kept))
	})

	t.Run("with old ones", func(t *testing.T) {
		t.Parallel()
		a := full(func(i int) int64 {
			if i%2 == 0 {
				return now
			}
			return now + maxKept
		})
		a.room(now)
		assert.Equal(t, maxKept/2, len(a.kept))
		assert.False(t, has(a, 0))
		assert.True(t, has(a, 1))
	})

	t.Run("with none", func(t *testing.T) {
		t.Parallel()
		a := full(func(int) int64 { return now + 2*maxKept })
		busy := a.kept[key(0)]
		busy.mu.Lock()
		a.room(now)
		busy.mu.Unlock()
		assert.Equal(t, maxKept-maxKept/10, len(a.kept))
		assert.True(t, has(a, 0), "one that is being asked about stays")
		assert.False(t, has(a, 1))
		assert.False(t, has(a, maxKept/10))
		assert.True(t, has(a, maxKept/10+1))
		assert.True(t, has(a, maxKept-1))
	})
}
