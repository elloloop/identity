package event

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/store/storetest"
)

func TestRoundsStart(t *testing.T) {
	t.Parallel()
	db, acme := storetest.New(t)
	beta := storetest.Project(t, db)
	clock := newDeliverClock()
	slow, good, others := deliverListen(t, deliverSilent), deliverListen(t, http.StatusOK), deliverListen(t, http.StatusOK)
	deliverAdd(acme, t, db, slow.url)
	deliverAdd(acme, t, db, good.url)
	deliverAdd(beta, t, db, others.url)
	first := deliverKeep(acme, t, db, clock.now(), 1)
	s := deliverService(t, db, clock, acme, beta)
	s.sender = deliverSender(t, 3*time.Second)
	r := &rounds{s: s, of: map[string]*round{}}
	defer r.under.Wait()

	r.start(acme)
	deliverEventually(t, "the slow one is called", func() bool { return len(slow.came()) == 1 })
	second := deliverKeep(acme, t, db, clock.now(), 1)
	r.start(acme)
	ofBeta := deliverKeep(beta, t, db, clock.now(), 1)
	r.start(beta)
	deliverEventually(t, "the good one has both", func() bool { return len(good.took()) == 2 })
	assert.ElementsMatch(t, append(first, second...), good.took())
	deliverEventually(t, "the other project's has its own", func() bool { return len(others.took()) == 1 })
	assert.Equal(t, ofBeta, others.took())
	assert.Len(t, slow.came(), 1, "nothing more is sent to one that has not answered yet")
}

func TestRoundsMore(t *testing.T) {
	t.Parallel()
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name  string
		ctx   context.Context
		again bool
		want  bool
	}{
		{"nobody asked", t.Context(), false, false},
		{"somebody asked", t.Context(), true, true},
		{"somebody asked, and the server stops", ended, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, p := &rounds{}, &round{on: true, again: tc.again}
			assert.Equal(t, tc.want, r.more(tc.ctx, p))
			assert.Equal(t, tc.want, p.on)
			assert.False(t, p.again, "one more look answers everybody who asked")
		})
	}
}

func TestAnswers(t *testing.T) {
	t.Parallel()
	const now = int64(1_000_000)
	how := Sending{FirstWaitMs: 1000, LongestWaitMs: 3000}
	may := func(t *testing.T, a *answers, id string, nowMs int64) {
		t.Helper()
		_, ok := a.ask(id, nowMs, how)
		require.True(t, ok)
	}
	mayNot := func(t *testing.T, a *answers, id string, nowMs, want int64) {
		t.Helper()
		until, ok := a.ask(id, nowMs, how)
		require.False(t, ok)
		assert.Equal(t, want, until)
	}

	t.Run("while calls are under way", func(t *testing.T) {
		t.Parallel()
		a := newAnswers()
		may(t, a, "one", now)
		mayNot(t, a, "one", now, now+1000)
		may(t, a, "two", now)
		a.heard("one", true, now, how)
		may(t, a, "one", now)
	})
	t.Run("one that answers nothing is left alone for longer each time", func(t *testing.T) {
		t.Parallel()
		a, at := newAnswers(), now
		for _, wait := range []int64{1000, 2000, 3000, 3000} {
			may(t, a, "one", at)
			a.heard("one", false, at, how)
			mayNot(t, a, "one", at, at+wait)
			mayNot(t, a, "one", at+wait-1, at+wait)
			at += wait
		}
		may(t, a, "two", now)
	})
	t.Run("one answer, and it starts anew", func(t *testing.T) {
		t.Parallel()
		a := newAnswers()
		may(t, a, "one", now)
		a.heard("one", false, now, how)
		may(t, a, "one", now+1000)
		a.heard("one", true, now+1000, how)
		may(t, a, "one", now+1000)
		a.heard("one", false, now+1000, how)
		mayNot(t, a, "one", now+1000, now+2000)
	})
}

func TestServiceSendAllLeavesOneAlone(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	clock, silent, good := newDeliverClock(), deliverListen(t, deliverSilent), deliverListen(t, http.StatusOK)
	left := deliverAdd(ctx, t, db, silent.url)
	deliverAdd(ctx, t, db, good.url)
	ids := deliverKeep(ctx, t, db, clock.now(), 5)
	s := deliverService(t, db, clock, ctx)
	s.sending.AtOnce = 4
	a := newAnswers()
	_, may := a.ask(left.ID, clock.now(), s.sending)
	require.True(t, may)
	a.heard(left.ID, false, clock.now(), s.sending)

	for n := 1; n > 0; {
		var err error
		n, err = s.deliver(ctx, a)
		require.NoError(t, err)
	}
	assert.ElementsMatch(t, ids, good.took())
	assert.Empty(t, silent.came())
	for _, row := range deliverRows(ctx, t, db) {
		if row.SubscriptionID == left.ID {
			assert.Equal(t, clock.now()+s.sending.FirstWaitMs, row.NextTryAtMs, "each waits until the listener may be called again")
		}
	}
}
