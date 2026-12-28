package apps

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
)

func TestAnAppIsToldUntilItTakesTheWord(t *testing.T) {
	t.Parallel()

	t.Run("three times it cannot, and the fourth time it does", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		wiki := newTellingApp(t, func(w http.ResponseWriter, r *http.Request, n int) {
			if n <= 3 {
				tellingFails(w, r, n)
			}
		})
		app, _ := b.own(t)
		alice := b.person(t, "alice@example.com")
		session := b.inside(t, app, alice, tellingAt(wiki.url))
		b.tellingEnds(t, alice)

		began, jtis := b.now(), map[string]bool{}
		for i, waits := range []int64{0, 5000, 10_000, 20_000} {
			if waits > 0 {
				b.clock.Add(waits - 1)
				assert.Zero(t, b.tellingAll(t))
				require.Len(t, wiki.heard(), i, "it is not time yet")
				b.clock.Add(1)
			}
			told := b.tellingAll(t)
			require.Len(t, wiki.heard(), i+1)

			word := b.tellingReads(t, wiki.heard()[i])
			assert.Equal(t, jwt.LogoutTokenType, word.Type)
			assert.Equal(t, []string{app.Client.ID}, word.Audience())
			assert.Equal(t, alice.id, word.Subject())
			assert.Equal(t, session.ID, word.PrivateClaims()["sid"])
			assert.Equal(t, b.now()/1000, word.IssuedAt().Unix(), "it is made new each time")
			jtis[word.JwtID()] = true

			since := b.stands(t, app.Client.ID).App.TellingFailsSinceMs
			if i < 3 {
				assert.Zero(t, told)
				assert.Equal(t, began, since)
				assert.Zero(t, b.opening(t, session).ToldAtMs)
			} else {
				assert.Equal(t, 1, told)
				assert.Zero(t, since)
			}
		}
		assert.Len(t, jtis, 4)
		b.tellingTook(t, session, b.now())

		b.clock.Add(ownersDay)
		assert.Zero(t, b.tellingAll(t))
		assert.Len(t, wiki.heard(), 4)
	})

	t.Run("one that never answers holds up nobody, and is let go of after a day", func(t *testing.T) {
		t.Parallel()
		b := newTellingBench(t)
		alice := b.person(t, "alice@example.com")
		others := make(chan struct{})
		var alone atomic.Bool
		hangs := newTellingApp(t, func(_ http.ResponseWriter, r *http.Request, _ int) {
			select {
			case <-others:
			case <-r.Context().Done():
				alone.Store(true) // The five seconds went by, and the others were not told in them.
			}
			panic(http.ErrAbortHandler)
		})
		// The first round takes the word to the app that hangs and the share of the other app.
		wiki := newTellingApp(t, func(_ http.ResponseWriter, _ *http.Request, n int) {
			if n == tellShare {
				close(others)
			}
		})
		silent, _ := b.own(t, ownersNamed("Reports"))
		app, _ := b.own(t)
		gone := b.inside(t, silent, alice, tellingAt(hangs.url))
		b.tellingEnds(t, alice)
		began := b.now()
		b.clock.Add(1)
		b.tellingMany(t, app, wiki.url, tellRound, b.now())

		assert.Equal(t, tellRound, b.tellingAll(t))
		require.False(t, alone.Load())
		require.Len(t, hangs.heard(), 1)
		assert.Equal(t, 1, b.tellingUntold(t))

		tries := 1
		for next := b.opening(t, gone).NextTellAtMs; next > 0; next = b.opening(t, gone).NextTellAtMs {
			require.Less(t, next, began+tellForMs+11*ownersMinute, "a day is over")
			assert.Zero(t, b.logs.FilterMessage("app never told").Len())
			b.clock.Store(next)
			assert.Zero(t, b.tellingAll(t))
			tries++
		}
		assert.Greater(t, b.now(), began+tellForMs, "not before the day is over")
		b.tellingTook(t, gone, 0)
		assert.Len(t, hangs.heard(), tries)
		assert.Equal(t, tries, b.logs.FilterMessage("app not told").Len())
		assert.Equal(t, 1, b.logs.FilterMessage("app never told").Len())
		assert.Equal(t, began+1, b.stands(t, silent.Client.ID).App.TellingFailsSinceMs, "whoever looks at the app sees it")

		b.clock.Add(ownersDay)
		assert.Zero(t, b.tellingAll(t))
		assert.Len(t, hangs.heard(), tries)
	})
}

func TestAnAppIsToldAfterACrash(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	b := newTellingBench(t, cut.Into)
	wiki := newTellingApp(t, tellingTakes)
	app, _ := b.own(t)
	alice := b.person(t, "alice@example.com")
	// starts is the service after a new start: nothing is left of the one before but what is in the tables.
	starts := func() *Service {
		s := New(b.d)
		s.now = b.clock.Load
		return s
	}
	phone := b.inside(t, app, alice, tellingAt(wiki.url))
	tablet := b.inside(t, app, alice, tellingAt(wiki.url), ownersFrom("tablet"))

	// What was not committed did not happen.
	require.ErrorIs(t, b.db.InTx(b.ctx, func(ctx context.Context) error {
		n, err := b.End(ctx, identity.Which{ProjectID: b.project(), UserID: alice.id}, EndedSuspended)
		assert.Equal(t, 2, n)
		if err != nil {
			return err
		}
		return errTelling
	}), errTelling)
	told, err := starts().Tell(b.ctx)
	require.NoError(t, err)
	assert.Zero(t, told)
	assert.Empty(t, wiki.heard())
	b.stillInside(t, phone, tablet)

	// The service stops after the end is committed, and before anybody is told.
	b.tellingEnds(t, alice)
	told, err = starts().Tell(b.ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, told)
	b.tellingTook(t, phone, b.now())
	require.Len(t, wiki.heard(), 1)
	assert.Equal(t, phone.ID, b.tellingReads(t, wiki.heard()[0]).PrivateClaims()["sid"])

	// It stops after the app took the word, and before that is written down.
	_, err = b.End(b.ctx, identity.Which{ProjectID: b.project(), SID: "tablet"}, EndedLeft)
	require.NoError(t, err)
	cut.When(func(sql string) storetest.Fate {
		if strings.Contains(sql, "SET told_at_ms") {
			return storetest.Lost
		}
		return storetest.Answered
	})
	told, err = starts().Tell(b.ctx)
	require.Error(t, err)
	assert.Zero(t, told)
	cut.When(nil)
	require.Len(t, wiki.heard(), 2)
	first := b.tellingReads(t, wiki.heard()[1])
	assert.Zero(t, b.opening(t, tablet).ToldAtMs)

	b.clock.Add(5000)
	told, err = starts().Tell(b.ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, told)
	b.tellingTook(t, tablet, b.now())
	require.Len(t, wiki.heard(), 3)
	second := b.tellingReads(t, wiki.heard()[2])
	assert.Equal(t, tablet.ID, first.PrivateClaims()["sid"])
	assert.Equal(t, tablet.ID, second.PrivateClaims()["sid"], "the app has ended this one already, and changes nothing")
	assert.NotEqual(t, first.JwtID(), second.JwtID(), "no app refuses it as one it has seen")

	// Two services at once, with more to tell than one takes in a round.
	const many = tellRound + tellRound/2
	reports := newTellingApp(t, tellingTakes)
	b.tellingMany(t, app, reports.url, many, b.now())
	var (
		byOne, byTwo       int
		faultOne, faultTwo error
	)
	insideAtOnce(
		func() { byOne, faultOne = starts().Tell(b.ctx) },
		func() { byTwo, faultTwo = starts().Tell(b.ctx) },
	)
	require.NoError(t, faultOne)
	require.NoError(t, faultTwo)
	assert.Equal(t, many, byOne+byTwo)
	assert.Zero(t, b.tellingUntold(t))
	words, sids := reports.heard(), map[any]bool{}
	for _, word := range words {
		sids[b.tellingReads(t, word).PrivateClaims()["sid"]] = true
	}
	assert.Len(t, words, many)
	assert.Len(t, sids, many, "each app session is told once")
}
