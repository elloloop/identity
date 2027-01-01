package session

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// lostLate is the first moment at which a token that was used is no longer answered like the first time.
const lostLate = enteringReplay + 1

// reusedAll checks that a session ended because two held a copy, and that none of the tokens named renews it any more.
func (b *enteringBench) reusedAll(ctx context.Context, t *testing.T, s enteringSession, tokens ...string) {
	t.Helper()
	assert.Equal(t, whyRenewalReused, b.endedWhy(ctx, t, s.sid))
	for _, token := range append(tokens, s.token) {
		b.refuses(ctx, t, Renewal{Token: token}, connect.CodeUnauthenticated, refusal.SessionOver)
	}
}

// givenTo writes down on which network and to what device a token was given out.
func (b *enteringBench) givenTo(ctx context.Context, t *testing.T, token, network, agent string) {
	t.Helper()
	b.exec(ctx, t, `UPDATE refresh_tokens SET ip_address = $2, device_name = $3, user_agent = $4 WHERE token_hash = $1`,
		digestOf(token), network, deviceName(agent), agent)
}

func TestALostAnswer(t *testing.T) {
	t.Parallel()
	replayed := func(ctx context.Context, t *testing.T, b *enteringBench, token string) {
		t.Helper()
		b.refuses(ctx, t, Renewal{Token: token}, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)
	}

	t.Run("is given again, hours later", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.givenTo(ctx, t, s.token, enteringNetwork, "phone")
		used := b.kept(ctx, t, s.token)
		lost := []string{b.renews(ctx, t, s.token, "").RefreshToken, b.renews(ctx, t, s.token, alice.acme).RefreshToken}
		b.later(enteringHour)

		renewed := b.renews(ctx, t, s.token, alice.acme)

		assert.Equal(t, alice.acme, renewed.TenantID, "it is a renewal like any other")
		assert.Equal(t, enteringAt, b.kept(ctx, t, s.token).ConsumedAtMs, "the time runs from the first use")
		next := b.kept(ctx, t, renewed.RefreshToken)
		assert.Zero(t, next.ConsumedAtMs)
		assert.Nil(t, next.RetiredAtMs)
		require.NotNil(t, next.IssuedFor)
		assert.Equal(t, used.ID, *next.IssuedFor)
		for _, token := range lost {
			row := b.kept(ctx, t, token)
			require.NotNil(t, row.RetiredAtMs)
			assert.Equal(t, enteringAt+enteringHour, *row.RetiredAtMs)
			assert.Less(t, row.ConsumedAtMs, enteringAt+enteringHour-identity.LongestReplaySeconds*1000,
				"a release that knows nothing of retiring takes it for one that was used long ago, whatever the replay time is")
			assert.NotZero(t, row.ConsumedAtMs)
		}
		said := b.logs.FilterMessage("lost_answer_accepted").All()
		require.Len(t, said, 1)
		assert.Equal(t, map[string]any{
			"project_id": identity.ProjectOf(ctx).ID, "user_id": alice.id, "session_id": s.sid, "refresh_token_id": used.ID,
			"seconds_since_use": enteringHour / 1000, "retired": int64(2),
			"retired_before": int64(0), "other_network": false, "other_device": false,
			"retired_other_network": false, "retired_other_device": false,
		}, said[0].ContextMap())
		live, err := storetest.LiveSessions(ctx, b.db, alice.id)
		require.NoError(t, err)
		assert.Len(t, live, 1)
		assert.Empty(t, b.lines(ctx, t, auditEnded, alice.id))

		b.renews(ctx, t, b.renews(ctx, t, renewed.RefreshToken, "").RefreshToken, alice.acme)
		assert.Empty(t, b.endedWhy(ctx, t, s.sid))
	})

	// shows has somebody renew with a token, from a network and with what their device says of itself.
	shows := func(ctx context.Context, t *testing.T, b *enteringBench, token, network, agent string) Renewed {
		t.Helper()
		renewed, err := b.Renew(identity.WithCaller(ctx, identity.Caller{Network: network, UserAgent: agent}), Renewal{Token: token})
		require.NoError(t, err)
		return renewed
	}
	const (
		phone   = "Mozilla/5.0 (Linux; Android 16) Chrome/140.0 Safari/537.36"
		updated = "Mozilla/5.0 (Linux; Android 16) Chrome/141.0 Safari/537.36"
		script  = "curl/8.9"
		away    = "198.51.100.9"
	)

	t.Run("is asked for from elsewhere, and the log says so", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.givenTo(ctx, t, s.token, enteringNetwork, phone)
		shows(ctx, t, b, s.token, enteringNetwork, phone)

		for before, c := range []struct {
			network, agent                       string
			network1, device1, network2, device2 bool // Others than the token's own, and than those of what is taken back.
		}{
			{network: enteringNetwork, agent: phone},
			{network: enteringNetwork, agent: updated},
			{network: away, agent: phone, network1: true, network2: true},
			{network: enteringNetwork, agent: script, device1: true, network2: true, device2: true},
			{network: enteringNetwork, agent: phone, device2: true},
		} {
			b.later(lostLate)
			b.logs.TakeAll()
			shows(ctx, t, b, s.token, c.network, c.agent)

			said := b.logs.FilterMessage("lost_answer_accepted").All()
			require.Len(t, said, 1)
			fields := said[0].ContextMap()
			assert.Equal(t, c.network1, fields["other_network"], before)
			assert.Equal(t, c.device1, fields["other_device"], before)
			assert.Equal(t, c.network2, fields["retired_other_network"], before)
			assert.Equal(t, c.device2, fields["retired_other_device"], before)
			assert.Equal(t, int64(before), fields["retired_before"])
			told := fmt.Sprint(fields)
			for _, never := range []string{enteringNetwork, away, phone, updated, script, deviceName(phone), deviceName(script)} {
				assert.NotContains(t, told, never, "never the address, nor what the device said")
			}
		}
	})

	t.Run("went to somebody with a copy, who used it once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.givenTo(ctx, t, s.token, enteringNetwork, phone)
		shows(ctx, t, b, s.token, away, script)
		b.later(enteringHour)

		shows(ctx, t, b, s.token, enteringNetwork, phone)

		said := b.logs.FilterMessage("lost_answer_accepted").All()
		require.Len(t, said, 1)
		fields := said[0].ContextMap()
		assert.Equal(t, false, fields["other_network"], "the owner is where they were")
		assert.Equal(t, false, fields["other_device"])
		assert.Equal(t, int64(0), fields["retired_before"])
		assert.Equal(t, true, fields["retired_other_network"], "this is all that tells of the other")
		assert.Equal(t, true, fields["retired_other_device"])
	})

	t.Run("is lost again and again", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		token := s.token
		for range 3 {
			for range 3 {
				b.renews(ctx, t, token, "")
				b.later(lostLate)
			}
			token = b.renews(ctx, t, token, "").RefreshToken
		}
		assert.Empty(t, b.endedWhy(ctx, t, s.sid))

		replayed(ctx, t, b, s.token)
		b.reusedAll(ctx, t, s, token)
	})

	t.Run("is lost ten times, and then the token is a copy", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		newest := b.renews(ctx, t, s.token, "").RefreshToken
		for range 10 {
			b.later(lostLate)
			newest = b.renews(ctx, t, s.token, "").RefreshToken
		}
		said := b.logs.FilterMessage("lost_answer_accepted").All()
		require.Len(t, said, 10)
		assert.Equal(t, int64(9), said[9].ContextMap()["retired_before"])
		assert.Empty(t, b.endedWhy(ctx, t, s.sid))
		b.later(lostLate)

		replayed(ctx, t, b, s.token)

		b.reusedAll(ctx, t, s, newest)
	})

	t.Run("was given ten times over, and that is one lost answer", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		for range 10 {
			b.renews(ctx, t, s.token, "")
		}
		for _, want := range [][2]any{{int64(10), int64(0)}, {int64(1), int64(10)}} {
			b.later(lostLate)
			b.logs.TakeAll()
			b.renews(ctx, t, s.token, "")
			said := b.logs.FilterMessage("lost_answer_accepted").All()
			require.Len(t, said, 1)
			fields := said[0].ContextMap()
			assert.Equal(t, want, [2]any{fields["retired"], fields["retired_before"]})
		}
		assert.Empty(t, b.endedWhy(ctx, t, s.sid))
	})

	t.Run("arrives after all, when it was taken back", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		lost := b.renews(ctx, t, s.token, "").RefreshToken
		b.later(lostLate)
		renewed := b.renews(ctx, t, s.token, "").RefreshToken

		replayed(ctx, t, b, lost) // At once: a token that was taken back has no replay time.

		b.reusedAll(ctx, t, s, lost, renewed)
	})

	t.Run("was no lost one, as what it gave was used", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		unused := b.renews(ctx, t, s.token, "").RefreshToken
		first := b.renews(ctx, t, s.token, "").RefreshToken
		// The one that was used goes on into a company. Its session stays the same one, so it ends with it.
		inside := b.renews(ctx, t, first, alice.acme).RefreshToken
		deep := b.renews(ctx, t, inside, "").RefreshToken
		b.later(lostLate)

		replayed(ctx, t, b, s.token)

		assert.Equal(t, s.sid, b.kept(ctx, t, inside).SID)
		b.reusedAll(ctx, t, s, unused, first, inside, deep)
		assert.Zero(t, b.logs.FilterMessage("lost_answer_accepted").Len())
	})

	t.Run("comes too late for the token itself", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		b.later(enteringHour)
		lost := b.renews(ctx, t, s.token, "").RefreshToken
		b.later(b.set.RenewSeconds*1000 - enteringHour)

		replayed(ctx, t, b, s.token)

		b.reusedAll(ctx, t, s, lost)
	})

	// Somebody with a copy has the owner's token taken back and goes on. The owner comes back after the sweep.
	for name, shown := range map[string]func(first, second string) string{
		"what was taken back":          func(_, second string) string { return second },
		"the one it was given out for": func(first, _ string) string { return first },
	} {
		t.Run("looked lost to somebody with a copy, and months later "+name+" comes", func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t)
			alice := b.alice(ctx, t)
			s := b.session(ctx, t, alice.id, alice.own)
			second := b.renews(ctx, t, s.token, "").RefreshToken
			b.later(lostLate)
			third := b.renews(ctx, t, s.token, "").RefreshToken
			newest := b.renews(ctx, t, third, "").RefreshToken
			life := b.set.RenewSeconds * 1000
			for range 4 {
				b.later(life - enteringHour)
				newest = b.renews(ctx, t, newest, "").RefreshToken
			}
			require.Greater(t, b.now(), enteringAt+lostLate+life+keepEndedMs, "the lifetime of both is over, and the time after it, too")
			_, err := b.SweepOld(ctx)
			require.NoError(t, err)
			gone, err := b.d.Renewals.ByHash(ctx, digestOf(third))
			require.NoError(t, err)
			require.Nil(t, gone, "the sweep deletes what ran out long ago")

			replayed(ctx, t, b, shown(s.token, second))

			b.reusedAll(ctx, t, s, second, newest)
		})
	}

	t.Run("is refused at the door and lost nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		alice := b.alice(ctx, t)
		s := b.session(ctx, t, alice.id, alice.own)
		lost := b.renews(ctx, t, s.token, "").RefreshToken
		b.later(lostLate)
		b.rule(ctx, t, alice.acme, `{"ways":["phone_code"]}`)

		b.refuses(ctx, t, Renewal{Token: s.token, TenantID: alice.acme}, connect.CodeFailedPrecondition, refusal.EntryMoreProof)

		assert.Nil(t, b.kept(ctx, t, lost).RetiredAtMs, "only what is answered anew takes the lost answer back")
		b.renews(ctx, t, s.token, "")
	})

	// Before 8.2.0 nothing was written of what a token was given out for, so nobody can tell, and it is a copy.
	for name, older := range map[string]func(ctx context.Context, t *testing.T, b *enteringBench, s enteringSession){
		"of before": func(ctx context.Context, t *testing.T, b *enteringBench, s enteringSession) {
			t.Helper()
			b.renews(ctx, t, s.token, "")
			b.exec(ctx, t, `UPDATE refresh_tokens SET issued_for = NULL WHERE sid = $1`, s.sid)
		},
		"that an older server gave beside one of ours": func(ctx context.Context, t *testing.T, b *enteringBench, s enteringSession) {
			t.Helper()
			b.renews(ctx, t, s.token, "")
			b.token(ctx, t, store.RefreshTokenRow{UserID: s.userID, SID: s.sid})
		},
	} {
		t.Run("is unknown, as one "+name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newEnteringBench(t)
			alice := b.alice(ctx, t)
			s := b.session(ctx, t, alice.id, alice.own)
			older(ctx, t, b, s)
			b.later(lostLate)

			replayed(ctx, t, b, s.token)

			b.reusedAll(ctx, t, s)
		})
	}

	t.Run("of a token from before, which this release gave", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t)
		userID, _ := b.person(ctx, t, "alice")
		token := b.token(ctx, t, store.RefreshTokenRow{UserID: userID, CreatedAtMs: enteringAt - enteringHour})
		lost := b.renews(ctx, t, token, "").RefreshToken
		b.later(lostLate)

		b.renews(ctx, t, token, "")

		assert.NotNil(t, b.kept(ctx, t, lost).RetiredAtMs)
		assert.Empty(t, b.endedWhy(ctx, t, b.kept(ctx, t, token).SID))
	})

	// The connection is lost at the statement with a text in it, the nth time it is sent.
	for name, c := range map[string]struct {
		sql string
		nth int
	}{
		"asked for":           {sql: "bool_or(issued_for", nth: 1},
		"asked for once more": {sql: "bool_or(issued_for", nth: 2},
		"taken back":          {sql: "SET retired_at_ms", nth: 1},
	} {
		t.Run("cannot be "+name, func(t *testing.T) {
			t.Parallel()
			cut := &storetest.Cut{}
			b, ctx := newEnteringBench(t, cut.Into)
			alice := b.alice(ctx, t)
			s := b.session(ctx, t, alice.id, alice.own)
			lost := b.renews(ctx, t, s.token, "").RefreshToken
			b.later(lostLate)
			sent := 0
			cut.When(func(sql string) storetest.Fate {
				if strings.Contains(sql, c.sql) {
					if sent++; sent == c.nth {
						return storetest.Lost
					}
				}
				return storetest.Answered
			})

			renewed, err := b.Renew(b.from(ctx), Renewal{Token: s.token})

			cut.When(nil)
			require.Error(t, err)
			assert.Zero(t, renewed)
			assert.Empty(t, b.endedWhy(ctx, t, s.sid), "a fault of ours ends nothing")
			assert.Nil(t, b.kept(ctx, t, lost).RetiredAtMs)
			assert.Zero(t, b.logs.FilterMessage("lost_answer_accepted").Len())
			b.renews(ctx, t, s.token, "")
		})
	}
}

func TestALostAnswerAtTheSameMoment(t *testing.T) {
	t.Parallel()

	t.Run("two come with the same token late", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t, enteringMost(4))
		alice := b.alice(ctx, t)
		for n := range enteringRounds {
			s := b.session(ctx, t, alice.id, alice.own)
			lost := b.renews(ctx, t, s.token, "").RefreshToken
			b.later(lostLate)
			b.signer.before = enteringMeet() // Both have read that the answer was lost before either takes it back.
			var renewed [2]Renewed
			var errs [2]error
			renews := func(i int) func() {
				return func() { renewed[i], errs[i] = b.Renew(b.from(ctx), Renewal{Token: s.token}) }
			}

			enteringAtOnce(renews(0), renews(1))

			b.signer.before = nil
			require.NoError(t, errs[0], enteringRound(n))
			require.NoError(t, errs[1], enteringRound(n))
			require.NotNil(t, b.kept(ctx, t, lost).RetiredAtMs, enteringRound(n))
			first, second := renewed[0].RefreshToken, renewed[1].RefreshToken
			if b.kept(ctx, t, first).RetiredAtMs == nil {
				first, second = second, first
			}
			require.NotNil(t, b.kept(ctx, t, first).RetiredAtMs, enteringRound(n))
			require.Nil(t, b.kept(ctx, t, second).RetiredAtMs, "%s: one of them goes on, and one alone", enteringRound(n))
			newest := b.renews(ctx, t, second, "").RefreshToken
			require.Empty(t, b.endedWhy(ctx, t, s.sid), enteringRound(n))
			b.refuses(ctx, t, Renewal{Token: first}, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)
			b.refuses(ctx, t, Renewal{Token: newest}, connect.CodeUnauthenticated, refusal.SessionOver)
		}
	})

	t.Run("one comes late as the answer is used", func(t *testing.T) {
		t.Parallel()
		b, ctx := newEnteringBench(t, enteringMost(4))
		alice := b.alice(ctx, t)
		for n := range enteringRounds {
			s := b.session(ctx, t, alice.id, alice.own)
			next := b.renews(ctx, t, s.token, "").RefreshToken
			b.later(lostLate)
			b.signer.before = enteringMeet()
			var renewed [2]Renewed
			var errs [2]error

			enteringAtOnce(
				func() { renewed[0], errs[0] = b.Renew(b.from(ctx), Renewal{Token: s.token}) },
				func() { renewed[1], errs[1] = b.Renew(b.from(ctx), Renewal{Token: next}) },
			)

			b.signer.before = nil
			// Two hold a copy, whichever of them was first. So the second of them ends it, for both.
			require.True(t, (errs[0] == nil) != (errs[1] == nil), "%s: %v, %v", enteringRound(n), errs[0], errs[1])
			won, refused := renewed[0], errs[1]
			if errs[1] == nil {
				won, refused = renewed[1], errs[0]
			}
			enteringRefusedFor(t, refused, connect.CodeUnauthenticated, refusal.RefreshTokenReplay)
			b.reusedAll(ctx, t, s, next, won.RefreshToken)
		}
	})
}
