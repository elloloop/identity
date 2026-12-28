package attach

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// attachesTo asserts which logins a phone signs in with now.
func (w *attachWorld) attachesTo(ctx context.Context, t *testing.T, number string, want ...identity.AttachedLogin) {
	t.Helper()
	found, err := w.s.Accounts(ctx, w.project, identity.KindPhone, number)
	require.NoError(t, err)
	if len(want) == 0 {
		assert.Empty(t, found)
		return
	}
	assert.Equal(t, want, found)
}

// attachPhoneAs attaches a phone to an account in a session of its holder, who has just proved it.
func (w *attachWorld) attachPhoneAs(ctx context.Context, t *testing.T, userID, number string) (identity.AttachedLogin, error) {
	t.Helper()
	sid := "sid-of-" + userID
	return w.s.Attach(attachAs(ctx, userID, sid), userID, w.proof(ctx, t, sid, attachByPhone(number)))
}

func TestAPhoneIsAttachedUsedAndTakenOff(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	login, err := w.attachPhoneAs(ctx, t, w.alice, attachPhone)
	require.NoError(t, err)
	assert.Equal(t, []identity.AttachedLogin{login}, w.rows(ctx, t))
	lines, told := w.events.taken(), w.teller.taken()
	require.Len(t, lines, 1)
	assert.Equal(t, "login_attached", lines[0].EventType)
	assert.Equal(t, "•••• 0123", attachDetails(t, lines[0])["shown"])
	assert.NotContains(t, string(lines[0].Details), attachPhone)
	require.Len(t, told, 1)
	assert.Equal(t, "way_added", told[0].kind)
	for _, field := range told[0].about.Fields {
		assert.NotContains(t, field, "0123")
	}
	w.attachesTo(ctx, t, attachPhone, login)

	// A day later the phone signs in.
	w.clock.Add(dayMs)
	require.NoError(t, w.signIn("by-the-phone", login)(ctx))
	login.LastUsedAtMs = attachNow + dayMs
	w.attachesTo(ctx, t, attachPhone, login)
	assert.Equal(t, []identity.AttachedLogin{login}, w.rows(ctx, t))

	// It is lost, and Bob, an admin of the company, takes it off.
	require.NoError(t, w.s.Remove(ctx, w.acme, w.alice, login.ID, w.bob))
	assert.Empty(t, w.rows(ctx, t))
	assert.Equal(t, "attached_removed", w.endOf(ctx, t, "by-the-phone"))
	assert.Equal(t, []attachEnded{{ids: []string{login.ID}, end: identity.End{Why: "attached_removed", By: w.bob}}}, w.ending.taken())
	lines, told = w.events.taken(), w.teller.taken()
	require.Len(t, lines, 1)
	assert.Equal(t, "attached_removed", lines[0].EventType)
	require.Len(t, told, 1)
	assert.Equal(t, "way_removed", told[0].kind)
	w.attachesTo(ctx, t, attachPhone)
	attachRefused(t, w.signIn("too-late", login)(ctx), connect.CodeFailedPrecondition, refusal.AttachedOpensNoMore)
	assert.Equal(t, 1, w.sessionCount(ctx, t))

	require.NoError(t, w.s.Remove(ctx, w.acme, w.alice, login.ID, w.bob), "the same call again")
	assert.Empty(t, w.ending.taken())
	assert.Empty(t, w.events.taken())
	assert.Empty(t, w.teller.taken())
}

func TestOneNumberAtTwoCompanies(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	w.exec(ctx, t, `INSERT INTO identifiers (id, project_id, user_id, kind, value, state, added_at_ms, proved_at_ms)
		VALUES ($2, $1, $3, 'phone', $4, 'active', 1, 1)`, identity.NewID(), w.dana, attachPhone)
	atAcme, err := w.attachPhoneAs(ctx, t, w.alice, attachPhone)
	require.NoError(t, err)
	w.clock.Add(1)
	atBeta, err := w.attachPhoneAs(ctx, t, w.carol, attachPhone)
	require.NoError(t, err)
	w.attachesTo(ctx, t, attachPhone, atAcme, atBeta)

	require.NoError(t, w.turnOff(w.beta)(ctx))
	w.attachesTo(ctx, t, attachPhone, atAcme)
	assert.Equal(t, []identity.AttachedLogin{atAcme}, w.rows(ctx, t))
	require.NoError(t, w.allow(ctx, w.beta, true, true))
	w.attachesTo(ctx, t, attachPhone, atAcme)

	_, err = w.attachPhoneAs(ctx, t, w.bob, attachPhone)
	refused := attachRefused(t, err, connect.CodeAlreadyExists, refusal.AttachedElsewhere)
	assert.Nil(t, refused.Detail)
	assert.NotContains(t, refused.Say, w.alice)
	assert.Equal(t, []identity.AttachedLogin{atAcme}, w.rows(ctx, t))

	again, err := w.attachPhoneAs(ctx, t, w.carol, attachPhone)
	require.NoError(t, err, "at Beta it is attached anew")
	assert.NotEqual(t, atBeta.ID, again.ID)
	w.attachesTo(ctx, t, attachPhone, atAcme, again)
}

func TestANumberThatPassedToSomebodyElse(t *testing.T) {
	t.Parallel()
	w, ctx := newAttachWorld(t)
	first, err := w.attachPhoneAs(ctx, t, w.alice, attachPhone)
	require.NoError(t, err)
	require.NoError(t, w.signIn("by-the-phone", first)(ctx))
	quiet, err := w.attachPhoneAs(ctx, t, w.carol, "+15550124")
	require.NoError(t, err)
	w.events.taken()

	w.clock.Store(first.StopsAtMs(attachDays) - 1)
	w.attachesTo(ctx, t, attachPhone, first)
	_, err = w.attachPhoneAs(ctx, t, w.bob, attachPhone)
	attachRefused(t, err, connect.CodeAlreadyExists, refusal.AttachedElsewhere)

	w.clock.Add(1)
	w.attachesTo(ctx, t, attachPhone)
	of, err := w.s.Of(ctx, w.alice)
	require.NoError(t, err)
	assert.Empty(t, of)
	attachRefused(t, w.signIn("too-late", first)(ctx), connect.CodeFailedPrecondition, refusal.AttachedOpensNoMore)
	assert.Equal(t, []identity.AttachedLogin{first, quiet}, w.rows(ctx, t), "nothing is deleted by the clock alone")
	assert.Empty(t, w.endOf(ctx, t, "by-the-phone"))

	second, err := w.attachPhoneAs(ctx, t, w.bob, attachPhone)
	require.NoError(t, err)
	assert.Equal(t, []identity.AttachedLogin{second, quiet}, w.rows(ctx, t))
	assert.Equal(t, "attached_removed", w.endOf(ctx, t, "by-the-phone"))
	byItself := identity.End{Why: "attached_removed", By: "system"}
	assert.Equal(t, []attachEnded{{ids: []string{first.ID}, end: byItself}}, w.ending.taken())
	w.attachesTo(ctx, t, attachPhone, second)
	var said []string
	for _, line := range w.events.taken() {
		said = append(said, line.EventType+" "+line.Target)
	}
	assert.Equal(t, []string{"attached_removed " + w.alice, "login_attached " + w.bob}, said)

	for _, want := range []int{1, 0} {
		count, err := w.s.SweepUnused(ctx)
		require.NoError(t, err)
		assert.Equal(t, want, count)
		assert.Equal(t, []identity.AttachedLogin{second}, w.rows(ctx, t))
	}
	assert.Equal(t, []attachEnded{{ids: []string{quiet.ID}, end: byItself}}, w.ending.taken())
}

// TestAttachingNeverCrossesWithItsEnd holds two transactions apart, one after the other in each order. The later one
// waits for the first, and then sees what it did.
func TestAttachingNeverCrossesWithItsEnd(t *testing.T) {
	t.Parallel()
	type step = func(ctx context.Context) error
	attach := func(ctx context.Context, t *testing.T, w *attachWorld, userID string) step {
		t.Helper()
		sid := "sid-of-" + userID
		proof := w.proof(ctx, t, sid, attachByPhone(attachPhone))
		return func(ctx context.Context) error {
			_, err := w.s.Attach(attachAs(ctx, userID, sid), userID, proof)
			return err
		}
	}
	const session = "by-the-phone"
	for name, tc := range map[string]struct {
		// steps are the two that meet. The rows and the session they leave are the same in both orders.
		steps func(ctx context.Context, t *testing.T, w *attachWorld) (one, other step)
		// one is what the first of them is refused for when it comes second. The other is never refused.
		one refusal.Reason
	}{
		"attaching, and the company turning it off": {
			steps: func(ctx context.Context, t *testing.T, w *attachWorld) (one, other step) {
				t.Helper()
				return attach(ctx, t, w, w.alice), w.turnOff(w.acme)
			},
			one: refusal.AttachedKindNotAllowed,
		},
		"attaching, and a reset of the account": {
			steps: func(ctx context.Context, t *testing.T, w *attachWorld) (one, other step) {
				t.Helper()
				return attach(ctx, t, w, w.alice), w.reset(w.alice, "sid-of-"+w.alice)
			},
			one: refusal.AttachedNeedsCompanysWay,
		},
		"signing in, and taking it off": {
			steps: func(ctx context.Context, t *testing.T, w *attachWorld) (one, other step) {
				t.Helper()
				login := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachNow)
				return w.signIn(session, login), func(ctx context.Context) error {
					return w.s.Remove(ctx, w.acme, w.alice, login.ID, w.bob)
				}
			},
			one: refusal.AttachedOpensNoMore,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newAttachWorld(t)
			one, other := tc.steps(ctx, t, w)
			require.NoError(t, attachTurns(ctx, t, w, one, other))
			w.nothingLeft(ctx, t)
		})
		t.Run(name+", the other way round", func(t *testing.T) {
			t.Parallel()
			w, ctx := newAttachWorld(t)
			one, other := tc.steps(ctx, t, w)
			attachRefused(t, attachTurns(ctx, t, w, other, one), connect.CodeFailedPrecondition, tc.one)
			w.nothingLeft(ctx, t)
		})
	}

	// The sweep reads the time as the sign-in does. The clock stands one millisecond before the days are over for the
	// sign-in, and has passed them for the sweep.
	t.Run("signing in, and the sweep", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		login := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachQuiet+1)
		err := attachTurns(ctx, t, w, func(ctx context.Context) error {
			err := w.signIn(session, login)(ctx)
			w.clock.Add(1)
			return err
		}, func(ctx context.Context) error {
			_, err := w.s.SweepUnused(ctx)
			return err
		})
		require.NoError(t, err)
		login.LastUsedAtMs = attachNow
		assert.Equal(t, []identity.AttachedLogin{login}, w.rows(ctx, t), "it is used now, so it is no longer quiet")
		assert.Empty(t, w.endOf(ctx, t, session))
	})
	t.Run("signing in, and the sweep, the other way round", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		login := w.login(ctx, t, w.alice, identity.KindPhone, attachPhone, attachQuiet+1)
		err := attachTurns(ctx, t, w, func(ctx context.Context) error {
			w.clock.Add(1)
			_, err := w.s.SweepUnused(ctx)
			w.clock.Add(-1)
			return err
		}, w.signIn(session, login))
		attachRefused(t, err, connect.CodeFailedPrecondition, refusal.AttachedOpensNoMore)
		w.nothingLeft(ctx, t)
	})

	t.Run("one number for two accounts of a company", func(t *testing.T) {
		t.Parallel()
		for _, order := range [][2]string{{"alice", "bob"}, {"bob", "alice"}} {
			w, ctx := newAttachWorld(t)
			first, second := w.project+"/"+order[0], w.project+"/"+order[1]
			err := attachTurns(ctx, t, w, attach(ctx, t, w, first), attach(ctx, t, w, second))
			attachRefused(t, err, connect.CodeAlreadyExists, refusal.AttachedElsewhere)
			rows := w.rows(ctx, t)
			require.Len(t, rows, 1)
			assert.Equal(t, first, rows[0].UserID)
		}
	})

	t.Run("one proof sent twice", func(t *testing.T) {
		t.Parallel()
		w, ctx := newAttachWorld(t)
		once := attach(ctx, t, w, w.alice)
		require.NoError(t, attachTurns(ctx, t, w, once, once))
		assert.Len(t, w.rows(ctx, t), 1)
		assert.Len(t, w.events.taken(), 1)
		assert.Len(t, w.teller.taken(), 1)
	})
}

// nothingLeft asserts that nothing is attached any more, and that every session ended for it.
func (w *attachWorld) nothingLeft(ctx context.Context, t *testing.T) {
	t.Helper()
	assert.Empty(t, w.rows(ctx, t))
	assert.Zero(t, attachRead[int](ctx, t, w, `SELECT count(*) FROM sessions WHERE project_id = $1 AND ended_why <> 'attached_removed'`))
}
