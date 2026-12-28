package account

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestASetUpHasItsRounds(t *testing.T) {
	t.Parallel()
	w, ctx := newProfileWorld(t)
	w.policy.WrongMost, w.policy.LockMs = 3, profileDay
	acme := w.company(ctx, t, "Acme", "acme.example")
	username, err := w.s.Typed(ctx, identity.KindUsername, "bob@acme.example")
	require.NoError(t, err)
	var bob string
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
		made, err := w.s.Make(ctx, identity.NewAccount{
			Names: []identity.Name{username}, Profile: identity.Profile{Name: "Bob"},
			TenantID: acme, Status: identity.StatusInvited,
		})
		if err == nil {
			bob = made.ID
		}
		return err
	}))
	require.Equal(t, identity.StatusInvited, w.account(ctx, t, bob).Status)
	assert.Empty(t, w.events.of(bob), "nobody hears of an account that only waits")

	next := func() (epoch int64) {
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) (err error) {
			epoch, err = w.s.NextSetup(ctx, bob)
			return err
		}))
		return epoch
	}
	// open is what a set-up link does that carries a number: it sets the account up only where the number still is the
	// account's.
	open := func(epoch int64) (sets, first bool, err error) {
		err = w.db.InTx(ctx, func(ctx context.Context) error {
			u, err := w.s.lockOne(ctx, bob)
			if err != nil || u.Status != identity.StatusInvited || u.SetupEpoch != epoch {
				return err
			}
			sets = true
			first, err = w.s.SetUp(ctx, bob, "Bob Example", profileSecret+" hash")
			return err
		})
		return sets, first, err
	}

	lost, sent := next(), next()
	assert.Greater(t, sent, lost)
	sets, _, err := open(lost)
	require.NoError(t, err)
	assert.False(t, sets, "a link that another one followed is worth nothing")
	assert.Equal(t, identity.StatusInvited, w.account(ctx, t, bob).Status)

	const callers = 10
	set, firsts := make([]bool, callers), make([]bool, callers)
	for _, err := range profileAtOnce(callers, func(n int) (err error) {
		set[n], firsts[n], err = open(sent)
		return err
	}) {
		require.NoError(t, err)
	}
	assert.Equal(t, 1, madeTrue(set), "of ten with the last link one sets it up")
	assert.Equal(t, set, firsts)
	kept := w.account(ctx, t, bob)
	assert.Equal(t, identity.StatusActive, kept.Status)
	assert.Equal(t, "Bob Example", kept.Name)
	assert.Equal(t, []string{eventCreated}, w.events.of(bob))

	// Bob works with it for a while, puts more ways in on it, and forgets the password.
	w.passes(profileDay)
	w.gives(ctx, t, bob, profileEmail("bob.example@acme.example"))
	w.gives(ctx, t, bob, profilePhone("+15550121"))
	w.givePasskey(ctx, t, bob, "Bob's phone")
	for range w.policy.WrongMost {
		require.NoError(t, w.s.Wrong(ctx, bob))
	}
	require.Greater(t, w.account(ctx, t, bob).LockedUntil, w.clock.Load())

	require.NoError(t, w.startAgain(ctx, bob, acme))
	kept = w.account(ctx, t, bob)
	assert.Equal(t, identity.StatusInvited, kept.Status)
	assert.Empty(t, kept.PasswordHash)
	assert.Zero(t, kept.LockedUntil)
	answers, err := w.s.Answers(ctx, bob)
	require.NoError(t, err)
	assert.Empty(t, answers)
	names := w.names(ctx, t, bob)
	assert.Len(t, names, 2)
	assert.Contains(t, names, "bob@acme.example")
	assert.Contains(t, names, "bob.example@acme.example")
	sets, _, err = open(sent)
	require.NoError(t, err)
	assert.False(t, sets, "the link of the first round is over")

	sets, first, err := open(next())
	require.NoError(t, err)
	assert.True(t, sets)
	assert.False(t, first)
	assert.Equal(t, identity.StatusActive, w.account(ctx, t, bob).Status)
	assert.Equal(t, map[string]string{door.HeldPassword: acme}, w.marksOf(ctx, t, bob))
	assert.Equal(t, 1, madeCount(w.events.of(bob), eventCreated), "it is made once in its life")
}

func madeTrue(all []bool) int {
	n := 0
	for _, one := range all {
		if one {
			n++
		}
	}
	return n
}

func madeCount(all []string, what string) int {
	n := 0
	for _, one := range all {
		if one == what {
			n++
		}
	}
	return n
}

func TestADirectoryMovesAndStopsAHuman(t *testing.T) {
	t.Parallel()
	const old, moved = "evan@acme.example", "evan.example@acme.example"
	w, ctx := newProfileWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example")
	evan := w.person(ctx, t, identity.User{Name: "Evan", PasswordHash: profileSecret + " hash"}, profileEmail(old))
	was := w.names(ctx, t, evan)[old]
	w.gives(ctx, t, evan, profileEmail("evan@example.com"))
	w.place(ctx, t, acme, evan, was.ID, roleMember)
	alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"))

	before, hers := w.names(ctx, t, evan), w.names(ctx, t, alice)
	_, err := w.keeperReplace(ctx, evan, was.ID, "alice@acme.example")
	requireProfileRefusal(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld)
	assert.Equal(t, before, w.names(ctx, t, evan))
	assert.Equal(t, hers, w.names(ctx, t, alice))
	assert.Empty(t, w.ended.read(&w.ended.unproved))
	assert.Empty(t, w.events.of(evan))

	given, err := w.keeperReplace(ctx, evan, was.ID, moved)
	require.NoError(t, err)
	assert.True(t, given.IsMain)
	assert.Equal(t, moved, w.account(ctx, t, evan).Email)
	assert.Equal(t, []string{was.ID}, w.ended.read(&w.ended.unproved), "sessions that only the old one proved are over")
	assert.Equal(t, []string{was.ID}, w.ended.read(&w.ended.appPasswords))
	assert.Empty(t, w.lookupBy(ctx, t, "", old), "the old one opens nothing")
	assert.Equal(t, []lookupAnswer{
		{evan, moved, true, []string{moved}}, {evan, "evan@example.com", true, []string{"evan@example.com"}},
	}, w.lookupBy(ctx, t, "", moved, "evan@example.com"), "the company of the domain has a place for them, so the new one counts by its word")
	another := w.person(ctx, t, identity.User{Name: "Evan the second"}, profileEmail(old))
	assert.Equal(t, []lookupAnswer{{another, old, true, []string{old}}}, w.lookupBy(ctx, t, "", old))

	w.as(ctx, evan)
	w.as(ctx, evan)
	for range 3 {
		require.NoError(t, w.switchOff(ctx, evan))
	}
	assert.Equal(t, identity.StatusSuspended, w.account(ctx, t, evan).Status)
	assert.Zero(t, w.sessions.count(evan))
	assert.Equal(t, 1, madeCount(w.events.of(evan), eventDeactivated))
	assert.Len(t, w.lines(ctx, t, auditDeactivated), 1)
	for range 2 {
		require.NoError(t, w.switchOn(ctx, evan))
	}
	back := w.account(ctx, t, evan)
	assert.Equal(t, identity.StatusActive, back.Status)
	assert.Equal(t, moved, back.Email)
	assert.NotEmpty(t, back.PasswordHash, "it signs in with what it had")
	assert.Zero(t, w.sessions.count(evan), "no session comes back")
	assert.Len(t, w.lines(ctx, t, auditReactivated), 1)

	leaving := w.person(ctx, t, profileWaiting(profileStart+profileDay))
	require.NoError(t, w.switchOff(ctx, leaving))
	require.NoError(t, w.switchOn(ctx, leaving))
	kept := w.account(ctx, t, leaving)
	assert.Equal(t, identity.StatusPendingDeletion, kept.Status)
	assert.Equal(t, profileStart+profileDay, kept.DeletionScheduledAtMs)
	assert.Empty(t, w.events.of(leaving))
}
