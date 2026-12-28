package store_test

import (
	"context"
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// askedFamily is three accounts of one project, a child's two guardians and the child.
type askedFamily struct {
	db              *store.DB
	ctx             context.Context
	pat, sam, robin string
	invitations     *store.GuardianInvitations
}

func newAskedFamily(t *testing.T) askedFamily {
	t.Helper()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 3)
	return askedFamily{
		db: db, ctx: ctx, invitations: store.NewGuardianInvitations(db),
		pat: storetest.AccountID(ctx, 1), sam: storetest.AccountID(ctx, 2), robin: storetest.AccountID(ctx, 3),
	}
}

// id is the id of an invitation in this project, as no other has the same.
func (f askedFamily) id(name string) string { return identity.ProjectOf(f.ctx).ID + "/" + name }

// ask keeps an invitation by pat that has a second left at guardiansNow, changed by change.
func (f askedFamily) ask(t *testing.T, id string, change ...func(*identity.GuardianInvitation)) identity.GuardianInvitation {
	t.Helper()
	token := sha256.Sum256([]byte(f.id(id)))
	asked := identity.GuardianInvitation{
		ID: f.id(id), ProjectID: identity.ProjectOf(f.ctx).ID, ChildUserID: f.robin, Email: id + "@acme.example", InvitedByUserID: f.pat,
		TokenSHA256: token[:], Language: "de", Status: store.GuardianInvitationOpen,
		CreatedAtMs: guardiansNow - 1000, ExpiresAtMs: guardiansNow + 1000,
	}
	for _, c := range change {
		c(&asked)
	}
	require.NoError(t, f.invitations.Insert(f.ctx, asked))
	return asked
}

// kept is every invitation of the project, in the order of the ids.
func (f askedFamily) kept(t *testing.T) []identity.GuardianInvitation {
	t.Helper()
	rows, err := store.All[identity.GuardianInvitation](f.ctx, f.db, `
		SELECT `+store.Columns[identity.GuardianInvitation]()+` FROM guardian_invitations WHERE project_id = $1 ORDER BY id`,
		identity.ProjectOf(f.ctx).ID)
	require.NoError(t, err)
	return rows
}

// askedBy, askedAt, askedUntil and askedEnded change one thing of an invitation.
func askedBy(userID string) func(*identity.GuardianInvitation) {
	return func(g *identity.GuardianInvitation) { g.InvitedByUserID = userID }
}

func askedAt(atMs int64) func(*identity.GuardianInvitation) {
	return func(g *identity.GuardianInvitation) { g.CreatedAtMs = atMs }
}

func askedUntil(atMs int64) func(*identity.GuardianInvitation) {
	return func(g *identity.GuardianInvitation) { g.ExpiresAtMs = atMs }
}

func askedEnded(status, by string, atMs int64) func(*identity.GuardianInvitation) {
	return func(g *identity.GuardianInvitation) { g.Status, g.AcceptedByUserID, g.EndedAtMs = status, by, atMs }
}

// askedIs is an invitation after a change.
func askedIs(g identity.GuardianInvitation, change func(*identity.GuardianInvitation)) identity.GuardianInvitation {
	change(&g)
	return g
}

func TestGuardianInvitationsRead(t *testing.T) {
	t.Parallel()
	f := newAskedFamily(t)
	second := f.ask(t, "b")
	first := f.ask(t, "c", askedAt(guardiansNow-2000))
	f.ask(t, "over", askedUntil(guardiansNow))
	taken := f.ask(t, "taken", askedEnded(store.GuardianInvitationCancelled, "", guardiansNow-1))
	accepted := f.ask(t, "accepted", askedEnded(store.GuardianInvitationAccepted, f.sam, guardiansNow-1))

	open, err := f.invitations.Open(f.ctx, f.robin, guardiansNow)
	require.NoError(t, err)
	assert.Equal(t, []identity.GuardianInvitation{first, second}, open)
	elsewhere := storetest.Project(t, f.db)
	open, err = f.invitations.Open(elsewhere, f.robin, guardiansNow)
	require.NoError(t, err)
	assert.Empty(t, open)

	for _, want := range []identity.GuardianInvitation{first, taken, accepted} {
		got, err := f.invitations.ByToken(f.ctx, want.TokenSHA256)
		require.NoError(t, err)
		assert.Equal(t, &want, got)
	}
	got, err := f.invitations.ByToken(elsewhere, first.TokenSHA256)
	require.NoError(t, err)
	assert.Nil(t, got, "a token opens nothing in another project")
	other := sha256.Sum256([]byte("another"))
	got, err = f.invitations.ByToken(f.ctx, other[:])
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestGuardianInvitationsOneOpenForEachAddress(t *testing.T) {
	t.Parallel()
	f := newAskedFamily(t)
	mail := func(g *identity.GuardianInvitation) { g.Email = "alice@acme.example" }
	first := f.ask(t, "a", mail, askedUntil(guardiansNow-1))
	other := f.ask(t, "b")

	token := sha256.Sum256([]byte(f.id("c")))
	again := first
	again.ID, again.TokenSHA256, again.Email, again.ExpiresAtMs = f.id("c"), token[:], "Alice@Acme.example", guardiansNow+1000
	require.Error(t, f.invitations.Insert(f.ctx, again), "the one that ran out is in the way until it is ended")

	ended, err := f.invitations.CancelTo(f.ctx, f.robin, "ALICE@acme.example", guardiansNow)
	require.NoError(t, err)
	assert.True(t, ended)
	require.NoError(t, f.invitations.Insert(f.ctx, again))
	assert.Equal(t, []identity.GuardianInvitation{
		askedIs(first, askedEnded(store.GuardianInvitationCancelled, "", guardiansNow)), other, again,
	}, f.kept(t))

	ended, err = f.invitations.CancelTo(f.ctx, f.robin, "nobody@acme.example", guardiansNow)
	require.NoError(t, err)
	assert.False(t, ended)
}

func TestGuardianInvitationsCancel(t *testing.T) {
	t.Parallel()
	f := newAskedFamily(t)
	open := f.ask(t, "a")
	over := f.ask(t, "b", askedUntil(guardiansNow))
	accepted := f.ask(t, "c", askedEnded(store.GuardianInvitationAccepted, f.sam, guardiansNow-1))
	for _, tc := range []struct {
		say, child, id string
		want           bool
	}{
		{"of another child", f.sam, "a", false},
		{"one that never was", f.robin, "z", false},
		{"one that ran out", f.robin, "b", false},
		{"one that was accepted", f.robin, "c", false},
		{"an open one", f.robin, "a", true},
		{"the same again", f.robin, "a", false},
	} {
		got, err := f.invitations.Cancel(f.ctx, tc.child, f.id(tc.id), guardiansNow)
		require.NoError(t, err)
		assert.Equal(t, tc.want, got, tc.say)
	}
	assert.Equal(t, []identity.GuardianInvitation{
		askedIs(open, askedEnded(store.GuardianInvitationCancelled, "", guardiansNow)), over, accepted,
	}, f.kept(t))
}

func TestGuardianInvitationsCancelBy(t *testing.T) {
	t.Parallel()
	f := newAskedFamily(t)
	first, second := f.ask(t, "a"), f.ask(t, "b")
	over, sams := f.ask(t, "c", askedUntil(guardiansNow)), f.ask(t, "d", askedBy(f.sam))
	n, err := f.invitations.CancelBy(f.ctx, f.robin, f.pat, guardiansNow)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	ended := askedEnded(store.GuardianInvitationCancelled, "", guardiansNow)
	assert.Equal(t, []identity.GuardianInvitation{askedIs(first, ended), askedIs(second, ended), over, sams}, f.kept(t))
	n, err = f.invitations.CancelBy(f.ctx, f.robin, f.pat, guardiansNow)
	require.NoError(t, err)
	assert.Zero(t, n)
}

func TestGuardianInvitationsSentBy(t *testing.T) {
	t.Parallel()
	f := newAskedFamily(t)
	const since = guardiansNow - 1000
	f.ask(t, "at the moment", askedAt(since))
	first := f.ask(t, "first", askedAt(since+1))
	cancelled := f.ask(t, "cancelled", askedAt(since+2), askedEnded(store.GuardianInvitationCancelled, "", guardiansNow))
	accepted := f.ask(t, "accepted", askedAt(since+2), askedEnded(store.GuardianInvitationAccepted, f.sam, guardiansNow))
	over := f.ask(t, "over", askedAt(since+3), askedUntil(guardiansNow))
	forSam := f.ask(t, "for another child", askedAt(since+4), func(g *identity.GuardianInvitation) { g.ChildUserID = f.sam })
	f.ask(t, "by another", askedAt(since+5), askedBy(f.sam))

	sent, err := f.invitations.SentBy(f.ctx, f.pat, since)
	require.NoError(t, err)
	assert.Equal(t, []identity.GuardianInvitation{forSam, over, cancelled, accepted, first}, sent)
	sent, err = f.invitations.SentBy(storetest.Project(t, f.db), f.pat, since)
	require.NoError(t, err)
	assert.Empty(t, sent, "asked in another project")
}

func TestGuardianInvitationsAccept(t *testing.T) {
	t.Parallel()
	f := newAskedFamily(t)
	asked := f.ask(t, "a")
	f.ask(t, "b", askedUntil(guardiansNow))
	f.ask(t, "c", askedEnded(store.GuardianInvitationCancelled, "", guardiansNow-1))
	for _, id := range []string{"b", "c", "z"} {
		accepted, err := f.invitations.Accept(f.ctx, f.id(id), f.sam, guardiansNow)
		require.NoError(t, err)
		assert.False(t, accepted, id)
	}

	var accepted [2]bool
	by := func(n int, userID string) func(ctx context.Context) error {
		return func(ctx context.Context) (err error) {
			accepted[n], err = f.invitations.Accept(ctx, f.id("a"), userID, guardiansNow)
			return err
		}
	}
	sessionAtOnce(f.ctx, t, f.db, by(0, f.sam), by(1, f.pat))
	assert.NotEqual(t, accepted[0], accepted[1], "one of two at once accepts it")
	by1 := f.sam
	if accepted[1] {
		by1 = f.pat
	}
	assert.Equal(t, askedIs(asked, askedEnded(store.GuardianInvitationAccepted, by1, guardiansNow)), f.kept(t)[0])
}

func TestGuardianInvitationsHold(t *testing.T) {
	t.Parallel()
	f := newAskedFamily(t)
	asked := f.ask(t, "a")
	_, err := f.invitations.Hold(f.ctx, f.id("a"))
	require.ErrorIs(t, err, store.ErrNoTransaction)

	sessionTurns(f.ctx, t, f.db, func(ctx context.Context) error {
		held, err := f.invitations.Hold(ctx, f.id("a"))
		assert.Equal(t, &asked, held)
		return err
	}, func(ctx context.Context) error {
		cancelled, err := f.invitations.Cancel(ctx, f.robin, f.id("a"), guardiansNow)
		assert.True(t, cancelled, "it waited")
		return err
	})
	require.NoError(t, f.db.InTx(f.ctx, func(ctx context.Context) error {
		held, err := f.invitations.Hold(ctx, f.id("a"))
		require.NoError(t, err)
		assert.Equal(t, store.GuardianInvitationCancelled, held.Status)
		gone, err := f.invitations.Hold(ctx, f.id("z"))
		assert.Nil(t, gone)
		return err
	}))
}

func TestGuardianInvitationsDeleteExpired(t *testing.T) {
	t.Parallel()
	f := newAskedFamily(t)
	live := f.ask(t, "live")
	cancelled := f.ask(t, "z cancelled", askedEnded(store.GuardianInvitationCancelled, "", guardiansNow-1))
	for i, id := range []string{"a", "b", "c"} {
		f.ask(t, id, askedUntil(guardiansNow-int64(3-i)))
	}
	f.ask(t, "accepted", askedUntil(guardiansNow), askedEnded(store.GuardianInvitationAccepted, f.sam, guardiansNow-9))
	project := identity.ProjectOf(f.ctx).ID
	for _, want := range []int{2, 2, 0} {
		n, err := f.invitations.DeleteExpired(f.ctx, project, guardiansNow, 2)
		require.NoError(t, err)
		assert.Equal(t, want, n)
	}
	assert.Equal(t, []identity.GuardianInvitation{live, cancelled}, f.kept(t))
	n, err := f.invitations.DeleteExpired(storetest.Project(t, f.db), project, guardiansNow+10_000, 10)
	require.NoError(t, err)
	assert.Zero(t, n, "another project's stay")
}

func TestGuardianInvitationsGoWithTheAccounts(t *testing.T) {
	t.Parallel()
	f := newAskedFamily(t)
	pats, sams := f.ask(t, "a"), f.ask(t, "b", askedBy(f.sam))
	users := store.NewUsers(f.db)
	gone, err := users.Delete(f.ctx, f.pat, "")
	require.NoError(t, err)
	require.True(t, gone)
	assert.Equal(t, []identity.GuardianInvitation{sams}, f.kept(t), "whoever asked is gone, and so is %s", pats.ID)
	gone, err = users.Delete(f.ctx, f.robin, "")
	require.NoError(t, err)
	require.True(t, gone)
	assert.Empty(t, f.kept(t))
}

func TestGuardiansAsTheyCame(t *testing.T) {
	t.Parallel()
	f := newAskedFamily(t)
	guardians := store.NewGuardians(f.db)
	came := func(want ...string) {
		t.Helper()
		got, err := guardians.AsTheyCame(f.ctx, f.robin)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	came([]string{}...)
	add := func(guardianID string, atMs int64) {
		t.Helper()
		added, err := guardians.Add(f.ctx, guardianID, f.robin, atMs)
		require.NoError(t, err)
		require.True(t, added)
	}
	add(f.pat, guardiansNow+1)
	add(f.sam, guardiansNow)
	came(f.sam, f.pat)
	_, err := guardians.Remove(f.ctx, f.sam, f.robin)
	require.NoError(t, err)
	add(f.sam, guardiansNow+1)
	want := []string{f.pat, f.sam}
	slices.Sort(want)
	came(want...)
	elsewhere, err := guardians.AsTheyCame(storetest.Project(t, f.db), f.robin)
	require.NoError(t, err)
	assert.Empty(t, elsewhere)
}

func TestUsersNextEnrolment(t *testing.T) {
	t.Parallel()
	f := newAskedFamily(t)
	users := store.NewUsers(f.db)
	for want := range int64(2) {
		epoch, err := users.NextEnrolment(f.ctx, f.robin, guardiansNow+want)
		require.NoError(t, err)
		assert.Equal(t, want+1, epoch)
	}
	robin, err := users.Get(f.ctx, f.robin)
	require.NoError(t, err)
	assert.Equal(t, int64(2), robin.SetupEpoch)
	pat, err := users.Get(f.ctx, f.pat)
	require.NoError(t, err)
	assert.Zero(t, pat.SetupEpoch, "nobody else's number moves")
	_, err = users.NextEnrolment(f.ctx, "nobody", guardiansNow)
	require.Error(t, err)
	_, err = users.NextEnrolment(storetest.Project(t, f.db), f.robin, guardiansNow)
	require.Error(t, err)
}

func TestPasskeyChallengesDropOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	challenges := store.NewPasskeyChallenges(db)
	for _, kind := range []string{store.ChallengeNewKey, store.ChallengeAnswer} {
		challengeAdded(ctx, t, db, func(c *store.PasskeyChallenge) { c.Type = kind })
	}
	bobs := challengeAdded(ctx, t, db, func(c *store.PasskeyChallenge) { c.UserID = "bob" })
	n, err := challenges.DropOf(storetest.Project(t, db), "alice")
	require.NoError(t, err)
	assert.Zero(t, n, "another project's stay")
	n, err = challenges.DropOf(ctx, "alice")
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, []string{bobs.ID}, challengeIDs(ctx, t, db))
}
