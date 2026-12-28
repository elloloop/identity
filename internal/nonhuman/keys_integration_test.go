package nonhuman

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
)

func TestAKeyThroughItsLife(t *testing.T) {
	t.Parallel()

	t.Run("added, used, stopped and gone from the list", func(t *testing.T) {
		t.Parallel()
		b := newKeysBench(t)
		ctx := b.fresh(t)
		projectID, acme := identity.ProjectOf(ctx).ID, b.acme(ctx, t)
		alice := b.person(ctx, t, "alice")
		reports, backups := b.existing(ctx, t, alice, "Reports"), b.existing(ctx, t, "", "Backups", makingOwnOf(acme.id))
		// bob and carol are calls of theirs at the moment they are made.
		bob := func() context.Context { return b.manages(ctx, acme.id, acme.bob) }
		carol := func() context.Context { return b.manages(ctx, acme.id, acme.carol) }

		// Bob adds a key, and Carol another a second later. There is no room for a third.
		bobs, carols := keysMade(t), keysMade(t)
		first, err := b.AddKey(bob(), SurfaceOwn, keysAdding(acme.nightly, bobs))
		require.NoError(t, err)
		b.clock.Add(1000)
		second, err := b.AddKey(carol(), SurfaceOwn, keysAdding(acme.nightly, carols))
		require.NoError(t, err)
		_, err = b.AddKey(bob(), SurfaceOwn, keysAdding(acme.nightly, keysMade(t)))
		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.KeyLimit)
		bobs, carols = keysAdded(bobs, first), keysAdded(carols, second)

		keys, err := b.Keys(carol(), SurfaceOwn, acme.nightly)
		require.NoError(t, err)
		assert.Equal(t, []identity.NonHumanKey{second, first}, keys)
		assert.Equal(t, acme.carol, keys[0].FirstAddedBy)
		assert.Equal(t, acme.bob, keys[1].FirstAddedBy)

		again, err := b.AddKey(bob(), SurfaceOwn, keysAdding(acme.nightly, bobs))
		require.NoError(t, err)
		assert.Equal(t, first, again)

		// Carol stops Bob's key: what it opened is over, and what Carol's opened goes on.
		ends, err := b.enters(ctx, bobs, acme.id)
		require.NoError(t, err)
		stays, err := b.enters(ctx, carols, acme.id)
		require.NoError(t, err)
		second.LastUsedAtMs = b.clock.Load()
		b.clock.Add(1000)
		revokedAtMs := b.clock.Load()
		for range 2 {
			revoked, err := b.RevokeKey(carol(), SurfaceOwn, acme.nightly, first.ID, "")
			require.NoError(t, err)
			assert.Equal(t, revokedAtMs, revoked.RevokedAtMs)
			assert.Equal(t, RevokedByHand, revoked.RevocationReason)
			b.clock.Add(1000)
		}
		assert.Equal(t, map[string]string{ends: "key_stopped"}, b.ending.why(ends, stays))
		assert.Equal(t, 1, b.open(ctx, t, acme.nightly))
		assert.Equal(t, []identity.Event{{
			Type: "non_human.key_revoked", ProjectID: projectID, TenantID: acme.id, UserID: acme.bob, NonHumanID: acme.nightly, Count: 1,
		}}, b.events.of(projectID), "those who run Acme are told once")
		_, err = b.enters(ctx, bobs, acme.id)
		makingRefused(t, err, connect.CodeUnauthenticated, refusal.KeyStopped)

		// Nobody gets its public key again, be the key on the list or long gone from it.
		refused := func() {
			for _, id := range []string{acme.nightly, backups} {
				_, err := b.AddKey(bob(), SurfaceOwn, keysAdding(id, bobs))
				makingRefused(t, err, connect.CodeAlreadyExists, refusal.KeyExists)
			}
			_, err := b.AddKey(b.lately(makingCaller(ctx, alice)), SurfaceOwn, keysAdding(reports, bobs))
			makingRefused(t, err, connect.CodeAlreadyExists, refusal.KeyExists)
		}
		refused()
		b.clock.Store(revokedAtMs + keepStoppedKeysMs + 1)
		_, err = b.SweepSpent(ctx)
		require.NoError(t, err)
		assert.Equal(t, []identity.NonHumanKey{second}, b.rows(ctx, t, acme.nightly), "Bob's key is off the list")
		refused()

		// Carol's ran out in the meantime. It reads so, and nothing was written to say it.
		keys, err = b.Keys(carol(), SurfaceOwn, acme.nightly)
		require.NoError(t, err)
		ranOut := second
		ranOut.RevokedAtMs, ranOut.RevocationReason = second.ExpiresAtMs, KeyExpired
		assert.Equal(t, []identity.NonHumanKey{ranOut}, keys)
		assert.Equal(t, []identity.NonHumanKey{second}, b.rows(ctx, t, acme.nightly))
		_, err = b.enters(ctx, carols, acme.id)
		makingRefused(t, err, connect.CodeUnauthenticated, refusal.KeyStopped)
	})

	t.Run("added before a key said who first added it", func(t *testing.T) {
		t.Parallel()
		db, migrate := storetest.At(t, 98)
		b := identitiesBench(t, db)
		ctx := makingPolicy(storetest.Project(t, db))
		projectID := identity.ProjectOf(ctx).ID
		b.exec(ctx, t, `INSERT INTO users (project_id, id, name, email, identity_kind, created_at_ms, updated_at_ms)
			VALUES ($1, 'alice', 'alice', '', 'human', 1, 1)`, projectID)
		identitiesKept(ctx, t, b, store.NonHumanAccount{
			ID: "reports", Name: "Reports", Role: identity.RoleMember, Status: identity.StatusActive, OwnerUserID: "alice",
			CreatedAtMs: makingNow - 2*keysDay, UpdatedAtMs: makingNow - 2*keysDay,
		}, false)
		k := keysMade(t)
		b.exec(ctx, t, `INSERT INTO non_human_identity_keys (project_id, id, identity_id, name, algorithm, public_key, created_by,
				created_at_ms, expires_at_ms)
			VALUES ($1, 'key', 'reports', 'runtime', 'eddsa', $2, 'alice', $3, $4)`, projectID, k.public, makingNow-keysDay, makingNow+keysDay)

		require.NoError(t, migrate(identitiesNewest(t)))

		keys, err := b.Keys(makingCaller(ctx, "alice"), SurfaceOwn, "reports")
		require.NoError(t, err)
		assert.Equal(t, []identity.NonHumanKey{{
			ProjectID: projectID, ID: "key", IdentityID: "reports", Name: "runtime", Algorithm: "eddsa", PublicKey: k.public, CreatedBy: "alice",
			FirstAddedBy: "alice", FirstAddedAtMs: makingNow - keysDay, CreatedAtMs: makingNow - keysDay, ExpiresAtMs: makingNow + keysDay,
		}}, keys, "who made it is its first adder, and its day the first")
	})
}

// keysWhileBobLeaves has Bob leave Acme at the moment something else is done there, 100 times with each of the two
// named first, and each time in a project of its own. Whatever came of the other, no key of Bob's is left working.
func keysWhileBobLeaves(
	t *testing.T, b *keysBench, other func(ctx context.Context, t *testing.T, acme keysAcme) (do func() error, came func(err error)),
) {
	t.Helper()
	for i := range 200 {
		ctx := b.fresh(t)
		acme := b.acme(ctx, t)
		do, came := other(ctx, t, acme)
		leaves := func() error { return b.leaves(ctx, acme.id, acme.bob) }

		var done, left error
		if i%2 == 0 {
			errs := makingAtOnce(do, leaves)
			done, left = errs[0], errs[1]
		} else {
			errs := makingAtOnce(leaves, do)
			left, done = errs[0], errs[1]
		}

		require.NoError(t, left)
		came(done)
		working, err := b.d.Keys.AddedBy(ctx, identity.ProjectOf(ctx).ID, acme.id, acme.bob, makingNow)
		require.NoError(t, err)
		require.Empty(t, working)
	}
}

func TestAddingAKeyWhileItsHumanLeaves(t *testing.T) {
	t.Parallel()
	b := newKeysBench(t)

	t.Run("a key", func(t *testing.T) {
		t.Parallel()
		keysWhileBobLeaves(t, b, func(ctx context.Context, t *testing.T, acme keysAcme) (do func() error, came func(err error)) {
			t.Helper()
			calls, n := b.manages(ctx, acme.id, acme.bob), keysAdding(acme.nightly, keysMade(t))
			do = func() error {
				_, err := b.AddKey(calls, SurfaceOwn, n)
				return err
			}
			return do, func(err error) {
				if err != nil {
					makingRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanAdderOut)
				}
			}
		})
	})

	t.Run("a rotation of a key", func(t *testing.T) {
		t.Parallel()
		keysWhileBobLeaves(t, b, func(ctx context.Context, t *testing.T, acme keysAcme) (do func() error, came func(err error)) {
			t.Helper()
			k, next := b.key(ctx, t, acme.nightly, acme.bob), keysMade(t)
			do = func() error {
				_, err := b.rotates(ctx, k, next)
				return err
			}
			return do, func(err error) {
				if err == nil {
					return
				}
				var refused *identity.Refusal
				require.ErrorAs(t, err, &refused)
				assert.Equal(t, connect.CodeUnauthenticated, refused.Code)
				assert.Contains(t, []refusal.Reason{refusal.KeyStopped, refusal.NonHumanAdderOut}, refused.Reason)
			}
		})
	})

	t.Run("two keys for the last free place", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		acme := b.acme(ctx, t)
		for range 100 {
			id := b.existing(ctx, t, "", "Backups", makingOwnOf(acme.id))
			b.key(ctx, t, id, acme.bob)
			adds := func(userID string) func() error {
				calls, n := b.manages(ctx, acme.id, userID), keysAdding(id, keysMade(t))
				return func() error {
					_, err := b.AddKey(calls, SurfaceOwn, n)
					return err
				}
			}

			errs := makingAtOnce(adds(acme.bob), adds(acme.carol))

			refused := errs[0]
			if refused == nil {
				refused = errs[1]
			} else {
				require.NoError(t, errs[1], "one of them is taken")
			}
			makingRefused(t, refused, connect.CodeFailedPrecondition, refusal.KeyLimit)
			assert.Len(t, b.rows(ctx, t, id), 2)
		}
	})
}

func TestWhoMayAddAKey(t *testing.T) {
	t.Parallel()
	b := newKeysBench(t)
	const (
		window, consoleWindow = 60 * 60, 15 * 60 // in seconds
		again                 = "sign in again to add a key"
		twoSteps              = "second_factor_required: sign in with a second factor to add a key"
	)
	one, two := []string{"pwd"}, []string{"pwd", "mfa"}

	tests := map[string]struct {
		surface Surface
		// ago is how many seconds ago the caller signed in, and steps are how.
		ago   int64
		steps []string
		// says is what a caller who may not is told.
		says   string
		reason refusal.Reason
	}{
		"own, just inside":           {surface: SurfaceOwn, ago: window, steps: two},
		"own, just outside":          {surface: SurfaceOwn, ago: window + 1, steps: two, says: again, reason: refusal.NonHumanEnrolAgain},
		"own, with one step":         {surface: SurfaceOwn, ago: window, steps: one, says: twoSteps, reason: refusal.NonHumanEnrolTwoSteps},
		"console, just inside":       {surface: SurfaceProject, ago: consoleWindow, steps: two},
		"console, just outside":      {surface: SurfaceProject, ago: consoleWindow + 1, steps: two, says: again, reason: refusal.NonHumanEnrolAgain},
		"console, with one step":     {surface: SurfaceProject, ago: consoleWindow, steps: one, says: twoSteps, reason: refusal.NonHumanEnrolTwoSteps},
		"an operator, just inside":   {surface: SurfaceOperator, ago: window, steps: two},
		"an operator, just outside":  {surface: SurfaceOperator, ago: window + 1, steps: two, says: again, reason: refusal.NonHumanEnrolAgain},
		"an operator, with one step": {surface: SurfaceOperator, ago: window, steps: one},
		"the operator's own secret":  {surface: SurfaceOperator},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t, func(p *Policy) { p.ConsoleEnrolWithinMs = consoleWindow * 1000 })
			alice := b.person(ctx, t, "alice")
			id := b.existing(ctx, t, alice, "Reports")
			caller := map[Surface]string{SurfaceOwn: alice, SurfaceProject: "carol", SurfaceOperator: "olga"}[tc.surface]
			calls := makingOperator(ctx, "")
			if tc.steps != nil {
				calls = makingCaller(ctx, caller, func(c *identity.Caller) {
					c.Operator = tc.surface == SurfaceOperator
					c.Claims.AuthTime, c.Claims.AMR = makingNow/1000-tc.ago, tc.steps
				})
			}

			added, err := b.AddKey(calls, tc.surface, keysAdding(id, keysMade(t)))

			if tc.says != "" {
				assert.Equal(t, tc.says, makingRefused(t, err, connect.CodeFailedPrecondition, tc.reason))
				assert.Empty(t, b.rows(ctx, t, id))
				assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityKeyAdded))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []identity.NonHumanKey{added}, b.rows(ctx, t, id))
		})
	}
}
