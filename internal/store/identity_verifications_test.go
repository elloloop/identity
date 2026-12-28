package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/idv"
)

// checksRow is a check of an account that was begun at usersNow, with what change does to it.
func checksRow(ctx context.Context, userID string, change ...func(*store.IdentityVerification)) store.IdentityVerification {
	v := store.IdentityVerification{
		ID:                identity.NewID(),
		ProjectID:         identity.ProjectOf(ctx).ID,
		VerificationID:    "idv_" + identity.NewID(),
		UserID:            userID,
		Provider:          "stub",
		ProviderSessionID: "session-1",
		Status:            idv.StatusPending,
		CreatedAtMs:       usersNow,
		UpdatedAtMs:       usersNow,
	}
	for _, c := range change {
		c(&v)
	}
	return v
}

// checksAdd writes a check and returns it.
func checksAdd(ctx context.Context, t *testing.T, db *store.DB, userID string, change ...func(*store.IdentityVerification)) store.IdentityVerification {
	t.Helper()
	v := checksRow(ctx, userID, change...)
	require.NoError(t, store.NewIdentityVerifications(db).Insert(ctx, v))
	return v
}

// checksRead returns a check as it is kept now.
func checksRead(ctx context.Context, t *testing.T, db *store.DB, v store.IdentityVerification) store.IdentityVerification {
	t.Helper()
	kept, err := store.NewIdentityVerifications(db).OfUser(ctx, v.UserID, v.VerificationID)
	require.NoError(t, err)
	require.NotNil(t, kept)
	return *kept
}

func TestIdentityVerificationsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	checks := store.NewIdentityVerifications(db)
	alice := usersAdd(ctx, t, db, "alice")

	t.Run("every column comes back", func(t *testing.T) {
		v := checksAdd(ctx, t, db, alice, func(v *store.IdentityVerification) {
			v.Status, v.RejectionReason = idv.StatusRejected, "the document ran out"
			v.UpdatedAtMs, v.CompletedAtMs = usersNow+2, usersNow+1
		})
		assert.Equal(t, v, checksRead(ctx, t, db, v))
	})
	t.Run("the same id twice", func(t *testing.T) {
		v := checksAdd(ctx, t, db, alice)
		again := checksRow(ctx, alice, func(again *store.IdentityVerification) { again.VerificationID = v.VerificationID })
		err := checks.Insert(ctx, again)
		assert.True(t, store.Violates(err, "idv_project_verification_uidx"), "a second check under one id: %v", err)
	})
	t.Run("an account that is not there", func(t *testing.T) {
		var refused *pgconn.PgError
		require.ErrorAs(t, checks.Insert(ctx, checksRow(ctx, usersID(ctx, "nobody"))), &refused)
		assert.Equal(t, "23503", refused.Code)
	})
	t.Run("another project's", func(t *testing.T) {
		require.Error(t, checks.Insert(elsewhere, checksRow(ctx, alice)), "a row is written in its own project alone")
	})
	t.Run("it goes with the account", func(t *testing.T) {
		bob := usersAdd(ctx, t, db, "bob")
		v := checksAdd(ctx, t, db, bob)
		_, err := db.Exec(ctx, `DELETE FROM users WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, bob)
		require.NoError(t, err)
		kept, err := checks.OfUser(ctx, bob, v.VerificationID)
		require.NoError(t, err)
		assert.Nil(t, kept)
	})
}

func TestIdentityVerificationsOfUser(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	checks := store.NewIdentityVerifications(db)
	alice, bob, carol := usersAdd(ctx, t, db, "alice"), usersAdd(ctx, t, db, "bob"), usersAdd(ctx, t, db, "carol")
	newest := checksAdd(ctx, t, db, alice, func(v *store.IdentityVerification) { v.CreatedAtMs = usersNow + 1 })
	older := checksAdd(ctx, t, db, alice)
	bobs := checksAdd(ctx, t, db, bob, func(v *store.IdentityVerification) { v.CreatedAtMs = usersNow + 2 })
	elsewhere := storetest.Project(t, db)

	for _, tc := range []struct {
		name string
		ctx  context.Context
		user string
		id   string
		want *store.IdentityVerification
	}{
		{name: "the newest", ctx: ctx, user: alice, want: &newest},
		{name: "one by its id", ctx: ctx, user: alice, id: older.VerificationID, want: &older},
		{name: "one nobody has", ctx: ctx, user: alice, id: "idv_unknown"},
		{name: "another person's", ctx: ctx, user: alice, id: bobs.VerificationID},
		{name: "the id of the row is no id of a check", ctx: ctx, user: alice, id: older.ID},
		{name: "somebody who has none", ctx: ctx, user: carol},
		{name: "from another project", ctx: elsewhere, user: alice},
		{name: "from another project, by its id", ctx: elsewhere, user: alice, id: older.VerificationID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := checks.OfUser(tc.ctx, tc.user, tc.id)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("of two begun at the same moment always the same one", func(t *testing.T) {
		one, other := checksAdd(ctx, t, db, carol), checksAdd(ctx, t, db, carol)
		want := one
		if other.ID > one.ID {
			want = other
		}
		for range 3 {
			got, err := checks.OfUser(ctx, carol, "")
			require.NoError(t, err)
			assert.Equal(t, &want, got)
		}
	})
}

func TestIdentityVerificationsKeep(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	elsewhere := storetest.Project(t, db)
	checks := store.NewIdentityVerifications(db)
	alice := usersAdd(ctx, t, db, "alice")

	t.Run("in review and then approved", func(t *testing.T) {
		v := checksAdd(ctx, t, db, alice)
		v.Status, v.UpdatedAtMs = idv.StatusInReview, usersNow+1
		kept, err := checks.Keep(ctx, v)
		require.NoError(t, err)
		require.True(t, kept)
		assert.Equal(t, v, checksRead(ctx, t, db, v))

		v.Status, v.UpdatedAtMs, v.CompletedAtMs = idv.StatusApproved, usersNow+3, usersNow+2
		kept, err = checks.Keep(ctx, v)
		require.NoError(t, err)
		require.True(t, kept)
		assert.Equal(t, v, checksRead(ctx, t, db, v))
	})
	t.Run("only what a provider says is written", func(t *testing.T) {
		v := checksAdd(ctx, t, db, alice)
		said := v
		said.Status, said.UpdatedAtMs, said.CompletedAtMs, said.RejectionReason = idv.StatusRejected, usersNow+1, usersNow+1, "a blurred picture"
		said.Provider, said.ProviderSessionID, said.CreatedAtMs = "another", "session-2", usersNow+9
		kept, err := checks.Keep(ctx, said)
		require.NoError(t, err)
		require.True(t, kept)
		v.Status, v.UpdatedAtMs, v.CompletedAtMs, v.RejectionReason = said.Status, said.UpdatedAtMs, said.CompletedAtMs, said.RejectionReason
		assert.Equal(t, v, checksRead(ctx, t, db, v))
	})
	for _, decided := range []string{idv.StatusApproved, idv.StatusRejected, idv.StatusExpired} {
		t.Run(decided+" stays", func(t *testing.T) {
			v := checksAdd(ctx, t, db, alice, func(v *store.IdentityVerification) {
				v.Status, v.CompletedAtMs = decided, usersNow
			})
			for _, status := range []string{idv.StatusPending, idv.StatusInReview, idv.StatusApproved, idv.StatusRejected, idv.StatusExpired} {
				said := v
				said.Status, said.UpdatedAtMs = status, usersNow+1
				kept, err := checks.Keep(ctx, said)
				require.NoError(t, err)
				assert.False(t, kept, status)
			}
			assert.Equal(t, v, checksRead(ctx, t, db, v))
		})
	}
	t.Run("two decide at once", func(t *testing.T) {
		v := checksAdd(ctx, t, db, alice)
		says := func(status string, kept *bool) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				said := v
				said.Status, said.CompletedAtMs = status, usersNow+1
				*kept, err = checks.Keep(ctx, said)
				return err
			}
		}
		var approved, expired bool
		sessionAtOnce(ctx, t, db, says(idv.StatusApproved, &approved), says(idv.StatusExpired, &expired))
		require.NotEqual(t, approved, expired, "one of them decides, and only one")
		want := idv.StatusApproved
		if expired {
			want = idv.StatusExpired
		}
		assert.Equal(t, want, checksRead(ctx, t, db, v).Status)
	})
	t.Run("who comes second waits, and changes nothing", func(t *testing.T) {
		v := checksAdd(ctx, t, db, alice)
		var first, second bool
		sessionTurns(ctx, t, db, func(ctx context.Context) (err error) {
			said := v
			said.Status = idv.StatusRejected
			first, err = checks.Keep(ctx, said)
			return err
		}, func(ctx context.Context) (err error) {
			said := v
			said.Status = idv.StatusApproved
			second, err = checks.Keep(ctx, said)
			return err
		})
		assert.True(t, first)
		assert.False(t, second)
		assert.Equal(t, idv.StatusRejected, checksRead(ctx, t, db, v).Status)
	})
	t.Run("nobody else's", func(t *testing.T) {
		v := checksAdd(ctx, t, db, alice)
		said := v
		said.Status = idv.StatusApproved
		kept, err := checks.Keep(elsewhere, said)
		require.NoError(t, err)
		assert.False(t, kept, "another project's")

		said.UserID = usersAdd(ctx, t, db, "bob")
		kept, err = checks.Keep(ctx, said)
		require.NoError(t, err)
		assert.False(t, kept, "another person's")
		assert.Equal(t, v, checksRead(ctx, t, db, v))
	})
}
