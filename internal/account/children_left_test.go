package account

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// looksAfter makes somebody the guardian of children, each with an account of its own, and returns their ids.
func (w *profileWorld) looksAfter(ctx context.Context, t *testing.T, guardianID string, many int) []string {
	t.Helper()
	children := make([]string, many)
	for n := range children {
		children[n] = w.person(ctx, t, identity.User{Name: "Robin"})
	}
	w.family.mu.Lock()
	defer w.family.mu.Unlock()
	w.family.guards[guardianID] = children
	return children
}

// heldAccount says whether a transaction has an account locked. ctx is of another one, or of none.
func heldAccount(ctx context.Context, t *testing.T, db *store.DB, userID string) bool {
	t.Helper()
	_, err := db.Exec(ctx, `SELECT id FROM users WHERE project_id = $1 AND id = $2 FOR UPDATE NOWAIT`, identity.ProjectOf(ctx).ID, userID)
	if err != nil {
		require.ErrorContains(t, err, "could not obtain lock")
	}
	return err != nil
}

// TestChildrenAreLeftWhileTheirGuardianIsThere holds each way an account is closed to leaving the children in the same
// transaction, with every account locked, and before the guardian is gone: what is written about a child names them.
func TestChildrenAreLeftWhileTheirGuardianIsThere(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		who    identity.User
		closes func(ctx context.Context, w *heldWorld, userID string) error
	}{
		"it is closed": {identity.User{Name: "Pat"}, func(ctx context.Context, w *heldWorld, userID string) error {
			return w.s.Close(ctx, userID, whyClosed)
		}},
		"it waited long enough": {profileWaiting(profileStart - 1), func(ctx context.Context, w *heldWorld, _ string) error {
			_, err := w.s.SweepDeletions(ctx)
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newHeldWorld(t)
			pat := w.person(ctx, t, tt.who, profileEmail("pat@example.com"))
			children := w.looksAfter(ctx, t, pat, 2)
			left := 0
			w.family.leaves = func(inside context.Context, guardianID string) error {
				left++
				assert.Equal(t, pat, guardianID)
				assert.True(t, store.Inside(inside))
				assert.False(t, w.gone(inside, t, pat))
				for _, id := range append(slices.Clone(children), pat) {
					assert.True(t, heldAccount(ctx, t, w.db, id), id)
				}
				return nil
			}
			require.NoError(t, tt.closes(ctx, w, pat))
			assert.True(t, w.gone(ctx, t, pat))
			assert.Equal(t, 1, left)
			for _, id := range children {
				assert.False(t, w.gone(ctx, t, id), "a child keeps the account")
			}
			require.NoError(t, tt.closes(ctx, w, pat))
			assert.Equal(t, 1, left, "the second time nobody is there to leave them")
		})
	}
}

func TestAnAccountStaysWhereItsChildrenCannotBeLeft(t *testing.T) {
	t.Parallel()
	for name, breaks := range map[string]func(f *profileFamily, fault error){
		"who they are cannot be read": func(f *profileFamily, fault error) { f.fault = fault },
		"leaving them fails": func(f *profileFamily, fault error) {
			f.leaves = func(context.Context, string) error { return fault }
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newHeldWorld(t)
			pat := w.person(ctx, t, identity.User{Name: "Pat"}, profileEmail("pat@example.com"))
			w.looksAfter(ctx, t, pat, 1)
			open, before := w.session(ctx, t, pat), w.account(ctx, t, pat)
			fault := errors.New("a fault")
			breaks(w.family, fault)
			require.ErrorIs(t, w.s.Close(ctx, pat, whyClosed), fault)
			w.untouched(ctx, t, before)
			assert.Empty(t, w.endedFor(ctx, t, open))
		})
	}
}

func TestAnAdminDeletesAGuardian(t *testing.T) {
	t.Parallel()
	w := adminWorldOf(t)
	pat, robin := w.known("pat@example.com"), w.person()
	var held []bool
	w.family.guards = map[string][]string{pat.ID: {robin.ID}}
	w.family.leaves = func(_ context.Context, guardianID string) error {
		assert.Equal(t, pat.ID, guardianID)
		held = append(held, heldAccount(w.ctx, t, w.db, pat.ID), heldAccount(w.ctx, t, w.db, robin.ID))
		return nil
	}
	require.NoError(t, w.s.DeleteUser(w.ctx, pat.ID))
	assert.Equal(t, []bool{true, true}, held)
	assert.Nil(t, w.now(pat.ID))
	assert.NotNil(t, w.now(robin.ID))
}

// TestAnAdminDeletesAGuardianMeanwhile holds the deletion to locking the children together with their guardian: while
// somebody else holds a child, it waits without the guardian's account, which whoever holds the child may need next.
func TestAnAdminDeletesAGuardianMeanwhile(t *testing.T) {
	t.Parallel()
	w := adminWorldOf(t)
	robin := w.person(func(u *identity.User) { u.ID = "a" + u.ID })
	pat := w.known("pat@example.com", func(u *identity.User) { u.ID = "b" + u.ID })
	w.family.guards = map[string][]string{pat.ID: {robin.ID}}
	locks, deleted := &usersWorld{db: w.db}, make(chan error, 1)
	require.NoError(t, w.db.InTx(w.ctx, func(ctx context.Context) error {
		held, err := store.NewUsers(w.db).Lock(ctx, robin.ID)
		require.NoError(t, err)
		require.Len(t, held, 1)
		go func() { deleted <- w.s.DeleteUser(w.ctx, pat.ID) }()
		locks.waited(w.ctx, t, locks.process(ctx, t))
		assert.False(t, heldAccount(w.ctx, t, w.db, pat.ID))
		return nil
	}))
	require.NoError(t, <-deleted)
	assert.Nil(t, w.now(pat.ID))
	assert.NotNil(t, w.now(robin.ID))
}
