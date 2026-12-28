package store_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// passkeysRow is a passkey of userID that was added at atMs. It is not written.
func passkeysRow(ctx context.Context, userID, credentialID string, atMs int64) store.Passkey {
	return store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, CredentialID: credentialID,
		PublicKey: "the key of " + credentialID, CreatedAtMs: atMs,
	}
}

func passkeysAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...store.Passkey) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "passkeys", rows...))
}

// passkeysKept returns every passkey of the project as the table has it, by credential.
func passkeysKept(ctx context.Context, t *testing.T, db *store.DB) []store.Passkey {
	t.Helper()
	rows, err := store.All[store.Passkey](ctx, db, `
		SELECT `+store.Columns[store.Passkey]()+` FROM passkeys WHERE project_id = $1 ORDER BY credential_id`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

func TestPasskeysOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	passkeys := store.NewPasskeys(db)
	alice, bob := heldAccounts(ctx, t, db)
	later, earlier := passkeysRow(ctx, alice.id, "a", 20), passkeysRow(ctx, alice.id, "b", 10)
	passkeysAdd(ctx, t, db, later, earlier, passkeysRow(ctx, bob.id, "c", 15))

	elsewhere := storetest.Project(t, db)
	carol, _ := heldAccounts(elsewhere, t, db)
	hers := passkeysRow(elsewhere, carol.id, "a", 5)
	passkeysAdd(elsewhere, t, db, hers)

	for _, test := range []struct {
		name   string
		ctx    context.Context
		userID string
		want   []store.Passkey
	}{
		{name: "two in the order they were added", ctx: ctx, userID: alice.id, want: []store.Passkey{earlier, later}},
		{name: "an account that is not there", ctx: ctx, userID: "nobody"},
		{name: "an account of another project", ctx: ctx, userID: carol.id},
		{name: "in its own project", ctx: elsewhere, userID: carol.id, want: []store.Passkey{hers}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := passkeys.Of(test.ctx, test.userID)
			require.NoError(t, err)
			if test.want == nil {
				assert.Empty(t, got)
				return
			}
			assert.Equal(t, test.want, got)
		})
	}

	t.Run("none", func(t *testing.T) {
		_, err := passkeys.Delete(ctx, bob.id)
		require.NoError(t, err)
		got, err := passkeys.Of(ctx, bob.id)
		require.NoError(t, err)
		assert.Empty(t, got)
	})
	t.Run("two of one moment keep one order", func(t *testing.T) {
		first, second := passkeysRow(ctx, bob.id, "d", 30), passkeysRow(ctx, bob.id, "e", 30)
		if first.ID > second.ID {
			first, second = second, first
		}
		passkeysAdd(ctx, t, db, second, first)
		got, err := passkeys.Of(ctx, bob.id)
		require.NoError(t, err)
		assert.Equal(t, []store.Passkey{first, second}, got)
	})
	t.Run("no project", func(t *testing.T) {
		_, err := passkeys.Of(t.Context(), alice.id)
		require.ErrorIs(t, err, store.ErrNoProject)
	})
}

func TestPasskeysByCredential(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	passkeys := store.NewPasskeys(db)
	alice, _ := heldAccounts(ctx, t, db)
	hers := passkeysRow(ctx, alice.id, "one", 10)
	passkeysAdd(ctx, t, db, hers, passkeysRow(ctx, alice.id, "two", 10))

	elsewhere := storetest.Project(t, db)
	carol, _ := heldAccounts(elsewhere, t, db)
	same := passkeysRow(elsewhere, carol.id, "one", 20)
	passkeysAdd(elsewhere, t, db, same)

	for _, test := range []struct {
		name, credentialID string
		ctx                context.Context
		want               *store.Passkey
	}{
		{name: "there", ctx: ctx, credentialID: "one", want: &hers},
		{name: "none", ctx: ctx, credentialID: "three"},
		{name: "nothing", ctx: ctx, credentialID: ""},
		{name: "the same credential in another project", ctx: elsewhere, credentialID: "one", want: &same},
		{name: "one that only another project has", ctx: elsewhere, credentialID: "two"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := passkeys.ByCredential(test.ctx, test.credentialID)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestPasskeysInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	passkeys := store.NewPasskeys(db)
	alice, bob := heldAccounts(ctx, t, db)
	row := store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, CredentialID: "one", UserID: alice.id, PublicKey: "key",
		SignCount: 1 << 32, DeviceName: "Alice's phone", AAGUID: "08987058-cadc-4b81-b6e1-30de50dcbe96", Transports: "internal,hybrid",
		CreatedAtMs: 10, LastUsedAtMs: 20, BackupEligible: true, BackupState: true, Eligible: true,
	}

	added, err := passkeys.Insert(ctx, row)
	require.NoError(t, err)
	assert.True(t, added)
	assert.Equal(t, []store.Passkey{row}, passkeysKept(ctx, t, db), "every column comes back")

	for name, userID := range map[string]string{
		"there already on this account":    alice.id,
		"there already on another account": bob.id,
	} {
		t.Run(name, func(t *testing.T) {
			added, err := passkeys.Insert(ctx, passkeysRow(ctx, userID, "one", 30))
			require.NoError(t, err)
			assert.False(t, added)
			assert.Equal(t, []store.Passkey{row}, passkeysKept(ctx, t, db), "the one that is there stays as it is")
		})
	}
	t.Run("the same credential in another project", func(t *testing.T) {
		elsewhere := storetest.Project(t, db)
		carol, _ := heldAccounts(elsewhere, t, db)
		added, err := passkeys.Insert(elsewhere, passkeysRow(elsewhere, carol.id, "one", 30))
		require.NoError(t, err)
		assert.True(t, added)
	})
	t.Run("an account that is not there", func(t *testing.T) {
		added, err := passkeys.Insert(ctx, passkeysRow(ctx, "nobody", "two", 30))
		require.Error(t, err)
		assert.False(t, added)
	})
	t.Run("two at once add one", func(t *testing.T) {
		assert.Equal(t, 1, totpAtOnce(t, 2, func() (bool, error) {
			return passkeys.Insert(ctx, passkeysRow(ctx, bob.id, "both", 30))
		}))
		assert.Len(t, passkeysKept(ctx, t, db), 2)
	})
}

func TestPasskeysUsed(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	passkeys := store.NewPasskeys(db)

	for name, test := range map[string]struct {
		had, sent    int64
		credentialID string
		want         bool
	}{
		"a higher counter":                  {had: 4, sent: 5, credentialID: "one", want: true},
		"the first of one that counts":      {had: 0, sent: 1, credentialID: "one", want: true},
		"the same counter":                  {had: 4, sent: 4, credentialID: "one"},
		"a lower counter":                   {had: 4, sent: 3, credentialID: "one"},
		"0 from one that counted before":    {had: 4, sent: 0, credentialID: "one"},
		"always 0":                          {had: 0, sent: 0, credentialID: "one", want: true},
		"the highest a device can count to": {had: 1<<32 - 2, sent: 1<<32 - 1, credentialID: "one", want: true},
		"gone":                              {had: 4, sent: 5, credentialID: "gone"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			alice, bob := heldAccounts(ctx, t, db)
			before, his := passkeysRow(ctx, alice.id, "one", 10), passkeysRow(ctx, bob.id, "two", 10)
			before.SignCount = test.had
			passkeysAdd(ctx, t, db, before, his)

			ok, err := passkeys.Used(ctx, test.credentialID, test.sent, true, 50)
			require.NoError(t, err)
			assert.Equal(t, test.want, ok)
			after := before
			if test.want {
				after.SignCount, after.BackupState, after.LastUsedAtMs = test.sent, true, 50
			}
			assert.Equal(t, []store.Passkey{after, his}, passkeysKept(ctx, t, db))
		})
	}

	t.Run("the time never goes back, and the backup is what it said last", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		alice, _ := heldAccounts(ctx, t, db)
		row := passkeysRow(ctx, alice.id, "one", 10)
		row.SignCount, row.BackupState, row.LastUsedAtMs = 1, true, 90
		passkeysAdd(ctx, t, db, row)

		ok, err := passkeys.Used(ctx, "one", 2, false, 50)
		require.NoError(t, err)
		assert.True(t, ok)
		row.SignCount, row.BackupState = 2, false
		assert.Equal(t, []store.Passkey{row}, passkeysKept(ctx, t, db))
	})
	t.Run("two answers with one counter at once count once", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		alice, _ := heldAccounts(ctx, t, db)
		passkeysAdd(ctx, t, db, passkeysRow(ctx, alice.id, "one", 10))

		assert.Equal(t, 1, totpAtOnce(t, 2, func() (bool, error) { return passkeys.Used(ctx, "one", 7, false, 50) }))
	})
	t.Run("another project's", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		alice, _ := heldAccounts(ctx, t, db)
		passkeysAdd(ctx, t, db, passkeysRow(ctx, alice.id, "one", 10))

		ok, err := passkeys.Used(storetest.Project(t, db), "one", 1, false, 50)
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Zero(t, passkeysKept(ctx, t, db)[0].SignCount)
	})
}

func TestPasskeysMakeEligible(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	passkeys := store.NewPasskeys(db)
	alice, bob := heldAccounts(ctx, t, db)
	hers, other, his := passkeysRow(ctx, alice.id, "a", 10), passkeysRow(ctx, alice.id, "b", 10), passkeysRow(ctx, bob.id, "c", 10)
	passkeysAdd(ctx, t, db, hers, other, his)
	hers.Eligible = true

	for _, step := range []struct {
		name, credentialID string
		want               bool
	}{
		{name: "once", credentialID: "a", want: true},
		{name: "again", credentialID: "a", want: true},
		{name: "another account's", credentialID: "c"},
		{name: "one that is not there", credentialID: "d"},
	} {
		ok, err := passkeys.MakeEligible(ctx, alice.id, step.credentialID)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.want, ok, step.name)
		assert.Equal(t, []store.Passkey{hers, other, his}, passkeysKept(ctx, t, db), step.name)
	}

	t.Run("deleted meanwhile", func(t *testing.T) {
		_, err := passkeys.Delete(ctx, alice.id, "b")
		require.NoError(t, err)
		ok, err := passkeys.MakeEligible(ctx, alice.id, "b")
		require.NoError(t, err)
		assert.False(t, ok)
	})
}

func TestPasskeysDelete(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	passkeys := store.NewPasskeys(db)

	for name, test := range map[string]struct {
		ids  []string
		gone []string
		left []string // of both accounts
	}{
		"one of two":                          {ids: []string{"a"}, gone: []string{"a"}, left: []string{"b", "c"}},
		"both by name":                        {ids: []string{"b", "a"}, gone: []string{"a", "b"}, left: []string{"c"}},
		"all":                                 {gone: []string{"a", "b"}, left: []string{"c"}},
		"all, from a list with nothing in it": {ids: []string{}, gone: []string{"a", "b"}, left: []string{"c"}},
		"one that is gone already":            {ids: []string{"d"}, left: []string{"a", "b", "c"}},
		"another account's":                   {ids: []string{"c"}, left: []string{"a", "b", "c"}},
		"one of theirs and another's":         {ids: []string{"a", "c"}, gone: []string{"a"}, left: []string{"b", "c"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			alice, bob := heldAccounts(ctx, t, db)
			passkeysAdd(ctx, t, db, passkeysRow(ctx, alice.id, "a", 1), passkeysRow(ctx, alice.id, "b", 2), passkeysRow(ctx, bob.id, "c", 3))

			gone, err := passkeys.Delete(ctx, alice.id, test.ids...)
			require.NoError(t, err)
			assert.ElementsMatch(t, test.gone, gone)
			var left []string
			for _, row := range passkeysKept(ctx, t, db) {
				left = append(left, row.CredentialID)
			}
			assert.Equal(t, test.left, left)
		})
	}
}
