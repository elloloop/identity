package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// movedPassword is an app password of an identifier with a value in every column. endedAtMs 0 is one that works.
func movedPassword(ctx context.Context, userID, identifierID, name string, endedAtMs int64) identity.AppPassword {
	return identity.AppPassword{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, IdentifierID: identifierID, Name: name,
		Resource: "https://mail.example.com", SecretSHA256: []byte("digest of " + name), CreatedAtMs: 1000, LastUsedAtMs: 2000,
		EndedAtMs: endedAtMs,
	}
}

// movedPasswords returns the app passwords of the project of ctx by their ids.
func movedPasswords(ctx context.Context, t *testing.T, db *store.DB) map[string]identity.AppPassword {
	t.Helper()
	rows, err := store.All[identity.AppPassword](ctx, db,
		"SELECT "+store.Columns[identity.AppPassword]()+" FROM app_passwords WHERE project_id = $1", identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	kept := make(map[string]identity.AppPassword, len(rows))
	for _, row := range rows {
		kept[row.ID] = row
	}
	return kept
}

func TestAppPasswordsMoveTo(t *testing.T) {
	t.Parallel()

	// Each case has two people: the first with two identifiers and the second with one.
	type people struct{ from, to, others string }
	arrange := func(t *testing.T) (*store.DB, context.Context, people, []identity.AppPassword) {
		t.Helper()
		db, ctx := storetest.New(t)
		storetest.Accounts(ctx, t, db, 2)
		ids := namesAdd(ctx, t, db,
			namesRow(ctx, 1, identity.KindEmail, "alice@acme.example"),
			namesRow(ctx, 1, identity.KindEmail, "alice@example.com"),
			namesRow(ctx, 2, identity.KindEmail, "bob@example.com"))
		alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
		rows := []identity.AppPassword{
			movedPassword(ctx, alice, ids[0], "Phone", 0),
			movedPassword(ctx, alice, ids[0], "Old laptop", 3000),
			movedPassword(ctx, alice, ids[1], "Laptop", 0),
			movedPassword(ctx, alice, "", "Of the issued address", 0),
			movedPassword(ctx, bob, ids[2], "Bob's phone", 0),
		}
		require.NoError(t, store.Insert(ctx, db, "app_passwords", rows...))
		return db, ctx, people{from: ids[0], to: ids[1], others: ids[2]}, rows
	}
	byID := func(rows []identity.AppPassword) map[string]identity.AppPassword {
		want := make(map[string]identity.AppPassword, len(rows))
		for _, row := range rows {
			want[row.ID] = row
		}
		return want
	}

	t.Run("live and ended", func(t *testing.T) {
		t.Parallel()
		db, ctx, who, rows := arrange(t)
		require.NoError(t, store.NewAppPasswords(db).MoveTo(ctx, who.from, who.to))
		rows[0].IdentifierID, rows[1].IdentifierID = who.to, who.to
		assert.Equal(t, byID(rows), movedPasswords(ctx, t, db), "the digest, the times and the account stay")
	})

	for _, tc := range []struct {
		name string
		move func(who people) (from, to string)
	}{
		{name: "to somebody else's identifier", move: func(who people) (from, to string) { return who.from, who.others }},
		{name: "to one that is not there", move: func(who people) (from, to string) { return who.from, "nowhere" }},
		{name: "from one without any", move: func(people) (from, to string) { return "nowhere", "nowhere" }},
		{name: "from the issued address", move: func(who people) (from, to string) { return "", who.to }},
		{name: "to the issued address", move: func(who people) (from, to string) { return who.from, "" }},
	} {
		t.Run(tc.name+" moves nothing", func(t *testing.T) {
			t.Parallel()
			db, ctx, who, rows := arrange(t)
			from, to := tc.move(who)
			require.NoError(t, store.NewAppPasswords(db).MoveTo(ctx, from, to))
			assert.Equal(t, byID(rows), movedPasswords(ctx, t, db))
		})
	}

	t.Run("asked in another project moves nothing", func(t *testing.T) {
		t.Parallel()
		db, ctx, who, rows := arrange(t)
		require.NoError(t, store.NewAppPasswords(db).MoveTo(storetest.Project(t, db), who.from, who.to))
		assert.Equal(t, byID(rows), movedPasswords(ctx, t, db))
	})

	t.Run("goes back with the transaction", func(t *testing.T) {
		t.Parallel()
		db, ctx, who, rows := arrange(t)
		stop := errors.New("stop")
		err := db.InTx(ctx, func(ctx context.Context) error {
			if err := store.NewAppPasswords(db).MoveTo(ctx, who.from, who.to); err != nil {
				return err
			}
			assert.Equal(t, who.to, movedPasswords(ctx, t, db)[rows[0].ID].IdentifierID)
			return stop
		})
		require.ErrorIs(t, err, stop)
		assert.Equal(t, byID(rows), movedPasswords(ctx, t, db))
	})
}
