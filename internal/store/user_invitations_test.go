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

// welcomeTo is an open invitation to a project for whoever reads an address, whose token has this digest. It was made
// at 1000 and runs out at 9000.
func welcomeTo(ctx context.Context, address, tokenHash string) store.UserInvitation {
	return store.UserInvitation{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TokenHash: tokenHash, Email: address,
		UserID: "invited", InvitedBy: "admin", Role: identity.RoleMember, ExpiresAtMs: 9000, CreatedAtMs: 1000,
	}
}

// welcomeAccepted is an invitation that was accepted.
func welcomeAccepted(row store.UserInvitation) store.UserInvitation {
	row.AcceptedAtMs = 2000
	return row
}

func welcomePut(ctx context.Context, t *testing.T, db *store.DB, rows ...store.UserInvitation) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "user_invitations", rows...))
}

// welcomeRows returns the invitations of the project of ctx, by their address.
func welcomeRows(ctx context.Context, t *testing.T, db *store.DB) []store.UserInvitation {
	t.Helper()
	rows, err := store.All[store.UserInvitation](ctx, db, `
		SELECT `+store.Columns[store.UserInvitation]()+`
		FROM user_invitations WHERE project_id = $1 ORDER BY lower(email)`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

func TestUserInvitationsPut(t *testing.T) {
	t.Parallel()

	t.Run("the first is kept with every column", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		row := welcomeTo(ctx, "Alice@acme.example", "first")
		kept, err := store.NewUserInvitations(db).Put(ctx, row)
		require.NoError(t, err)
		assert.True(t, kept)
		assert.Equal(t, []store.UserInvitation{row}, welcomeRows(ctx, t, db))
	})
	t.Run("a second takes the place of an open one, and the old token finds nothing", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		invitations := store.NewUserInvitations(db)
		welcomePut(ctx, t, db, welcomeTo(ctx, "alice@acme.example", "first"))
		again := welcomeTo(ctx, "Alice@acme.example", "second")
		again.UserID, again.InvitedBy, again.Role = "another", "bob", identity.RoleAdmin
		again.ExpiresAtMs, again.CreatedAtMs = 19000, 11000
		kept, err := invitations.Put(ctx, again)
		require.NoError(t, err)
		assert.True(t, kept)

		want := again
		want.Email = "alice@acme.example"
		assert.Equal(t, []store.UserInvitation{want}, welcomeRows(ctx, t, db))
		old, err := invitations.ByToken(ctx, again.ProjectID, "first")
		require.NoError(t, err)
		assert.Nil(t, old)
	})
	t.Run("one that ran out is replaced too", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		over := welcomeTo(ctx, "alice@acme.example", "first")
		over.ExpiresAtMs = 1001
		welcomePut(ctx, t, db, over)
		kept, err := store.NewUserInvitations(db).Put(ctx, welcomeTo(ctx, "alice@acme.example", "second"))
		require.NoError(t, err)
		assert.True(t, kept)
		assert.Equal(t, "second", welcomeRows(ctx, t, db)[0].TokenHash)
	})
	t.Run("one that was accepted stays", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		accepted := welcomeAccepted(welcomeTo(ctx, "alice@acme.example", "first"))
		welcomePut(ctx, t, db, accepted)
		kept, err := store.NewUserInvitations(db).Put(ctx, welcomeTo(ctx, "alice@acme.example", "second"))
		require.NoError(t, err)
		assert.False(t, kept)
		assert.Equal(t, []store.UserInvitation{accepted}, welcomeRows(ctx, t, db))
	})
	t.Run("one that another account accepted is replaced", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		welcomePut(ctx, t, db, welcomeAccepted(welcomeTo(ctx, "alice@acme.example", "first")))
		next := welcomeTo(ctx, "alice@acme.example", "second")
		next.UserID = "another"
		kept, err := store.NewUserInvitations(db).Put(ctx, next)
		require.NoError(t, err)
		assert.True(t, kept)
		assert.Equal(t, []store.UserInvitation{next}, welcomeRows(ctx, t, db), "it is open")
	})
	t.Run("two at once leave one", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t, sessionConns)
		invitations := store.NewUserInvitations(db)
		var kept [2]bool
		put := func(i int, tokenHash string) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				kept[i], err = invitations.Put(ctx, welcomeTo(ctx, "alice@acme.example", tokenHash))
				return err
			}
		}
		sessionAtOnce(ctx, t, db, put(0, "one"), put(1, "two"))
		assert.Equal(t, [2]bool{true, true}, kept, "the second took the place of the first")
		assert.Len(t, welcomeRows(ctx, t, db), 1)
	})
	t.Run("the same address in another project", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		elsewhere := storetest.Project(t, db)
		theirs := welcomeTo(elsewhere, "alice@acme.example", "first")
		welcomePut(elsewhere, t, db, theirs)
		kept, err := store.NewUserInvitations(db).Put(ctx, welcomeTo(ctx, "alice@acme.example", "second"))
		require.NoError(t, err)
		assert.True(t, kept)
		assert.Equal(t, []store.UserInvitation{theirs}, welcomeRows(elsewhere, t, db))
	})
}

func TestUserInvitationsByToken(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	open := welcomeTo(ctx, "alice@acme.example", "open")
	accepted := welcomeAccepted(welcomeTo(ctx, "bob@acme.example", "accepted"))
	over := welcomeTo(ctx, "carol@acme.example", "over")
	over.ExpiresAtMs = 1001
	welcomePut(ctx, t, db, open, accepted, over)
	welcomePut(elsewhere, t, db, welcomeTo(elsewhere, "dave@acme.example", "theirs"))

	for name, tc := range map[string]struct {
		tokenHash string
		want      *store.UserInvitation
	}{
		"open":                    {"open", &open},
		"accepted":                {"accepted", &accepted},
		"one that ran out":        {"over", &over},
		"none":                    {"nobody's", nil},
		"no digest":               {"", nil},
		"another project's token": {"theirs", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := store.NewUserInvitations(db).ByToken(ctx, identity.ProjectOf(ctx).ID, tc.tokenHash)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestUserInvitationsTo(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	open := welcomeTo(ctx, "Alice@acme.example", "open")
	accepted := welcomeAccepted(welcomeTo(ctx, "bob@acme.example", "accepted"))
	over := welcomeTo(ctx, "carol@acme.example", "over")
	over.ExpiresAtMs = 1001
	welcomePut(ctx, t, db, open, accepted, over)
	welcomePut(elsewhere, t, db, welcomeTo(elsewhere, "dave@acme.example", "theirs"))

	for name, tc := range map[string]struct {
		mailbox string
		want    *store.UserInvitation
	}{
		"open, in small letters":    {"alice@acme.example", &open},
		"open, in capital letters":  {"ALICE@ACME.EXAMPLE", &open},
		"accepted":                  {"bob@acme.example", &accepted},
		"one that ran out":          {"carol@acme.example", &over},
		"none":                      {"erin@acme.example", nil},
		"no mailbox":                {"", nil},
		"another project's mailbox": {"dave@acme.example", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := store.NewUserInvitations(db).To(ctx, identity.ProjectOf(ctx).ID, tc.mailbox)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestUserInvitationsAccept(t *testing.T) {
	t.Parallel()

	t.Run("an open one, once", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		invitations := store.NewUserInvitations(db)
		row := welcomeTo(ctx, "alice@acme.example", "open")
		welcomePut(ctx, t, db, row)
		accepted, err := invitations.Accept(ctx, row.ProjectID, row.ID, row.TokenHash, 2000)
		require.NoError(t, err)
		assert.True(t, accepted)
		accepted, err = invitations.Accept(ctx, row.ProjectID, row.ID, row.TokenHash, 3000)
		require.NoError(t, err)
		assert.False(t, accepted)
		assert.Equal(t, []store.UserInvitation{welcomeAccepted(row)}, welcomeRows(ctx, t, db))
	})
	t.Run("two at once accept it once", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t, sessionConns)
		row := welcomeTo(ctx, "alice@acme.example", "open")
		welcomePut(ctx, t, db, row)
		var accepted [2]bool
		accept := func(i int) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				accepted[i], err = store.NewUserInvitations(db).Accept(ctx, row.ProjectID, row.ID, row.TokenHash, 2000)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, accept(0), accept(1))
		assert.NotEqual(t, accepted[0], accepted[1])
	})

	for name, tc := range map[string]struct {
		tokenHash string
		atMs      int64
		want      bool
	}{
		"in its last millisecond":                {"open", 8999, true},
		"in the very millisecond it runs out":    {"open", 9000, false},
		"after it ran out":                       {"open", 9001, false},
		"by a token that was replaced meanwhile": {"older", 2000, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			row := welcomeTo(ctx, "alice@acme.example", "open")
			welcomePut(ctx, t, db, row)
			accepted, err := store.NewUserInvitations(db).Accept(ctx, row.ProjectID, row.ID, tc.tokenHash, tc.atMs)
			require.NoError(t, err)
			assert.Equal(t, tc.want, accepted)
			assert.Equal(t, tc.want, welcomeRows(ctx, t, db)[0].AcceptedAtMs > 0)
		})
	}
}

func TestUserInvitationsDeleteTo(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		addresses []string
		deleted   int
		left      []string
	}{
		"an open one": {[]string{"alice@acme.example"}, 1, []string{"Bob@acme.example", "carol@acme.example"}},
		"one written in capitals": {
			[]string{"bob@acme.example"}, 1, []string{"alice@acme.example", "carol@acme.example"},
		},
		"two": {[]string{"alice@acme.example", "bob@acme.example"}, 2, []string{"carol@acme.example"}},
		"one that was accepted stays": {
			[]string{"carol@acme.example"}, 0, []string{"alice@acme.example", "Bob@acme.example", "carol@acme.example"},
		},
		"none given": {nil, 0, []string{"alice@acme.example", "Bob@acme.example", "carol@acme.example"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			elsewhere := storetest.Project(t, db)
			welcomePut(ctx, t, db,
				welcomeTo(ctx, "alice@acme.example", "a"), welcomeTo(ctx, "Bob@acme.example", "b"),
				welcomeAccepted(welcomeTo(ctx, "carol@acme.example", "c")))
			welcomePut(elsewhere, t, db, welcomeTo(elsewhere, "alice@acme.example", "a"))

			deleted, err := store.NewUserInvitations(db).DeleteTo(ctx, identity.ProjectOf(ctx).ID, tc.addresses)
			require.NoError(t, err)
			assert.Equal(t, tc.deleted, deleted)
			var left []string
			for _, row := range welcomeRows(ctx, t, db) {
				left = append(left, row.Email)
			}
			assert.Equal(t, tc.left, left)
			assert.Len(t, welcomeRows(elsewhere, t, db), 1, "another project's invitation to the same address stays")
		})
	}
}
