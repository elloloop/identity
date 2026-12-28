package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/tenant"
)

// renamedNoAppPasswords are the app passwords of accounts that have none.
type renamedNoAppPasswords struct{ identity.AppPasswords }

func (renamedNoAppPasswords) End(context.Context, string) (int, error) { return 0, nil }

func (renamedNoAppPasswords) Move(context.Context, string, string) error { return nil }

// renamedPlain are the settings of a project that keeps addresses as they are.
type renamedPlain struct{}

func (renamedPlain) Digests(context.Context, string) ([]string, int32, error) { return nil, 0, nil }
func (renamedPlain) EndingKey(context.Context) (int32, error)                 { return 0, nil }
func (renamedPlain) Hold(ctx context.Context) (context.Context, error)        { return ctx, nil }

// renamedEnding notes the names that went into another, by the one that went. Nothing else ends here.
type renamedEnding struct {
	account.Ending
	joined map[string]string
}

func (e renamedEnding) Joined(_ context.Context, _, goesID, staysID string) error {
	e.joined[goesID] = staysID
	return nil
}

// renamedWorld is the accounts of one project in the real tables, as a company reaches them.
type renamedWorld struct {
	db     *store.DB
	people companyPeople
	joined map[string]string
}

func newRenamedWorld(t *testing.T) (*renamedWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	a, joined := &areas{}, map[string]string{}
	a.account.Service = account.New(account.Deps{
		DB:           db,
		Users:        store.NewUsers(db),
		Identifiers:  store.NewIdentifiers(db),
		Marks:        store.NewCredentialsUnderTenant(db),
		Resets:       store.NewPasswordResetTokens(db),
		Places:       store.NewMemberships(db),
		AppPasswords: renamedNoAppPasswords{},
		PublicMail:   newTestConfig(),
		Digests:      renamedPlain{},
		Ending:       renamedEnding{joined: joined},
		Now:          hostTime.UnixMilli,
	})
	return &renamedWorld{db: db, people: companyPeople{a}, joined: joined}, ctx
}

// person adds an account that has these addresses, the first of which is its main one, and returns its id and the ids
// of the addresses. Each was proved a day before the one after it.
func (w *renamedWorld) person(ctx context.Context, t *testing.T, addresses ...string) (userID string, ids []string) {
	t.Helper()
	long := hostTime.AddDate(-1, 0, 0)
	userID = identity.NewID()
	require.NoError(t, store.NewUsers(w.db).Insert(ctx, identity.User{
		ID: userID, Status: identity.StatusActive, Kind: identity.UserKindHuman, Role: "member", CreatedAt: long, UpdatedAt: long,
	}))
	for n, address := range addresses {
		_, domain, _ := strings.Cut(address, "@")
		id, provedAtMs := identity.NewID(), long.Add(time.Duration(n)*24*time.Hour).UnixMilli()
		added, err := store.NewIdentifiers(w.db).Insert(ctx, identity.Identifier{
			ID: id, ProjectID: identity.ProjectOf(ctx).ID, UserID: userID,
			Kind: identity.KindEmail, Value: address, Address: address, Domain: domain,
			Use: identity.ForSignIn, State: identity.IdentifierActive, IsMain: n == 0, AddedAtMs: provedAtMs, ProvedAtMs: provedAtMs,
		})
		require.NoError(t, err)
		require.True(t, added)
		ids = append(ids, id)
	}
	return userID, ids
}

// values are what the live addresses of an account are compared by, by their ids.
func (w *renamedWorld) values(ctx context.Context, t *testing.T, userID string) map[string]string {
	t.Helper()
	rows, err := store.NewIdentifiers(w.db).Of(ctx, userID)
	require.NoError(t, err)
	values := map[string]string{}
	for _, row := range rows {
		values[row.ID] = row.Value
	}
	return values
}

func TestCompanyPeopleRename(t *testing.T) {
	t.Parallel()

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		joined, err := companyPeople{&areas{}}.Rename(t.Context(), nil)
		require.NoError(t, err)
		assert.Zero(t, joined)
	})

	t.Run("three, one of which joins", func(t *testing.T) {
		t.Parallel()
		w, ctx := newRenamedWorld(t)
		alice, ofAlice := w.person(ctx, t, "alice@old.acme.example")
		bob, ofBob := w.person(ctx, t, "bob@old.acme.example", "bob@acme.example")
		carol, ofCarol := w.person(ctx, t, "carol@old.acme.example")

		var joined int
		err := w.db.InTx(ctx, func(ctx context.Context) (err error) {
			joined, err = w.people.Rename(ctx, []tenant.Renaming{
				{IdentifierID: ofAlice[0], UserID: alice, Value: "alice@acme.example"},
				{IdentifierID: ofBob[1], UserID: bob, Value: "bob@old.acme.example"},
				{IdentifierID: ofCarol[0], UserID: carol, Value: "carol@acme.example"},
			})
			return err
		})
		require.NoError(t, err)
		assert.Equal(t, 1, joined)
		assert.Equal(t, map[string]string{ofAlice[0]: "alice@acme.example"}, w.values(ctx, t, alice))
		assert.Equal(t, map[string]string{ofBob[1]: "bob@old.acme.example"}, w.values(ctx, t, bob), "the one proved later stays")
		assert.Equal(t, map[string]string{ofBob[0]: ofBob[1]}, w.joined, "what was proved with the other counts for it")
		assert.Equal(t, map[string]string{ofCarol[0]: "carol@acme.example"}, w.values(ctx, t, carol))
	})

	t.Run("an error in the middle", func(t *testing.T) {
		t.Parallel()
		w, ctx := newRenamedWorld(t)
		alice, ofAlice := w.person(ctx, t, "alice@old.acme.example", "alice@acme.example")
		bob, ofBob := w.person(ctx, t, "bob@old.acme.example")

		// The transaction is kept all the same, to see how far it went.
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
			joined, err := w.people.Rename(ctx, []tenant.Renaming{
				{IdentifierID: ofAlice[0], UserID: alice, Value: "alice@acme.example"},
				{IdentifierID: ofAlice[1], UserID: bob, Value: "carol@acme.example"},
				{IdentifierID: ofBob[0], UserID: bob, Value: "bob@acme.example"},
			})
			require.Error(t, err)
			assert.Zero(t, joined, "what joined before the error does not count")
			return nil
		}))
		assert.Equal(t, map[string]string{ofAlice[1]: "alice@acme.example"}, w.values(ctx, t, alice))
		assert.Equal(t, map[string]string{ofBob[0]: "bob@old.acme.example"}, w.values(ctx, t, bob), "nothing was done after it")
	})
}
