package ways

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	passwordAddress = "alice@acme.example"
	passwordDays    = 30
)

// passwordTables answers for names and passwords from their tables, at the time of now.
type passwordTables struct {
	passwordNames
	identifiers *store.Identifiers
	users       *store.Users
	now         func() int64
}

func (p passwordTables) Once(ctx context.Context, n identity.Name) (string, error) {
	since := p.now() - (passwordDays * 24 * time.Hour).Milliseconds()
	return p.identifiers.LastHolder(ctx, []string{n.Value}, since)
}

func (p passwordTables) User(ctx context.Context, userID string) (*identity.User, error) {
	return p.users.Get(ctx, userID)
}

// passwordKeeper holds a password still in its table.
type passwordKeeper struct {
	Credentials
	users *store.Users
}

func (p passwordKeeper) PasswordStill(ctx context.Context, userID, hash string) (bool, error) {
	return p.users.PasswordStill(ctx, userID, hash, passwordNow)
}

// passwordHolders finds who holds a name in its table.
type passwordHolders struct {
	identity.Accounts
	identifiers *store.Identifiers
}

func (p passwordHolders) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	held, err := p.identifiers.Holders(ctx, []identity.Name{n}, false)
	if err != nil || len(held) == 0 {
		return nil, err
	}
	return &held[0], nil
}

// passwordWorld is a project in a real database, where Alice had an address until Acme took it back two days ago, and
// Carol has it now.
type passwordWorld struct {
	*Service
	db           *store.DB
	users        *store.Users
	alice, carol string
}

func newPasswordWorld(t *testing.T) (*passwordWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 2)
	project := identity.ProjectOf(ctx)
	project.Ways.Times.NewAddressDays = passwordDays
	ctx = identity.WithProject(ctx, project)

	identifiers, users := store.NewIdentifiers(db), store.NewUsers(db)
	w := &passwordWorld{db: db, users: users, alice: storetest.AccountID(ctx, 1), carol: storetest.AccountID(ctx, 2)}
	w.Service = New(Deps{
		DB:          db,
		Names:       passwordTables{identifiers: identifiers, users: users, now: func() int64 { return w.now() }},
		Accounts:    passwordHolders{identifiers: identifiers},
		Credentials: passwordKeeper{users: users},
	})
	w.now = func() int64 { return passwordNow }

	takenBack := passwordNow - (2 * 24 * time.Hour).Milliseconds()
	give := func(userID string, atMs int64) string {
		row := identity.Identifier{
			ID: identity.NewID(), ProjectID: project.ID, UserID: userID, Kind: identity.KindEmail, Use: identity.ForSignIn,
			Value: passwordAddress, Address: passwordAddress, Domain: "acme.example",
			State: identity.IdentifierActive, AddedAtMs: atMs, ProvedAtMs: atMs,
		}
		added, err := identifiers.Insert(ctx, row)
		require.NoError(t, err)
		require.True(t, added)
		return row.ID
	}
	first := give(w.alice, takenBack-1)
	ended, err := identifiers.End(ctx, []string{first}, "address", "tenant-acme", takenBack)
	require.NoError(t, err)
	require.Len(t, ended, 1)
	give(w.carol, takenBack+1)

	w.setPassword(ctx, t, w.alice, passwordOfAlice)
	w.setPassword(ctx, t, w.carol, passwordOfCarol)
	return w, ctx
}

func (w *passwordWorld) setPassword(ctx context.Context, t *testing.T, userID, plain string) {
	t.Helper()
	require.NoError(t, w.users.SetPassword(ctx, userID, passwordHash(t, plain), false, passwordNow))
}

func (w *passwordWorld) user(ctx context.Context, t *testing.T, userID string) *identity.User {
	t.Helper()
	user, err := w.users.Get(ctx, userID)
	require.NoError(t, err)
	require.NotNil(t, user)
	return user
}

// typed begins a proof with the address and answers it with a password.
func (w *passwordWorld) typed(ctx context.Context, t *testing.T, plain string) (identity.Proven, error) {
	t.Helper()
	attempt := identity.ProofAttempt{ID: identity.NewID(), Way: identity.WayPassword, Kind: identity.KindEmail}
	asked, err := password{w.Service}.Ask(ctx, attempt, identity.Start{Way: identity.WayPassword, Address: passwordAddress})
	require.NoError(t, err)
	return password{w.Service}.Check(ctx, asked.Attempt, identity.Answer{Password: plain})
}

func TestAPasswordOpensTheOneItBelongsTo(t *testing.T) {
	t.Parallel()

	t.Run("each opens their own", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordWorld(t)
		for plain, userID := range map[string]string{passwordOfAlice: w.alice, passwordOfCarol: w.carol} {
			proven, err := w.typed(ctx, t, plain)
			require.NoError(t, err)
			assert.Equal(t, userID, proven.UserID)
			assert.Empty(t, proven.Names)
			require.NoError(t, w.db.InTx(ctx, proven.Spend))
		}
	})
	t.Run("one that both have opens the holder", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordWorld(t)
		w.setPassword(ctx, t, w.carol, passwordOfAlice)
		proven, err := w.typed(ctx, t, passwordOfAlice)
		require.NoError(t, err)
		assert.Equal(t, w.carol, proven.UserID)
	})
	t.Run("a wrong one was tried on both", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordWorld(t)
		_, err := w.typed(ctx, t, "not it at all")
		assert.ElementsMatch(t, []string{w.carol, w.alice}, passwordRefusal(t, err))
	})
	t.Run("after the days the former holder's opens nothing", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasswordWorld(t)
		later := passwordNow + (passwordDays * 24 * time.Hour).Milliseconds()
		w.now = func() int64 { return later }

		_, err := w.typed(ctx, t, passwordOfAlice)
		assert.Equal(t, []string{w.carol}, passwordRefusal(t, err))
		proven, err := w.typed(ctx, t, passwordOfCarol)
		require.NoError(t, err)
		assert.Equal(t, w.carol, proven.UserID)
	})

	between := map[string]func(ctx context.Context, t *testing.T, w *passwordWorld){
		"the password is changed before it is spent": func(ctx context.Context, t *testing.T, w *passwordWorld) {
			t.Helper()
			w.setPassword(ctx, t, w.alice, "a new one that nobody guessed")
		},
		"the account is locked before it is spent": func(ctx context.Context, t *testing.T, w *passwordWorld) {
			t.Helper()
			count, err := w.users.CountWrong(ctx, w.alice, 1, passwordNow+1, passwordNow)
			require.NoError(t, err)
			require.Equal(t, 1, count)
		},
	}
	for name, change := range between {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newPasswordWorld(t)
			proven, err := w.typed(ctx, t, passwordOfAlice)
			require.NoError(t, err)
			require.Equal(t, w.alice, proven.UserID)

			change(ctx, t, w)
			before := w.user(ctx, t, w.alice)
			authenticatorRefusal(t, w.db.InTx(ctx, proven.Spend), connect.CodeUnauthenticated, refusal.PasswordAnswerWrong)
			assert.Equal(t, before, w.user(ctx, t, w.alice))
		})
	}
}
