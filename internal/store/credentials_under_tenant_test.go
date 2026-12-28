package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// heldAccount is an account of a test, and puts in its project what the test gives it.
type heldAccount struct {
	t   *testing.T
	ctx context.Context
	db  *store.DB
	id  string
}

// heldAccounts adds two accounts to the project of ctx.
func heldAccounts(ctx context.Context, t *testing.T, db *store.DB) (alice, bob heldAccount) {
	t.Helper()
	storetest.Accounts(ctx, t, db, 2)
	return heldAccount{t: t, ctx: ctx, db: db, id: storetest.AccountID(ctx, 1)},
		heldAccount{t: t, ctx: ctx, db: db, id: storetest.AccountID(ctx, 2)}
}

func (a heldAccount) password(hash string) {
	a.t.Helper()
	_, err := a.db.Exec(a.ctx, `UPDATE users SET password_hash = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(a.ctx).ID, a.id, hash)
	require.NoError(a.t, err)
}

func (a heldAccount) passkey(credentialID string) {
	a.t.Helper()
	require.NoError(a.t, store.Insert(a.ctx, a.db, "passkeys", store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(a.ctx).ID, UserID: a.id, CredentialID: credentialID, CreatedAtMs: 1,
	}))
}

func (a heldAccount) authenticator(verified bool) {
	a.t.Helper()
	require.NoError(a.t, store.Insert(a.ctx, a.db, "totp_secrets", store.TotpSecret{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(a.ctx).ID, UserID: a.id, SecretEncrypted: "sealed", Verified: verified, CreatedAtMs: 1,
	}))
}

func (a heldAccount) recoveryCode(digest string, used bool) {
	a.t.Helper()
	_, err := a.db.Exec(a.ctx, `
		INSERT INTO recovery_codes (id, project_id, user_id, code_hash, used, created_at_ms) VALUES ($1, $2, $3, $4, $5, 1)`,
		identity.NewID(), identity.ProjectOf(a.ctx).ID, a.id, digest, used)
	require.NoError(a.t, err)
}

// identifiers adds identifiers to the account, each for signing in where the row does not say what it is for.
func (a heldAccount) identifiers(rows ...identity.Identifier) {
	a.t.Helper()
	for n := range rows {
		rows[n].ProjectID, rows[n].UserID = identity.ProjectOf(a.ctx).ID, a.id
		if rows[n].Use == "" {
			rows[n].Use = "sign_in"
		}
	}
	require.NoError(a.t, store.Insert(a.ctx, a.db, "identifiers", rows...))
}

// mark is a mark set at 1, with nobody asking by it. It is not written.
func (a heldAccount) mark(kind, credentialID, tenantID string) identity.CredentialUnderTenant {
	return identity.CredentialUnderTenant{
		ProjectID: identity.ProjectOf(a.ctx).ID, UserID: a.id, Kind: kind, CredentialID: credentialID, TenantID: tenantID, AddedAtMs: 1,
	}
}

func (a heldAccount) marked(rows ...identity.CredentialUnderTenant) {
	a.t.Helper()
	require.NoError(a.t, store.Insert(a.ctx, a.db, "credentials_under_tenant", rows...))
}

// heldState is the code the database refused a statement with, or nothing.
func heldState(err error) string {
	var refused *pgconn.PgError
	if errors.As(err, &refused) {
		return refused.Code
	}
	return ""
}

func TestCredentialsOfAnAccount(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	marks := store.NewCredentialsUnderTenant(db)

	for name, test := range map[string]struct {
		has  func(a heldAccount)
		want []store.AccountCredential
	}{
		"a password": {
			has:  func(a heldAccount) { a.password("hash") },
			want: []store.AccountCredential{{Kind: "password"}},
		},
		"a passkey": {
			has:  func(a heldAccount) { a.passkey("phone") },
			want: []store.AccountCredential{{Kind: "passkey", CredentialID: "phone"}},
		},
		"an authenticator": {
			has:  func(a heldAccount) { a.authenticator(true) },
			want: []store.AccountCredential{{Kind: "authenticator"}},
		},
		"an authenticator beside one that was begun": {
			has: func(a heldAccount) {
				a.authenticator(true)
				a.authenticator(false)
			},
			want: []store.AccountCredential{{Kind: "authenticator"}},
		},
		"an authenticator that was only begun": {
			has: func(a heldAccount) { a.authenticator(false) },
		},
		"recovery codes, one of them used": {
			has: func(a heldAccount) {
				a.recoveryCode("one", true)
				a.recoveryCode("two", false)
				a.recoveryCode("three", false)
			},
			want: []store.AccountCredential{{Kind: "recovery_codes"}},
		},
		"recovery codes that are all used": {
			has: func(a heldAccount) {
				a.recoveryCode("one", true)
				a.recoveryCode("two", true)
			},
		},
		"two passkeys, one of them marked": {
			has: func(a heldAccount) {
				a.passkey("laptop")
				a.passkey("phone")
				a.marked(a.mark("passkey", "phone", "acme"))
			},
			want: []store.AccountCredential{
				{Kind: "passkey", CredentialID: "laptop"}, {Kind: "passkey", CredentialID: "phone", TenantID: "acme"},
			},
		},
		"everything, all of it marked but the authenticator": {
			has: func(a heldAccount) {
				a.password("hash")
				a.passkey("phone")
				a.authenticator(true)
				a.recoveryCode("one", false)
				a.marked(
					a.mark("password", "", "acme"), a.mark("passkey", "phone", "acme"),
					a.mark("recovery_codes", "", "beta"), a.mark("identifier", "an-address", "acme"),
				)
			},
			want: []store.AccountCredential{
				{Kind: "authenticator"},
				{Kind: "passkey", CredentialID: "phone", TenantID: "acme"},
				{Kind: "password", TenantID: "acme"},
				{Kind: "recovery_codes", TenantID: "beta"},
			},
		},
		"nothing": {has: func(heldAccount) {}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			alice, bob := heldAccounts(ctx, t, db)
			test.has(alice)

			got, err := marks.Credentials(ctx, alice.id)
			require.NoError(t, err)
			assert.ElementsMatch(t, test.want, got)

			got, err = marks.Credentials(ctx, bob.id)
			require.NoError(t, err)
			assert.Empty(t, got, "another account has none of it")

			got, err = marks.Credentials(storetest.Project(t, db), alice.id)
			require.NoError(t, err)
			assert.Empty(t, got, "another project sees none of it")
		})
	}
}

func TestCredentialsUnderTenantOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	marks := store.NewCredentialsUnderTenant(db)
	alice, bob := heldAccounts(ctx, t, db)

	got, err := marks.Of(ctx, alice.id)
	require.NoError(t, err)
	assert.Empty(t, got, "nothing is marked")

	password, passkey, address := alice.mark("password", "", "acme"), alice.mark("passkey", "phone", "acme"), alice.mark("identifier", "an-address", "beta")
	password.AddedAtMs = 3
	address.ReleaseAskedAtMs = 7
	alice.marked(password, passkey, address)
	bob.marked(bob.mark("password", "", "acme"))

	got, err = marks.Of(ctx, alice.id)
	require.NoError(t, err)
	assert.Equal(t, []identity.CredentialUnderTenant{address, passkey, password}, got, "the oldest first, and then by kind")

	got, err = marks.Of(storetest.Project(t, db), alice.id)
	require.NoError(t, err)
	assert.Empty(t, got, "another project sees none of it")
}

func TestCredentialsUnderTenantSet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	marks := store.NewCredentialsUnderTenant(db)
	alice, bob := heldAccounts(ctx, t, db)

	t.Run("again, by another company", func(t *testing.T) {
		first := alice.mark("identifier", "an-address", "acme")
		require.NoError(t, marks.Set(ctx, first))
		got, err := marks.Of(ctx, alice.id)
		require.NoError(t, err)
		assert.Equal(t, []identity.CredentialUnderTenant{first}, got)

		asked, err := marks.AskRelease(ctx, alice.id, "an-address", "acme", 5)
		require.NoError(t, err)
		require.True(t, asked)

		second := alice.mark("identifier", "an-address", "beta")
		second.AddedAtMs = 9
		require.NoError(t, marks.Set(ctx, second))
		got, err = marks.Of(ctx, alice.id)
		require.NoError(t, err)
		assert.Equal(t, []identity.CredentialUnderTenant{second}, got, "one row, of the later company, and nobody asks by it")
	})
	t.Run("each kind the table takes", func(t *testing.T) {
		kinds := []string{"authenticator", "identifier", "passkey", "password", "recovery_codes"}
		want := make([]identity.CredentialUnderTenant, len(kinds))
		for n, kind := range kinds {
			want[n] = bob.mark(kind, "", "acme")
			require.NoError(t, marks.Set(ctx, want[n]), kind)
		}
		got, err := marks.Of(ctx, bob.id)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})
	t.Run("a kind it does not take", func(t *testing.T) {
		err := marks.Set(ctx, alice.mark("email", "", "acme"))
		assert.Equal(t, "23514", heldState(err), "the check of the table refuses it: %v", err)
	})
}

func TestCredentialsUnderTenantClear(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	marks := store.NewCredentialsUnderTenant(db)
	alice, bob := heldAccounts(ctx, t, db)
	identifier, bobs := alice.mark("identifier", "same-id", "acme"), bob.mark("passkey", "same-id", "acme")
	alice.marked(alice.mark("passkey", "same-id", "acme"), identifier)
	bob.marked(bobs)

	was, err := marks.Clear(ctx, alice.id, "passkey", "same-id")
	require.NoError(t, err)
	assert.True(t, was)
	left, err := marks.Of(ctx, alice.id)
	require.NoError(t, err)
	assert.Equal(t, []identity.CredentialUnderTenant{identifier}, left, "the same id as another kind stays")
	left, err = marks.Of(ctx, bob.id)
	require.NoError(t, err)
	assert.Equal(t, []identity.CredentialUnderTenant{bobs}, left)

	was, err = marks.Clear(ctx, alice.id, "passkey", "same-id")
	require.NoError(t, err)
	assert.False(t, was, "it is not marked any more")
}

func TestCredentialsUnderTenantClearGone(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	marks := store.NewCredentialsUnderTenant(db)

	for name, test := range map[string]struct {
		has  func(a heldAccount)
		left []string // The kind and the id of each mark that stays, an identifier's without the account before it.
	}{
		"a passkey gone and one there": {
			has: func(a heldAccount) {
				a.passkey("phone")
				a.marked(a.mark("passkey", "laptop", "acme"), a.mark("passkey", "phone", "acme"))
			},
			left: []string{"passkey phone"},
		},
		"the password gone": {
			has: func(a heldAccount) { a.marked(a.mark("password", "", "acme")) },
		},
		"an authenticator that is only begun, and no codes": {
			has: func(a heldAccount) {
				a.authenticator(false)
				a.marked(a.mark("authenticator", "", "acme"), a.mark("recovery_codes", "", "acme"))
			},
		},
		"an address taken back, and one switched off": {
			has: func(a heldAccount) {
				a.identifiers(
					identity.Identifier{ID: a.id + "-gone", Kind: "email", Value: "alice@acme.example", State: "taken_back"},
					identity.Identifier{ID: a.id + "-off", Kind: "email", Value: "alice@example.com", State: "suspended"},
				)
				a.marked(a.mark("identifier", a.id+"-gone", "acme"), a.mark("identifier", a.id+"-off", "acme"))
			},
			left: []string{"identifier -off"},
		},
		"nothing gone": {
			has: func(a heldAccount) {
				a.password("hash")
				a.passkey("phone")
				a.authenticator(true)
				a.recoveryCode("one", true)
				a.marked(
					a.mark("password", "", "acme"), a.mark("passkey", "phone", "acme"),
					a.mark("authenticator", "", "acme"), a.mark("recovery_codes", "", "acme"),
				)
			},
			left: []string{"password ", "passkey phone", "authenticator ", "recovery_codes "},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			alice, bob := heldAccounts(ctx, t, db)
			test.has(alice)
			bob.marked(bob.mark("password", "", "acme"))

			require.NoError(t, marks.ClearGone(ctx, alice.id))

			rows, err := marks.Of(ctx, alice.id)
			require.NoError(t, err)
			left := make([]string, 0, len(rows))
			for _, row := range rows {
				left = append(left, row.Kind+" "+strings.TrimPrefix(row.CredentialID, alice.id))
			}
			assert.ElementsMatch(t, test.left, left)
			rows, err = marks.Of(ctx, bob.id)
			require.NoError(t, err)
			assert.Len(t, rows, 1, "another account's marks are not looked at")
		})
	}
}

func TestCredentialsUnderTenantAskRelease(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	marks := store.NewCredentialsUnderTenant(db)
	alice, bob := heldAccounts(ctx, t, db)
	alice.marked(alice.mark("identifier", "an-address", "acme"), alice.mark("passkey", "phone", "acme"))
	bob.marked(bob.mark("identifier", "an-address", "acme"))
	// askedAt lists when each mark of an account asked: the address first, and then the passkey.
	askedAt := func(a heldAccount) []int64 {
		rows, err := marks.Of(ctx, a.id)
		require.NoError(t, err)
		at := make([]int64, 0, len(rows))
		for _, row := range rows {
			at = append(at, row.ReleaseAskedAtMs)
		}
		return at
	}

	for _, step := range []struct {
		name                   string
		identifierID, tenantID string
		atMs                   int64
		marked                 bool
		want                   int64
	}{
		{name: "asked", identifierID: "an-address", tenantID: "acme", atMs: 5, marked: true, want: 5},
		{name: "asked again keeps the later time", identifierID: "an-address", tenantID: "acme", atMs: 8, marked: true, want: 8},
		{name: "another company's mark", identifierID: "an-address", tenantID: "beta", atMs: 9, want: 8},
		{name: "not marked", identifierID: "another-address", tenantID: "acme", atMs: 9, want: 8},
		{name: "a passkey asks nothing", identifierID: "phone", tenantID: "acme", atMs: 9, want: 8},
		{name: "taken back", identifierID: "an-address", tenantID: "acme", atMs: 0, marked: true, want: 0},
	} {
		marked, err := marks.AskRelease(ctx, alice.id, step.identifierID, step.tenantID, step.atMs)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.marked, marked, step.name)
		assert.Equal(t, []int64{step.want, 0}, askedAt(alice), step.name)
		assert.Equal(t, []int64{0}, askedAt(bob), step.name)
	}
}

func TestCredentialsUnderTenantAsks(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	marks := store.NewCredentialsUnderTenant(db)
	alice, bob := heldAccounts(ctx, t, db)

	got, err := marks.Asks(ctx, alice.id, "acme")
	require.NoError(t, err)
	assert.Empty(t, got, "nothing is marked")

	asking := func(a heldAccount, identifierID, tenantID string, atMs int64) {
		row := a.mark("identifier", identifierID, tenantID)
		row.ReleaseAskedAtMs = atMs
		a.marked(row)
	}
	asking(alice, "asked-last", "acme", 9)
	asking(alice, "asked-first", "acme", 5)
	asking(alice, "taken-back", "acme", 0)
	asking(alice, "of-beta", "beta", 3)
	asking(bob, "of-bob", "acme", 2)

	got, err = marks.Asks(ctx, alice.id, "acme")
	require.NoError(t, err)
	assert.Equal(t, []string{"asked-first", "asked-last"}, got)
	got, err = marks.Asks(storetest.Project(t, db), alice.id, "acme")
	require.NoError(t, err)
	assert.Empty(t, got, "another project sees none of it")

	// takeBack is a holder who takes their ask back, and waits no longer than a moment for whoever has it locked.
	takeBack := func() error {
		return db.InTx(ctx, func(ctx context.Context) error {
			if _, err := db.Exec(ctx, `SET LOCAL lock_timeout = '50ms'`); err != nil {
				return err
			}
			_, err := marks.AskRelease(ctx, alice.id, "asked-first", "acme", 0)
			return err
		})
	}
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		_, err := marks.Asks(ctx, alice.id, "acme")
		assert.Equal(t, "55P03", heldState(takeBack()), "the row is locked until whoever read it is done")
		return err
	}))
	require.NoError(t, takeBack())
	got, err = marks.Asks(ctx, alice.id, "acme")
	require.NoError(t, err)
	assert.Equal(t, []string{"asked-last"}, got)
}

func TestCredentialsUnderTenantDeleteOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	marks := store.NewCredentialsUnderTenant(db)
	alice, bob := heldAccounts(ctx, t, db)
	password, address := alice.mark("password", "", "acme"), alice.mark("identifier", "an-address", "acme")
	betas, bobs := alice.mark("passkey", "phone", "beta"), bob.mark("password", "", "acme")
	alice.marked(password, address, betas)
	bob.marked(bobs)

	got, err := marks.DeleteOf(ctx, alice.id, "acme")
	require.NoError(t, err)
	assert.ElementsMatch(t, []identity.CredentialUnderTenant{password, address}, got, "one company's of two")
	left, err := marks.Of(ctx, alice.id)
	require.NoError(t, err)
	assert.Equal(t, []identity.CredentialUnderTenant{betas}, left)

	alice.marked(password)
	got, err = marks.DeleteOf(ctx, alice.id, "")
	require.NoError(t, err)
	assert.ElementsMatch(t, []identity.CredentialUnderTenant{password, betas}, got, "all of them")

	got, err = marks.DeleteOf(ctx, alice.id, "")
	require.NoError(t, err)
	assert.Empty(t, got, "none is left")
	left, err = marks.Of(ctx, bob.id)
	require.NoError(t, err)
	assert.Equal(t, []identity.CredentialUnderTenant{bobs}, left)
}
