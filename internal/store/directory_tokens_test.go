package store_test

import (
	"context"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// directoryTokenDigest is the digest of a token no other test has, as no two companies of a server share one.
func directoryTokenDigest(ctx context.Context, name string) []byte {
	digest := sha256.Sum256([]byte(identity.ProjectOf(ctx).ID + " " + name))
	return digest[:]
}

// directoryTokenRotate gives a company the token of that name, made by alice at a time. The one before is taken for
// 100 more.
func directoryTokenRotate(ctx context.Context, t *testing.T, db *store.DB, tenantID, name string, atMs int64) {
	t.Helper()
	require.NoError(t, store.NewDirectoryTokens(db).Rotate(ctx, tenantID, directoryTokenDigest(ctx, name), "alice", atMs, atMs+100))
}

// directoryTokenHas asserts what the table has of a company.
func directoryTokenHas(ctx context.Context, t *testing.T, db *store.DB, want identity.DirectoryToken) {
	t.Helper()
	want.ProjectID = identity.ProjectOf(ctx).ID
	got, err := store.NewDirectoryTokens(db).ByTenant(ctx, want.TenantID)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, want, *got)
}

func TestDirectoryTokensTurn(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	tokens := store.NewDirectoryTokens(db)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	directoryTokenRotate(ctx, t, db, acme, "acme's", 1)
	directoryTokenRotate(ctx, t, db, beta, "beta's", 1)
	turn := func(tenantID string) func(ctx context.Context) error {
		return func(ctx context.Context) error { return tokens.Turn(ctx, tenantID) }
	}

	sessionTurns(ctx, t, db, turn(acme), turn(acme))

	soon, cancel := context.WithTimeout(ctx, sessionPatience)
	defer cancel()
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if err := tokens.Turn(inside, acme); err != nil {
			return err
		}
		return db.InTx(soon, turn(beta))
	}), "another company's directory does not wait")

	require.NoError(t, db.InTx(ctx, turn(placesCompany(ctx, t, db, "gamma"))), "without a row there is nothing to wait for")
	require.ErrorIs(t, tokens.Turn(ctx, acme), store.ErrNoTransaction, "outside a transaction nothing would be held")
}

func TestDirectoryTokensByTenant(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	tokens := store.NewDirectoryTokens(db)
	acme, beta, gamma := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta"), placesCompany(ctx, t, db, "gamma")
	whole := identity.DirectoryToken{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: acme,
		TokenSHA256: directoryTokenDigest(ctx, "now"), BeforeSHA256: directoryTokenDigest(ctx, "before"), BeforeUntilMs: 2,
		SetBy: "alice", SetAtMs: 3, LastHeardAtMs: 4, HoldAbove: 5,
	}
	revoked := identity.DirectoryToken{ProjectID: whole.ProjectID, TenantID: beta, SetBy: "bob", SetAtMs: 6, LastHeardAtMs: 7, HoldAbove: 8}
	require.NoError(t, store.Insert(ctx, db, "directory_tokens", whole, revoked))

	other := storetest.Project(t, db)
	theirs := identity.DirectoryToken{
		ProjectID: identity.ProjectOf(other).ID, TenantID: acme, TokenSHA256: directoryTokenDigest(other, "now"), SetBy: "carol", SetAtMs: 9,
	}
	require.NoError(t, store.Insert(other, db, "directory_tokens", theirs))

	for _, c := range []struct {
		name     string
		ctx      context.Context
		tenantID string
		want     *identity.DirectoryToken
	}{
		{"there", ctx, acme, &whole},
		{"revoked: without a digest and with its limit", ctx, beta, &revoked},
		{"none", ctx, gamma, nil},
		{"the same company in another project", other, acme, &theirs},
		{"another project's", other, beta, nil},
	} {
		got, err := tokens.ByTenant(c.ctx, c.tenantID)
		require.NoError(t, err, c.name)
		assert.Equal(t, c.want, got, c.name)
	}
}

func TestDirectoryTokensRotate(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	tokens, acme := store.NewDirectoryTokens(db), placesCompany(ctx, t, db, "acme")
	rotate := func(name, by string, atMs int64) {
		t.Helper()
		require.NoError(t, tokens.Rotate(ctx, acme, directoryTokenDigest(ctx, name), by, atMs, atMs+100))
	}

	rotate("first", "alice", 10)
	directoryTokenHas(ctx, t, db, identity.DirectoryToken{
		TenantID: acme, TokenSHA256: directoryTokenDigest(ctx, "first"), SetBy: "alice", SetAtMs: 10,
	})

	require.NoError(t, tokens.SetHold(ctx, acme, 25, "bob", 11))
	require.NoError(t, tokens.Heard(ctx, acme, 12, 1))
	rotate("second", "bob", 20)
	directoryTokenHas(ctx, t, db, identity.DirectoryToken{
		TenantID: acme, TokenSHA256: directoryTokenDigest(ctx, "second"), BeforeSHA256: directoryTokenDigest(ctx, "first"), BeforeUntilMs: 120,
		SetBy: "bob", SetAtMs: 20, LastHeardAtMs: 12, HoldAbove: 25,
	})

	rotate("third", "alice", 30)
	directoryTokenHas(ctx, t, db, identity.DirectoryToken{
		TenantID: acme, TokenSHA256: directoryTokenDigest(ctx, "third"), BeforeSHA256: directoryTokenDigest(ctx, "second"), BeforeUntilMs: 130,
		SetBy: "alice", SetAtMs: 30, LastHeardAtMs: 12, HoldAbove: 25,
	})

	ended, err := tokens.End(ctx, acme)
	require.NoError(t, err)
	assert.True(t, ended)
	rotate("fourth", "alice", 40)
	directoryTokenHas(ctx, t, db, identity.DirectoryToken{
		TenantID: acme, TokenSHA256: directoryTokenDigest(ctx, "fourth"), SetBy: "alice", SetAtMs: 40, LastHeardAtMs: 12, HoldAbove: 25,
	})

	beta := placesCompany(ctx, t, db, "beta")
	err = tokens.Rotate(ctx, beta, directoryTokenDigest(ctx, "fourth"), "bob", 50, 150)
	assert.True(t, store.Violates(err, "directory_tokens_token_sha256_key"), "a token opens one company: %v", err)
	none, err := tokens.ByTenant(ctx, beta)
	require.NoError(t, err)
	assert.Nil(t, none)
}

func TestDirectoryTokensRotateAtOnce(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	tokens := store.NewDirectoryTokens(db)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	directoryTokenRotate(ctx, t, db, beta, "beta: was there", 1)

	for tenantID, name := range map[string]string{acme: "the first ones", beta: "beside one"} {
		one, two := directoryTokenDigest(ctx, name+" 1"), directoryTokenDigest(ctx, name+" 2")
		sessionAtOnce(ctx, t, db,
			func(ctx context.Context) error { return tokens.Rotate(ctx, tenantID, one, "alice", 10, 110) },
			func(ctx context.Context) error { return tokens.Rotate(ctx, tenantID, two, "bob", 10, 110) },
		)
		row, err := tokens.ByTenant(ctx, tenantID)
		require.NoError(t, err, name)
		require.NotNil(t, row, name)
		assert.ElementsMatch(t, [][]byte{one, two}, [][]byte{row.TokenSHA256, row.BeforeSHA256}, "%s: the later is the token and the earlier the one before", name)
		assert.Equal(t, int64(110), row.BeforeUntilMs, name)
	}
}

func TestDirectoryTokensEnd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	tokens := store.NewDirectoryTokens(db)
	acme, beta, gamma := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta"), placesCompany(ctx, t, db, "gamma")
	directoryTokenRotate(ctx, t, db, acme, "acme's", 1)
	directoryTokenRotate(ctx, t, db, beta, "beta's first", 1)
	directoryTokenRotate(ctx, t, db, beta, "beta's second", 2)
	require.NoError(t, tokens.SetHold(ctx, beta, 25, "alice", 3))
	require.NoError(t, tokens.Heard(ctx, beta, 4, 1))

	for _, c := range []struct {
		name, tenantID string
		want           bool
	}{
		{"with another before it", beta, true},
		{"the second time", beta, false},
		{"none", gamma, false},
	} {
		ended, err := tokens.End(ctx, c.tenantID)
		require.NoError(t, err, c.name)
		assert.Equal(t, c.want, ended, c.name)
	}
	directoryTokenHas(ctx, t, db, identity.DirectoryToken{TenantID: beta, SetBy: "alice", SetAtMs: 2, LastHeardAtMs: 4, HoldAbove: 25})
	directoryTokenHas(ctx, t, db, identity.DirectoryToken{
		TenantID: acme, TokenSHA256: directoryTokenDigest(ctx, "acme's"), SetBy: "alice", SetAtMs: 1,
	})

	ended, err := tokens.End(storetest.Project(t, db), acme)
	require.NoError(t, err)
	assert.False(t, ended, "another project's")
	ended, err = tokens.End(ctx, acme)
	require.NoError(t, err)
	assert.True(t, ended)
	directoryTokenHas(ctx, t, db, identity.DirectoryToken{TenantID: acme, SetBy: "alice", SetAtMs: 1})
}

func TestDirectoryTokensSetHold(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	tokens := store.NewDirectoryTokens(db)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	hold := func(tenantID string, above int32, by string, atMs int64) {
		t.Helper()
		require.NoError(t, tokens.SetHold(ctx, tenantID, above, by, atMs))
	}

	hold(acme, 25, "alice", 10)
	directoryTokenHas(ctx, t, db, identity.DirectoryToken{TenantID: acme, SetBy: "alice", SetAtMs: 10, HoldAbove: 25})
	hold(acme, 0, "bob", 20)
	directoryTokenHas(ctx, t, db, identity.DirectoryToken{TenantID: acme, SetBy: "alice", SetAtMs: 10})

	directoryTokenRotate(ctx, t, db, beta, "beta's", 10)
	hold(beta, 50, "bob", 20)
	directoryTokenHas(ctx, t, db, identity.DirectoryToken{
		TenantID: beta, TokenSHA256: directoryTokenDigest(ctx, "beta's"), SetBy: "alice", SetAtMs: 10, HoldAbove: 50,
	})

	t.Run("below zero is refused by the table", func(t *testing.T) {
		require.ErrorContains(t, tokens.SetHold(ctx, beta, -1, "bob", 30), "directory_tokens_hold_above_check")
		directoryTokenHas(ctx, t, db, identity.DirectoryToken{
			TenantID: beta, TokenSHA256: directoryTokenDigest(ctx, "beta's"), SetBy: "alice", SetAtMs: 10, HoldAbove: 50,
		})
	})
}

func TestDirectoryTokensHeard(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	tokens, acme := store.NewDirectoryTokens(db), placesCompany(ctx, t, db, "acme")
	directoryTokenRotate(ctx, t, db, acme, "acme's", 1)
	lastHeard := func() int64 {
		t.Helper()
		row, err := tokens.ByTenant(ctx, acme)
		require.NoError(t, err)
		require.NotNil(t, row)
		return row.LastHeardAtMs
	}

	for _, c := range []struct {
		name       string
		atMs, want int64
	}{
		{"the first time", 100_000, 100_000},
		{"within the time", 159_999, 100_000},
		{"when it is over", 160_000, 160_000},
		{"long after", 900_000, 900_000},
	} {
		require.NoError(t, tokens.Heard(ctx, acme, c.atMs, 60_000), c.name)
		assert.Equal(t, c.want, lastHeard(), c.name)
	}

	soon, cancel := context.WithTimeout(ctx, sessionPatience)
	defer cancel()
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if err := tokens.Turn(inside, acme); err != nil {
			return err
		}
		return tokens.Heard(soon, acme, 2_000_000, 60_000)
	}), "while a message is carried out it returns at once")
	assert.Equal(t, int64(900_000), lastHeard())

	require.NoError(t, tokens.Heard(storetest.Project(t, db), acme, 3_000_000, 60_000))
	assert.Equal(t, int64(900_000), lastHeard(), "another project's")
}

func TestDirectoryTokensQuiet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	add := func(ctx context.Context, name string, setAtMs, heardAtMs int64, revoked bool) string {
		row := identity.DirectoryToken{
			ProjectID: identity.ProjectOf(ctx).ID, TenantID: placesCompany(ctx, t, db, name), SetBy: "alice", SetAtMs: setAtMs, LastHeardAtMs: heardAtMs,
		}
		if !revoked {
			row.TokenSHA256 = directoryTokenDigest(ctx, name)
		}
		require.NoError(t, store.Insert(ctx, db, "directory_tokens", row))
		return row.TenantID
	}
	add(ctx, "heard since", 1, 100, false)
	notSince := add(ctx, "not since", 1, 99, false)
	longAgo := add(ctx, "long ago", 1, 50, false)
	never := add(ctx, "never, and set before", 70, 0, false)
	add(ctx, "never, and set since", 100, 0, false)
	add(ctx, "a new token since, and not heard from", 100, 20, false)
	add(ctx, "revoked", 1, 20, true)
	other := storetest.Project(t, db)
	theirs := add(other, "another project's", 1, 20, false)

	tokens := store.NewDirectoryTokens(db)
	quiet, err := tokens.Quiet(ctx, 100)
	require.NoError(t, err)
	assert.Equal(t, []string{longAgo, never, notSince}, quiet, "the longest quiet first")
	quiet, err = tokens.Quiet(other, 100)
	require.NoError(t, err)
	assert.Equal(t, []string{theirs}, quiet)
	quiet, err = tokens.Quiet(ctx, 50)
	require.NoError(t, err)
	assert.Empty(t, quiet)
}
