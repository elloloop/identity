package store_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// connectionRow is a draft that a company of the project of ctx made at 1000 for all of its domains, changed by change.
func connectionRow(ctx context.Context, tenantID string, change ...func(*identity.SignInConnection)) identity.SignInConnection {
	row := identity.SignInConnection{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Name: "Acme SSO", Protocol: "oidc",
		Settings: json.RawMessage(`{"issuer": "https://login.example.com"}`), State: "draft", Version: 1,
		CreatedBy: "alice", CreatedAtMs: 1000,
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

func connectionIn(state string) func(*identity.SignInConnection) {
	return func(row *identity.SignInConnection) { row.State = state }
}

func connectionFor(domainID string) func(*identity.SignInConnection) {
	return func(row *identity.SignInConnection) { row.DomainID = domainID }
}

func connectionMadeAt(atMs int64) func(*identity.SignInConnection) {
	return func(row *identity.SignInConnection) { row.CreatedAtMs = atMs }
}

func connectionNamed(id string) func(*identity.SignInConnection) {
	return func(row *identity.SignInConnection) { row.ID = id + "-" + row.ID }
}

func connectionAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.SignInConnection) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "sign_in_connections", rows...))
}

// connectionRead returns a connection that has to be there.
func connectionRead(ctx context.Context, t *testing.T, db *store.DB, id string) identity.SignInConnection {
	t.Helper()
	row, err := store.NewSignInConnections(db).ByID(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, row, "the connection %s", id)
	return *row
}

// connectionEqual compares two rows. The database keeps the settings as a value and not as the text they came in.
func connectionEqual(t *testing.T, want, got identity.SignInConnection) {
	t.Helper()
	assert.JSONEq(t, string(want.Settings), string(got.Settings))
	want.Settings, got.Settings = nil, nil
	assert.Equal(t, want, got)
}

func connectionIDs(rows []identity.SignInConnection) []string {
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	return ids
}

// connectionWhole is a row with a value of its own in every column.
func connectionWhole(ctx context.Context, tenantID string) identity.SignInConnection {
	return identity.SignInConnection{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Name: "Whole", Protocol: "saml",
		Settings: json.RawMessage(`{"metadata_url": "https://login.example.com/metadata"}`), SecretEncrypted: []byte{0, 1, 2, 255},
		State: "off", MakesAccounts: true, DomainID: "domain-1", ReplacesID: "connection-1", TriedAtMs: 2000, TriedBy: "bob",
		TrierUserID: "carol", Version: 7, CreatedBy: "alice", CreatedAtMs: 1000, LastUsedAtMs: 3000,
	}
}

func TestSignInConnectionByID(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	acme := domainTenant(ctx, t, db, "Acme")
	whole, plain := connectionWhole(ctx, acme), connectionRow(ctx, acme)
	connectionAdd(ctx, t, db, whole, plain)

	t.Run("every column", func(t *testing.T) {
		connectionEqual(t, whole, connectionRead(ctx, t, db, whole.ID))
	})
	t.Run("one without a secret", func(t *testing.T) {
		got := connectionRead(ctx, t, db, plain.ID)
		connectionEqual(t, plain, got)
		assert.Nil(t, got.SecretEncrypted)
	})
	for name, test := range map[string]struct {
		ctx context.Context
		id  string
	}{
		"unknown":           {ctx, "nothing"},
		"another project's": {storetest.Project(t, db), whole.ID},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := store.NewSignInConnections(db).ByID(test.ctx, test.id)
			require.NoError(t, err)
			assert.Nil(t, got)
		})
	}
}

func TestSignInConnectionsOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	connections := store.NewSignInConnections(db)
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")

	off := connectionRow(ctx, acme, connectionIn("off"), connectionMadeAt(1000))
	on := connectionRow(ctx, acme, connectionIn("on"), connectionMadeAt(2000), connectionNamed("a"))
	draft := connectionRow(ctx, acme, connectionMadeAt(2000), connectionNamed("b"))
	last := connectionRow(ctx, acme, connectionFor("domain-1"), connectionMadeAt(3000))
	connectionAdd(ctx, t, db, last, draft, on, off, connectionRow(ctx, beta))

	t.Run("every state, the oldest first, and two of one millisecond by id", func(t *testing.T) {
		got, err := connections.Of(ctx, acme)
		require.NoError(t, err)
		assert.Equal(t, []string{off.ID, on.ID, draft.ID, last.ID}, connectionIDs(got))
	})
	t.Run("a company with none", func(t *testing.T) {
		got, err := connections.Of(ctx, domainTenant(ctx, t, db, "Gamma"))
		require.NoError(t, err)
		assert.Empty(t, got)
	})
	t.Run("another project's", func(t *testing.T) {
		got, err := connections.Of(storetest.Project(t, db), acme)
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

func TestSignInConnectionsLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	connections := store.NewSignInConnections(db)
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
	second := connectionRow(ctx, acme, connectionMadeAt(1000), connectionNamed("b"))
	first := connectionRow(ctx, acme, connectionIn("on"), connectionMadeAt(2000), connectionNamed("a"))
	other := connectionRow(ctx, beta)
	connectionAdd(ctx, t, db, second, first, other)

	t.Run("outside a transaction", func(t *testing.T) {
		_, err := connections.Lock(ctx, acme)
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
	t.Run("a second transaction waits, and sees what the first wrote", func(t *testing.T) {
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			rows, err := connections.Lock(ctx, acme)
			if err != nil {
				return err
			}
			assert.Equal(t, []string{first.ID, second.ID}, connectionIDs(rows), "in the order of the ids")
			renamed := rows[0]
			renamed.Name = "Renamed"
			_, err = connections.Change(ctx, renamed, renamed.Version)
			return err
		}, func(ctx context.Context) error {
			rows, err := connections.Lock(ctx, acme)
			if assert.Len(t, rows, 2) {
				assert.Equal(t, "Renamed", rows[0].Name)
				assert.Equal(t, first.Version+1, rows[0].Version)
			}
			return err
		})
	})
	t.Run("another company's are not locked", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			if _, err := connections.Lock(inside, acme); err != nil {
				return err
			}
			assert.False(t, namesWaits(ctx, t, db, func(ctx context.Context) error {
				rows, err := connections.Lock(ctx, beta)
				assert.Equal(t, []string{other.ID}, connectionIDs(rows))
				return err
			}))
			return nil
		}))
	})
	t.Run("a company with none", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			rows, err := connections.Lock(ctx, "nothing")
			assert.Empty(t, rows)
			return err
		}))
	})
}

func TestSignInConnectionsAdd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	connections := store.NewSignInConnections(db)
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")

	t.Run("every column", func(t *testing.T) {
		row := connectionWhole(ctx, acme)
		added, err := connections.Add(ctx, row)
		require.NoError(t, err)
		assert.True(t, added)
		connectionEqual(t, row, connectionRead(ctx, t, db, row.ID))
	})

	draft, whole := connectionRow(ctx, acme, connectionFor("domain-2")), connectionRow(ctx, acme)
	connectionAdd(ctx, t, db, draft, whole)
	for _, test := range []struct {
		name string
		row  identity.SignInConnection
		want bool
	}{
		{"a second draft for one domain", connectionRow(ctx, acme, connectionFor("domain-2")), false},
		{"a second draft for all domains", connectionRow(ctx, acme), false},
		{"one that is on beside the draft of the domain", connectionRow(ctx, acme, connectionFor("domain-2"), connectionIn("on")), true},
		{"a second one that is on for the domain", connectionRow(ctx, acme, connectionFor("domain-2"), connectionIn("on")), false},
		{"one that is on for all domains beside its draft", connectionRow(ctx, acme, connectionIn("on")), true},
		{"one that is off", connectionRow(ctx, acme, connectionFor("domain-2"), connectionIn("off")), true},
		{"a second one that is off", connectionRow(ctx, acme, connectionFor("domain-2"), connectionIn("off")), true},
		{"a draft for another domain", connectionRow(ctx, acme, connectionFor("domain-3")), true},
		{"a draft for the same domain in another company", connectionRow(ctx, beta, connectionFor("domain-2")), true},
		{"a draft for all domains of another company", connectionRow(ctx, beta), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			added, err := connections.Add(ctx, test.row)
			require.NoError(t, err)
			assert.Equal(t, test.want, added)
			got, err := connections.ByID(ctx, test.row.ID)
			require.NoError(t, err)
			assert.Equal(t, test.want, got != nil)
		})
	}
	connectionEqual(t, draft, connectionRead(ctx, t, db, draft.ID))
	connectionEqual(t, whole, connectionRead(ctx, t, db, whole.ID))

	t.Run("two at the same moment write one", func(t *testing.T) {
		var added [2]bool
		call := func(n int) func(context.Context) error {
			return func(ctx context.Context) (err error) {
				added[n], err = connections.Add(ctx, connectionRow(ctx, acme, connectionFor("raced")))
				return err
			}
		}
		sessionAtOnce(ctx, t, db, call(0), call(1))
		assert.NotEqual(t, added[0], added[1])
	})
	t.Run("a row of another project", func(t *testing.T) {
		row := connectionRow(storetest.Project(t, db), acme, connectionFor("elsewhere"))
		_, err := connections.Add(ctx, row)
		require.Error(t, err)
	})
}

func TestSignInConnectionsChange(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	connections := store.NewSignInConnections(db)
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")

	t.Run("what may change does, and the rest stays", func(t *testing.T) {
		before := connectionRow(ctx, acme, connectionFor("domain-1"))
		connectionAdd(ctx, t, db, before)
		change := connectionWhole(ctx, beta)
		change.ID, change.State = before.ID, "on"
		changed, err := connections.Change(ctx, change, before.Version)
		require.NoError(t, err)
		assert.True(t, changed)

		want := change
		want.TenantID, want.DomainID, want.CreatedBy = before.TenantID, before.DomainID, before.CreatedBy
		want.CreatedAtMs, want.LastUsedAtMs, want.Version = before.CreatedAtMs, before.LastUsedAtMs, before.Version+1
		connectionEqual(t, want, connectionRead(ctx, t, db, before.ID))
	})
	t.Run("a secret that is taken away", func(t *testing.T) {
		row := connectionWhole(ctx, acme)
		connectionAdd(ctx, t, db, row)
		row.SecretEncrypted = nil
		changed, err := connections.Change(ctx, row, row.Version)
		require.NoError(t, err)
		assert.True(t, changed)
		assert.Nil(t, connectionRead(ctx, t, db, row.ID).SecretEncrypted)
	})

	row := connectionRow(ctx, acme, connectionFor("domain-2"))
	connectionAdd(ctx, t, db, row)
	for name, test := range map[string]struct {
		ctx  context.Context
		id   string
		from int64
	}{
		"a version that is past":  {ctx, row.ID, row.Version - 1},
		"a version still to come": {ctx, row.ID, row.Version + 1},
		"an unknown connection":   {ctx, "nothing", row.Version},
		"one of another project":  {storetest.Project(t, db), row.ID, row.Version},
	} {
		t.Run(name, func(t *testing.T) {
			change := row
			change.ID, change.Name = test.id, "Renamed"
			changed, err := connections.Change(test.ctx, change, test.from)
			require.NoError(t, err)
			assert.False(t, changed)
			connectionEqual(t, row, connectionRead(ctx, t, db, row.ID))
		})
	}

	t.Run("two at the same moment change it once", func(t *testing.T) {
		var changed [2]bool
		call := func(n int) func(context.Context) error {
			return func(ctx context.Context) (err error) {
				changed[n], err = connections.Change(ctx, row, row.Version)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, call(0), call(1))
		assert.NotEqual(t, changed[0], changed[1])
		assert.Equal(t, row.Version+1, connectionRead(ctx, t, db, row.ID).Version)
	})
	t.Run("a second one that is on for the domain", func(t *testing.T) {
		draft := connectionRow(ctx, acme, connectionFor("domain-3"))
		connectionAdd(ctx, t, db, draft, connectionRow(ctx, acme, connectionFor("domain-3"), connectionIn("on")))
		change := draft
		change.State = "on"
		_, err := connections.Change(ctx, change, draft.Version)
		domainRefused(t, err, "sign_in_connections_one_on")
		connectionEqual(t, draft, connectionRead(ctx, t, db, draft.ID))
	})
}

func TestSignInConnectionsDelete(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	connections := store.NewSignInConnections(db)
	acme := domainTenant(ctx, t, db, "Acme")
	row, stays := connectionRow(ctx, acme), connectionRow(ctx, acme, connectionIn("on"))
	connectionAdd(ctx, t, db, row, stays)

	deleted, err := connections.Delete(storetest.Project(t, db), row.ID)
	require.NoError(t, err)
	assert.False(t, deleted, "one of another project")
	connectionEqual(t, row, connectionRead(ctx, t, db, row.ID))

	deleted, err = connections.Delete(ctx, row.ID)
	require.NoError(t, err)
	assert.True(t, deleted)
	got, err := connections.Of(ctx, acme)
	require.NoError(t, err)
	assert.Equal(t, []string{stays.ID}, connectionIDs(got))

	deleted, err = connections.Delete(ctx, row.ID)
	require.NoError(t, err)
	assert.False(t, deleted, "one that is gone already")
}

func TestSignInConnectionsUsed(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	connections := store.NewSignInConnections(db)
	row := connectionRow(ctx, domainTenant(ctx, t, db, "Acme"), connectionIn("on"))
	connectionAdd(ctx, t, db, row)
	const every = int64(1000)

	for _, step := range []struct {
		name     string
		ctx      context.Context
		id       string
		at, want int64
	}{
		{"the first", ctx, row.ID, 50_000, 50_000},
		{"a second one inside the time", ctx, row.ID, 50_999, 50_000},
		{"one at its very end", ctx, row.ID, 51_000, 50_000},
		{"one after it", ctx, row.ID, 51_001, 51_001},
		{"of an unknown connection", ctx, "nothing", 90_000, 51_001},
		{"of another project", storetest.Project(t, db), row.ID, 90_000, 51_001},
	} {
		require.NoError(t, connections.Used(step.ctx, step.id, step.at, every), step.name)
		want := row
		want.LastUsedAtMs = step.want
		connectionEqual(t, want, connectionRead(ctx, t, db, row.ID))
	}
}

func TestSignInConnectionsKeep(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	connections := store.NewSignInConnections(db)
	row := connectionRow(ctx, domainTenant(ctx, t, db, "Acme"), connectionIn("on"))
	connectionAdd(ctx, t, db, row)

	kept, err := connections.Keep(ctx, row.ID, row.Version, json.RawMessage(`{"issuer": "https://login.example.com", "failing": true}`))
	require.NoError(t, err)
	assert.True(t, kept)
	want := row
	want.Settings = json.RawMessage(`{"issuer": "https://login.example.com", "failing": true}`)
	connectionEqual(t, want, connectionRead(ctx, t, db, row.ID))

	for name, test := range map[string]struct {
		ctx     context.Context
		id      string
		version int64
	}{
		"a version that is past":    {ctx, row.ID, row.Version - 1},
		"a version that is to come": {ctx, row.ID, row.Version + 1},
		"an unknown connection":     {ctx, "nothing", row.Version},
		"one of another project":    {storetest.Project(t, db), row.ID, row.Version},
	} {
		t.Run(name, func(t *testing.T) {
			kept, err := connections.Keep(test.ctx, test.id, test.version, json.RawMessage(`{}`))
			require.NoError(t, err)
			assert.False(t, kept)
			connectionEqual(t, want, connectionRead(ctx, t, db, row.ID))
		})
	}
}

func TestSignInConnectionsOn(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	connections := store.NewSignInConnections(db)
	none, err := connections.On(ctx)
	require.NoError(t, err)
	assert.Empty(t, none)

	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
	if beta < acme {
		acme, beta = beta, acme
	}
	first := connectionRow(ctx, acme, connectionIn("on"), connectionNamed("a"), connectionMadeAt(9000))
	second := connectionRow(ctx, acme, connectionIn("on"), connectionNamed("b"), connectionFor("domain-1"))
	third := connectionRow(ctx, beta, connectionIn("on"), connectionNamed("a"))
	connectionAdd(ctx, t, db, third, second, first,
		connectionRow(ctx, acme), connectionRow(ctx, acme, connectionIn("off")))
	other := storetest.Project(t, db)
	theirs := connectionRow(other, domainTenant(other, t, db, "Gamma"), connectionIn("on"))
	connectionAdd(other, t, db, theirs)

	got, err := connections.On(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{first.ID, second.ID, third.ID}, connectionIDs(got))
	got, err = connections.On(other)
	require.NoError(t, err)
	assert.Equal(t, []string{theirs.ID}, connectionIDs(got))
}
