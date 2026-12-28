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

// senderFound is what a check of acme.example at atMs found, as the caller gives it.
func senderFound(ctx context.Context, state string, atMs int64) identity.SenderDomain {
	return identity.SenderDomain{
		ProjectID: identity.ProjectOf(ctx).ID, Domain: "acme.example", State: state, Findings: json.RawMessage(`[]`), CheckedAtMs: atMs,
	}
}

// senderKept is d with the moment since when it is ready.
func senderKept(d identity.SenderDomain, readySinceMs int64) identity.SenderDomain {
	d.ReadySinceMs = readySinceMs
	return d
}

func senderPut(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.SenderDomain) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "sender_domains", rows...))
}

// senderRows returns what the project of ctx has in the table, by domain.
func senderRows(ctx context.Context, t *testing.T, db *store.DB) []identity.SenderDomain {
	t.Helper()
	rows, err := store.All[identity.SenderDomain](ctx, db, `
		SELECT `+store.Columns[identity.SenderDomain]()+`
		FROM sender_domains WHERE project_id = $1 ORDER BY domain`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return rows
}

func TestSenderDomainsOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	acme := senderKept(senderFound(ctx, "ready", 2000), 1000)
	senderPut(ctx, t, db, acme)
	beta := senderFound(elsewhere, "ready", 2000)
	beta.Domain = "beta.example"
	senderPut(elsewhere, t, db, senderFound(elsewhere, "not_ready", 3000), beta)

	for name, tc := range map[string]struct {
		domain string
		want   *identity.SenderDomain
	}{
		"there, and not that of another project": {"acme.example", &acme},
		"never checked":                          {"example.com", nil},
		"checked by another project alone":       {"beta.example", nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := store.NewSenderDomains(db).Of(ctx, identity.ProjectOf(ctx).ID, tc.domain)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestSenderDomainsSave(t *testing.T) {
	t.Parallel()

	// Each step is one check. since and state are what the row says after it.
	type step struct {
		found  string
		atMs   int64
		before string
		state  string
		since  int64
		kept   int64
	}
	for name, steps := range map[string][]step{
		"the first check, ready":     {{"ready", 1000, "", "ready", 1000, 1000}},
		"the first check, not ready": {{"not_ready", 1000, "", "not_ready", 0, 1000}},
		"ready stays ready since the same moment": {
			{"ready", 1000, "", "ready", 1000, 1000},
			{"ready", 2000, "ready", "ready", 1000, 2000},
			{"ready", 3000, "ready", "ready", 1000, 3000},
		},
		"no longer ready says so once": {
			{"ready", 1000, "", "ready", 1000, 1000},
			{"not_ready", 2000, "ready", "not_ready", 0, 2000},
			{"not_ready", 3000, "not_ready", "not_ready", 0, 3000},
		},
		"ready again starts a new time": {
			{"ready", 1000, "", "ready", 1000, 1000},
			{"not_ready", 2000, "ready", "not_ready", 0, 2000},
			{"ready", 3000, "not_ready", "ready", 3000, 3000},
		},
		"an older check changes nothing and gives its own state": {
			{"ready", 2000, "", "ready", 2000, 2000},
			{"not_ready", 1000, "not_ready", "ready", 2000, 2000},
			{"not_ready", 2000, "not_ready", "ready", 2000, 2000},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			for i, s := range steps {
				before, err := store.NewSenderDomains(db).Save(ctx, senderKept(senderFound(ctx, s.found, s.atMs), 77))
				require.NoError(t, err)
				assert.Equal(t, s.before, before, "check %d", i+1)
				assert.Equal(t, []identity.SenderDomain{senderKept(senderFound(ctx, s.state, s.kept), s.since)},
					senderRows(ctx, t, db), "check %d", i+1)
			}
		})
	}

	t.Run("the findings are the last ones", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		senderPut(ctx, t, db, senderFound(ctx, "not_ready", 1000))
		d := senderFound(ctx, "not_ready", 2000)
		d.Findings = json.RawMessage(`[{"record":"spf","ok":false}]`)
		_, err := store.NewSenderDomains(db).Save(ctx, d)
		require.NoError(t, err)
		rows := senderRows(ctx, t, db)
		require.Len(t, rows, 1)
		assert.JSONEq(t, string(d.Findings), string(rows[0].Findings))
	})
	t.Run("two at the same moment leave one row, and one of them saw the change", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t, sessionConns)
		senderPut(ctx, t, db, senderKept(senderFound(ctx, "ready", 1000), 1000))
		var before [2]string
		save := func(i int) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				before[i], err = store.NewSenderDomains(db).Save(ctx, senderFound(ctx, "not_ready", 2000))
				return err
			}
		}
		sessionAtOnce(ctx, t, db, save(0), save(1))
		assert.ElementsMatch(t, []string{"ready", "not_ready"}, before[:])
		assert.Equal(t, []identity.SenderDomain{senderFound(ctx, "not_ready", 2000)}, senderRows(ctx, t, db))
	})
	t.Run("the later of two waits, and sees what the first one left", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t, sessionConns)
		senderPut(ctx, t, db, senderKept(senderFound(ctx, "ready", 1000), 1000))
		var before string
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			_, err := store.NewSenderDomains(db).Save(ctx, senderFound(ctx, "not_ready", 2000))
			return err
		}, func(ctx context.Context) (err error) {
			before, err = store.NewSenderDomains(db).Save(ctx, senderFound(ctx, "not_ready", 3000))
			return err
		})
		assert.Equal(t, "not_ready", before)
	})
	t.Run("two first checks at once leave the later one", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t, sessionConns)
		save := func(state string, atMs int64) func(ctx context.Context) error {
			return func(ctx context.Context) error {
				_, err := store.NewSenderDomains(db).Save(ctx, senderFound(ctx, state, atMs))
				return err
			}
		}
		sessionAtOnce(ctx, t, db, save("ready", 1000), save("not_ready", 2000))
		assert.Equal(t, []identity.SenderDomain{senderFound(ctx, "not_ready", 2000)}, senderRows(ctx, t, db))
	})
	t.Run("the same domain of another project is a row of its own", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		elsewhere := storetest.Project(t, db)
		senderPut(elsewhere, t, db, senderFound(elsewhere, "ready", 5000))
		before, err := store.NewSenderDomains(db).Save(ctx, senderFound(ctx, "not_ready", 1000))
		require.NoError(t, err)
		assert.Empty(t, before)
		assert.Equal(t, []identity.SenderDomain{senderFound(elsewhere, "ready", 5000)}, senderRows(elsewhere, t, db))
	})
}
