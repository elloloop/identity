package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// companyRow is a company in the project of ctx that somebody made at a time, changed by change. Its id begins with
// name, and ids are unique over all projects.
func companyRow(ctx context.Context, name string, madeAtMs int64, change ...func(*identity.Tenant)) identity.Tenant {
	projectID := identity.ProjectOf(ctx).ID
	row := identity.Tenant{
		ID: name + "-" + projectID, ProjectID: projectID, Name: name, Status: "claimed",
		CreatedAtMs: madeAtMs, UpdatedAtMs: madeAtMs,
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

func companyMadeBy(userID string) func(*identity.Tenant) {
	return func(row *identity.Tenant) { row.CreatedBy = userID }
}

func companyIn(status string) func(*identity.Tenant) {
	return func(row *identity.Tenant) { row.Status = status }
}

func companyAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.Tenant) {
	t.Helper()
	for _, row := range rows {
		require.NoError(t, store.NewTenants(db).Add(ctx, row))
	}
}

// companyRead returns a company that has to be there.
func companyRead(ctx context.Context, t *testing.T, db *store.DB, id string) identity.Tenant {
	t.Helper()
	row, err := store.NewTenants(db).ByID(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, row, "the company %s", id)
	return *row
}

func TestTenantsAdd(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	tenants := store.NewTenants(db)
	projectID := identity.ProjectOf(ctx).ID

	t.Run("every column", func(t *testing.T) {
		row := identity.Tenant{
			ID: identity.NewID(), ProjectID: projectID, Name: "Acme", PrimaryDomain: "acme.example", Status: "suspended",
			CreatedBy: "alice", CreatorOperatorKind: "tenant_operator", CreatedAtMs: 1000, UpdatedAtMs: 2000,
		}
		require.NoError(t, tenants.Add(ctx, row))
		assert.Equal(t, row, companyRead(ctx, t, db, row.ID))
	})

	t.Run("two of one name", func(t *testing.T) {
		one, two := companyRow(ctx, "Beta", 1000), companyRow(ctx, "Beta", 1000)
		one.ID, two.ID = identity.NewID(), identity.NewID()
		require.NoError(t, tenants.Add(ctx, one))
		require.NoError(t, tenants.Add(ctx, two))
	})

	t.Run("a status the table does not know", func(t *testing.T) {
		row := companyRow(ctx, "unknown", 1000, companyIn("active"))
		var pg *pgconn.PgError
		require.ErrorAs(t, tenants.Add(ctx, row), &pg)
		assert.Equal(t, "tenants_status_check", pg.ConstraintName)
	})

	t.Run("an id that is taken", func(t *testing.T) {
		row := companyRow(ctx, "taken", 1000)
		require.NoError(t, tenants.Add(ctx, row))
		require.Error(t, tenants.Add(ctx, row))
	})

	t.Run("a row of another project", func(t *testing.T) {
		row := companyRow(storetest.Project(t, db), "elsewhere", 1000)
		require.ErrorIs(t, tenants.Add(ctx, row), store.ErrOtherProject)
		none, err := store.One[string](ctx, db, `SELECT id FROM tenants WHERE id = $1`, row.ID)
		require.NoError(t, err)
		assert.Nil(t, none)
	})
}

func TestTenantsByID(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	acme := companyRow(ctx, "acme", 1000)
	companyAdd(ctx, t, db, acme)

	for name, test := range map[string]struct {
		ctx  context.Context
		id   string
		want *identity.Tenant
	}{
		"there":             {ctx, acme.ID, &acme},
		"unknown":           {ctx, "nobody", nil},
		"another project's": {storetest.Project(t, db), acme.ID, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := store.NewTenants(db).ByID(test.ctx, test.id)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestTenantsLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	tenants := store.NewTenants(db)
	acme, beta := companyRow(ctx, "acme", 1000), companyRow(ctx, "beta", 1000)
	elsewhere := storetest.Project(t, db)
	other := companyRow(elsewhere, "other", 1000)
	companyAdd(ctx, t, db, acme, beta)
	companyAdd(elsewhere, t, db, other)

	for name, test := range map[string]struct {
		ids  []string
		want []identity.Tenant
	}{
		"two named backwards": {[]string{beta.ID, acme.ID}, []identity.Tenant{acme, beta}},
		"one named twice":     {[]string{acme.ID, acme.ID}, []identity.Tenant{acme}},
		"unknown":             {[]string{"nobody", beta.ID}, []identity.Tenant{beta}},
		"another project's":   {[]string{other.ID, beta.ID}, []identity.Tenant{beta}},
		"none":                {nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				got, err := tenants.Lock(ctx, test.ids...)
				assert.Equal(t, test.want, got)
				return err
			}))
		})
	}

	t.Run("outside a transaction", func(t *testing.T) {
		_, err := tenants.Lock(ctx, acme.ID)
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})

	t.Run("a second transaction waits, and reads what the first wrote", func(t *testing.T) {
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			if _, err := tenants.Lock(ctx, beta.ID); err != nil {
				return err
			}
			_, err := tenants.Move(ctx, beta.ID, "claimed", "suspended", 2000)
			return err
		}, func(ctx context.Context) error {
			got, err := tenants.Lock(ctx, acme.ID, beta.ID)
			if assert.Len(t, got, 2) {
				assert.Equal(t, "suspended", got[1].Status)
			}
			return err
		})
	})

	t.Run("two transactions over the same two both end", func(t *testing.T) {
		for range 20 {
			sessionAtOnce(ctx, t, db, func(ctx context.Context) error {
				_, err := tenants.Lock(ctx, acme.ID, beta.ID)
				return err
			}, func(ctx context.Context) error {
				_, err := tenants.Lock(ctx, beta.ID, acme.ID)
				return err
			})
		}
	})
}

func TestTenantsPage(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	tenants := store.NewTenants(db)
	oldest, twin, other, newest := companyRow(ctx, "d", 1000), companyRow(ctx, "a", 2000), companyRow(ctx, "b", 2000), companyRow(ctx, "c", 3000)
	companyAdd(ctx, t, db, oldest, twin, other, newest)
	elsewhere := storetest.Project(t, db)
	companyAdd(elsewhere, t, db, companyRow(elsewhere, "e", 2500))

	for _, test := range []struct {
		name  string
		after *identity.Tenant
		limit int
		want  []identity.Tenant
	}{
		{"the first page is the newest, and ends between two of one millisecond", nil, 2, []identity.Tenant{newest, other}},
		{"the next begins after the last one shown", &other, 2, []identity.Tenant{twin, oldest}},
		{"a page that is not full", &twin, 2, []identity.Tenant{oldest}},
		{"past the end", &oldest, 2, []identity.Tenant{}},
		{"all of them, without another project's", nil, 10, []identity.Tenant{newest, other, twin, oldest}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var atMs int64
			var id string
			if test.after != nil {
				atMs, id = test.after.CreatedAtMs, test.after.ID
			}
			got, err := tenants.Page(ctx, atMs, id, test.limit)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

// TestTenantsPageWalksItsIndex reads the plan of a page among thousands of tenants of two projects: it comes out of
// the index of a project's tenants by when they were made, so a page costs what it holds.
func TestTenantsPageWalksItsIndex(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	for _, in := range []context.Context{ctx, elsewhere} {
		_, err := db.Exec(in, `
			INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
			SELECT $1::text || '-' || n, $1, 'Acme', 'claimed', n, n FROM generate_series(1, 3000) AS n`,
			identity.ProjectOf(in).ID)
		require.NoError(t, err)
	}
	_, err := db.Exec(ctx, `ANALYZE tenants`)
	require.NoError(t, err)

	project := identity.ProjectOf(ctx).ID
	for name, after := range map[string]struct {
		id   string
		atMs int64
	}{
		"the first page": {},
		"a later page":   {id: project + "-1500", atMs: 1500},
	} {
		t.Run(name, func(t *testing.T) {
			rows, err := db.Query(ctx, `EXPLAIN (COSTS OFF) `+store.TenantsPageQuery(), project, after.id, after.atMs, 50)
			require.NoError(t, err)
			plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
			require.NoError(t, err)
			assert.Contains(t, strings.Join(plan, "\n"), "tenants_project_created_idx")
		})
	}
}

func TestTenantsMove(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	tenants := store.NewTenants(db)
	acme := companyRow(ctx, "acme", 1000)
	beside := companyRow(ctx, "beside", 1000)
	companyAdd(ctx, t, db, acme, beside)

	t.Run("moved", func(t *testing.T) {
		got, err := tenants.Move(ctx, acme.ID, "claimed", "suspended", 2000)
		require.NoError(t, err)
		want := acme
		want.Status, want.UpdatedAtMs = "suspended", 2000
		assert.Equal(t, &want, got)
		assert.Equal(t, want, companyRead(ctx, t, db, acme.ID))
		assert.Equal(t, beside, companyRead(ctx, t, db, beside.ID), "no other one moves")
	})

	for name, test := range map[string]struct {
		ctx context.Context
		id  string
	}{
		"in another status": {ctx, acme.ID},
		"unknown":           {ctx, "nobody"},
		"another project's": {storetest.Project(t, db), beside.ID},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := tenants.Move(test.ctx, test.id, "claimed", "latent", 3000)
			require.NoError(t, err)
			assert.Nil(t, got)
		})
	}

	t.Run("two at once move it once", func(t *testing.T) {
		moved := make([]*identity.Tenant, 2)
		move := func(i int) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				moved[i], err = tenants.Move(ctx, beside.ID, "claimed", "suspended", 4000)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, move(0), move(1))
		assert.NotEqual(t, moved[0] == nil, moved[1] == nil, "one of the two moved it")
	})
}

func TestTenantsMadeSince(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	tenants := store.NewTenants(db)
	elsewhere := storetest.Project(t, db)
	companyAdd(ctx, t, db,
		companyRow(ctx, "older", 999, companyMadeBy("alice")),
		companyRow(ctx, "exactly", 1000, companyMadeBy("alice")),
		companyRow(ctx, "stopped", 1001, companyMadeBy("alice"), companyIn("suspended")),
		companyRow(ctx, "bobs", 1001, companyMadeBy("bob")),
		companyRow(ctx, "staffs", 1001),
	)
	companyAdd(elsewhere, t, db, companyRow(elsewhere, "there", 1001, companyMadeBy("alice")))

	for name, test := range map[string]struct {
		userID  string
		sinceMs int64
		want    int
	}{
		"none":                               {"carol", 0, 0},
		"without the older one":              {"alice", 1000, 2},
		"all of one account":                 {"alice", 0, 3},
		"after the last":                     {"alice", 1002, 0},
		"those nobody made belong to nobody": {"", 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			made, err := tenants.MadeSince(ctx, test.userID, test.sinceMs)
			require.NoError(t, err)
			assert.Equal(t, test.want, made)
		})
	}
}
