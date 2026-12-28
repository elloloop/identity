package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const projectsNowMs = 5_000

// projectsRoom gives a test connections of its own: its transactions are open within each other.
func projectsRoom(config *pgxpool.Config) { config.MaxConns = 8 }

// projectsLimited is ctx for a call that would otherwise wait for ever where it is wrong.
func projectsLimited(ctx context.Context, t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func projectsExec(ctx context.Context, t *testing.T, db *store.DB, sql string, args ...any) {
	t.Helper()
	_, err := db.Exec(ctx, sql, args...)
	require.NoError(t, err)
}

// projectsWouldWait says whether a call in a transaction of its own has to wait for a lock.
func projectsWouldWait(ctx context.Context, t *testing.T, db *store.DB, do func(ctx context.Context) error) bool {
	t.Helper()
	err := db.InTx(projectsLimited(ctx, t), func(ctx context.Context) error {
		if _, err := db.Exec(ctx, `SET LOCAL lock_timeout = '50ms'`); err != nil {
			return err
		}
		return do(ctx)
	})
	const lockNotAvailable = "55P03"
	if failed, is := errors.AsType[*pgconn.PgError](err); is && failed.Code == lockNotAvailable {
		return true
	}
	require.NoError(t, err)
	return false
}

// projectsUntilItWaits returns once a connection waits for a lock.
func projectsUntilItWaits(ctx context.Context, t *testing.T, db *store.DB, pid int) {
	t.Helper()
	ctx = projectsLimited(ctx, t)
	for waits := false; !waits; {
		require.NoError(t, db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE pid = $1 AND NOT granted)`, pid).Scan(&waits))
	}
}

// projectsRace holds the row of a project by hold in one transaction, starts another that takes it by take, writes the
// settings once that one waits, and returns what it read then.
func projectsRace(ctx context.Context, t *testing.T, db *store.DB, take func(ctx context.Context, id string) (*store.ProjectRow, error)) *store.ProjectRow {
	t.Helper()
	projects, id := store.NewProjects(db), identity.ProjectOf(ctx).ID
	started, read := make(chan int, 1), make(chan error, 1)
	var got *store.ProjectRow
	require.NoError(t, db.InTx(ctx, func(first context.Context) error {
		row, err := projects.Lock(first, id)
		require.NoError(t, err)
		require.NotNil(t, row)
		go func() {
			read <- db.InTx(projectsLimited(ctx, t), func(second context.Context) error {
				var pid int
				if err := db.QueryRow(second, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
					close(started)
					return err
				}
				started <- pid
				var err error
				got, err = take(second, id)
				return err
			})
		}()
		pid, ok := <-started
		require.True(t, ok, "the second transaction did not start")
		projectsUntilItWaits(ctx, t, db, pid)
		saved, err := projects.Save(first, id, row.ConfigVersion, `{"a":2}`, projectsNowMs)
		require.NoError(t, err)
		require.NotNil(t, saved)
		return nil
	}))
	require.NoError(t, <-read)
	return got
}

func TestProjectsByID(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	projects, id := store.NewProjects(db), identity.ProjectOf(ctx).ID

	projectsExec(ctx, t, db, `UPDATE projects SET name = 'Beta', status = 'suspended', config_json = '{"a":{"b":1}}', config_version = 7 WHERE id = $1`, id)
	row, err := projects.ByID(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, &store.ProjectRow{ID: id, Name: "Beta", Status: "suspended", ConfigJSON: `{"a": {"b": 1}}`, ConfigVersion: 7}, row,
		"also one that is suspended")

	row, err = projects.ByID(ctx, "nobody")
	require.NoError(t, err)
	assert.Nil(t, row)

	row, err = projects.ByID(t.Context(), id)
	require.NoError(t, err)
	assert.NotNil(t, row, "a request has no project in its context until this has found it")
}

func TestProjectsShare(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, projectsRoom)
	projects := store.NewProjects(db)

	t.Run("two hold at once, and a write waits for both", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		id := identity.ProjectOf(ctx).ID
		writeWaits := func() bool {
			return projectsWouldWait(ctx, t, db, func(ctx context.Context) error {
				_, err := projects.Lock(ctx, id)
				return err
			})
		}
		require.False(t, writeWaits())
		require.NoError(t, db.InTx(ctx, func(first context.Context) error {
			row, err := projects.Share(first, id)
			require.NoError(t, err)
			require.NotNil(t, row)
			require.NoError(t, db.InTx(projectsLimited(ctx, t), func(second context.Context) error {
				again, err := projects.Share(second, id)
				require.NoError(t, err)
				assert.Equal(t, row, again)
				assert.True(t, writeWaits())
				return nil
			}))
			assert.True(t, writeWaits(), "the first still holds it")
			return nil
		}))
		assert.False(t, writeWaits())
	})
	t.Run("what a write committed just before is what is read", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		row := projectsRace(ctx, t, db, projects.Share)
		require.NotNil(t, row)
		assert.EqualValues(t, 1, row.ConfigVersion)
		assert.JSONEq(t, `{"a":2}`, row.ConfigJSON)
	})
	t.Run("nobody", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			row, err := projects.Share(ctx, "nobody")
			assert.Nil(t, row)
			return err
		}))
	})
	t.Run("outside a transaction", func(t *testing.T) {
		row, err := projects.Share(ctx, identity.ProjectOf(ctx).ID)
		require.ErrorIs(t, err, store.ErrNoTransaction)
		assert.Nil(t, row)
	})
}

func TestProjectsLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, projectsRoom)
	projects := store.NewProjects(db)

	t.Run("a second waits and then sees the first one's write", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		row := projectsRace(ctx, t, db, projects.Lock)
		require.NotNil(t, row)
		assert.EqualValues(t, 1, row.ConfigVersion)
		assert.JSONEq(t, `{"a":2}`, row.ConfigJSON)
	})
	t.Run("a new account of the project does not wait", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		require.NoError(t, db.InTx(ctx, func(first context.Context) error {
			row, err := projects.Lock(first, identity.ProjectOf(ctx).ID)
			require.NoError(t, err)
			require.NotNil(t, row)
			assert.False(t, projectsWouldWait(ctx, t, db, func(second context.Context) error {
				storetest.Accounts(second, t, db, 1)
				return nil
			}))
			return nil
		}))
	})
	t.Run("another project's write does not wait", func(t *testing.T) {
		ctx, other := storetest.Project(t, db), storetest.Project(t, db)
		require.NoError(t, db.InTx(ctx, func(first context.Context) error {
			_, err := projects.Lock(first, identity.ProjectOf(ctx).ID)
			require.NoError(t, err)
			assert.False(t, projectsWouldWait(other, t, db, func(second context.Context) error {
				_, err := projects.Lock(second, identity.ProjectOf(other).ID)
				return err
			}))
			return nil
		}))
	})
	t.Run("nobody", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			row, err := projects.Lock(ctx, "nobody")
			assert.Nil(t, row)
			return err
		}))
	})
	t.Run("outside a transaction", func(t *testing.T) {
		row, err := projects.Lock(ctx, identity.ProjectOf(ctx).ID)
		require.ErrorIs(t, err, store.ErrNoTransaction)
		assert.Nil(t, row)
	})
}

func TestProjectsLive(t *testing.T) {
	t.Parallel()
	// The database the tests share has projects of others in it.
	config, err := pgxpool.ParseConfig(storetest.DSN(t))
	require.NoError(t, err)
	config.PrepareConn = store.PrepareConn
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	db := store.New(pool)
	projects := store.NewProjects(db)

	live, err := projects.Live(t.Context())
	require.NoError(t, err)
	assert.Empty(t, live)

	add := func(id, status string) {
		projectsExec(store.AboveProjects(t.Context()), t, db, `INSERT INTO projects (id, storage_scope_id, name, status, config_json, config_version, created_at_ms, updated_at_ms)
			VALUES ($1, $1, 'Acme', $2, '{"a":1}', 3, 1, 1)`, id, status)
	}
	add("c", "active")
	add("a", "active")
	add("b", "suspended")
	live, err = projects.Live(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []store.ProjectRow{
		{ID: "a", Name: "Acme", Status: "active", ConfigJSON: `{"a": 1}`, ConfigVersion: 3},
		{ID: "c", Name: "Acme", Status: "active", ConfigJSON: `{"a": 1}`, ConfigVersion: 3},
	}, live)
}

func TestProjectsSave(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	projects := store.NewProjects(db)

	t.Run("written, and the version is one higher", func(t *testing.T) {
		t.Parallel()
		ctx, other := storetest.Project(t, db), storetest.Project(t, db)
		id := identity.ProjectOf(ctx).ID
		projectsExec(ctx, t, db, `UPDATE projects SET name = 'Beta', status = 'suspended', config_version = 4 WHERE id = $1`, id)

		saved, err := projects.Save(ctx, id, 4, `{"a":2}`, projectsNowMs)
		require.NoError(t, err)
		assert.Equal(t, &store.ProjectRow{ID: id, Name: "Beta", Status: "suspended", ConfigJSON: `{"a": 2}`, ConfigVersion: 5}, saved,
			"the name and the status stay")
		stored, err := projects.ByID(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, saved, stored)
		var updatedAtMs int64
		require.NoError(t, db.QueryRow(ctx, `SELECT updated_at_ms FROM projects WHERE id = $1`, id).Scan(&updatedAtMs))
		assert.EqualValues(t, projectsNowMs, updatedAtMs)

		untouched, err := projects.ByID(other, identity.ProjectOf(other).ID)
		require.NoError(t, err)
		assert.Equal(t, "{}", untouched.ConfigJSON)
		assert.Zero(t, untouched.ConfigVersion)
	})
	t.Run("an old version writes nothing", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		id := identity.ProjectOf(ctx).ID
		before, err := projects.Save(ctx, id, 0, `{"a":1}`, projectsNowMs)
		require.NoError(t, err)
		for _, was := range []int64{0, 2} {
			saved, err := projects.Save(ctx, id, was, `{"a":2}`, projectsNowMs+1)
			require.NoError(t, err)
			assert.Nil(t, saved)
		}
		stored, err := projects.ByID(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, before, stored)
	})
	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		saved, err := projects.Save(storetest.Project(t, db), "nobody", 0, `{}`, projectsNowMs)
		require.NoError(t, err)
		assert.Nil(t, saved)
	})
	t.Run("two at once write one", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		id := identity.ProjectOf(ctx).ID
		var both sync.WaitGroup
		start := make(chan struct{})
		saved, errs := make([]*store.ProjectRow, 2), make([]error, 2)
		for i, config := range []string{`{"a":1}`, `{"a":2}`} {
			both.Go(func() {
				<-start
				saved[i], errs[i] = projects.Save(ctx, id, 0, config, projectsNowMs)
			})
		}
		close(start)
		both.Wait()
		require.NoError(t, errors.Join(errs...))
		require.NotEqual(t, saved[0] == nil, saved[1] == nil, "one of them wrote")
		winner := saved[0]
		if winner == nil {
			winner = saved[1]
		}
		stored, err := projects.ByID(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, winner, stored)
		assert.EqualValues(t, 1, stored.ConfigVersion)
	})
}

// Whoever wrote the settings by another statement would pass every check there is of them.
func TestOneWriterOfSettings(t *testing.T) {
	t.Parallel()
	writes := regexp.MustCompile(`(?i)\bconfig_json\s*=`)
	written := map[string]int{}
	for _, dir := range []string{".", filepath.Join("..", "repo")} {
		require.NoError(t, filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			source, err := os.ReadFile(path)
			if n := len(writes.FindAll(source, -1)); n > 0 {
				written[filepath.ToSlash(path)] = n
			}
			return err
		}))
	}
	assert.Equal(t, map[string]int{"projects.go": 1}, written, "only Projects.Save sets the settings of a project that is there")
}

// projectsCompany adds a company to the project of ctx, in a state, and returns its id.
func projectsCompany(ctx context.Context, t *testing.T, db *store.DB, status string) string {
	t.Helper()
	id := identity.NewID()
	projectsExec(ctx, t, db, `INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, 'Acme', $3, 1, 1)`,
		id, identity.ProjectOf(ctx).ID, status)
	return id
}

// projectsRule gives a company a rule that takes what the project allows, with what change does to it.
func projectsRule(ctx context.Context, t *testing.T, db *store.DB, tenantID string, change func(*identity.TenantRule)) {
	t.Helper()
	rule := identity.TenantRule{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID,
		Members: json.RawMessage(`{}`), Guests: json.RawMessage(`{}`), GuestsAllowed: true, GuestsElsewhere: identity.GuestsElsewhereAnywhere,
		GuestsElsewhereTenantIDs: []string{}, BreakGlassUserIDs: []string{}, AddressWays: []string{}, AddressProviders: []string{},
		NonHuman: json.RawMessage(`{}`), Programs: json.RawMessage(`{}`), Groups: json.RawMessage(`[]`), AdminsMayChange: []string{},
		Version: 1, UpdatedBy: "alice", UpdatedAtMs: 1,
	}
	change(&rule)
	require.NoError(t, store.Insert(ctx, db, "tenant_rules", rule))
}

// projectsConnect gives a company a sign-in of its own for one of its domains.
func projectsConnect(ctx context.Context, t *testing.T, db *store.DB, tenantID, domainID, state string) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "sign_in_connections", identity.SignInConnection{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Name: "Acme", Protocol: "oidc",
		Settings: json.RawMessage(`{}`), State: state, DomainID: domainID, Version: 1, CreatedBy: "alice", CreatedAtMs: 1,
	}))
}

func TestProjectsDoors(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	projects := store.NewProjects(db)
	doors := func(ctx context.Context, t *testing.T) []store.CompanyDoors {
		t.Helper()
		found, err := projects.Doors(ctx)
		require.NoError(t, err)
		return found
	}

	t.Run("no companies", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, doors(storetest.Project(t, db), t))
	})
	t.Run("three with no rule are one row, whatever state they are in", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		for _, status := range []string{"claimed", "latent", "suspended"} {
			projectsCompany(ctx, t, db, status)
		}
		assert.Equal(t, []store.CompanyDoors{{Companies: 3}}, doors(ctx, t))
	})
	t.Run("two with one rule are one row", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		for _, members := range []string{`{"two_steps":true,"ways":["passkey"]}`, `{ "ways": ["passkey"], "two_steps": true }`} {
			projectsRule(ctx, t, db, projectsCompany(ctx, t, db, "claimed"), func(rule *identity.TenantRule) {
				rule.Members, rule.Guests = json.RawMessage(members), json.RawMessage(`{"ways":["password"]}`)
				rule.Ours, rule.Children = json.RawMessage(`{"ways":["company"]}`), json.RawMessage(`{"ways":["provider"]}`)
				rule.AddressWays, rule.AddressProviders = []string{"email_code", "provider"}, []string{"google"}
				rule.Groups = json.RawMessage(`[{"group_id":"nurses","rule":{"ways":["passkey"]}}]`)
			})
		}
		found := doors(ctx, t)
		require.Len(t, found, 1)
		one := found[0]
		assert.JSONEq(t, `{"ways":["passkey"],"two_steps":true}`, string(one.Members))
		assert.JSONEq(t, `{"ways":["password"]}`, string(one.Guests))
		assert.JSONEq(t, `{"ways":["company"]}`, string(one.Ours))
		assert.JSONEq(t, `{"ways":["provider"]}`, string(one.Children))
		assert.JSONEq(t, `[{"group_id":"nurses","rule":{"ways":["passkey"]}}]`, string(one.Groups))
		one.Members, one.Guests, one.Ours, one.Children, one.Groups = nil, nil, nil, nil, nil
		assert.Equal(t, store.CompanyDoors{
			Own: true, GuestsAllowed: true, AddressWays: []string{"email_code", "provider"}, AddressProviders: []string{"google"}, Companies: 2,
		}, one)
	})
	t.Run("what is no part of a door makes no other row", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		projectsRule(ctx, t, db, projectsCompany(ctx, t, db, "claimed"), func(*identity.TenantRule) {})
		projectsRule(ctx, t, db, projectsCompany(ctx, t, db, "claimed"), func(rule *identity.TenantRule) {
			rule.Version, rule.PasswordMinLength, rule.GuestsElsewhere = 5, 14, identity.GuestsElsewhereNowhere
		})
		projectsRule(ctx, t, db, projectsCompany(ctx, t, db, "claimed"), func(rule *identity.TenantRule) { rule.GuestsAllowed = false })
		counts := map[bool]int{}
		for _, one := range doors(ctx, t) {
			counts[one.GuestsAllowed] = one.Companies
			assert.Nil(t, one.Ours)
			assert.Nil(t, one.Children)
		}
		assert.Equal(t, map[bool]int{true: 2, false: 1}, counts)
	})
	t.Run("connections", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		none, draft, off, one, two := projectsCompany(ctx, t, db, "claimed"), projectsCompany(ctx, t, db, "claimed"),
			projectsCompany(ctx, t, db, "claimed"), projectsCompany(ctx, t, db, "claimed"), projectsCompany(ctx, t, db, "claimed")
		projectsRule(ctx, t, db, none, func(*identity.TenantRule) {})
		projectsConnect(ctx, t, db, draft, "", "draft")
		projectsConnect(ctx, t, db, off, "", "off")
		projectsConnect(ctx, t, db, one, "", "on")
		projectsConnect(ctx, t, db, two, "first", "on")
		projectsConnect(ctx, t, db, two, "second", "on")
		counts := map[[2]bool]int{}
		for _, one := range doors(ctx, t) {
			counts[[2]bool{one.Own, one.Connected}] = one.Companies
		}
		assert.Equal(t, map[[2]bool]int{
			{true, false}:  1,
			{false, false}: 2, // with a draft, and with one that is off
			{false, true}:  2, // with one, and with two, which count once
		}, counts)
	})
	t.Run("another project's are left out", func(t *testing.T) {
		t.Parallel()
		ctx, other := storetest.Project(t, db), storetest.Project(t, db)
		projectsCompany(ctx, t, db, "claimed")
		projectsConnect(other, t, db, projectsCompany(other, t, db, "claimed"), "", "on")
		projectsRule(other, t, db, projectsCompany(other, t, db, "claimed"), func(*identity.TenantRule) {})
		assert.Equal(t, []store.CompanyDoors{{Companies: 1}}, doors(ctx, t))
	})
}

func TestProjectsHasNames(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	projects := store.NewProjects(db)
	add := func(ctx context.Context, t *testing.T, state string) {
		t.Helper()
		storetest.Accounts(ctx, t, db, 1)
		require.NoError(t, store.Insert(ctx, db, "identifiers", identity.Identifier{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: storetest.AccountID(ctx, 1), Kind: identity.KindEmail,
			Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example", Use: identity.ForSignIn, State: state, AddedAtMs: 1,
		}))
	}
	for _, tc := range []struct {
		name  string
		setUp func(ctx context.Context, t *testing.T)
		has   bool
	}{
		{"none", func(context.Context, *testing.T) {}, false},
		{"one", func(ctx context.Context, t *testing.T) {
			t.Helper()
			add(ctx, t, identity.IdentifierActive)
		}, true},
		{"one taken back", func(ctx context.Context, t *testing.T) {
			t.Helper()
			add(ctx, t, identity.IdentifierTakenBack)
		}, true},
		{"another project's", func(_ context.Context, t *testing.T) {
			t.Helper()
			add(storetest.Project(t, db), t, identity.IdentifierActive)
		}, false},
		{"one that a company keeps for nobody", func(ctx context.Context, t *testing.T) {
			t.Helper()
			nobodysKeep(ctx, t, db, nobodysRow(ctx, projectsCompany(ctx, t, db, "claimed"), "support@acme.example"))
		}, true},
		{"one that another project's company keeps", func(_ context.Context, t *testing.T) {
			t.Helper()
			ctx := storetest.Project(t, db)
			nobodysKeep(ctx, t, db, nobodysRow(ctx, projectsCompany(ctx, t, db, "claimed"), "support@acme.example"))
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			tc.setUp(ctx, t)
			has, err := projects.HasNames(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.has, has)
		})
	}
}

func TestProjectsVerifiedHosts(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	projects, id, other := store.NewProjects(db), identity.ProjectOf(ctx).ID, storetest.Project(t, db)
	add := func(ctx context.Context, hostname string, verifiedAtMs int64) {
		projectsExec(ctx, t, db, `INSERT INTO project_auth_domains (id, project_id, hostname, verified_at_ms, created_at_ms) VALUES ($1, $2, $3, $4, 1)`,
			identity.NewID(), identity.ProjectOf(ctx).ID, hostname, verifiedAtMs)
	}
	hosts, err := projects.VerifiedHosts(ctx, id)
	require.NoError(t, err)
	assert.Empty(t, hosts)

	// A host is one project's in the whole database, so each has the project's id in it.
	add(ctx, "sign-in."+id+".example.com", 2)
	add(ctx, "ID."+strings.ToUpper(id)+".Example.com", 1)
	add(ctx, "new."+id+".example.com", 0)
	add(other, identity.ProjectOf(other).ID+".example.com", 1)
	hosts, err = projects.VerifiedHosts(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, []string{"id." + id + ".example.com", "sign-in." + id + ".example.com"}, hosts)
}
