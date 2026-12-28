package store_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// adminExec writes what a test needs in the project of ctx, which is $1.
func adminExec(ctx context.Context, t *testing.T, db *store.DB, sql string, args ...any) {
	t.Helper()
	_, err := db.Exec(ctx, sql, append([]any{identity.ProjectOf(ctx).ID}, args...)...)
	require.NoError(t, err)
}

// adminAddress gives an account an address.
func adminAddress(ctx context.Context, t *testing.T, db *store.DB, userID, address, state string, main bool, provedAtMs int64) {
	t.Helper()
	adminExec(ctx, t, db, `
		INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, is_main, state, added_at_ms, proved_at_ms)
		VALUES ($2, $1, $3, 'email', $4, $4, substring($4::text from '[^@]*$'), $5, $6, 1, $7)`,
		identity.NewID(), userID, address, main, state, provedAtMs)
}

// adminMachine adds a non-human identity, which belongs to a person or is a tenant's own.
func adminMachine(ctx context.Context, t *testing.T, db *store.DB, name, ownerUserID, ownerTenantID string) string {
	t.Helper()
	id := identity.ProjectOf(ctx).ID + "/" + name
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
		if _, err := db.Exec(ctx, `
			INSERT INTO users (id, project_id, name, identity_kind, owner_user_id, created_at_ms, updated_at_ms)
			VALUES ($2, $1, $3, 'non_human', $4, 1, 1)`, identity.ProjectOf(ctx).ID, id, name, ownerUserID); err != nil {
			return err
		}
		_, err := db.Exec(ctx, `INSERT INTO non_human_identity_states (project_id, identity_id, owner_tenant_id) VALUES ($1, $2, $3)`,
			identity.ProjectOf(ctx).ID, id, ownerTenantID)
		return err
	}))
	return id
}

// adminGrants gives the role to accounts, one millisecond after another.
func adminGrants(ctx context.Context, t *testing.T, admins *store.PlatformAdmins, userIDs ...string) {
	t.Helper()
	for i, id := range userIDs {
		added, err := admins.Grant(ctx, id, "", int64(i+1))
		require.NoError(t, err)
		require.True(t, added)
	}
}

// adminIDs is who has the role, the first given first.
func adminIDs(ctx context.Context, t *testing.T, admins *store.PlatformAdmins) []string {
	t.Helper()
	list, err := admins.List(ctx)
	require.NoError(t, err)
	ids := make([]string, len(list))
	for i, admin := range list {
		ids[i] = admin.UserID
	}
	return ids
}

// adminAtOnce runs do for each of some accounts, each in a transaction of its own and all from the same moment, and
// returns how many were told yes.
func adminAtOnce(ctx context.Context, t *testing.T, db *store.DB, userIDs []string, do func(ctx context.Context, userID string) (bool, error)) int {
	t.Helper()
	var (
		callers sync.WaitGroup
		yes     atomic.Int64
		start   = make(chan struct{})
	)
	for _, id := range userIDs {
		callers.Go(func() {
			<-start
			assert.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				ok, err := do(ctx, id)
				if ok {
					yes.Add(1)
				}
				return err
			}))
		})
	}
	close(start)
	callers.Wait()
	return int(yes.Load())
}

// adminWaits says whether somebody waits for the transaction that holder is inside of.
func adminWaits(holder, ctx context.Context, t *testing.T, db *store.DB) bool {
	t.Helper()
	var pid int32
	if !assert.NoError(t, db.QueryRow(holder, `SELECT pg_backend_pid()`).Scan(&pid)) {
		return false
	}
	var waits bool
	err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
	return assert.NoError(t, err) && waits
}

func TestPlatformAdminsHold(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	admins := store.NewPlatformAdmins(db)
	storetest.Accounts(ctx, t, db, 1)
	require.ErrorIs(t, admins.Hold(ctx), store.ErrNoTransaction)

	var second sync.WaitGroup
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		require.NoError(t, admins.Hold(inside))
		require.NoError(t, admins.Hold(inside), "a transaction does not wait for itself")
		second.Go(func() {
			assert.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				first, err := admins.GrantFirst(ctx, storetest.AccountID(ctx, 1), 2)
				assert.False(t, first, "it waited, and saw what the one before it wrote")
				return err
			}))
		})
		require.Eventually(t, func() bool { return adminWaits(inside, ctx, t, db) }, 10*time.Second, 5*time.Millisecond)

		elsewhere := storetest.Project(t, db)
		require.NoError(t, db.InTx(elsewhere, admins.Hold), "another project does not wait")
		_, err := admins.Grant(inside, storetest.AccountID(ctx, 1), "", 1)
		return err
	}))
	second.Wait()
}

func TestPlatformAdminsHas(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	admins := store.NewPlatformAdmins(db)
	storetest.Accounts(ctx, t, db, 2)
	elsewhere := storetest.Project(t, db)
	adminGrants(ctx, t, admins, storetest.AccountID(ctx, 1))

	for name, test := range map[string]struct {
		ctx    context.Context
		userID string
		want   bool
	}{
		"has it":               {ctx, storetest.AccountID(ctx, 1), true},
		"does not":             {ctx, storetest.AccountID(ctx, 2), false},
		"no account":           {ctx, "nobody", false},
		"from another project": {elsewhere, storetest.AccountID(ctx, 1), false},
	} {
		t.Run(name, func(t *testing.T) {
			has, err := admins.Has(test.ctx, test.userID)
			require.NoError(t, err)
			assert.Equal(t, test.want, has)
		})
	}
}

func TestPlatformAdminsCandidate(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	admins := store.NewPlatformAdmins(db)
	storetest.Accounts(ctx, t, db, 8)
	account := func(n int) string { return storetest.AccountID(ctx, n) }
	elsewhere := storetest.Project(t, db)
	storetest.Accounts(elsewhere, t, db, 1)

	adminAddress(ctx, t, db, account(1), "alice@acme.example", "active", true, 5)
	adminAddress(ctx, t, db, account(2), "bob@acme.example", "active", true, 0)
	adminExec(ctx, t, db, `INSERT INTO guardian_edges (project_id, guardian_user_id, child_user_id, created_at_ms) VALUES ($1, $2, $3, 1)`,
		account(1), account(3))
	adminExec(ctx, t, db, `UPDATE users SET managed_by_tenant_id = 'acme' WHERE project_id = $1 AND id = $2`, account(4))
	adminExec(ctx, t, db, `UPDATE users SET status = 'deactivated', is_anonymous = true WHERE project_id = $1 AND id = $2`, account(5))
	adminAddress(ctx, t, db, account(6), "carol@acme.example", "taken_back", false, 5)
	adminAddress(ctx, t, db, account(7), "dave@acme.example", "active", false, 5)
	adminExec(ctx, t, db, `UPDATE identifiers SET use = 'recovery' WHERE project_id = $1 AND user_id = $2`, account(7))
	adminExec(ctx, t, db, `
		INSERT INTO identifiers (id, project_id, user_id, kind, value, state, added_at_ms, proved_at_ms)
		VALUES ($2, $1, $3, 'phone', '+15550100', 'active', 1, 5)`, identity.NewID(), account(8))
	mine := adminMachine(ctx, t, db, "backup", account(1), "")
	theirs := adminMachine(ctx, t, db, "payroll", "", "acme")

	person := func(n int, change func(*store.AdminCandidate)) *store.AdminCandidate {
		c := &store.AdminCandidate{UserID: account(n), Kind: "human", Status: "active"}
		change(c)
		return c
	}
	for name, test := range map[string]struct {
		userID string
		want   *store.AdminCandidate
	}{
		"a person":                             {account(1), person(1, func(c *store.AdminCandidate) { c.Proved = true })},
		"an address nobody proved":             {account(2), person(2, func(*store.AdminCandidate) {})},
		"a child":                              {account(3), person(3, func(c *store.AdminCandidate) { c.Child = true })},
		"one a tenant made":                    {account(4), person(4, func(c *store.AdminCandidate) { c.ManagedBy = "acme" })},
		"a visitor who is switched off":        {account(5), person(5, func(c *store.AdminCandidate) { c.Status, c.Anonymous = "deactivated", true })},
		"an address that was taken back":       {account(6), person(6, func(*store.AdminCandidate) {})},
		"an address that only recovers":        {account(7), person(7, func(*store.AdminCandidate) {})},
		"a proved phone is no address":         {account(8), person(8, func(*store.AdminCandidate) {})},
		"a non-human identity of a person":     {mine, &store.AdminCandidate{UserID: mine, Kind: "non_human", Status: "active", OwnerUserID: account(1)}},
		"a non-human identity of a tenant":     {theirs, &store.AdminCandidate{UserID: theirs, Kind: "non_human", Status: "active", OwnerTenantID: "acme"}},
		"no account":                           {"nobody", nil},
		"an account of another project":        {storetest.AccountID(elsewhere, 1), nil},
		"an id that is empty names no account": {"", nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := admins.Candidate(ctx, test.userID)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}

	t.Run("a second transaction waits and sees what the first wrote", func(t *testing.T) {
		var second sync.WaitGroup
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			_, err := admins.Candidate(inside, account(1))
			require.NoError(t, err)
			second.Go(func() {
				assert.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
					got, err := admins.Candidate(ctx, account(1))
					if assert.NotNil(t, got) {
						assert.Equal(t, "deactivated", got.Status)
						assert.False(t, got.Proved, "the address was taken back while it waited")
					}
					return err
				}))
			})
			require.Eventually(t, func() bool { return adminWaits(inside, ctx, t, db) }, 10*time.Second, 5*time.Millisecond)
			adminExec(inside, t, db, `UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2`, account(1))
			adminExec(inside, t, db, `UPDATE identifiers SET state = 'taken_back' WHERE project_id = $1 AND user_id = $2`, account(1))
			return nil
		}))
		second.Wait()
	})
}

func TestPlatformAdminsGrantFirst(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	admins := store.NewPlatformAdmins(db)
	storetest.Accounts(ctx, t, db, 10)
	first := func(ctx context.Context, userID string) (added bool, err error) {
		err = db.InTx(ctx, func(ctx context.Context) (err error) {
			added, err = admins.GrantFirst(ctx, userID, 7)
			return err
		})
		return added, err
	}

	t.Run("needs a transaction", func(t *testing.T) {
		_, err := admins.GrantFirst(ctx, storetest.AccountID(ctx, 1), 7)
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
	t.Run("none there", func(t *testing.T) {
		added, err := first(ctx, storetest.AccountID(ctx, 1))
		require.NoError(t, err)
		assert.True(t, added)
		list, err := admins.List(ctx)
		require.NoError(t, err)
		assert.Equal(t, []store.PlatformAdmin{{UserID: storetest.AccountID(ctx, 1), CreatedAtMs: 7}}, list)
	})
	t.Run("one there", func(t *testing.T) {
		for _, n := range []int{1, 2} {
			added, err := first(ctx, storetest.AccountID(ctx, n))
			require.NoError(t, err)
			assert.False(t, added)
		}
		assert.Equal(t, []string{storetest.AccountID(ctx, 1)}, adminIDs(ctx, t, admins))
	})
	t.Run("one in another project", func(t *testing.T) {
		elsewhere := storetest.Project(t, db)
		storetest.Accounts(elsewhere, t, db, 1)
		added, err := first(elsewhere, storetest.AccountID(elsewhere, 1))
		require.NoError(t, err)
		assert.True(t, added)
	})
	t.Run("many at once give it to one", func(t *testing.T) {
		together := storetest.Project(t, db)
		storetest.Accounts(together, t, db, 10)
		ids := make([]string, 10)
		for i := range ids {
			ids[i] = storetest.AccountID(together, i+1)
		}
		assert.Equal(t, 1, adminAtOnce(together, t, db, ids, func(ctx context.Context, userID string) (bool, error) {
			return admins.GrantFirst(ctx, userID, 7)
		}))
		assert.Len(t, adminIDs(together, t, admins), 1)
	})
}

func TestPlatformAdminsGrant(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	admins := store.NewPlatformAdmins(db)
	storetest.Accounts(ctx, t, db, 3)
	alice, bob, carol := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2), storetest.AccountID(ctx, 3)

	added, err := admins.Grant(ctx, bob, alice, 5)
	require.NoError(t, err)
	assert.True(t, added)

	added, err = admins.Grant(ctx, bob, carol, 9)
	require.NoError(t, err)
	assert.False(t, added)
	list, err := admins.List(ctx)
	require.NoError(t, err)
	assert.Equal(t, []store.PlatformAdmin{{UserID: bob, GrantedBy: alice, CreatedAtMs: 5}}, list, "who gave it first, and when, stays")

	_, err = admins.Grant(ctx, "nobody", alice, 5)
	require.Error(t, err)
}

func TestPlatformAdminsRevoke(t *testing.T) {
	t.Parallel()
	db, first := storetest.New(t)
	admins := store.NewPlatformAdmins(db)
	revoke := func(ctx context.Context, userID string) (had, last bool, err error) {
		err = db.InTx(ctx, func(ctx context.Context) (err error) {
			had, last, err = admins.Revoke(ctx, userID)
			return err
		})
		return had, last, err
	}

	t.Run("needs a transaction", func(t *testing.T) {
		_, _, err := admins.Revoke(first, "nobody")
		require.ErrorIs(t, err, store.ErrNoTransaction)

		ctx := storetest.Project(t, db)
		storetest.Accounts(ctx, t, db, 1)
		adminGrants(ctx, t, admins, storetest.AccountID(ctx, 1))
		_, err = admins.IsLast(ctx, storetest.AccountID(ctx, 1))
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})

	for name, test := range map[string]struct {
		// who has the role beside Alice, who always has it; and from whom it is taken.
		with      func(ctx context.Context, t *testing.T) []string
		from      func(ctx context.Context, others []string) string
		had, last bool
	}{
		"one of two people": {
			with: func(ctx context.Context, _ *testing.T) []string { return []string{storetest.AccountID(ctx, 2)} },
			had:  true,
		},
		"the last person": {
			with: func(context.Context, *testing.T) []string { return nil },
			had:  true, last: true,
		},
		"the last person beside a non-human identity": {
			with: func(ctx context.Context, t *testing.T) []string {
				t.Helper()
				return []string{adminMachine(ctx, t, db, "backup", storetest.AccountID(ctx, 1), "")}
			},
			had: true, last: true,
		},
		"the last person beside one who is switched off": {
			with: func(ctx context.Context, t *testing.T) []string {
				t.Helper()
				adminExec(ctx, t, db, `UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2`, storetest.AccountID(ctx, 2))
				return []string{storetest.AccountID(ctx, 2)}
			},
			had: true, last: true,
		},
		"one who is switched off, beside the last who is not": {
			with: func(ctx context.Context, t *testing.T) []string {
				t.Helper()
				adminExec(ctx, t, db, `UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2`, storetest.AccountID(ctx, 2))
				return []string{storetest.AccountID(ctx, 2)}
			},
			from: func(_ context.Context, others []string) string { return others[0] },
			had:  true,
		},
		"a non-human identity": {
			with: func(ctx context.Context, t *testing.T) []string {
				t.Helper()
				return []string{adminMachine(ctx, t, db, "backup", storetest.AccountID(ctx, 1), "")}
			},
			from: func(_ context.Context, others []string) string { return others[0] },
			had:  true,
		},
		"one who does not have it": {
			with: func(context.Context, *testing.T) []string { return nil },
			from: func(ctx context.Context, _ []string) string { return storetest.AccountID(ctx, 2) },
		},
		"nobody": {
			with: func(context.Context, *testing.T) []string { return nil },
			from: func(context.Context, []string) string { return "nobody" },
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := storetest.Project(t, db)
			storetest.Accounts(ctx, t, db, 2)
			alice := storetest.AccountID(ctx, 1)
			others := test.with(ctx, t)
			adminGrants(ctx, t, admins, append([]string{alice}, others...)...)
			from := alice
			if test.from != nil {
				from = test.from(ctx, others)
			}
			before := adminIDs(ctx, t, admins)

			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				last, err := admins.IsLast(ctx, from)
				assert.Equal(t, test.last, last, "whether they are the last is said before anything is taken")
				return err
			}))
			had, last, err := revoke(ctx, from)
			require.NoError(t, err)
			assert.Equal(t, test.had, had, "it had the role")
			assert.Equal(t, test.last, last, "it is the last person")
			if had && !last {
				assert.NotContains(t, adminIDs(ctx, t, admins), from)
				assert.Len(t, adminIDs(ctx, t, admins), len(before)-1)
			} else {
				assert.Equal(t, before, adminIDs(ctx, t, admins), "nothing was written")
			}
		})
	}

	t.Run("another project's person does not count", func(t *testing.T) {
		ctx, elsewhere := storetest.Project(t, db), storetest.Project(t, db)
		storetest.Accounts(ctx, t, db, 1)
		storetest.Accounts(elsewhere, t, db, 1)
		adminGrants(ctx, t, admins, storetest.AccountID(ctx, 1))
		adminGrants(elsewhere, t, admins, storetest.AccountID(elsewhere, 1))
		had, last, err := revoke(ctx, storetest.AccountID(ctx, 1))
		require.NoError(t, err)
		assert.True(t, had)
		assert.True(t, last)
	})

	t.Run("two people at once leave one", func(t *testing.T) {
		for range 10 {
			ctx := storetest.Project(t, db)
			storetest.Accounts(ctx, t, db, 2)
			both := []string{storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)}
			adminGrants(ctx, t, admins, both...)
			assert.Equal(t, 1, adminAtOnce(ctx, t, db, both, func(ctx context.Context, userID string) (bool, error) {
				had, last, err := admins.Revoke(ctx, userID)
				return had && !last, err
			}))
			assert.Len(t, adminIDs(ctx, t, admins), 1)
		}
	})
}

func TestPlatformAdminsList(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	admins := store.NewPlatformAdmins(db)
	storetest.Accounts(ctx, t, db, 5)
	account := func(n int) string { return storetest.AccountID(ctx, n) }
	elsewhere := storetest.Project(t, db)
	storetest.Accounts(elsewhere, t, db, 1)
	adminGrants(elsewhere, t, admins, storetest.AccountID(elsewhere, 1))

	list, err := admins.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, list, "another project's is in no list")

	adminAddress(ctx, t, db, account(1), "alice@acme.example", "active", true, 5)
	adminAddress(ctx, t, db, account(1), "alice@example.com", "active", false, 5)
	adminAddress(ctx, t, db, account(2), "bob@acme.example", "active", false, 5)
	adminAddress(ctx, t, db, account(3), "carol@acme.example", "suspended", true, 5)
	for _, grant := range []struct {
		userID, by string
		atMs       int64
	}{{account(4), account(1), 3}, {account(3), account(1), 2}, {account(2), account(1), 2}, {account(1), "", 1}} {
		added, err := admins.Grant(ctx, grant.userID, grant.by, grant.atMs)
		require.NoError(t, err)
		require.True(t, added)
	}
	list, err = admins.List(ctx)
	require.NoError(t, err)
	assert.Equal(t, []store.PlatformAdmin{
		{UserID: account(1), Address: "alice@acme.example", CreatedAtMs: 1},
		{UserID: account(2), GrantedBy: account(1), CreatedAtMs: 2},
		{UserID: account(3), GrantedBy: account(1), CreatedAtMs: 2},
		{UserID: account(4), GrantedBy: account(1), CreatedAtMs: 3},
	}, list, "the first given first, and of the same moment by the id; only a main address that works is told")
}
