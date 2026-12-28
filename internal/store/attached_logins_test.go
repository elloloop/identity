package store_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	// attachedNow is the time of these tests, and attachedEdge the time a login must have been used after.
	attachedNow  = int64(1_800_000_000_000)
	attachedEdge = attachedNow - int64(90*24*60*60*1000)

	attachedPhone   = "+15550123"
	attachedAddress = "alice@example.com"
)

// attachedBench is the store in a project with two companies. Acme made the accounts of Alice and Bob, and Beta the
// one of Carol. Dana made their own.
type attachedBench struct {
	*store.AttachedLogins
	db                      *store.DB
	project                 string
	acme, beta              string
	alice, bob, carol, dana string
}

func newAttachedBench(t *testing.T) (*attachedBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, sessionConns)
	b := &attachedBench{AttachedLogins: store.NewAttachedLogins(db), db: db, project: identity.ProjectOf(ctx).ID}
	b.acme, b.beta = domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
	b.alice, b.bob = b.account(ctx, t, "alice", b.acme), b.account(ctx, t, "bob", b.acme)
	b.carol, b.dana = b.account(ctx, t, "carol", b.beta), b.account(ctx, t, "dana", "")
	return b, ctx
}

// account adds an active account, in its company where one made it.
func (b *attachedBench) account(ctx context.Context, t *testing.T, name, tenantID string) string {
	t.Helper()
	id := b.project + "/" + name
	b.exec(ctx, t, `INSERT INTO users (id, project_id, name, status, managed_by_tenant_id, created_at_ms, updated_at_ms)
		VALUES ($2, $1, $3, 'active', $4, 1, 1)`, id, name, tenantID)
	if tenantID != "" {
		require.NoError(t, store.Insert(ctx, b.db, "tenant_memberships", identity.TenantMembership{
			ID: identity.NewID(), ProjectID: b.project, TenantID: tenantID, UserID: id, IdentifierID: id + "/mail",
			Source: "added", Role: "member", Status: "active", Duties: []string{}, CreatedAtMs: 1, UpdatedAtMs: 1,
		}))
	}
	return id
}

// exec runs a statement whose first argument is the project.
func (b *attachedBench) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := b.db.Exec(ctx, sql, append([]any{b.project}, args...)...)
	require.NoError(t, err)
}

// login is a phone on an account, used a day before attachedNow, changed by change. Ids are unique over all projects.
func (b *attachedBench) login(name, tenantID, userID string, change ...func(*identity.AttachedLogin)) identity.AttachedLogin {
	row := identity.AttachedLogin{
		ID: b.project + "/" + name, ProjectID: b.project, TenantID: tenantID, UserID: userID,
		Kind: identity.KindPhone, Value: attachedPhone, AddedAtMs: 1000, LastUsedAtMs: attachedNow - 24*60*60*1000,
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

// attachedTo makes a login one for a phone or an address.
func attachedTo(kind, value string) func(*identity.AttachedLogin) {
	return func(row *identity.AttachedLogin) { row.Kind, row.Value = kind, value }
}

func attachedUsedAt(atMs int64) func(*identity.AttachedLogin) {
	return func(row *identity.AttachedLogin) { row.LastUsedAtMs = atMs }
}

func attachedAddedAt(atMs int64) func(*identity.AttachedLogin) {
	return func(row *identity.AttachedLogin) { row.AddedAtMs = atMs }
}

// add writes logins that have to be new.
func (b *attachedBench) add(ctx context.Context, t *testing.T, rows ...identity.AttachedLogin) {
	t.Helper()
	for _, row := range rows {
		added, err := b.Insert(ctx, row)
		require.NoError(t, err)
		require.True(t, added, "the login %s", row.ID)
	}
}

// rows are all the logins of the project, in the order of their ids.
func (b *attachedBench) rows(ctx context.Context, t *testing.T) []identity.AttachedLogin {
	t.Helper()
	rows, err := store.All[identity.AttachedLogin](ctx, b.db, `SELECT `+store.Columns[identity.AttachedLogin]()+`
		FROM attached_logins WHERE project_id = $1 ORDER BY id`, b.project)
	require.NoError(t, err)
	return rows
}

func TestAttachedLoginsLockAccount(t *testing.T) {
	t.Parallel()
	b, ctx := newAttachedBench(t)
	other := storetest.Project(t, b.db)

	require.NoError(t, b.db.InTx(ctx, func(inside context.Context) error {
		made, err := b.LockAccount(inside, b.project, b.alice)
		require.NoError(t, err)
		assert.Equal(t, &store.AttachedAccount{ID: b.alice, TenantID: b.acme, Status: identity.StatusActive}, made)

		own, err := b.LockAccount(inside, b.project, b.dana)
		require.NoError(t, err)
		assert.Equal(t, &store.AttachedAccount{ID: b.dana, Status: identity.StatusActive}, own, "one a person made")

		none, err := b.LockAccount(inside, b.project, b.project+"/nobody")
		require.NoError(t, err)
		assert.Nil(t, none)

		lock := func(userID string) func(ctx context.Context) error {
			return func(ctx context.Context) error {
				_, err := b.LockAccount(ctx, b.project, userID)
				return err
			}
		}
		assert.True(t, namesWaits(ctx, t, b.db, lock(b.alice)), "another transaction waits for the same account")
		assert.False(t, namesWaits(ctx, t, b.db, lock(b.bob)), "and not for another one")
		return nil
	}))

	theirs, err := b.LockAccount(other, identity.ProjectOf(other).ID, b.alice)
	require.NoError(t, err)
	assert.Nil(t, theirs, "another project has no such account")
}

func TestAttachedLoginsByValue(t *testing.T) {
	t.Parallel()
	b, ctx := newAttachedBench(t)
	mine := b.login("mine", b.acme, b.alice)
	quiet := b.login("quiet", b.acme, b.bob, attachedTo(identity.KindPhone, "+15550124"), attachedUsedAt(1))
	b.add(ctx, t, mine, quiet, b.login("theirs", b.beta, b.carol))

	for _, tc := range []struct {
		name, tenant, kind, value string
		want                      *identity.AttachedLogin
	}{
		{"there", b.acme, identity.KindPhone, attachedPhone, &mine},
		{"one that went unused for long", b.acme, identity.KindPhone, "+15550124", &quiet},
		{"at another company only", b.beta, identity.KindPhone, "+15550124", nil},
		{"the same value as the other kind", b.acme, identity.KindEmail, attachedPhone, nil},
		{"none", b.acme, identity.KindPhone, "+15550125", nil},
	} {
		got, err := b.ByValue(ctx, b.project, tc.tenant, tc.kind, tc.value)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, got, tc.name)
	}

	read := func(ctx context.Context) error {
		_, err := b.ByValue(ctx, b.project, b.acme, identity.KindPhone, attachedPhone)
		return err
	}
	require.NoError(t, b.db.InTx(ctx, func(inside context.Context) error {
		require.NoError(t, read(inside))
		assert.True(t, namesWaits(ctx, t, b.db, read), "another transaction waits for the same one")
		return nil
	}))
}

func TestAttachedLoginsInsert(t *testing.T) {
	t.Parallel()
	b, ctx := newAttachedBench(t)
	mine := b.login("1", b.acme, b.alice)
	b.add(ctx, t, mine)
	assert.Equal(t, []identity.AttachedLogin{mine}, b.rows(ctx, t), "every column")

	for name, row := range map[string]identity.AttachedLogin{
		"another account of the company has it": b.login("2", b.acme, b.bob),
		"the same account has it":               b.login("3", b.acme, b.alice),
	} {
		added, err := b.Insert(ctx, row)
		require.NoError(t, err, name)
		assert.False(t, added, name)
	}
	assert.Equal(t, []identity.AttachedLogin{mine}, b.rows(ctx, t))

	b.add(ctx, t, b.login("4", b.beta, b.carol))
	assert.Len(t, b.rows(ctx, t), 2, "each company has its own")

	_, err := b.Insert(ctx, b.login("5", b.acme, b.alice, attachedTo(identity.KindUsername, "+15550129")))
	require.Error(t, err, "a kind that is never attached")
	assert.NotContains(t, err.Error(), "15550129")
}

func TestAttachedLoginsInsertAtOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newAttachedBench(t)
	added := make([]bool, 2)
	insert := func(i int, row identity.AttachedLogin) func(ctx context.Context) error {
		return func(ctx context.Context) (err error) {
			added[i], err = b.Insert(ctx, row)
			return err
		}
	}
	sessionAtOnce(ctx, t, b.db, insert(0, b.login("1", b.acme, b.alice)), insert(1, b.login("2", b.acme, b.bob)))
	assert.NotEqual(t, added[0], added[1], "one of the two is added")
	assert.Len(t, b.rows(ctx, t), 1)
}

func TestAttachedLoginsOpenings(t *testing.T) {
	t.Parallel()
	b, ctx := newAttachedBench(t)
	openings := func(kind, value string) []store.AttachedOpening {
		t.Helper()
		found, err := b.Openings(ctx, b.project, kind, value, attachedEdge, attachedNow)
		require.NoError(t, err)
		return found
	}
	assert.Empty(t, openings(identity.KindPhone, attachedPhone), "none")

	later := b.login("a", b.acme, b.alice, attachedAddedAt(2000))
	first := b.login("b", b.beta, b.carol, attachedAddedAt(1000))
	b.add(ctx, t, later, first,
		b.login("quiet", b.acme, b.bob, attachedTo(identity.KindPhone, "+15550124"), attachedUsedAt(attachedEdge)),
		b.login("just", b.beta, b.carol, attachedTo(identity.KindPhone, "+15550124"), attachedUsedAt(attachedEdge+1)))
	good := func(login identity.AttachedLogin) store.AttachedOpening {
		return store.AttachedOpening{AttachedLogin: login, UserStatus: identity.StatusActive, PlaceActive: true}
	}
	assert.Equal(t, []store.AttachedOpening{good(first), good(later)}, openings(identity.KindPhone, attachedPhone),
		"at two companies, in the order they were attached")
	assert.Empty(t, openings(identity.KindEmail, attachedPhone), "the same value as the other kind")
	if used := openings(identity.KindPhone, "+15550124"); assert.Len(t, used, 1, "one that is quiet is left out") {
		assert.Equal(t, b.project+"/just", used[0].ID)
	}

	other := storetest.Project(t, b.db)
	theirs, err := b.Openings(other, identity.ProjectOf(other).ID, identity.KindPhone, attachedPhone, attachedEdge, attachedNow)
	require.NoError(t, err)
	assert.Empty(t, theirs, "another project has none")
}

// TestAttachedLoginsOpeningsSay changes one thing at a time about the account of Alice.
func TestAttachedLoginsOpeningsSay(t *testing.T) {
	t.Parallel()
	place := func(set string) string {
		return `UPDATE tenant_memberships SET ` + set + ` WHERE project_id = $1 AND user_id = $2`
	}
	for name, tc := range map[string]struct {
		change string
		of     func(b *attachedBench) any
		want   func(o *store.AttachedOpening)
	}{
		"the place is paused": {place(`status = 'paused'`), nil, func(o *store.AttachedOpening) { o.PlaceActive = false }},
		"the place is gone": {
			`DELETE FROM tenant_memberships WHERE project_id = $1 AND user_id = $2`, nil,
			func(o *store.AttachedOpening) { o.PlaceActive = false },
		},
		"the place ends now":   {place(`ends_at_ms = 1800000000000`), nil, func(o *store.AttachedOpening) { o.PlaceActive = false }},
		"the place ends later": {place(`ends_at_ms = 1800000000001`), nil, func(*store.AttachedOpening) {}},
		"the account is suspended": {
			`UPDATE users SET status = 'suspended' WHERE project_id = $1 AND id = $2`, nil,
			func(o *store.AttachedOpening) { o.UserStatus = "suspended" },
		},
		"the company is suspended": {
			`UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`,
			func(b *attachedBench) any { return b.acme },
			func(o *store.AttachedOpening) { o.TenantSuspended = true },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newAttachedBench(t)
			login := b.login("1", b.acme, b.alice)
			b.add(ctx, t, login)
			var of any = b.alice
			if tc.of != nil {
				of = tc.of(b)
			}
			b.exec(ctx, t, tc.change, of)

			want := store.AttachedOpening{AttachedLogin: login, UserStatus: identity.StatusActive, PlaceActive: true}
			tc.want(&want)
			got, err := b.Openings(ctx, b.project, login.Kind, login.Value, attachedEdge, attachedNow)
			require.NoError(t, err)
			assert.Equal(t, []store.AttachedOpening{want}, got)
		})
	}

	t.Run("the account is no longer the company's", func(t *testing.T) {
		t.Parallel()
		b, ctx := newAttachedBench(t)
		b.add(ctx, t, b.login("1", b.acme, b.alice))
		b.exec(ctx, t, `UPDATE users SET managed_by_tenant_id = '' WHERE project_id = $1 AND id = $2`, b.alice)
		got, err := b.Openings(ctx, b.project, identity.KindPhone, attachedPhone, attachedEdge, attachedNow)
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

func TestAttachedLoginsOpeningsReadTheDomains(t *testing.T) {
	t.Parallel()
	b, ctx := newAttachedBench(t)
	verified := domainRow(ctx, b.beta, "Verified.example", domainProvedAt(1000))
	domainAdd(ctx, t, b.db, verified,
		domainRow(ctx, b.beta, "alias.example", domainProvedAt(1000), domainFor(verified)),
		domainRow(ctx, b.beta, "pending.example"))

	for value, want := range map[string]bool{
		"alice@verified.example":      true,
		"alice@alias.example":         true,
		"alice@pending.example":       false,
		"alice@below.alias.example":   false,
		"alice@example.com":           false,
		`"a@verified.example"@x.test`: false,
	} {
		b.add(ctx, t, b.login(value, b.acme, b.alice, attachedTo(identity.KindEmail, value)))
		got, err := b.Openings(ctx, b.project, identity.KindEmail, value, attachedEdge, attachedNow)
		require.NoError(t, err)
		require.Len(t, got, 1, value)
		assert.Equal(t, want, got[0].OnCompanyDomain, value)
	}
}

func TestAttachedLoginsStamp(t *testing.T) {
	t.Parallel()
	b, ctx := newAttachedBench(t)
	mine := b.login("1", b.acme, b.alice)
	quiet := b.login("2", b.acme, b.alice, attachedTo(identity.KindPhone, "+15550124"), attachedUsedAt(attachedEdge))
	b.add(ctx, t, mine, quiet)
	stamp := func(id, userID string, atMs int64) *identity.AttachedLogin {
		t.Helper()
		got, err := b.Stamp(ctx, b.project, id, userID, attachedEdge, atMs)
		require.NoError(t, err)
		return got
	}

	assert.Nil(t, stamp(mine.ID, b.bob, attachedNow), "it is on another account")
	assert.Nil(t, stamp(quiet.ID, b.alice, attachedNow), "last used exactly at the edge")
	assert.Nil(t, stamp(b.project+"/none", b.alice, attachedNow), "there is none")
	assert.Equal(t, []identity.AttachedLogin{mine, quiet}, b.rows(ctx, t), "and none of these wrote anything")

	used := mine
	used.LastUsedAtMs = attachedNow
	assert.Equal(t, &used, stamp(mine.ID, b.alice, attachedNow))
	assert.Equal(t, &used, stamp(mine.ID, b.alice, attachedNow-1), "an older time does not set it back")
	assert.Equal(t, []identity.AttachedLogin{used, quiet}, b.rows(ctx, t))
}

func TestAttachedLoginsStampAgainstDelete(t *testing.T) {
	t.Parallel()
	b, ctx := newAttachedBench(t)
	mine := b.login("1", b.acme, b.alice)
	var stamped, gone *identity.AttachedLogin
	stamp := func(ctx context.Context) (err error) {
		stamped, err = b.Stamp(ctx, b.project, mine.ID, b.alice, attachedEdge, attachedNow)
		return err
	}
	remove := func(ctx context.Context) (err error) {
		gone, err = b.DeleteOne(ctx, b.project, b.acme, b.alice, mine.ID)
		return err
	}

	b.add(ctx, t, mine)
	sessionTurns(ctx, t, b.db, remove, stamp)
	assert.NotNil(t, gone)
	assert.Nil(t, stamped, "a delete that comes first leaves nothing to use")

	b.add(ctx, t, mine)
	sessionTurns(ctx, t, b.db, stamp, remove)
	assert.NotNil(t, stamped)
	assert.NotNil(t, gone, "a delete that comes second waits, and still deletes it")
	assert.Empty(t, b.rows(ctx, t))
}

func TestAttachedLoginsOfAccounts(t *testing.T) {
	t.Parallel()
	b, ctx := newAttachedBench(t)
	later := b.login("a", b.acme, b.alice, attachedAddedAt(2000))
	first := b.login("b", b.acme, b.alice, attachedTo(identity.KindEmail, attachedAddress))
	bobs := b.login("c", b.acme, b.bob, attachedTo(identity.KindPhone, "+15550124"))
	b.add(ctx, t, later, first, bobs, b.login("d", b.beta, b.carol),
		b.login("e", b.acme, b.bob, attachedTo(identity.KindPhone, "+15550125"), attachedUsedAt(attachedEdge)))

	for name, tc := range map[string]struct {
		of   []string
		want []identity.AttachedLogin
	}{
		"none asked":           {nil, nil},
		"an account with none": {[]string{b.dana}, nil},
		"one account":          {[]string{b.alice}, []identity.AttachedLogin{first, later}},
		"two accounts":         {[]string{b.bob, b.alice, b.dana}, []identity.AttachedLogin{first, later, bobs}},
	} {
		got, err := b.OfAccounts(ctx, b.project, tc.of, attachedEdge)
		require.NoError(t, err, name)
		if len(tc.want) == 0 {
			assert.Empty(t, got, name)
		} else {
			assert.Equal(t, tc.want, got, name)
		}
	}

	other := storetest.Project(t, b.db)
	theirs, err := b.OfAccounts(other, identity.ProjectOf(other).ID, []string{b.alice}, attachedEdge)
	require.NoError(t, err)
	assert.Empty(t, theirs, "another project has no such account")
}

func TestAttachedLoginsDeleteOne(t *testing.T) {
	t.Parallel()
	b, ctx := newAttachedBench(t)
	mine := b.login("1", b.acme, b.alice)
	b.add(ctx, t, mine)
	other := storetest.Project(t, b.db)

	for _, tc := range []struct {
		name                 string
		ctx                  context.Context
		tenant, user, asksID string
	}{
		{"another account", ctx, b.acme, b.bob, mine.ID},
		{"another company", ctx, b.beta, b.alice, mine.ID},
		{"another id", ctx, b.acme, b.alice, b.project + "/2"},
		{"another project", other, b.acme, b.alice, mine.ID},
	} {
		gone, err := b.DeleteOne(tc.ctx, identity.ProjectOf(tc.ctx).ID, tc.tenant, tc.user, tc.asksID)
		require.NoError(t, err, tc.name)
		assert.Nil(t, gone, tc.name)
	}
	assert.Equal(t, []identity.AttachedLogin{mine}, b.rows(ctx, t))

	gone, err := b.DeleteOne(ctx, b.project, b.acme, b.alice, mine.ID)
	require.NoError(t, err)
	assert.Equal(t, &mine, gone)
	assert.Empty(t, b.rows(ctx, t))
	gone, err = b.DeleteOne(ctx, b.project, b.acme, b.alice, mine.ID)
	require.NoError(t, err)
	assert.Nil(t, gone, "gone already")
}

// attachedDrops are what a change may name, and the logins of attachedAll that it means.
var attachedDrops = map[string]struct {
	which func(b *attachedBench) identity.Dropped
	want  []string
}{
	"one kind of one company": {
		func(b *attachedBench) identity.Dropped {
			return identity.Dropped{TenantID: b.acme, Kind: identity.KindPhone}
		},
		[]string{"acme-alice-phone", "acme-bob-phone"},
	},
	"one company": {
		func(b *attachedBench) identity.Dropped { return identity.Dropped{TenantID: b.beta} },
		[]string{"beta-carol-mail", "beta-carol-phone"},
	},
	"one account": {
		func(b *attachedBench) identity.Dropped { return identity.Dropped{UserID: b.alice} },
		[]string{"acme-alice-mail", "acme-alice-phone"},
	},
	"one domain, at two companies and not below it": {
		func(*attachedBench) identity.Dropped { return identity.Dropped{Domain: "example.com"} },
		[]string{"acme-alice-mail", "beta-carol-mail"},
	},
	"those that went unused": {
		func(*attachedBench) identity.Dropped { return identity.Dropped{UnusedMs: 1} },
		[]string{"acme-bob-phone"},
	},
	"two fields together": {
		func(b *attachedBench) identity.Dropped {
			return identity.Dropped{TenantID: b.acme, Domain: "example.com"}
		},
		[]string{"acme-alice-mail"},
	},
	"nothing that is there": {
		func(*attachedBench) identity.Dropped { return identity.Dropped{Domain: "example.net"} },
		nil,
	},
}

// attachedAll adds a phone and an address to each account a company made, and returns them in the order of their ids.
// The phone of Bob was last used exactly at the edge, and the one of Carol a millisecond after it.
func (b *attachedBench) attachedAll(ctx context.Context, t *testing.T) []identity.AttachedLogin {
	t.Helper()
	rows := []identity.AttachedLogin{
		b.login("acme-alice-mail", b.acme, b.alice, attachedTo(identity.KindEmail, "alice@example.com")),
		b.login("acme-alice-phone", b.acme, b.alice),
		b.login("acme-bob-mail", b.acme, b.bob, attachedTo(identity.KindEmail, "bob@below.example.com")),
		b.login("acme-bob-phone", b.acme, b.bob, attachedTo(identity.KindPhone, "+15550124"), attachedUsedAt(attachedEdge)),
		b.login("beta-carol-mail", b.beta, b.carol, attachedTo(identity.KindEmail, "carol@example.com")),
		b.login("beta-carol-phone", b.beta, b.carol, attachedUsedAt(attachedEdge+1)),
	}
	b.add(ctx, t, rows...)
	return rows
}

func TestAttachedLoginsDelete(t *testing.T) {
	t.Parallel()
	for name, tc := range attachedDrops {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newAttachedBench(t)
			var goes, stays []identity.AttachedLogin
			for _, row := range b.attachedAll(ctx, t) {
				if slices.Contains(tc.want, strings.TrimPrefix(row.ID, b.project+"/")) {
					goes = append(goes, row)
				} else {
					stays = append(stays, row)
				}
			}
			require.Len(t, goes, len(tc.want))
			which := tc.which(b)

			other := storetest.Project(t, b.db)
			which.ProjectID = identity.ProjectOf(other).ID
			none, err := b.Delete(other, which, attachedEdge)
			require.NoError(t, err)
			assert.Empty(t, none, "another project has none of them")

			which.ProjectID = b.project
			gone, err := b.Delete(ctx, which, attachedEdge)
			require.NoError(t, err)
			if len(goes) == 0 {
				assert.Empty(t, gone)
			} else {
				assert.Equal(t, goes, gone, "in the order of their ids")
			}
			assert.Equal(t, stays, b.rows(ctx, t))
		})
	}
}

func TestAttachedLoginsDeleteAtOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newAttachedBench(t)
	b.attachedAll(ctx, t)
	var gone [2][]identity.AttachedLogin
	drop := func(i int, which identity.Dropped, usedAtOrBeforeMs int64) func(ctx context.Context) error {
		which.ProjectID = b.project
		return func(ctx context.Context) (err error) {
			gone[i], err = b.Delete(ctx, which, usedAtOrBeforeMs)
			return err
		}
	}
	sessionAtOnce(ctx, t, b.db, drop(0, identity.Dropped{TenantID: b.acme}, 0), drop(1, identity.Dropped{Domain: "example.com"}, 0))
	assert.Len(t, append(gone[0], gone[1]...), 5, "two that overlap both end, and each login goes once")
	left := b.rows(ctx, t)
	require.Len(t, left, 1)
	require.Equal(t, b.carol, left[0].UserID)

	stamp := func(ctx context.Context) error {
		used, err := b.Stamp(ctx, b.project, left[0].ID, b.carol, attachedEdge, attachedNow)
		assert.NotNil(t, used)
		return err
	}
	sessionTurns(ctx, t, b.db, stamp, drop(0, identity.Dropped{UnusedMs: 1}, attachedEdge+1))
	assert.Empty(t, gone[0], "one that was used at the same moment is no longer quiet")
	assert.Len(t, b.rows(ctx, t), 1)
}

func TestAttachedLoginsCount(t *testing.T) {
	t.Parallel()
	b, ctx := newAttachedBench(t)
	all := b.attachedAll(ctx, t)
	for name, tc := range attachedDrops {
		which := tc.which(b)
		which.ProjectID = b.project
		count, err := b.Count(ctx, which, attachedEdge)
		require.NoError(t, err, name)
		assert.Equal(t, len(tc.want), count, name)
	}
	assert.Equal(t, all, b.rows(ctx, t), "counting changes nothing")
}

// The database keeps a call to the project of its context. Every statement names its project beside that, so the two have
// to agree before anything is found.
func TestAttachedLoginsKeepToTheProjectTheyAreGiven(t *testing.T) {
	t.Parallel()
	b, ctx := newAttachedBench(t)
	mine := b.login("1", b.acme, b.alice)
	b.add(ctx, t, mine)
	elsewhere := identity.ProjectOf(storetest.Project(t, b.db)).ID
	which := identity.Dropped{ProjectID: elsewhere, UserID: b.alice}

	account, err := b.LockAccount(ctx, elsewhere, b.alice)
	require.NoError(t, err)
	assert.Nil(t, account, "LockAccount")
	held, err := b.ByValue(ctx, elsewhere, b.acme, mine.Kind, mine.Value)
	require.NoError(t, err)
	assert.Nil(t, held, "ByValue")
	openings, err := b.Openings(ctx, elsewhere, mine.Kind, mine.Value, attachedEdge, attachedNow)
	require.NoError(t, err)
	assert.Empty(t, openings, "Openings")
	stamped, err := b.Stamp(ctx, elsewhere, mine.ID, b.alice, attachedEdge, attachedNow)
	require.NoError(t, err)
	assert.Nil(t, stamped, "Stamp")
	logins, err := b.OfAccounts(ctx, elsewhere, []string{b.alice}, attachedEdge)
	require.NoError(t, err)
	assert.Empty(t, logins, "OfAccounts")
	count, err := b.Count(ctx, which, attachedNow)
	require.NoError(t, err)
	assert.Zero(t, count, "Count")
	gone, err := b.DeleteOne(ctx, elsewhere, b.acme, b.alice, mine.ID)
	require.NoError(t, err)
	assert.Nil(t, gone, "DeleteOne")
	all, err := b.Delete(ctx, which, attachedNow)
	require.NoError(t, err)
	assert.Empty(t, all, "Delete")

	assert.Equal(t, []identity.AttachedLogin{mine}, b.rows(ctx, t), "and none of them wrote anything")
}

func TestAttachedMatch(t *testing.T) {
	t.Parallel()
	const onDomain = "kind = 'email' AND substring(value from '@([^@]*)$') = "
	for name, tc := range map[string]struct {
		which identity.Dropped
		where string
		args  []any
	}{
		"the project alone": {identity.Dropped{ProjectID: "p"}, "project_id = $1", []any{"p"}},
		"a company":         {identity.Dropped{ProjectID: "p", TenantID: "acme"}, "project_id = $1 AND tenant_id = $2", []any{"p", "acme"}},
		"an account":        {identity.Dropped{ProjectID: "p", UserID: "alice"}, "project_id = $1 AND user_id = $2", []any{"p", "alice"}},
		"a kind":            {identity.Dropped{ProjectID: "p", Kind: "phone"}, "project_id = $1 AND kind = $2", []any{"p", "phone"}},
		"a domain":          {identity.Dropped{ProjectID: "p", Domain: "example.com"}, "project_id = $1 AND " + onDomain + "$2", []any{"p", "example.com"}},
		"unused ones, by the time and not by how long": {
			identity.Dropped{ProjectID: "p", UnusedMs: 7}, "project_id = $1 AND last_used_at_ms <= $2", []any{"p", int64(42)},
		},
		"all of them": {
			identity.Dropped{ProjectID: "p", TenantID: "acme", UserID: "alice", Kind: "email", Domain: "example.com", UnusedMs: 7},
			"project_id = $1 AND tenant_id = $2 AND user_id = $3 AND kind = $4 AND " + onDomain + "$5 AND last_used_at_ms <= $6",
			[]any{"p", "acme", "alice", "email", "example.com", int64(42)},
		},
		"a quote stays in its argument": {
			identity.Dropped{ProjectID: "p", UserID: "' OR true --"}, "project_id = $1 AND user_id = $2", []any{"p", "' OR true --"},
		},
	} {
		where, args := store.AttachedMatch(tc.which, 42)
		assert.Equal(t, tc.where, where, name)
		assert.Equal(t, tc.args, args, name)
	}
}
