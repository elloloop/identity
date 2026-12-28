package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// The identities of these tests are made at identitiesMade, and changed at identitiesNow.
const (
	identitiesMade = 1_000
	identitiesNow  = 50_000
)

// Who suspends in these tests, as the rows keep it.
const (
	identitiesSweep    = int16(identity.NonHumanIdentityAuthoritySweep)
	identitiesOwner    = int16(identity.NonHumanIdentityAuthorityOwner)
	identitiesStaff    = int16(identity.NonHumanIdentityAuthorityProjectAdmin)
	identitiesOperator = int16(identity.NonHumanIdentityAuthorityOperator)
)

// identitiesWorld is a project with three people in it.
type identitiesWorld struct {
	db                *store.DB
	accounts          *store.NonHumanAccounts
	projectID         string
	alice, bob, carol string
}

func identitiesIn(ctx context.Context, t *testing.T, db *store.DB) identitiesWorld {
	t.Helper()
	storetest.Accounts(ctx, t, db, 3)
	return identitiesWorld{
		db: db, accounts: store.NewNonHumanAccounts(db), projectID: identity.ProjectOf(ctx).ID,
		alice: storetest.AccountID(ctx, 1), bob: storetest.AccountID(ctx, 2), carol: storetest.AccountID(ctx, 3),
	}
}

// row is an identity of Alice's, changed by change. It is not written.
func (w identitiesWorld) row(name string, change ...func(*store.NonHumanAccount)) store.NonHumanAccount {
	row := store.NonHumanAccount{
		ID: w.projectID + "/" + name, Kind: identity.UserKindNonHuman, Name: name, Role: identity.RoleMember,
		Status: identity.StatusActive, AtHome: true, CreatedAtMs: identitiesMade, UpdatedAtMs: identitiesMade,
		OwnerUserID: w.alice, AllowedNetworks: json.RawMessage(`[]`),
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

// add writes an identity of Alice's, changed by change, and returns its id.
func (w identitiesWorld) add(ctx context.Context, t *testing.T, name string, change ...func(*store.NonHumanAccount)) string {
	t.Helper()
	row := w.row(name, change...)
	require.NoError(t, w.accounts.Insert(ctx, w.projectID, row))
	return row.ID
}

func identitiesOwnedBy(userID string) func(*store.NonHumanAccount) {
	return func(row *store.NonHumanAccount) { row.OwnerUserID = userID }
}

func identitiesOfCompany(tenantID string) func(*store.NonHumanAccount) {
	return func(row *store.NonHumanAccount) { row.OwnerUserID, row.OwnerTenantID = "", tenantID }
}

func identitiesMadeAt(atMs int64) func(*store.NonHumanAccount) {
	return func(row *store.NonHumanAccount) { row.CreatedAtMs = atMs }
}

// identitiesNamed gives a person's place the name that every place of a person hangs on.
func identitiesNamed(row *identity.TenantMembership) { row.IdentifierID = "a name" }

// read returns an account that has to be there.
func (w identitiesWorld) read(ctx context.Context, t *testing.T, id string) store.NonHumanAccount {
	t.Helper()
	row, err := w.accounts.Get(ctx, w.projectID, id)
	require.NoError(t, err)
	require.NotNil(t, row, "the account %s", id)
	return *row
}

// keep writes one column of what is beside an identity.
func (w identitiesWorld) keep(ctx context.Context, t *testing.T, id, column string, value any) {
	t.Helper()
	tag, err := w.db.Exec(ctx, `UPDATE non_human_identity_states SET `+column+` = $3 WHERE project_id = $1 AND identity_id = $2`,
		w.projectID, id, value)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
}

// forget deletes what is beside an identity, as one that never had a row there.
func (w identitiesWorld) forget(ctx context.Context, t *testing.T, id string) {
	t.Helper()
	_, err := w.db.Exec(ctx, `DELETE FROM non_human_identity_states WHERE project_id = $1 AND identity_id = $2`, w.projectID, id)
	require.NoError(t, err)
}

// deleteHuman deletes the account of somebody who owns identities.
func (w identitiesWorld) deleteHuman(ctx context.Context, t *testing.T, id string) {
	t.Helper()
	_, err := w.db.Exec(ctx, `DELETE FROM users WHERE project_id = $1 AND id = $2`, w.projectID, id)
	require.NoError(t, err)
}

// wake brings one back in a transaction of its own, and says whether it was suspended.
func (w identitiesWorld) wake(ctx context.Context, t *testing.T, id string, atMs int64) bool {
	t.Helper()
	var woken bool
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) (err error) {
		woken, err = w.accounts.Wake(ctx, w.projectID, id, atMs)
		return err
	}))
	return woken
}

// suspend suspends in a transaction of its own and returns whom it changed.
func (w identitiesWorld) suspend(ctx context.Context, t *testing.T, which store.NonHumanSuspension) []store.NonHumanSuspended {
	t.Helper()
	var changed []store.NonHumanSuspended
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) (err error) {
		changed, err = w.accounts.Suspend(ctx, w.projectID, which)
		return err
	}))
	return changed
}

// sweep suspends the idle in a transaction of its own and returns whom it changed.
func (w identitiesWorld) sweep(ctx context.Context, t *testing.T, which store.NonHumanIdle) []store.NonHumanSuspended {
	t.Helper()
	which.Authority, which.AtMs = identitiesSweep, identitiesNow
	var changed []store.NonHumanSuspended
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) (err error) {
		changed, err = w.accounts.SuspendIdle(ctx, w.projectID, which)
		return err
	}))
	return changed
}

func identitiesIDs(rows []store.NonHumanAccount) []string {
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	return ids
}

func identitiesSuspendedIDs(rows []store.NonHumanSuspended) []string {
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	return ids
}

func TestNonHumanAccountsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	acme, other := placesCompany(ctx, t, db, "Acme"), storetest.Project(t, db)

	whole := w.row("whole", identitiesOwnedBy(w.bob), func(row *store.NonHumanAccount) {
		row.AvatarURL, row.Role, row.CreatedAtMs, row.UpdatedAtMs = "https://example.com/a.png", identity.RoleAdmin, 11, 12
	})
	w.add(ctx, t, "whole", func(row *store.NonHumanAccount) { *row = whole })
	require.NoError(t, w.accounts.SetOffer(ctx, w.projectID, whole.ID, w.carol, 13))
	w.keep(ctx, t, whole.ID, "allowed_networks", `["192.0.2.0/24", "2001:db8::/32"]`)
	w.keep(ctx, t, whole.ID, "unowned_since_ms", 14)
	w.keep(ctx, t, whole.ID, "last_active_at_ms", 15)
	w.keep(ctx, t, whole.ID, "last_rotated_at_ms", 16)
	w.keep(ctx, t, whole.ID, "suspended_authority", identitiesStaff)
	whole.PendingOwnerUserID, whole.UpdatedAtMs, whole.UnownedSinceMs = w.carol, 13, 14
	whole.AllowedNetworks = json.RawMessage(`["192.0.2.0/24", "2001:db8::/32"]`)
	whole.LastActiveAtMs, whole.LastRotatedAtMs, whole.SuspendedAuthority = 15, 16, identitiesStaff

	bare := w.row("bare")
	w.add(ctx, t, "bare")
	w.forget(ctx, t, bare.ID)
	companys := w.row("companys", identitiesOfCompany(acme))
	w.add(ctx, t, "companys", identitiesOfCompany(acme))

	person := func(n int64, id string) store.NonHumanAccount {
		return store.NonHumanAccount{
			ID: id, Kind: identity.UserKindHuman, Name: fmt.Sprintf("Person %d", n), Role: identity.RoleMember,
			Status: identity.StatusActive, AtHome: true, CreatedAtMs: n, UpdatedAtMs: n, AllowedNetworks: json.RawMessage(`[]`),
		}
	}
	alice, bob, carol := person(1, w.alice), person(2, w.bob), person(3, w.carol)
	placesAccount(ctx, t, db, w.bob, "managed_by_tenant_id", acme)
	placesAccount(ctx, t, db, w.carol, "managed_by_tenant_id", acme)
	placesAdd(ctx, t, db, placesRow(ctx, acme, w.bob, identitiesNamed),
		placesRow(ctx, acme, w.carol, identitiesNamed, func(row *identity.TenantMembership) { row.Status = identity.PlacePaused }))
	carol.AtHome = false

	for name, test := range map[string]struct {
		ctx  context.Context
		id   string
		want *store.NonHumanAccount
	}{
		"every column":                              {ctx, whole.ID, &whole},
		"nothing is kept beside it":                 {ctx, bare.ID, &bare},
		"a company's own":                           {ctx, companys.ID, &companys},
		"a person":                                  {ctx, w.alice, &alice},
		"made by a company, with a place there":     {ctx, w.bob, &bob},
		"made by a company, with a suspended place": {ctx, w.carol, &carol},
		"none":                   {ctx, "nobody", nil},
		"one of another project": {other, whole.ID, nil},
		"no id":                  {ctx, "", nil},
		"a person of another project is none here too": {other, w.alice, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := w.accounts.Get(test.ctx, identity.ProjectOf(test.ctx).ID, test.id)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestNonHumanAccountsLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	w := identitiesIn(ctx, t, db)
	reports, backup := w.add(ctx, t, "reports"), w.add(ctx, t, "backup")

	_, err := w.accounts.Lock(ctx, w.projectID, []string{reports})
	require.ErrorIs(t, err, store.ErrNoTransaction)

	for name, test := range map[string]struct {
		ids, want []string
	}{
		"two":                    {[]string{reports, backup}, []string{backup, reports}},
		"two the other way":      {[]string{backup, reports}, []string{backup, reports}},
		"an identity and people": {[]string{reports, w.bob, w.alice}, []string{reports, w.alice, w.bob}},
		"one unknown":            {[]string{reports, "nobody"}, []string{reports}},
		"an empty id":            {[]string{"", reports}, []string{reports}},
		"one twice":              {[]string{reports, reports}, []string{reports}},
		"none":                   {nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			var held map[string]store.NonHumanAccount
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) (err error) {
				held, err = w.accounts.Lock(ctx, w.projectID, test.ids)
				return err
			}))
			require.NotNil(t, held)
			require.Len(t, held, len(test.want))
			for _, id := range test.want {
				assert.Equal(t, w.read(ctx, t, id), held[id])
			}
		})
	}

	t.Run("only people", func(t *testing.T) {
		_, err := w.accounts.LockPeople(ctx, w.projectID, []string{w.bob})
		require.ErrorIs(t, err, store.ErrNoTransaction)

		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			held, err := w.accounts.LockPeople(inside, w.projectID, []string{reports, w.bob, "nobody"})
			require.NoError(t, err)
			assert.Equal(t, map[string]store.NonHumanAccount{w.bob: w.read(ctx, t, w.bob)}, held)
			for id, waits := range map[string]bool{reports: false, w.bob: true, w.alice: false} {
				assert.Equal(t, waits, namesWaits(ctx, t, db, func(ctx context.Context) error {
					_, err := w.accounts.Lock(ctx, w.projectID, []string{id})
					return err
				}), id)
			}
			return nil
		}))
	})

	t.Run("one of another project", func(t *testing.T) {
		other := storetest.Project(t, db)
		require.NoError(t, db.InTx(other, func(other context.Context) error {
			held, err := w.accounts.Lock(other, identity.ProjectOf(other).ID, []string{reports})
			assert.Empty(t, held)
			return err
		}))
	})

	t.Run("the second waits, and reads what the first left", func(t *testing.T) {
		var held map[string]store.NonHumanAccount
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			if _, err := w.accounts.Lock(ctx, w.projectID, []string{reports}); err != nil {
				return err
			}
			if err := w.accounts.SetNetworks(ctx, w.projectID, reports, []string{"192.0.2.0/24"}); err != nil {
				return err
			}
			return w.accounts.SetProfile(ctx, w.projectID, reports, "Night reports", "", identitiesNow)
		}, func(ctx context.Context) (err error) {
			held, err = w.accounts.Lock(ctx, w.projectID, []string{reports})
			return err
		})
		assert.Equal(t, "Night reports", held[reports].Name)
		assert.JSONEq(t, `["192.0.2.0/24"]`, string(held[reports].AllowedNetworks), "what is beside the account is as new")
	})

	t.Run("a session that refers to the account does not wait", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			_, err := w.accounts.Lock(inside, w.projectID, []string{reports})
			require.NoError(t, err)
			assert.False(t, namesWaits(ctx, t, db, func(ctx context.Context) error {
				return store.NewSessions(db).Insert(ctx, store.SessionRow{
					ID: identity.NewID(), ProjectID: w.projectID, SID: identity.NewID(), UserID: reports, CreatedAtMs: identitiesNow,
				})
			}))
			return nil
		}))
	})

	t.Run("the same two the other way round never wait for each other", func(t *testing.T) {
		lock := func(ids ...string) func(ctx context.Context) error {
			return func(ctx context.Context) error {
				_, err := w.accounts.Lock(ctx, w.projectID, ids)
				return err
			}
		}
		for range 50 {
			sessionAtOnce(ctx, t, db, lock(reports, backup), lock(backup, reports))
		}
	})
}

func TestNonHumanAccountsLockShared(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	w := identitiesIn(ctx, t, db)
	reports, backup := w.add(ctx, t, "reports"), w.add(ctx, t, "backup")
	shared := func(ctx context.Context) error {
		held, err := w.accounts.LockShared(ctx, w.projectID, reports)
		assert.NotNil(t, held)
		return err
	}
	alone := func(ctx context.Context) error {
		_, err := w.accounts.Lock(ctx, w.projectID, []string{reports})
		return err
	}

	_, err := w.accounts.LockShared(ctx, w.projectID, reports)
	require.ErrorIs(t, err, store.ErrNoTransaction)

	for name, test := range map[string]struct {
		id   string
		want bool
	}{
		"an identity": {backup, true},
		"a person":    {w.alice, false},
		"none":        {"nobody", false},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				held, err := w.accounts.LockShared(ctx, w.projectID, test.id)
				require.NoError(t, err)
				if !test.want {
					assert.Nil(t, held)
					return nil
				}
				require.NotNil(t, held)
				assert.Equal(t, w.read(ctx, t, test.id), *held)
				return nil
			}))
		})
	}

	t.Run("two hold it at once, and a change waits for both", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(first context.Context) error {
			require.NoError(t, shared(first))
			require.NoError(t, db.InTx(ctx, func(second context.Context) error {
				require.NoError(t, shared(second))
				assert.True(t, namesWaits(ctx, t, db, alone))
				return nil
			}))
			assert.True(t, namesWaits(ctx, t, db, alone), "one of the two is still open")
			return nil
		}))
		assert.False(t, namesWaits(ctx, t, db, alone))
	})

	t.Run("a suspension that came first is seen", func(t *testing.T) {
		var held *store.NonHumanAccount
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			_, err := w.accounts.Suspend(ctx, w.projectID, store.NonHumanSuspension{ID: reports, Authority: identitiesOwner, AtMs: identitiesNow})
			return err
		}, func(ctx context.Context) (err error) {
			held, err = w.accounts.LockShared(ctx, w.projectID, reports)
			return err
		})
		require.NotNil(t, held)
		assert.Equal(t, identity.StatusDeactivated, held.Status)
		assert.Equal(t, identitiesOwner, held.SuspendedAuthority)
	})
}

func TestNonHumanAccountsByOwner(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	acme := placesCompany(ctx, t, db, "Acme")
	younger := w.add(ctx, t, "a", identitiesMadeAt(20))
	older := w.add(ctx, t, "b", identitiesMadeAt(10))
	asOld := w.add(ctx, t, "c", identitiesMadeAt(10))
	bobs := w.add(ctx, t, "d", identitiesOwnedBy(w.bob))
	w.add(ctx, t, "e", identitiesOfCompany(acme))
	require.NoError(t, w.accounts.SetOffer(ctx, w.projectID, older, w.carol, identitiesNow))
	w.suspend(ctx, t, store.NonHumanSuspension{ID: older, Authority: identitiesOwner, AtMs: identitiesNow})
	w.deleteHuman(ctx, t, w.bob)
	other := storetest.Project(t, db)

	for name, test := range map[string]struct {
		ctx   context.Context
		owner string
		want  []string
	}{
		"the oldest first, suspended ones too": {ctx, w.alice, []string{older, asOld, younger}},
		"the owner's account is gone":          {ctx, w.bob, []string{bobs}},
		"only offered one":                     {ctx, w.carol, []string{}},
		"nobody named finds no company's own":  {ctx, "", []string{}},
		"another project":                      {other, w.alice, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			found, err := w.accounts.ByOwner(test.ctx, identity.ProjectOf(test.ctx).ID, test.owner)
			require.NoError(t, err)
			assert.Equal(t, test.want, identitiesIDs(found))
			for _, row := range found {
				assert.Equal(t, w.read(ctx, t, row.ID), row)
			}
		})
	}
}

func TestNonHumanAccountsByTenant(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	acme, beta, empty := placesCompany(ctx, t, db, "Acme"), placesCompany(ctx, t, db, "Beta"), placesCompany(ctx, t, db, "Gamma")
	younger := w.add(ctx, t, "a", identitiesOfCompany(acme), identitiesMadeAt(20))
	older := w.add(ctx, t, "b", identitiesOfCompany(acme), identitiesMadeAt(10))
	betas := w.add(ctx, t, "c", identitiesOfCompany(beta))
	placesAdd(ctx, t, db, placesRow(ctx, acme, w.add(ctx, t, "alices")), placesRow(ctx, empty, w.alice, identitiesNamed))
	w.suspend(ctx, t, store.NonHumanSuspension{ID: older, Authority: identitiesOwner, AtMs: identitiesNow})
	other := storetest.Project(t, db)

	for name, test := range map[string]struct {
		ctx     context.Context
		company string
		want    []string
	}{
		"the oldest first, the suspended one too": {ctx, acme, []string{older, younger}},
		"another company":                         {ctx, beta, []string{betas}},
		"a company with none":                     {ctx, empty, []string{}},
		"no company finds no person's":            {ctx, "", []string{}},
		"another project":                         {other, acme, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			found, err := w.accounts.ByTenant(test.ctx, identity.ProjectOf(test.ctx).ID, test.company)
			require.NoError(t, err)
			assert.Equal(t, test.want, identitiesIDs(found))
			for _, row := range found {
				assert.Equal(t, w.read(ctx, t, row.ID), row)
			}
		})
	}
}

func TestNonHumanAccountsOffered(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	younger := w.add(ctx, t, "a", identitiesMadeAt(20))
	older := w.add(ctx, t, "b", identitiesOwnedBy(w.bob), identitiesMadeAt(10))
	bobs := w.add(ctx, t, "c")
	w.add(ctx, t, "d")
	for id, to := range map[string]string{younger: w.carol, older: w.carol, bobs: w.bob} {
		require.NoError(t, w.accounts.SetOffer(ctx, w.projectID, id, to, identitiesNow))
	}
	other := storetest.Project(t, db)

	for name, test := range map[string]struct {
		ctx  context.Context
		to   string
		want []string
	}{
		"two of two owners, the oldest first": {ctx, w.carol, []string{older, younger}},
		"one offered to somebody else":        {ctx, w.bob, []string{bobs}},
		"none":                                {ctx, w.alice, []string{}},
		"nobody named":                        {ctx, "", []string{}},
		"another project":                     {other, w.carol, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			found, err := w.accounts.Offered(test.ctx, identity.ProjectOf(test.ctx).ID, test.to)
			require.NoError(t, err)
			assert.Equal(t, test.want, identitiesIDs(found))
		})
	}
}

func TestNonHumanAccountsPage(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	acme := placesCompany(ctx, t, db, "Acme")
	named := func(name string) func(*store.NonHumanAccount) {
		return func(row *store.NonHumanAccount) { row.Name = name }
	}
	one := w.add(ctx, t, "1", named("Night Report"))
	two := w.add(ctx, t, "2", named("backup 50%"))
	three := w.add(ctx, t, "3", named("day report"), identitiesOwnedBy(w.bob))
	four := w.add(ctx, t, "4", named("backup 500"), identitiesOfCompany(acme))
	five := w.add(ctx, t, "5", named("Person of nobody"))
	other := storetest.Project(t, db)

	for name, test := range map[string]struct {
		ctx   context.Context
		page  store.NonHumanPage
		want  []string
		total int
	}{
		"the first page":         {ctx, store.NonHumanPage{Limit: 2}, []string{one, two}, 5},
		"the second":             {ctx, store.NonHumanPage{After: two, Limit: 2}, []string{three, four}, 5},
		"the last":               {ctx, store.NonHumanPage{After: four, Limit: 2}, []string{five}, 5},
		"after the last":         {ctx, store.NonHumanPage{After: five, Limit: 2}, []string{}, 5},
		"a search":               {ctx, store.NonHumanPage{Search: "REPORT", Limit: 10}, []string{one, three}, 2},
		"a search's second page": {ctx, store.NonHumanPage{Search: "report", After: one, Limit: 1}, []string{three}, 2},
		"a percent sign":         {ctx, store.NonHumanPage{Search: "50%", Limit: 10}, []string{two}, 1},
		"an underline":           {ctx, store.NonHumanPage{Search: "_", Limit: 10}, []string{}, 0},
		"people are never in it": {ctx, store.NonHumanPage{Search: "person", Limit: 10}, []string{five}, 1},
		"none":                   {ctx, store.NonHumanPage{Search: "weekly", Limit: 10}, []string{}, 0},
		"another project":        {other, store.NonHumanPage{Limit: 10}, []string{}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			found, total, err := w.accounts.Page(test.ctx, identity.ProjectOf(test.ctx).ID, test.page)
			require.NoError(t, err)
			assert.Equal(t, test.want, identitiesIDs(found))
			assert.Equal(t, test.total, total)
			for _, row := range found {
				assert.Equal(t, w.read(ctx, t, row.ID), row)
			}
		})
	}
}

func TestNonHumanAccountsCountByOwner(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	stopped, offered := w.add(ctx, t, "a"), w.add(ctx, t, "b")
	w.add(ctx, t, "c", identitiesOwnedBy(w.bob))
	w.add(ctx, t, "d", identitiesOfCompany(placesCompany(ctx, t, db, "Acme")))
	w.suspend(ctx, t, store.NonHumanSuspension{ID: stopped, Authority: identitiesOwner, AtMs: identitiesNow})
	require.NoError(t, w.accounts.SetOffer(ctx, w.projectID, offered, w.carol, identitiesNow))
	other := storetest.Project(t, db)

	for name, test := range map[string]struct {
		ctx   context.Context
		owner string
		want  int
	}{
		"two, one of them suspended": {ctx, w.alice, 2},
		"one":                        {ctx, w.bob, 1},
		"only offered one":           {ctx, w.carol, 0},
		"nobody named":               {ctx, "", 0},
		"another project":            {other, w.alice, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			owned, err := w.accounts.CountByOwner(test.ctx, identity.ProjectOf(test.ctx).ID, test.owner)
			require.NoError(t, err)
			assert.Equal(t, test.want, owned)
		})
	}
}

func TestNonHumanAccountsCountByTenant(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	acme, beta, empty := placesCompany(ctx, t, db, "Acme"), placesCompany(ctx, t, db, "Beta"), placesCompany(ctx, t, db, "Gamma")
	stopped := w.add(ctx, t, "a", identitiesOfCompany(acme))
	w.add(ctx, t, "b", identitiesOfCompany(acme))
	w.add(ctx, t, "c", identitiesOfCompany(beta))
	placesAdd(ctx, t, db, placesRow(ctx, acme, w.add(ctx, t, "alices")))
	w.suspend(ctx, t, store.NonHumanSuspension{ID: stopped, Authority: identitiesOwner, AtMs: identitiesNow})
	other := storetest.Project(t, db)

	for name, test := range map[string]struct {
		ctx     context.Context
		company string
		want    int
	}{
		"two, one of them suspended":    {ctx, acme, 2},
		"another company":               {ctx, beta, 1},
		"none":                          {ctx, empty, 0},
		"no company counts no person's": {ctx, "", 0},
		"another project":               {other, acme, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			owned, err := w.accounts.CountByTenant(test.ctx, identity.ProjectOf(test.ctx).ID, test.company)
			require.NoError(t, err)
			assert.Equal(t, test.want, owned)
		})
	}
}

func TestNonHumanAccountsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	acme := placesCompany(ctx, t, db, "Acme")

	for name, row := range map[string]store.NonHumanAccount{
		"a person's":  w.row("alices"),
		"a company's": w.row("acmes", identitiesOfCompany(acme)),
		"every column": w.row("whole", func(row *store.NonHumanAccount) {
			row.Name, row.AvatarURL, row.Role = "Night reports", "https://example.com/a.png", identity.RoleAdmin
			row.CreatedAtMs, row.UpdatedAtMs = 11, 12
		}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.NoError(t, w.accounts.Insert(ctx, w.projectID, row))
			assert.Equal(t, row, w.read(ctx, t, row.ID))
			kept, err := store.One[int](ctx, db, `SELECT count(*) FROM non_human_identity_states WHERE project_id = $1 AND identity_id = $2`,
				w.projectID, row.ID)
			require.NoError(t, err)
			assert.Equal(t, 1, *kept, "it has its row beside it from the start")
		})
	}

	for name, change := range map[string]func(*store.NonHumanAccount){
		"no owner":               identitiesOwnedBy(""),
		"a person and a company": func(row *store.NonHumanAccount) { row.OwnerTenantID = acme },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			row := w.row(name, change)
			usersRefused(t, w.accounts.Insert(ctx, w.projectID, row), "non_human_identity_one_owner")
			found, err := w.accounts.Get(ctx, w.projectID, row.ID)
			require.NoError(t, err)
			assert.Nil(t, found)
		})
	}
}

func TestNonHumanAccountsSetProfile(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	id := w.add(ctx, t, "reports")

	require.NoError(t, w.accounts.SetProfile(ctx, w.projectID, id, "Night reports", "https://example.com/a.png", identitiesNow))
	assert.Equal(t, w.row("reports", func(row *store.NonHumanAccount) {
		row.Name, row.AvatarURL, row.UpdatedAtMs = "Night reports", "https://example.com/a.png", identitiesNow
	}), w.read(ctx, t, id))

	before := w.read(ctx, t, w.alice)
	require.ErrorIs(t, w.accounts.SetProfile(ctx, w.projectID, w.alice, "Alice", "", identitiesNow), store.ErrUserGone)
	assert.Equal(t, before, w.read(ctx, t, w.alice), "a person's account is not changed here")
	other := storetest.Project(t, db)
	require.ErrorIs(t, w.accounts.SetProfile(other, identity.ProjectOf(other).ID, id, "Reports", "", identitiesNow), store.ErrUserGone)
}

func TestNonHumanAccountsSetRole(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	id, receipts := w.add(ctx, t, "reports"), store.NewNonHumanReceipts(db)
	receipt := receiptOf(ctx, w.alice, "one")
	receipt.IdentityID = id
	receiptKept(ctx, t, receipts, receipt)

	require.NoError(t, w.accounts.SetRole(ctx, w.projectID, id, identity.RoleAdmin, identitiesNow))
	row := w.read(ctx, t, id)
	assert.Equal(t, identity.RoleAdmin, row.Role)
	assert.EqualValues(t, identitiesNow, row.UpdatedAtMs)
	assert.False(t, receiptRead(ctx, t, receipts, w.alice, "one").Invalidated)

	require.NoError(t, w.accounts.SetRole(ctx, w.projectID, id, identity.RoleMember, identitiesNow+1))
	assert.Equal(t, identity.RoleMember, w.read(ctx, t, id).Role)
	assert.True(t, receiptRead(ctx, t, receipts, w.alice, "one").Invalidated, "the request that made it answers with an admin no more")

	require.ErrorIs(t, w.accounts.SetRole(ctx, w.projectID, w.alice, identity.RoleAdmin, identitiesNow), store.ErrUserGone)
	assert.Equal(t, identity.RoleMember, w.read(ctx, t, w.alice).Role)
}

func TestNonHumanAccountsSetNetworks(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	acme := placesCompany(ctx, t, db, "Acme")
	bare := w.add(ctx, t, "bare")
	w.forget(ctx, t, bare)
	used := w.add(ctx, t, "used", identitiesOfCompany(acme))
	w.keep(ctx, t, used, "last_active_at_ms", 15)
	w.keep(ctx, t, used, "last_rotated_at_ms", 16)
	w.keep(ctx, t, used, "suspended_authority", identitiesStaff)

	for name, test := range map[string]struct {
		id       string
		networks []string
		want     string
	}{
		"nothing was kept beside it": {bare, []string{"192.0.2.0/24"}, `["192.0.2.0/24"]`},
		"the rest stays":             {used, []string{"192.0.2.0/24", "2001:db8::/32"}, `["192.0.2.0/24", "2001:db8::/32"]`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want := w.read(ctx, t, test.id)
			want.AllowedNetworks = json.RawMessage(test.want)
			require.NoError(t, w.accounts.SetNetworks(ctx, w.projectID, test.id, test.networks))
			assert.Equal(t, want, w.read(ctx, t, test.id))

			want.AllowedNetworks = json.RawMessage(`[]`)
			for _, none := range [][]string{nil, {}} {
				require.NoError(t, w.accounts.SetNetworks(ctx, w.projectID, test.id, test.networks))
				require.NoError(t, w.accounts.SetNetworks(ctx, w.projectID, test.id, none))
				assert.Equal(t, want, w.read(ctx, t, test.id))
			}
		})
	}
}

func TestNonHumanAccountsSetOffer(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	id, acmes := w.add(ctx, t, "reports"), w.add(ctx, t, "acmes", identitiesOfCompany(placesCompany(ctx, t, db, "Acme")))

	atMs := int64(identitiesNow)
	for _, to := range []string{w.bob, w.carol, ""} { // Offered, offered to another in its place, and taken back.
		atMs++
		require.NoError(t, w.accounts.SetOffer(ctx, w.projectID, id, to, atMs))
		row := w.read(ctx, t, id)
		assert.Equal(t, to, row.PendingOwnerUserID)
		assert.Equal(t, w.alice, row.OwnerUserID)
		assert.Equal(t, atMs, row.UpdatedAtMs)
	}

	before := w.read(ctx, t, acmes)
	require.ErrorIs(t, w.accounts.SetOffer(ctx, w.projectID, acmes, w.bob, identitiesNow), store.ErrUserGone)
	assert.Equal(t, before, w.read(ctx, t, acmes), "a company's own is offered to nobody")
	require.ErrorIs(t, w.accounts.SetOffer(ctx, w.projectID, w.alice, w.bob, identitiesNow), store.ErrUserGone)
}

func TestNonHumanAccountsSetOwner(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	id, acmes := w.add(ctx, t, "reports"), w.add(ctx, t, "acmes", identitiesOfCompany(placesCompany(ctx, t, db, "Acme")))
	receipts, receipt := store.NewNonHumanReceipts(db), receiptOf(ctx, "maker", "one")
	receipt.IdentityID, receipt.OwnerID = id, w.alice
	receiptKept(ctx, t, receipts, receipt)
	require.NoError(t, w.accounts.SetOffer(ctx, w.projectID, id, w.bob, identitiesNow))

	require.NoError(t, w.accounts.SetOwner(ctx, w.projectID, id, w.bob, identitiesNow+1))
	assert.Equal(t, w.row("reports", identitiesOwnedBy(w.bob), func(row *store.NonHumanAccount) {
		row.UpdatedAtMs = identitiesNow + 1
	}), w.read(ctx, t, id))
	assert.True(t, receiptRead(ctx, t, receipts, "maker", "one").Invalidated)

	w.deleteHuman(ctx, t, w.bob)
	orphan := w.read(ctx, t, id)
	assert.Equal(t, w.bob, orphan.OwnerUserID)
	require.Positive(t, orphan.UnownedSinceMs)
	require.NoError(t, w.accounts.SetOwner(ctx, w.projectID, id, w.carol, identitiesNow+2))
	owned := w.read(ctx, t, id)
	assert.Equal(t, w.carol, owned.OwnerUserID)
	assert.Zero(t, owned.UnownedSinceMs, "somebody owns it again")

	before := w.read(ctx, t, acmes)
	require.ErrorIs(t, w.accounts.SetOwner(ctx, w.projectID, acmes, w.carol, identitiesNow), store.ErrUserGone)
	assert.Equal(t, before, w.read(ctx, t, acmes), "a company's own stays the company's")
	require.ErrorIs(t, w.accounts.SetOwner(ctx, w.projectID, w.alice, w.carol, identitiesNow), store.ErrUserGone)
}

func TestNonHumanAccountsUnowned(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	reports, backup := w.add(ctx, t, "reports", identitiesOwnedBy(w.bob)), w.add(ctx, t, "backup", identitiesOwnedBy(w.bob))
	alices, acmes := w.add(ctx, t, "alices"), w.add(ctx, t, "acmes", identitiesOfCompany(placesCompany(ctx, t, db, "Acme")))
	carols := w.add(ctx, t, "carols", identitiesOwnedBy(w.carol))
	unowned := func(ctx context.Context, projectID, userID string, atMs int64) {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			return w.accounts.Unowned(ctx, projectID, userID, atMs)
		}))
	}
	since := func() map[string]int64 {
		all := map[string]int64{}
		for name, id := range map[string]string{"reports": reports, "backup": backup, "alices": alices, "acmes": acmes} {
			all[name] = w.read(ctx, t, id).UnownedSinceMs
		}
		return all
	}

	unowned(ctx, w.projectID, w.bob, identitiesNow)
	unowned(ctx, w.projectID, "", identitiesNow)
	assert.Equal(t, map[string]int64{"reports": 0, "backup": 0, "alices": 0, "acmes": 0}, since(), "each has its owner")

	w.deleteHuman(ctx, t, w.bob)
	w.deleteHuman(ctx, t, w.carol)
	byTheDatabase := w.read(ctx, t, carols).UnownedSinceMs
	require.Greater(t, byTheDatabase, int64(identitiesNow), "whoever deletes an account by hand leaves a time too")
	w.forget(ctx, t, backup)
	elsewhere := storetest.Project(t, db)
	unowned(elsewhere, identity.ProjectOf(elsewhere).ID, w.bob, identitiesNow+1)
	require.NotEqual(t, int64(identitiesNow+1), w.read(ctx, t, reports).UnownedSinceMs, "it is not that project's")

	unowned(ctx, w.projectID, w.bob, identitiesNow)
	assert.Equal(t, map[string]int64{"reports": identitiesNow, "backup": identitiesNow, "alices": 0, "acmes": 0}, since())
	assert.Equal(t, byTheDatabase, w.read(ctx, t, carols).UnownedSinceMs, "another person's")

	for beforeMs, want := range map[int64]int{identitiesNow - 1: 0, identitiesNow: 2} {
		assert.Len(t, w.sweep(ctx, t, store.NonHumanIdle{OrphanedBeforeMs: beforeMs, Limit: 10}), want, "before %d", beforeMs)
	}
	require.ErrorIs(t, w.accounts.Unowned(ctx, w.projectID, w.bob, identitiesNow), store.ErrNoTransaction)
}

func TestNonHumanAccountsMoveOwner(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	w := identitiesIn(ctx, t, db)
	acme := placesCompany(ctx, t, db, "Acme")
	offered := func(name, owner, to string) string {
		id := w.add(ctx, t, name, identitiesOwnedBy(owner))
		require.NoError(t, w.accounts.SetOffer(ctx, w.projectID, id, to, identitiesMade))
		return id
	}
	first, second := w.add(ctx, t, "a"), w.add(ctx, t, "b")
	toNew, toThird := offered("c", w.alice, w.bob), offered("d", w.alice, w.carol)
	backToOld, waits := offered("e", w.bob, w.alice), offered("f", w.carol, w.alice)
	carols, acmes := w.add(ctx, t, "g", identitiesOwnedBy(w.carol)), w.add(ctx, t, "h", identitiesOfCompany(acme))

	_, err := w.accounts.MoveOwner(ctx, w.projectID, w.alice, w.bob, identitiesNow)
	require.ErrorIs(t, err, store.ErrNoTransaction)

	move := func(ctx context.Context) []string {
		var moved []string
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) (err error) {
			moved, err = w.accounts.MoveOwner(ctx, identity.ProjectOf(ctx).ID, w.alice, w.bob, identitiesNow)
			return err
		}))
		return moved
	}
	assert.Empty(t, move(storetest.Project(t, db)), "another project")
	assert.Equal(t, []string{first, second, toNew, toThird}, move(ctx))

	for id, want := range map[string]struct {
		owner, offeredTo string
		updatedAtMs      int64
	}{
		first:     {w.bob, "", identitiesNow},
		second:    {w.bob, "", identitiesNow},
		toNew:     {w.bob, "", identitiesNow},
		toThird:   {w.bob, w.carol, identitiesNow},
		backToOld: {w.bob, "", identitiesNow},
		waits:     {w.carol, w.bob, identitiesNow},
		carols:    {w.carol, "", identitiesMade},
		acmes:     {"", "", identitiesMade},
	} {
		row := w.read(ctx, t, id)
		assert.Equal(t, want.owner, row.OwnerUserID, row.Name)
		assert.Equal(t, want.offeredTo, row.PendingOwnerUserID, row.Name)
		assert.Equal(t, want.updatedAtMs, row.UpdatedAtMs, row.Name)
	}
	assert.Equal(t, acme, w.read(ctx, t, acmes).OwnerTenantID)
	assert.Empty(t, move(ctx), "none is left")
}

func TestNonHumanAccountsSuspend(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	at := func(which store.NonHumanSuspension, authority int16) store.NonHumanSuspension {
		which.Authority, which.AtMs = authority, identitiesNow
		return which
	}

	for name, test := range map[string]struct {
		which func(w identitiesWorld) store.NonHumanSuspension
		want  []string
	}{
		"one": {
			func(w identitiesWorld) store.NonHumanSuspension {
				return store.NonHumanSuspension{ID: w.row("reports").ID}
			},
			[]string{"reports"},
		},
		"an owner's two": {
			func(w identitiesWorld) store.NonHumanSuspension {
				return store.NonHumanSuspension{OwnerUserID: w.alice}
			},
			[]string{"backup", "reports"},
		},
		"everyone": {
			func(identitiesWorld) store.NonHumanSuspension { return store.NonHumanSuspension{Everyone: true} },
			[]string{"acmes", "backup", "bobs", "reports"},
		},
		"a person's id": {
			func(w identitiesWorld) store.NonHumanSuspension { return store.NonHumanSuspension{ID: w.alice} },
			nil,
		},
		"an owner of none": {
			func(w identitiesWorld) store.NonHumanSuspension {
				return store.NonHumanSuspension{OwnerUserID: w.carol}
			},
			nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			w := identitiesIn(ctx, t, db)
			w.add(ctx, t, "acmes", identitiesOfCompany(placesCompany(ctx, t, db, "Acme")))
			w.add(ctx, t, "bobs", identitiesOwnedBy(w.bob))
			w.add(ctx, t, "reports")
			w.forget(ctx, t, w.add(ctx, t, "backup"))
			which := at(test.which(w), identitiesOwner)

			changed := w.suspend(ctx, t, which)
			require.Len(t, changed, len(test.want))
			for i, name := range test.want {
				row := w.read(ctx, t, w.row(name).ID)
				assert.Equal(t, store.NonHumanSuspended{ID: row.ID, OwnerUserID: row.OwnerUserID, OwnerTenantID: row.OwnerTenantID}, changed[i])
				assert.Equal(t, identity.StatusDeactivated, row.Status, name)
				assert.EqualValues(t, identitiesNow, row.DeactivatedMs, name)
				assert.EqualValues(t, identitiesNow, row.UpdatedAtMs, name)
				assert.Equal(t, identitiesOwner, row.SuspendedAuthority, name)
			}
			active, err := store.One[int](ctx, db, `SELECT count(*) FROM users WHERE project_id = $1 AND status = 'active' AND deactivated_at_ms = 0`,
				w.projectID)
			require.NoError(t, err)
			assert.Equal(t, 7-len(test.want), *active, "the other identities and the three people")
			assert.Empty(t, w.suspend(ctx, t, which), "the second time changes nothing")
		})
	}

	w := identitiesIn(ctx, t, db)
	for name, test := range map[string]struct {
		before, now, want int16
	}{
		"by somebody lower":   {identitiesSweep, identitiesStaff, identitiesStaff},
		"by nobody known":     {0, identitiesOwner, identitiesOwner},
		"by somebody as high": {identitiesStaff, identitiesStaff, identitiesStaff},
		"by somebody higher":  {identitiesOperator, identitiesOwner, identitiesOperator},
	} {
		t.Run("suspended already "+name, func(t *testing.T) {
			t.Parallel()
			id := w.add(ctx, t, name)
			w.suspend(ctx, t, store.NonHumanSuspension{ID: id, Authority: identitiesSweep, AtMs: 30_000})
			w.keep(ctx, t, id, "suspended_authority", test.before)

			changed := w.suspend(ctx, t, at(store.NonHumanSuspension{ID: id}, test.now))
			if test.want == test.before {
				assert.Empty(t, changed)
			} else {
				assert.Equal(t, []store.NonHumanSuspended{{ID: id, OwnerUserID: w.alice, Raised: true}}, changed)
			}
			row := w.read(ctx, t, id)
			assert.Equal(t, test.want, row.SuspendedAuthority)
			assert.EqualValues(t, 30_000, row.DeactivatedMs, "it keeps since when")
		})
	}

	t.Run("one in another state", func(t *testing.T) {
		t.Parallel()
		id := w.add(ctx, t, "waiting", func(row *store.NonHumanAccount) { row.Status = identity.StatusPendingDeletion })
		assert.Empty(t, w.suspend(ctx, t, at(store.NonHumanSuspension{ID: id}, identitiesOperator)))
		assert.Equal(t, identity.StatusPendingDeletion, w.read(ctx, t, id).Status)
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		id := w.add(ctx, t, "twice")
		var first, second []store.NonHumanSuspended
		sessionTurns(ctx, t, db, func(ctx context.Context) (err error) {
			first, err = w.accounts.Suspend(ctx, w.projectID, at(store.NonHumanSuspension{ID: id}, identitiesOwner))
			return err
		}, func(ctx context.Context) (err error) {
			second, err = w.accounts.Suspend(ctx, w.projectID, at(store.NonHumanSuspension{ID: id}, identitiesOwner))
			return err
		})
		assert.Equal(t, []string{id}, identitiesSuspendedIDs(first))
		assert.Empty(t, second, "it waited, and found it done")
	})

	t.Run("nobody named, or two", func(t *testing.T) {
		t.Parallel()
		id := w.add(ctx, t, "untouched")
		for _, which := range []store.NonHumanSuspension{
			{},
			{ID: id, OwnerUserID: w.alice},
			{ID: id, Everyone: true},
			{OwnerUserID: w.alice, Everyone: true},
			{ID: id, OwnerUserID: w.alice, Everyone: true},
		} {
			require.Error(t, db.InTx(ctx, func(ctx context.Context) error {
				_, err := w.accounts.Suspend(ctx, w.projectID, at(which, identitiesOperator))
				return err
			}))
		}
		assert.Equal(t, identity.StatusActive, w.read(ctx, t, id).Status)
	})

	t.Run("outside a transaction", func(t *testing.T) {
		t.Parallel()
		_, err := w.accounts.Suspend(ctx, w.projectID, at(store.NonHumanSuspension{ID: "one"}, identitiesOwner))
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
}

func TestNonHumanAccountsSuspendIdle(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t, sessionConns)
	const before = 20_000
	unowned := func(atMs int64) func(ctx context.Context, t *testing.T, w identitiesWorld) {
		return func(ctx context.Context, t *testing.T, w identitiesWorld) {
			t.Helper()
			w.keep(ctx, t, w.add(ctx, t, "it"), "unowned_since_ms", atMs)
		}
	}
	active := func(madeAtMs, atMs int64) func(ctx context.Context, t *testing.T, w identitiesWorld) {
		return func(ctx context.Context, t *testing.T, w identitiesWorld) {
			t.Helper()
			w.keep(ctx, t, w.add(ctx, t, "it", identitiesMadeAt(madeAtMs)), "last_active_at_ms", atMs)
		}
	}
	orphans := store.NonHumanIdle{OrphanedBeforeMs: before, Limit: 10}
	dormant := store.NonHumanIdle{DormantBeforeMs: before, Limit: 10}

	for name, test := range map[string]struct {
		world    func(ctx context.Context, t *testing.T, w identitiesWorld)
		which    store.NonHumanIdle
		stops    bool
		orphaned bool
	}{
		"without an owner for longer":           {unowned(before - 1), orphans, true, true},
		"without an owner for just as long":     {unowned(before), orphans, true, true},
		"without an owner for less":             {unowned(before + 1), orphans, false, false},
		"with its owner":                        {unowned(0), orphans, false, false},
		"without an owner, and that is off":     {unowned(before - 1), dormant, true, false},
		"both off":                              {unowned(before - 1), store.NonHumanIdle{Limit: 10}, false, false},
		"idle for longer":                       {active(1, before-1), dormant, true, false},
		"idle for just as long":                 {active(1, before), dormant, true, false},
		"idle for less":                         {active(1, before+1), dormant, false, false},
		"idle, and that is off":                 {active(1, before-1), orphans, false, false},
		"never used and old":                    {active(before, 0), dormant, true, false},
		"never used and new":                    {active(before+1, 0), dormant, false, false},
		"idle and without an owner is orphaned": {unowned(before - 1), store.NonHumanIdle{OrphanedBeforeMs: before, DormantBeforeMs: before, Limit: 10}, true, true},
		"nothing kept beside it": {
			func(ctx context.Context, t *testing.T, w identitiesWorld) {
				t.Helper()
				w.forget(ctx, t, w.add(ctx, t, "it"))
			}, dormant, true, false,
		},
		"a company's own": {
			func(ctx context.Context, t *testing.T, w identitiesWorld) {
				t.Helper()
				w.add(ctx, t, "it", identitiesOfCompany(placesCompany(ctx, t, w.db, "Acme")))
			}, orphans, false, false,
		},
		"a company's own whose company is gone": {
			func(ctx context.Context, t *testing.T, w identitiesWorld) {
				t.Helper()
				w.add(ctx, t, "it", identitiesOfCompany("acme"))
			}, orphans, true, true,
		},
		"suspended before": {
			func(ctx context.Context, t *testing.T, w identitiesWorld) {
				t.Helper()
				id := w.add(ctx, t, "it")
				w.suspend(ctx, t, store.NonHumanSuspension{ID: id, Authority: identitiesOwner, AtMs: 30_000})
				w.keep(ctx, t, id, "unowned_since_ms", 1)
			}, orphans, false, false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			w := identitiesIn(ctx, t, db)
			test.world(ctx, t, w)
			was := w.read(ctx, t, w.row("it").ID)

			changed := w.sweep(ctx, t, test.which)
			row := w.read(ctx, t, was.ID)
			if !test.stops {
				assert.Empty(t, changed)
				assert.Equal(t, was, row)
				return
			}
			assert.Equal(t, []store.NonHumanSuspended{{
				ID: was.ID, OwnerUserID: was.OwnerUserID, OwnerTenantID: was.OwnerTenantID, Orphaned: test.orphaned,
			}}, changed)
			was.Status, was.DeactivatedMs, was.UpdatedAtMs, was.SuspendedAuthority = identity.StatusDeactivated, identitiesNow, identitiesNow, identitiesSweep
			assert.Equal(t, was, row)
			assert.Equal(t, identity.StatusActive, w.read(ctx, t, w.alice).Status, "a person is never idle here")
			assert.Empty(t, w.sweep(ctx, t, test.which), "the second time changes nothing")
		})
	}

	t.Run("no more than the limit, and one that somebody holds is left", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		w := identitiesIn(ctx, t, db)
		held := w.add(ctx, t, "a")
		first, second, third := w.add(ctx, t, "b"), w.add(ctx, t, "c"), w.add(ctx, t, "d")
		batch := store.NonHumanIdle{DormantBeforeMs: before, Limit: 2}
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			_, err := w.accounts.Lock(inside, w.projectID, []string{held})
			require.NoError(t, err)
			assert.Equal(t, []string{first, second}, identitiesSuspendedIDs(w.sweep(ctx, t, batch)))
			assert.Equal(t, []string{third}, identitiesSuspendedIDs(w.sweep(ctx, t, batch)))
			assert.Empty(t, w.sweep(ctx, t, batch))
			return nil
		}))
		assert.Equal(t, []string{held}, identitiesSuspendedIDs(w.sweep(ctx, t, batch)), "the next run takes it")
	})

	t.Run("another project", func(t *testing.T) {
		t.Parallel()
		ctx, other := storetest.Project(t, db), storetest.Project(t, db)
		w, others := identitiesIn(ctx, t, db), identitiesIn(other, t, db)
		id := w.add(ctx, t, "it")
		assert.Empty(t, others.sweep(other, t, dormant))
		assert.Equal(t, identity.StatusActive, w.read(ctx, t, id).Status)
	})

	t.Run("outside a transaction", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		_, err := store.NewNonHumanAccounts(db).SuspendIdle(ctx, identity.ProjectOf(ctx).ID, dormant)
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
}

func TestNonHumanAccountsWake(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)

	for name, test := range map[string]struct {
		company   bool
		suspended bool
		authority int16
	}{
		"suspended by its owner":               {suspended: true, authority: identitiesOwner},
		"suspended by the sweep":               {suspended: true, authority: identitiesSweep},
		"a company's own, suspended by staff":  {company: true, suspended: true, authority: identitiesStaff},
		"active already":                       {},
		"a company's own that is active still": {company: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			w := identitiesIn(ctx, t, db)
			var owner []func(*store.NonHumanAccount)
			if test.company {
				owner = append(owner, identitiesOfCompany(placesCompany(ctx, t, db, "Acme")))
			}
			id := w.add(ctx, t, "it", owner...)
			w.keep(ctx, t, id, "last_active_at_ms", 15)
			if test.suspended {
				w.suspend(ctx, t, store.NonHumanSuspension{ID: id, Authority: test.authority, AtMs: identitiesNow})
			}
			want := w.read(ctx, t, id)

			assert.Equal(t, test.suspended, w.wake(ctx, t, id, identitiesNow+1))
			got := w.read(ctx, t, id)
			if !test.suspended {
				assert.Equal(t, want, got)
				return
			}
			want.Status, want.DeactivatedMs, want.UpdatedAtMs = identity.StatusActive, 0, identitiesNow+1
			want.SuspendedAuthority, want.LastActiveAtMs = 0, identitiesNow+1
			assert.Equal(t, want, got)

			assert.Empty(t, w.sweep(ctx, t, store.NonHumanIdle{DormantBeforeMs: identitiesNow, Limit: 10}), "its idle time counts from then")
			assert.Len(t, w.sweep(ctx, t, store.NonHumanIdle{DormantBeforeMs: identitiesNow + 1, Limit: 10}), 1)
		})
	}

	t.Run("a person, and one of another project", func(t *testing.T) {
		t.Parallel()
		ctx, other := storetest.Project(t, db), storetest.Project(t, db)
		w := identitiesIn(ctx, t, db)
		id := w.add(ctx, t, "it")
		w.suspend(ctx, t, store.NonHumanSuspension{ID: id, Authority: identitiesOwner, AtMs: identitiesNow})
		placesAccount(ctx, t, db, w.alice, "status", identity.StatusDeactivated)

		assert.False(t, w.wake(ctx, t, w.alice, identitiesNow))
		assert.Equal(t, identity.StatusDeactivated, w.read(ctx, t, w.alice).Status)

		elsewhere := w
		elsewhere.projectID = identity.ProjectOf(other).ID
		assert.False(t, elsewhere.wake(other, t, id, identitiesNow))
		assert.Equal(t, identity.StatusDeactivated, w.read(ctx, t, id).Status)
	})

	t.Run("outside a transaction", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		_, err := store.NewNonHumanAccounts(db).Wake(ctx, identity.ProjectOf(ctx).ID, "it", identitiesNow)
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
}

func TestNonHumanAccountsActive(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	acme := placesCompany(ctx, t, db, "Acme")

	for name, test := range map[string]struct {
		keptActive, keptRotated int64
		atMs                    int64
		rotated                 bool
		wantActive, wantRotated int64
	}{
		"the first time":              {0, 0, 20, false, 20, 0},
		"later":                       {15, 10, 20, false, 20, 10},
		"earlier leaves it":           {25, 10, 20, false, 25, 10},
		"rotated":                     {15, 10, 20, true, 20, 20},
		"rotated for the first time":  {0, 0, 20, true, 20, 20},
		"rotated earlier leaves both": {25, 22, 20, true, 25, 22},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id := w.add(ctx, t, name, identitiesOfCompany(acme))
			require.NoError(t, w.accounts.SetNetworks(ctx, w.projectID, id, []string{"192.0.2.0/24"}))
			w.keep(ctx, t, id, "last_active_at_ms", test.keptActive)
			w.keep(ctx, t, id, "last_rotated_at_ms", test.keptRotated)
			want := w.read(ctx, t, id)

			require.NoError(t, w.accounts.Active(ctx, w.projectID, id, test.atMs, test.rotated))
			want.LastActiveAtMs, want.LastRotatedAtMs = test.wantActive, test.wantRotated
			assert.Equal(t, want, w.read(ctx, t, id))
		})
	}

	t.Run("nothing was kept beside it", func(t *testing.T) {
		t.Parallel()
		id := w.add(ctx, t, "bare")
		w.forget(ctx, t, id)
		require.NoError(t, w.accounts.Active(ctx, w.projectID, id, 20, true))
		row := w.read(ctx, t, id)
		assert.EqualValues(t, 20, row.LastActiveAtMs)
		assert.EqualValues(t, 20, row.LastRotatedAtMs)
	})
}

func TestNonHumanAccountsDelete(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	w := identitiesIn(ctx, t, db)
	id, stays := w.add(ctx, t, "reports"), w.add(ctx, t, "backup")
	receipts, receipt := store.NewNonHumanReceipts(db), receiptOf(ctx, w.alice, "one")
	receipt.IdentityID = id
	receiptKept(ctx, t, receipts, receipt)
	acme := placesCompany(ctx, t, db, "Acme")
	keys := nonHumanKeysWorld{db: db, projectID: w.projectID}
	for _, of := range []string{id, stays} {
		keys.write(ctx, t, keys.key("key of "+of, of, w.alice))
		nonHumanSessionAdd(ctx, t, db, "session of "+of, of)
		placesAdd(ctx, t, db, placesRow(ctx, acme, of))
		require.NoError(t, store.Insert(ctx, db, "non_human_identity_assertions", nonHumanAssertion(ctx, of, "one", identitiesNow)))
	}
	_, err := db.Exec(ctx, `
		INSERT INTO non_human_identity_retired_keys (project_id, public_key, retired_at_ms, revocation_reason)
		VALUES ($1, 'the public half of a key', 1, 'revoked')`, w.projectID)
	require.NoError(t, err)

	rowsOf := func(identityID string) map[string]int {
		rows := map[string]int{}
		for table, column := range map[string]string{
			"non_human_identity_states": "identity_id", "non_human_identity_keys": "identity_id",
			"non_human_identity_sessions": "identity_id", "non_human_identity_assertions": "identity_id",
			"sessions": "user_id", "tenant_memberships": "user_id",
		} {
			n, err := store.One[int](ctx, db, `SELECT count(*) FROM `+table+` WHERE project_id = $1 AND `+column+` = $2`, w.projectID, identityID)
			require.NoError(t, err)
			rows[table] = *n
		}
		return rows
	}
	one := func(n int) map[string]int {
		return map[string]int{
			"non_human_identity_states": n, "non_human_identity_keys": n, "non_human_identity_sessions": n,
			"non_human_identity_assertions": n, "sessions": n, "tenant_memberships": n,
		}
	}
	require.Equal(t, one(1), rowsOf(id))

	other := storetest.Project(t, db)
	for name, test := range map[string]struct {
		ctx context.Context
		id  string
	}{
		"a person":               {ctx, w.alice},
		"none":                   {ctx, "nobody"},
		"one of another project": {other, id},
	} {
		deleted, err := w.accounts.Delete(test.ctx, identity.ProjectOf(test.ctx).ID, test.id)
		require.NoError(t, err)
		assert.False(t, deleted, name)
	}
	w.read(ctx, t, w.alice)
	assert.Equal(t, one(1), rowsOf(id))

	deleted, err := w.accounts.Delete(ctx, w.projectID, id)
	require.NoError(t, err)
	assert.True(t, deleted)
	gone, err := w.accounts.Get(ctx, w.projectID, id)
	require.NoError(t, err)
	assert.Nil(t, gone)
	assert.Equal(t, one(0), rowsOf(id))
	assert.Equal(t, one(1), rowsOf(stays), "another identity keeps what it has")
	assert.Len(t, keys.retired(ctx, t), 1, "a public key is never taken twice")
	assert.True(t, receiptRead(ctx, t, receipts, w.alice, "one").Invalidated, "the same request does not make it anew")

	deleted, err = w.accounts.Delete(ctx, w.projectID, id)
	require.NoError(t, err)
	assert.False(t, deleted, "gone already")
}
