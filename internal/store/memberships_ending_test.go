package store_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// endingSoon is which ends are near in these tests: within a week, of a place given for two weeks or longer.
var endingSoon = store.EndsSoon{AfterMs: placesNow, UntilMs: placesNow + 7*placesDay, LastsMs: 14 * placesDay}

// endingGuest is a guest who is to be told, changed by change: they came long ago, and their place ends in three days.
func endingGuest(change ...func(*identity.TenantMembership)) func(*identity.TenantMembership) {
	return func(row *identity.TenantMembership) {
		row.Role, row.EndsAtMs = identity.RoleGuest, placesNow+3*placesDay
		for _, c := range change {
			c(row)
		}
	}
}

// endingAsk is one of the two ways to ask who is to be told: it says whether somebody of that company is.
type endingAsk func(ctx context.Context, projectID, tenantID string) bool

// endingAsks are both ways. They have to agree about each place.
func endingAsks(t *testing.T, db *store.DB) map[string]endingAsk {
	t.Helper()
	memberships := store.NewMemberships(db)
	return map[string]endingAsk{
		"EndingTenantIDs": func(ctx context.Context, projectID, tenantID string) bool {
			companies, err := memberships.EndingTenantIDs(ctx, projectID, endingSoon, 1000)
			require.NoError(t, err)
			for _, id := range companies {
				if id == tenantID {
					return true
				}
			}
			return false
		},
		"LockEnding": func(ctx context.Context, projectID, tenantID string) bool {
			var places []store.EndingPlace
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				var err error
				places, err = memberships.LockEnding(ctx, projectID, tenantID, endingSoon, 1000)
				return err
			}))
			return len(places) > 0
		},
	}
}

func TestMembershipsEndingPlaces(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	storetest.Accounts(ctx, t, db, 4)
	const alice, robot, closed, leaving = 1, 2, 3, 4
	placesRobot(ctx, t, db, storetest.AccountID(ctx, robot), storetest.AccountID(ctx, alice))
	placesAccount(ctx, t, db, storetest.AccountID(ctx, closed), "status", identity.StatusDeactivated)
	placesAccount(ctx, t, db, storetest.AccountID(ctx, leaving), "status", identity.StatusPendingDeletion)

	ends := func(atMs int64) func(*identity.TenantMembership) {
		return func(row *identity.TenantMembership) { row.EndsAtMs = atMs }
	}
	role := func(role string) func(*identity.TenantMembership) {
		return func(row *identity.TenantMembership) { row.Role = role }
	}
	paused := func(reason string) func(*identity.TenantMembership) {
		return func(row *identity.TenantMembership) { row.Status, row.PausedReason = identity.PlacePaused, reason }
	}
	lasts := func(countsFromMs, createdAtMs, endsAtMs int64) func(*identity.TenantMembership) {
		return func(row *identity.TenantMembership) {
			row.EndCountsFromMs, row.CreatedAtMs, row.EndsAtMs = countsFromMs, createdAtMs, endsAtMs
		}
	}
	const day, week, long = placesDay, 7 * placesDay, placesNow - 100*placesDay
	asks := endingAsks(t, db)
	for name, tc := range map[string]struct {
		person  int
		change  func(*identity.TenantMembership)
		company string
		told    bool
	}{
		"in three days":           {person: alice, told: true},
		"in a week":               {person: alice, change: ends(placesNow + week), told: true},
		"later than that":         {person: alice, change: ends(placesNow + week + 1)},
		"in a moment":             {person: alice, change: ends(placesNow + 1), told: true},
		"now":                     {person: alice, change: ends(placesNow)},
		"over":                    {person: alice, change: ends(placesNow - 1)},
		"never":                   {person: alice, change: ends(0)},
		"told already":            {person: alice, change: func(row *identity.TenantMembership) { row.EndsToldAtMs = 1 }},
		"two weeks by hand":       {person: alice, change: lasts(0, placesNow-8*day, placesNow+6*day), told: true},
		"less by hand":            {person: alice, change: lasts(0, placesNow-8*day+1, placesNow+6*day)},
		"two weeks by the rule":   {person: alice, change: lasts(placesNow-8*day, long, placesNow+6*day), told: true},
		"less by the rule":        {person: alice, change: lasts(placesNow-8*day+1, long, placesNow+6*day)},
		"a member":                {person: alice, change: role(identity.RoleMember)},
		"an admin":                {person: alice, change: role(identity.RoleAdmin)},
		"an owner":                {person: alice, change: role(identity.RoleOwner)},
		"paused, taken back":      {person: alice, change: paused(identity.PausedTakenBack)},
		"paused, ended":           {person: alice, change: paused(identity.PausedEnded)},
		"suspended":               {person: alice, change: func(row *identity.TenantMembership) { row.Status = identity.PlaceSuspended }},
		"left":                    {person: alice, change: func(row *identity.TenantMembership) { row.Status = identity.PlaceInactive }},
		"a non-human identity":    {person: robot},
		"an account switched off": {person: closed},
		"an account that closes":  {person: leaving},
		"a company switched off":  {person: alice, company: "suspended"},
		"a company nobody owns":   {person: alice, company: "latent", told: true},
	} {
		t.Run(name, func(t *testing.T) {
			company := placesCompany(ctx, t, db, name)
			if tc.company != "" {
				_, err := db.Exec(ctx, `UPDATE tenants SET status = $3 WHERE project_id = $1 AND id = $2`, project, company, tc.company)
				require.NoError(t, err)
			}
			changes := []func(*identity.TenantMembership){}
			if tc.change != nil {
				changes = append(changes, tc.change)
			}
			placesAdd(ctx, t, db, placesRow(ctx, company, storetest.AccountID(ctx, tc.person), endingGuest(changes...)))
			for by, ask := range asks {
				assert.Equal(t, tc.told, ask(ctx, project, company), by)
				assert.False(t, ask(ctx, "another", company), "%s, of another project", by)
			}
		})
	}
}

func TestMembershipsEndingTenantIDs(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	storetest.Accounts(ctx, t, db, 2)
	at := func(ms int64) func(*identity.TenantMembership) {
		return endingGuest(func(row *identity.TenantMembership) { row.EndsAtMs = ms })
	}
	person := func(n int) string { return storetest.AccountID(ctx, n) }
	third, second, first := placesCompany(ctx, t, db, "a"), placesCompany(ctx, t, db, "b"), placesCompany(ctx, t, db, "c")
	placesAdd(ctx, t, db,
		placesRow(ctx, third, person(1), at(placesNow+3)),
		placesRow(ctx, second, person(1), at(placesNow+2)),
		// Both are of one company, which is found once, by the one that ends first.
		placesRow(ctx, first, person(1), at(placesNow+4)), placesRow(ctx, first, person(2), at(placesNow+1)))

	memberships := store.NewMemberships(db)
	got, err := memberships.EndingTenantIDs(ctx, project, endingSoon, 10)
	require.NoError(t, err)
	assert.Equal(t, []string{first, second, third}, got)
	got, err = memberships.EndingTenantIDs(ctx, project, endingSoon, 2)
	require.NoError(t, err)
	assert.Equal(t, []string{first, second}, got)
}

func TestMembershipsLockEnding(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	project := identity.ProjectOf(ctx).ID
	storetest.Accounts(ctx, t, db, 3)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	at := func(ms int64) func(*identity.TenantMembership) {
		return endingGuest(func(row *identity.TenantMembership) { row.EndsAtMs = ms })
	}
	person := func(n int) string { return storetest.AccountID(ctx, n) }
	first, second, third := placesRow(ctx, acme, person(3), at(placesNow+1)), placesRow(ctx, acme, person(1), at(placesNow+2)),
		placesRow(ctx, acme, person(2), at(placesNow+2))
	placesAdd(ctx, t, db, third, second, first, placesRow(ctx, beta, person(1), at(placesNow+1)))
	memberships := store.NewMemberships(db)
	ending := func(limit int) func(ctx context.Context) ([]identity.TenantMembership, error) {
		return func(ctx context.Context) ([]identity.TenantMembership, error) {
			found, err := memberships.LockEnding(ctx, project, acme, endingSoon, limit)
			rows := make([]identity.TenantMembership, len(found))
			for n, one := range found {
				rows[n] = one.TenantMembership
			}
			return rows, err
		}
	}

	t.Run("outside a transaction", func(t *testing.T) {
		_, err := ending(10)(ctx)
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
	t.Run("those that end first, and no more than asked for", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			all, err := ending(10)(ctx)
			require.NoError(t, err)
			assert.Equal(t, []identity.TenantMembership{first, second, third}, all)
			some, err := ending(2)(ctx)
			assert.Equal(t, []identity.TenantMembership{first, second}, some)
			return err
		}))
	})
	told := func(row identity.TenantMembership) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			row.EndsToldAtMs = placesNow
			changed, err := memberships.Update(ctx, row, identity.PlaceActive)
			assert.True(t, changed)
			return err
		}
	}
	nothing := func(context.Context) error { return nil }
	t.Run("one told by a transaction that commits first", func(t *testing.T) {
		assert.Equal(t, []identity.TenantMembership{second, third}, placesAfter(ctx, t, db, told(first), nothing, ending(10)))
	})
	t.Run("a second transaction waits and then finds none", func(t *testing.T) {
		assert.Empty(t, placesAfter(ctx, t, db, func(ctx context.Context) error {
			held, err := ending(10)(ctx)
			assert.Equal(t, []identity.TenantMembership{second, third}, held)
			return err
		}, func(ctx context.Context) error {
			if err := told(second)(ctx); err != nil {
				return err
			}
			return told(third)(ctx)
		}, ending(10)))
	})
}

func TestMembershipsLockEndingAddress(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	alice, bob := heldAccounts(ctx, t, db)
	mail := func(id, address string) identity.Identifier { return heldAddress(placesID(ctx, id), address) }
	alias := mail("alias", "alice@alias.example")
	alias.Value = "alice@acme.example"
	digest := mail("digest", "")
	digest.Value, digest.Domain, digest.ValueKeyVersion = "deadbeef", "acme.example", 1
	provider := mail("provider", "alice@example.org")
	provider.Kind, provider.Source, provider.Value = identity.KindProvider, "example", "a-subject"
	hidden := provider
	hidden.ID, hidden.Value, hidden.Address, hidden.ValueKeyVersion = placesID(ctx, "hidden"), "another-subject", "deadbeef", 1
	name := identity.Identifier{ID: placesID(ctx, "name"), Kind: identity.KindUsername, Value: "alice", State: identity.IdentifierActive, AddedAtMs: 1}
	phone := identity.Identifier{ID: placesID(ctx, "phone"), Kind: identity.KindPhone, Value: "+15550100", State: identity.IdentifierActive, AddedAtMs: 1}
	alice.identifiers(mail("mail", "alice@example.com"), alias, digest, provider, hidden, name, phone)
	bob.identifiers(mail("bobs", "bob@example.com"))

	for id, want := range map[string]string{
		placesID(ctx, "mail"):     "alice@example.com",
		placesID(ctx, "alias"):    "alice@alias.example",
		placesID(ctx, "digest"):   "",
		placesID(ctx, "provider"): "alice@example.org",
		placesID(ctx, "hidden"):   "",
		placesID(ctx, "name"):     "",
		placesID(ctx, "phone"):    "",
		placesID(ctx, "gone"):     "",
		placesID(ctx, "bobs"):     "", // It is somebody else's by now.
	} {
		t.Run(id, func(t *testing.T) {
			company := placesCompany(ctx, t, db, "by-"+id)
			row := placesRow(ctx, company, alice.id, endingGuest(func(row *identity.TenantMembership) { row.IdentifierID = id }))
			placesAdd(ctx, t, db, row)
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				got, err := store.NewMemberships(db).LockEnding(ctx, project, company, endingSoon, 10)
				assert.Equal(t, []store.EndingPlace{{TenantMembership: row, Address: want}}, got)
				return err
			}))
		})
	}
}

func TestMembershipsSetGuestEndsTellsAgain(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	alice, _ := heldAccounts(ctx, t, db)
	const since = placesNow - 20*placesDay
	told := func(row *identity.TenantMembership) {
		row.Role, row.EndCountsFromMs, row.EndsAtMs, row.EndsToldAtMs = identity.RoleGuest, since, since+25*placesDay, 1
	}
	for name, tc := range map[string]struct {
		change func(*identity.TenantMembership)
		days   int32
		again  bool
	}{
		"later":       {told, 26, true},
		"sooner":      {told, 24, true},
		"over":        {told, 5, true},
		"never":       {told, 0, true},
		"the same":    {told, 25, false},
		"set by hand": {func(row *identity.TenantMembership) { told(row); row.EndCountsFromMs = 0 }, 26, false},
	} {
		t.Run(name, func(t *testing.T) {
			row := placesRow(ctx, placesCompany(ctx, t, db, name), alice.id, tc.change)
			placesAdd(ctx, t, db, row)
			_, err := store.NewMemberships(db).SetGuestEnds(ctx, project, row.TenantID, tc.days, placesNow)
			require.NoError(t, err)
			got := placesRead(ctx, t, db, row.ID)
			assert.Equal(t, tc.again, got.EndsToldAtMs == 0)
		})
	}
}
