package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// nonHumanDoorPlace gives an account a place in a company with this role, status, end and these duties.
func nonHumanDoorPlace(ctx context.Context, t *testing.T, db *store.DB, company, userID, role, status string, endsAtMs int64, duties ...string) string {
	t.Helper()
	if duties == nil {
		duties = []string{}
	}
	row := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: visitID(ctx, company), UserID: userID,
		IdentifierID: "a name", Source: identity.ByAdding, Role: role, Status: status, Duties: duties, EndsAtMs: endsAtMs,
		CreatedAtMs: 1, UpdatedAtMs: 1,
	}
	require.NoError(t, store.Insert(ctx, db, "tenant_memberships", row))
	return row.ID
}

// nonHumanDoorAt reads a standing in a transaction of its own, and that whoever only looks is told the same. No duties
// read as nil, as a test names them.
func nonHumanDoorAt(ctx context.Context, t *testing.T, db *store.DB, company, identityID, humanID string) store.NonHumanStanding {
	t.Helper()
	var standing store.NonHumanStanding
	require.NoError(t, db.InTx(ctx, func(ctx context.Context) (err error) {
		standing, err = store.NewNonHumanDoors(db).At(ctx, identity.ProjectOf(ctx).ID, visitID(ctx, company), identityID, humanID)
		return err
	}))
	looked, err := store.NewNonHumanDoors(db).Look(ctx, identity.ProjectOf(ctx).ID, visitID(ctx, company), identityID, humanID)
	require.NoError(t, err)
	assert.Equal(t, standing, looked, "whoever only looks")
	if len(standing.PlaceDuties) == 0 {
		standing.PlaceDuties = nil
	}
	if len(standing.HumanDuties) == 0 {
		standing.HumanDuties = nil
	}
	return standing
}

func TestNonHumanDoorsAt(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 2)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	reports := adminMachine(ctx, t, db, "reports", alice, "")
	for _, company := range []string{"acme", "beta", "gamma", "delta"} {
		visitCompany(ctx, t, db, company)
	}
	nonHumanDoorPlace(ctx, t, db, "acme", reports, "admin", "active", 70, "people", "non_human")
	atAcme := nonHumanDoorPlace(ctx, t, db, "acme", alice, "owner", "active", 90)
	atBeta := nonHumanDoorPlace(ctx, t, db, "beta", alice, "admin", "suspended", 0, "security")
	nonHumanDoorPlace(ctx, t, db, "gamma", reports, "guest", "suspended", 0)
	nonHumanDoorPlace(ctx, t, db, "delta", reports, "member", "active", 0)
	_, err := db.Exec(ctx, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, visitID(ctx, "delta"))
	require.NoError(t, err)
	for _, visit := range []identity.TenantVisit{
		{SID: "desk", TenantID: visitID(ctx, "acme"), MembershipID: atAcme, EnteredAtMs: 20, LastUsedAtMs: 40},
		{SID: "phone", TenantID: visitID(ctx, "acme"), MembershipID: atAcme, EnteredAtMs: 30, LastUsedAtMs: 35, EndedAtMs: 36},
		{SID: "desk", TenantID: visitID(ctx, "beta"), MembershipID: atBeta, EnteredAtMs: 10, LastUsedAtMs: 15},
	} {
		visitAdd(ctx, t, db, visit)
	}

	for name, test := range map[string]struct {
		company, person string
		want            store.NonHumanStanding
	}{
		"both there, and the later of two visits": {"acme", alice, store.NonHumanStanding{
			TenantLive:  true,
			PlaceStatus: "active", PlaceEndsAtMs: 70, PlaceRole: "admin", PlaceDuties: []string{"people", "non_human"},
			HumanStatus: "active", HumanEndsAtMs: 90, HumanRole: "owner", HumanEnteredAtMs: 40,
		}},
		"no place, and the person suspended": {"beta", alice, store.NonHumanStanding{
			TenantLive: true, HumanStatus: "suspended", HumanRole: "admin", HumanDuties: []string{"security"}, HumanEnteredAtMs: 15,
		}},
		"suspended, and the person never had a place": {"gamma", alice, store.NonHumanStanding{
			TenantLive: true, PlaceStatus: "suspended", PlaceRole: "guest",
		}},
		"another person": {"acme", bob, store.NonHumanStanding{
			TenantLive:  true,
			PlaceStatus: "active", PlaceEndsAtMs: 70, PlaceRole: "admin", PlaceDuties: []string{"people", "non_human"},
		}},
		"nobody": {"acme", "", store.NonHumanStanding{
			TenantLive:  true,
			PlaceStatus: "active", PlaceEndsAtMs: 70, PlaceRole: "admin", PlaceDuties: []string{"people", "non_human"},
		}},
		"a company that is suspended": {"delta", alice, store.NonHumanStanding{PlaceStatus: "active", PlaceRole: "member"}},
		"a company that is gone":      {"epsilon", alice, store.NonHumanStanding{}},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, test.want, nonHumanDoorAt(ctx, t, db, test.company, reports, test.person))
		})
	}

	t.Run("another project's company", func(t *testing.T) {
		elsewhere := storetest.Project(t, db)
		require.NoError(t, db.InTx(elsewhere, func(inside context.Context) error {
			standing, err := store.NewNonHumanDoors(db).At(inside, identity.ProjectOf(elsewhere).ID, visitID(ctx, "acme"), reports, alice)
			assert.Equal(t, store.NonHumanStanding{}, standing)
			return err
		}))
		looked, err := store.NewNonHumanDoors(db).Look(elsewhere, identity.ProjectOf(elsewhere).ID, visitID(ctx, "acme"), reports, alice)
		require.NoError(t, err)
		assert.Equal(t, store.NonHumanStanding{}, looked)
	})
	t.Run("outside a transaction", func(t *testing.T) {
		_, err := store.NewNonHumanDoors(db).At(ctx, identity.ProjectOf(ctx).ID, visitID(ctx, "acme"), reports, alice)
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
	t.Run("a removal waits for whoever read", func(t *testing.T) {
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			_, err := store.NewNonHumanDoors(db).At(ctx, identity.ProjectOf(ctx).ID, visitID(ctx, "acme"), reports, alice)
			return err
		}, func(ctx context.Context) error {
			_, err := db.Exec(ctx, `DELETE FROM tenant_memberships WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, atAcme)
			return err
		})
		assert.Empty(t, nonHumanDoorAt(ctx, t, db, "acme", reports, alice).HumanStatus)
	})
	t.Run("whoever reads during a removal sees it done", func(t *testing.T) {
		var standing store.NonHumanStanding
		sessionTurns(ctx, t, db, func(ctx context.Context) error {
			_, err := db.Exec(ctx, `UPDATE tenant_memberships SET status = 'suspended' WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
				identity.ProjectOf(ctx).ID, visitID(ctx, "acme"), reports)
			return err
		}, func(ctx context.Context) (err error) {
			standing, err = store.NewNonHumanDoors(db).At(ctx, identity.ProjectOf(ctx).ID, visitID(ctx, "acme"), reports, alice)
			return err
		})
		assert.Equal(t, "suspended", standing.PlaceStatus)
	})
}

// TestNonHumanDoorsHumanOff: the place of somebody whose account is out of use stays, and what is read says both.
func TestNonHumanDoorsHumanOff(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 1)
	projectID, alice := identity.ProjectOf(ctx).ID, storetest.AccountID(ctx, 1)
	reports := adminMachine(ctx, t, db, "reports", alice, "")
	visitCompany(ctx, t, db, "acme")
	nonHumanDoorPlace(ctx, t, db, "acme", reports, "member", "active", 0)
	nonHumanDoorPlace(ctx, t, db, "acme", alice, "owner", "active", 0)

	for _, tc := range []struct {
		status string
		off    bool
	}{
		{"active", false},
		{"pending_parental_consent", true},
		{"deactivated", true},
		{"suspended", true},
		{"pending_deletion", true},
		{"invited", true},
	} {
		_, err := db.Exec(ctx, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`, projectID, alice, tc.status)
		require.NoError(t, err)
		standing := nonHumanDoorAt(ctx, t, db, "acme", reports, alice)
		assert.Equal(t, tc.off, standing.HumanOff, "%q", tc.status)
		assert.Equal(t, []string{"active", "owner"}, []string{standing.HumanStatus, standing.HumanRole}, "%q", tc.status)
	}

	assert.True(t, nonHumanDoorAt(ctx, t, db, "acme", reports, "somebody-erased").HumanOff, "an account that is gone")
	assert.False(t, nonHumanDoorAt(ctx, t, db, "acme", reports, "").HumanOff, "nobody was asked about")
}

func TestNonHumanDoorsLook(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 1)
	projectID, alice := identity.ProjectOf(ctx).ID, storetest.AccountID(ctx, 1)
	reports := adminMachine(ctx, t, db, "reports", alice, "")
	visitCompany(ctx, t, db, "acme")
	acme := visitID(ctx, "acme")
	for _, id := range []string{reports, alice} {
		nonHumanDoorPlace(ctx, t, db, "acme", id, "member", "active", 0)
	}
	look := func(ctx context.Context) (store.NonHumanStanding, error) {
		return store.NewNonHumanDoors(db).Look(ctx, projectID, acme, reports, alice)
	}
	// suspend changes every row that is read, and so holds each until its transaction ends.
	suspend := func(ctx context.Context, status string) error {
		if _, err := db.Exec(ctx, `UPDATE tenants SET status = $3 WHERE project_id = $1 AND id = $2`, projectID, acme, status); err != nil {
			return err
		}
		_, err := db.Exec(ctx, `UPDATE tenant_memberships SET status = 'suspended' WHERE project_id = $1 AND tenant_id = $2`, projectID, acme)
		return err
	}
	was, err := look(ctx)
	require.NoError(t, err)
	require.Equal(t, []any{true, "active", "active"}, []any{was.TenantLive, was.PlaceStatus, was.HumanStatus})
	soon, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	// It waits for nobody: somebody else has changed each row and is not done.
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		require.NoError(t, suspend(inside, "suspended"))
		during, err := look(soon)
		require.NoError(t, err, "it waits for whoever holds the company or a place")
		assert.Equal(t, was, during, "nothing has changed until they are done")
		return nil
	}))
	after, err := look(ctx)
	require.NoError(t, err)
	assert.Equal(t, []any{false, "suspended", "suspended"}, []any{after.TenantLive, after.PlaceStatus, after.HumanStatus})

	// And nobody waits for it, also where it is read in a transaction that goes on.
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		_, err := look(inside)
		require.NoError(t, err)
		require.NoError(t, suspend(soon, "claimed"), "whoever changes the company or a place waits for it")
		return nil
	}))
}

func TestNonHumanDoorsLockCompanies(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 1)
	projectID, alice := identity.ProjectOf(ctx).ID, storetest.AccountID(ctx, 1)
	reports, backups := adminMachine(ctx, t, db, "reports", alice, ""), adminMachine(ctx, t, db, "backups", alice, "")
	nowhere := adminMachine(ctx, t, db, "nowhere", alice, "")
	for _, company := range []string{"acme", "beta", "gamma", "delta", "epsilon"} {
		visitCompany(ctx, t, db, company)
	}
	// Not in the order of the ids.
	nonHumanDoorPlace(ctx, t, db, "gamma", reports, "member", "paused", 0)
	nonHumanDoorPlace(ctx, t, db, "delta", reports, "admin", "active", 0)
	nonHumanDoorPlace(ctx, t, db, "acme", reports, "member", "suspended", 0)
	nonHumanDoorPlace(ctx, t, db, "beta", reports, "guest", "active", 70)
	nonHumanDoorPlace(ctx, t, db, "epsilon", backups, "member", "active", 0)
	_, err := db.Exec(ctx, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`, projectID, visitID(ctx, "beta"))
	require.NoError(t, err)
	lock := store.NewNonHumanDoors(db).LockCompanies

	for name, test := range map[string]struct {
		projectID, identityID string
		want                  []string
	}{
		"every one, whatever became of it": {projectID, reports, []string{
			visitID(ctx, "acme"), visitID(ctx, "beta"), visitID(ctx, "delta"), visitID(ctx, "gamma"),
		}},
		"another's":              {projectID, backups, []string{visitID(ctx, "epsilon")}},
		"one that works nowhere": {projectID, nowhere, nil},
		"from another project":   {"another", reports, nil},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				companies, err := lock(ctx, test.projectID, test.identityID)
				require.NoError(t, err)
				assert.Equal(t, append([]string{}, test.want...), append([]string{}, companies...))
				return nil
			}))
		})
	}

	t.Run("whoever changes one of them waits, a suspended one too", func(t *testing.T) {
		for _, company := range []string{"acme", "beta"} {
			sessionTurns(ctx, t, db, func(ctx context.Context) error {
				_, err := lock(ctx, projectID, reports)
				return err
			}, func(ctx context.Context) error {
				_, err := db.Exec(ctx, `SELECT 1 FROM tenants WHERE project_id = $1 AND id = $2 FOR SHARE`, projectID, visitID(ctx, company))
				return err
			})
		}
	})

	t.Run("outside a transaction", func(t *testing.T) {
		_, err := lock(ctx, projectID, reports)
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
}

func TestNonHumanDoorsWorking(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 2)
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	visitCompany(ctx, t, db, "acme")
	visitCompany(ctx, t, db, "beta")
	machine := func(name, owner, company, status string) string {
		id := adminMachine(ctx, t, db, name, owner, company)
		nonHumanDoorPlace(ctx, t, db, "acme", id, "member", status, 0)
		return id
	}
	first, second := machine("a", alice, "", "active"), machine("b", alice, "", "active")
	machine("c", alice, "", "suspended")
	bobs, acmes := machine("d", bob, "", "active"), machine("e", "", visitID(ctx, "acme"), "active")
	inBeta := adminMachine(ctx, t, db, "f", alice, "")
	nonHumanDoorPlace(ctx, t, db, "beta", inBeta, "member", "active", 0)
	nonHumanDoorPlace(ctx, t, db, "acme", alice, "member", "active", 0)
	nonHumanDoorPlace(ctx, t, db, "acme", bob, "member", "active", 0)

	for name, test := range map[string]struct {
		company, owner string
		want           []string
	}{
		"Alice's":               {"acme", alice, []string{first, second}},
		"Bob's":                 {"acme", bob, []string{bobs}},
		"everybody's":           {"acme", "", []string{first, second, bobs, acmes}},
		"Alice's in Beta":       {"beta", alice, []string{inBeta}},
		"Bob's in Beta":         {"beta", bob, nil},
		"in a company not here": {"gamma", "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			working, err := store.NewNonHumanDoors(db).Working(ctx, identity.ProjectOf(ctx).ID, visitID(ctx, test.company), test.owner)
			require.NoError(t, err)
			assert.ElementsMatch(t, test.want, working)
			assert.IsNonDecreasing(t, append([]string{""}, working...), "in the order of the ids")
		})
	}
}
