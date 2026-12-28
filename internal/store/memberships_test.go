package store_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	placesNow = int64(1_700_000_000_000)
	placesDay = int64(24 * 60 * 60 * 1000)
)

// placesCompany adds a company to the project of ctx, and returns its id. The ids are in the order of the names.
func placesCompany(ctx context.Context, t *testing.T, db *store.DB, name string) string {
	t.Helper()
	row := companyRow(ctx, name, 1)
	companyAdd(ctx, t, db, row)
	return row.ID
}

// placesID is an id no other test has, as all of them share the tables.
func placesID(ctx context.Context, name string) string {
	return identity.ProjectOf(ctx).ID + "-" + name
}

// placesHuman is the nth account of storetest.Accounts.
func placesHuman(ctx context.Context, t *testing.T, db *store.DB, n int) heldAccount {
	t.Helper()
	return heldAccount{t: t, ctx: ctx, db: db, id: storetest.AccountID(ctx, n)}
}

// placesRow is the active place of a member by an address of theirs, changed by change.
func placesRow(ctx context.Context, tenantID, userID string, change ...func(*identity.TenantMembership)) identity.TenantMembership {
	row := identity.TenantMembership{
		ID: tenantID + "/" + userID, ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: userID,
		IdentifierID: userID + "/mail", Source: identity.ByAdding, Role: identity.RoleMember, Status: identity.PlaceActive, Duties: []string{},
		CreatedAtMs: 1, UpdatedAtMs: 1,
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

// placesWhole is a place with a value of its own in every column.
func placesWhole(ctx context.Context, tenantID, userID string) identity.TenantMembership {
	return identity.TenantMembership{
		ID: tenantID + "/" + userID, ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: userID,
		IdentifierID: "mail", AskedIdentifierID: "other-mail", Source: identity.ByInvitation, Role: identity.RoleAdmin,
		Status: identity.PlacePaused, RoleGrantedBy: "bob", Duties: []string{identity.DutyPeople, identity.DutyDomains},
		PausedReason: identity.PausedTakenBack, SuspendedBy: identity.SuspendedByDirectory, EndsAtMs: 2, EndCountsFromMs: 3,
		EndsToldAtMs: 6, CreatedAtMs: 4, UpdatedAtMs: 5,
	}
}

func placesAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.TenantMembership) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "tenant_memberships", rows...))
}

// placesRead returns a place that has to be there.
func placesRead(ctx context.Context, t *testing.T, db *store.DB, id string) identity.TenantMembership {
	t.Helper()
	row, err := store.One[identity.TenantMembership](ctx, db, `
		SELECT `+store.Columns[identity.TenantMembership]()+` FROM tenant_memberships WHERE id = $1`, id)
	require.NoError(t, err)
	require.NotNil(t, row, "the place %s", id)
	return *row
}

func placesIDs(rows []identity.TenantMembership) []string {
	ids := make([]string, len(rows))
	for n, row := range rows {
		ids[n] = row.ID
	}
	return ids
}

// placesAccount sets one column of an account.
func placesAccount(ctx context.Context, t *testing.T, db *store.DB, userID, column, value string) {
	t.Helper()
	_, err := db.Exec(ctx, `UPDATE users SET `+column+` = $3 WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, userID, value)
	require.NoError(t, err)
}

// placesRobot makes an account a non-human identity of another.
func placesRobot(ctx context.Context, t *testing.T, db *store.DB, userID, ownerID string) {
	t.Helper()
	_, err := db.Exec(ctx, `UPDATE users SET identity_kind = 'non_human', owner_user_id = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, userID, ownerID)
	require.NoError(t, err)
}

// placesAfter runs first in a transaction, begins second in another, runs change once the second waits for the first,
// and returns what the second found after the first committed.
func placesAfter(ctx context.Context, t *testing.T, db *store.DB, first, change func(ctx context.Context) error,
	second func(ctx context.Context) ([]identity.TenantMembership, error),
) []identity.TenantMembership {
	t.Helper()
	type answer struct {
		rows []identity.TenantMembership
		err  error
	}
	answered := make(chan answer, 1)
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if err := first(inside); err != nil {
			return err
		}
		go func() {
			var got answer
			got.err = db.InTx(ctx, func(ctx context.Context) (err error) {
				got.rows, err = second(ctx)
				return err
			})
			answered <- got
		}()
		for waits := false; !waits && len(answered) == 0; {
			var err error
			if waits, err = onceWaits(inside, ctx, db); err != nil {
				return err
			}
		}
		assert.Empty(t, answered, "the second waits for the first")
		return change(inside)
	}))
	got := <-answered
	require.NoError(t, got.err)
	return got.rows
}

func TestMembershipsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	alice, bob := heldAccounts(ctx, t, db)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	paused := placesWhole(ctx, acme, alice.id)
	placesAdd(ctx, t, db, paused, placesRow(ctx, beta, bob.id))
	memberships := store.NewMemberships(db)

	for name, tc := range map[string]struct {
		ctx              context.Context
		tenantID, userID string
		want             *identity.TenantMembership
	}{
		"a paused one, with every column": {ctx, acme, alice.id, &paused},
		"none":                            {ctx, acme, bob.id, nil},
		"another company's":               {ctx, beta, alice.id, nil},
		"another project's":               {other, acme, alice.id, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := memberships.Get(tc.ctx, identity.ProjectOf(tc.ctx).ID, tc.tenantID, tc.userID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestMembershipsLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	storetest.Accounts(ctx, t, db, 5)
	project := identity.ProjectOf(ctx).ID
	alice, bob := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2)
	acme, beta, crew := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta"), placesCompany(ctx, t, db, "crew")
	by := func(identifierID string) func(*identity.TenantMembership) {
		return func(row *identity.TenantMembership) { row.IdentifierID = identifierID }
	}
	placesAdd(ctx, t, db,
		placesRow(ctx, crew, alice, by("alice-mail")), placesRow(ctx, beta, alice, by("alice-mail")),
		placesRow(ctx, acme, bob, by("bob-mail")), placesRow(ctx, acme, alice, by("alice-other")))
	memberships := store.NewMemberships(db)

	for name, tc := range map[string]struct {
		which identity.Places
		want  []string
	}{
		"a company":                 {identity.Places{TenantID: acme}, []string{acme + "/" + alice, acme + "/" + bob}},
		"an account":                {identity.Places{UserID: alice}, []string{acme + "/" + alice, beta + "/" + alice, crew + "/" + alice}},
		"an identifier":             {identity.Places{IdentifierID: "alice-mail"}, []string{beta + "/" + alice, crew + "/" + alice}},
		"a company and an account":  {identity.Places{TenantID: acme, UserID: bob}, []string{acme + "/" + bob}},
		"two that do not go along":  {identity.Places{TenantID: beta, UserID: bob}, []string{}},
		"all but one company's":     {identity.Places{IdentifierID: "alice-mail", NotTenantID: beta}, []string{crew + "/" + alice}},
		"an identifier without any": {identity.Places{IdentifierID: "nobody's"}, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
				got, err := memberships.Lock(ctx, project, tc.which)
				assert.Equal(t, tc.want, placesIDs(got))
				return err
			}))
		})
	}

	t.Run("nothing named", func(t *testing.T) {
		for _, which := range []identity.Places{{}, {NotTenantID: acme}} {
			require.Error(t, db.InTx(ctx, func(ctx context.Context) error {
				got, err := memberships.Lock(ctx, project, which)
				assert.Empty(t, got)
				return err
			}))
		}
	})

	t.Run("outside a transaction", func(t *testing.T) {
		_, err := memberships.Lock(ctx, project, identity.Places{TenantID: acme})
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})

	t.Run("another project's", func(t *testing.T) {
		require.NoError(t, db.InTx(storetest.Project(t, db), func(ctx context.Context) error {
			got, err := memberships.Lock(ctx, identity.ProjectOf(ctx).ID, identity.Places{TenantID: acme})
			assert.Empty(t, got)
			return err
		}))
	})

	t.Run("every status", func(t *testing.T) {
		dale := placesCompany(ctx, t, db, "dale")
		statuses := []string{identity.PlaceActive, identity.PlacePending, identity.PlaceInactive, identity.PlaceSuspended, identity.PlacePaused}
		for n, status := range statuses {
			placesAdd(ctx, t, db, placesRow(ctx, dale, storetest.AccountID(ctx, n+1), func(row *identity.TenantMembership) { row.Status = status }))
		}
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			got, err := memberships.Lock(ctx, project, identity.Places{TenantID: dale})
			assert.Len(t, got, len(statuses))
			return err
		}))
	})

	lock := func(which identity.Places) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			_, err := memberships.Lock(ctx, project, which)
			return err
		}
	}
	t.Run("a second transaction waits", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			if err := lock(identity.Places{UserID: bob, TenantID: acme})(inside); err != nil {
				return err
			}
			assert.True(t, usersWaits(ctx, t, db, lock(identity.Places{TenantID: acme})))
			assert.False(t, usersWaits(ctx, t, db, lock(identity.Places{TenantID: beta})), "for another company's it does not")
			return nil
		}))
	})

	t.Run("the same places named in two ways", func(t *testing.T) {
		for range 20 {
			sessionAtOnce(ctx, t, db, lock(identity.Places{UserID: alice}), lock(identity.Places{IdentifierID: "alice-mail"}),
				lock(identity.Places{UserID: alice, NotTenantID: beta}))
		}
	})
}

func TestMembershipsTenantIDs(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	alice, bob := heldAccounts(ctx, t, db)
	acme, beta, crew := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta"), placesCompany(ctx, t, db, "crew")
	byMail := func(row *identity.TenantMembership) { row.IdentifierID = "mail" }
	placesAdd(ctx, t, db, placesRow(ctx, crew, alice.id, byMail), placesRow(ctx, acme, alice.id, byMail),
		placesRow(ctx, beta, alice.id, byMail), placesRow(ctx, acme, bob.id))
	memberships := store.NewMemberships(db)

	for name, tc := range map[string]struct {
		project string
		which   identity.Places
		want    []string
	}{
		"an identifier in three companies": {project, identity.Places{IdentifierID: "mail"}, []string{acme, beta, crew}},
		"one of them left out":             {project, identity.Places{IdentifierID: "mail", NotTenantID: beta}, []string{acme, crew}},
		"a company of two people once":     {project, identity.Places{TenantID: acme}, []string{acme}},
		"none":                             {project, identity.Places{UserID: "nobody"}, []string{}},
		"another project's":                {"another", identity.Places{IdentifierID: "mail"}, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := memberships.TenantIDs(ctx, tc.project, tc.which)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("nothing named", func(t *testing.T) {
		for _, which := range []identity.Places{{}, {NotTenantID: acme}} {
			got, err := memberships.TenantIDs(ctx, project, which)
			require.Error(t, err)
			assert.Empty(t, got)
		}
	})
}

// The accounts placesAnswering makes.
const (
	placesAlice = iota + 1
	placesBob
	placesDeactivated
	placesToBeDeleted
	placesNonHuman
	placesAccounts = placesNonHuman
)

// placesHeld is one place of a case of placesAnswering.
type placesHeld struct {
	account int
	role    string
	change  func(*identity.TenantMembership)
}

type placesAnswer struct {
	places []placesHeld
	want   []int
}

// placesAnswering runs cases of a read that says who answers for a company, each with a company of its own.
func placesAnswering(t *testing.T, read func(m *store.Memberships) func(ctx context.Context, projectID, tenantID string, nowMs int64) ([]string, error),
	cases map[string]placesAnswer,
) {
	t.Helper()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, placesAccounts)
	placesAccount(ctx, t, db, storetest.AccountID(ctx, placesDeactivated), "status", identity.StatusDeactivated)
	placesAccount(ctx, t, db, storetest.AccountID(ctx, placesToBeDeleted), "status", identity.StatusPendingDeletion)
	placesRobot(ctx, t, db, storetest.AccountID(ctx, placesNonHuman), storetest.AccountID(ctx, placesAlice))
	project, answering := identity.ProjectOf(ctx).ID, read(store.NewMemberships(db))

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			company := placesCompany(ctx, t, db, name)
			for _, held := range tc.places {
				row := placesRow(ctx, company, storetest.AccountID(ctx, held.account))
				row.Role = held.role
				if held.change != nil {
					held.change(&row)
				}
				placesAdd(ctx, t, db, row)
			}
			want := make([]string, len(tc.want))
			for n, account := range tc.want {
				want[n] = storetest.AccountID(ctx, account)
			}
			got, err := answering(ctx, project, company, placesNow)
			require.NoError(t, err)
			assert.Equal(t, want, got)

			got, err = answering(ctx, "another", company, placesNow)
			require.NoError(t, err)
			assert.Empty(t, got, "another project's")
		})
	}
}

func TestMembershipsOwners(t *testing.T) {
	t.Parallel()
	in := func(status string) func(*identity.TenantMembership) {
		return func(row *identity.TenantMembership) { row.Status = status }
	}
	until := func(ms int64) func(*identity.TenantMembership) {
		return func(row *identity.TenantMembership) { row.EndsAtMs = ms }
	}
	bob := placesHeld{placesBob, identity.RoleOwner, nil}
	placesAnswering(t, func(m *store.Memberships) func(context.Context, string, string, int64) ([]string, error) {
		return m.Owners
	},
		map[string]placesAnswer{
			"one":                          {[]placesHeld{{placesAlice, identity.RoleOwner, nil}}, []int{placesAlice}},
			"two":                          {[]placesHeld{bob, {placesAlice, identity.RoleOwner, nil}}, []int{placesAlice, placesBob}},
			"a paused one":                 {[]placesHeld{bob, {placesAlice, identity.RoleOwner, in(identity.PlacePaused)}}, []int{placesBob}},
			"a suspended one":              {[]placesHeld{bob, {placesAlice, identity.RoleOwner, in(identity.PlaceSuspended)}}, []int{placesBob}},
			"an inactive one":              {[]placesHeld{bob, {placesAlice, identity.RoleOwner, in(identity.PlaceInactive)}}, []int{placesBob}},
			"one who is over now":          {[]placesHeld{bob, {placesAlice, identity.RoleOwner, until(placesNow)}}, []int{placesBob}},
			"one who is over next":         {[]placesHeld{bob, {placesAlice, identity.RoleOwner, until(placesNow + 1)}}, []int{placesAlice, placesBob}},
			"a deactivated account":        {[]placesHeld{bob, {placesDeactivated, identity.RoleOwner, nil}}, []int{placesBob}},
			"an account to be deleted":     {[]placesHeld{{placesToBeDeleted, identity.RoleOwner, nil}}, []int{}},
			"a non-human identity":         {[]placesHeld{bob, {placesNonHuman, identity.RoleOwner, nil}}, []int{placesBob}},
			"an admin, a member, a guest":  {[]placesHeld{{placesAlice, identity.RoleAdmin, nil}, {placesBob, identity.RoleMember, nil}, {placesToBeDeleted, identity.RoleGuest, nil}}, []int{}},
			"a company with nobody in it ": {nil, []int{}},
		})
}

// Who counts as an owner is told by the database, and who may sign in by StatusCanSignIn. They have to agree.
func TestMembershipsOwnersStay(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	alice, _ := heldAccounts(ctx, t, db)
	acme := placesCompany(ctx, t, db, "acme")
	placesAdd(ctx, t, db, placesRow(ctx, acme, alice.id, func(row *identity.TenantMembership) { row.Role = identity.RoleOwner }))

	for _, status := range []string{
		identity.StatusActive, identity.StatusPendingDeletion, identity.StatusDeactivated, identity.StatusInvited,
		identity.StatusPendingParentalConsent, "suspended",
	} {
		placesAccount(ctx, t, db, alice.id, "status", status)
		owners, err := store.NewMemberships(db).Owners(ctx, identity.ProjectOf(ctx).ID, acme, placesNow)
		require.NoError(t, err)
		assert.Equal(t, status == identity.StatusActive, len(owners) == 1, status)
	}
}

func TestMembershipsGovernors(t *testing.T) {
	t.Parallel()
	oneDuty := func(row *identity.TenantMembership) { row.Duties = []string{identity.DutySecurity} }
	suspended := func(row *identity.TenantMembership) { row.Status = identity.PlaceSuspended }
	over := func(row *identity.TenantMembership) { row.EndsAtMs = placesNow }
	placesAnswering(t, func(m *store.Memberships) func(context.Context, string, string, int64) ([]string, error) {
		return m.Governors
	},
		map[string]placesAnswer{
			"an owner and an admin":                       {[]placesHeld{{placesBob, identity.RoleOwner, nil}, {placesAlice, identity.RoleAdmin, nil}}, []int{placesAlice, placesBob}},
			"an admin with one duty":                      {[]placesHeld{{placesAlice, identity.RoleAdmin, oneDuty}}, []int{placesAlice}},
			"a suspended owner beside a deactivated one":  {[]placesHeld{{placesAlice, identity.RoleOwner, suspended}, {placesDeactivated, identity.RoleAdmin, nil}}, []int{}},
			"an admin who is over":                        {[]placesHeld{{placesAlice, identity.RoleAdmin, over}}, []int{}},
			"a non-human admin":                           {[]placesHeld{{placesNonHuman, identity.RoleAdmin, nil}}, []int{}},
			"a member and a guest":                        {[]placesHeld{{placesAlice, identity.RoleMember, nil}, {placesBob, identity.RoleGuest, nil}}, []int{}},
			"an admin whose account waits to be deleted ": {[]placesHeld{{placesToBeDeleted, identity.RoleAdmin, nil}}, []int{placesToBeDeleted}},
		})
}

func TestMembershipsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	alice, bob := heldAccounts(ctx, t, db)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	memberships := store.NewMemberships(db)
	first := placesWhole(ctx, acme, alice.id)

	t.Run("every column", func(t *testing.T) {
		added, err := memberships.Insert(ctx, first)
		require.NoError(t, err)
		assert.True(t, added)
		assert.Equal(t, first, placesRead(ctx, t, db, first.ID))
	})

	t.Run("there already", func(t *testing.T) {
		again := placesRow(ctx, acme, alice.id, func(row *identity.TenantMembership) { row.ID = placesID(ctx, "another") })
		added, err := memberships.Insert(ctx, again)
		require.NoError(t, err)
		assert.False(t, added)
		assert.Equal(t, first, placesRead(ctx, t, db, first.ID), "the first stays as it was")
	})

	t.Run("the same person in another company, without duties", func(t *testing.T) {
		row := placesRow(ctx, beta, alice.id, func(row *identity.TenantMembership) { row.Duties = nil })
		added, err := memberships.Insert(ctx, row)
		require.NoError(t, err)
		assert.True(t, added)
		assert.Equal(t, []string{}, placesRead(ctx, t, db, row.ID).Duties)
	})

	t.Run("two at once add one", func(t *testing.T) {
		add := func(id string) func() (bool, error) {
			return func() (bool, error) {
				return memberships.Insert(ctx, placesRow(ctx, acme, bob.id, func(row *identity.TenantMembership) { row.ID = placesID(ctx, id) }))
			}
		}
		assert.Equal(t, 1, usersAtOnce(t, add("one"), add("two")))
	})

	for constraint, change := range map[string]func(*identity.TenantMembership){
		"tenant_memberships_role_check":          func(row *identity.TenantMembership) { row.Role = "visitor" },
		"tenant_memberships_source_check":        func(row *identity.TenantMembership) { row.Source = "sideways" },
		"tenant_memberships_status_check":        func(row *identity.TenantMembership) { row.Status = "asleep" },
		"tenant_memberships_duties_check":        func(row *identity.TenantMembership) { row.Duties = []string{"everything"} },
		"tenant_memberships_paused_reason_check": func(row *identity.TenantMembership) { row.PausedReason = "bored" },
		"tenant_memberships_suspended_by_check":  func(row *identity.TenantMembership) { row.SuspendedBy = "nobody" },
	} {
		t.Run("refused by "+constraint, func(t *testing.T) {
			added, err := memberships.Insert(ctx, placesRow(ctx, beta, bob.id, change))
			assert.False(t, added)
			usersRefused(t, err, constraint)
		})
	}
}

func TestMembershipsUpdate(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	alice, bob := heldAccounts(ctx, t, db)
	acme := placesCompany(ctx, t, db, "acme")
	memberships := store.NewMemberships(db)
	place, bobs := placesRow(ctx, acme, alice.id), placesRow(ctx, acme, bob.id)
	placesAdd(ctx, t, db, place, bobs)

	for _, step := range []struct {
		name   string
		change func(*identity.TenantMembership)
	}{
		{"the identifier", func(row *identity.TenantMembership) { row.IdentifierID = "mail" }},
		{"the one asked for", func(row *identity.TenantMembership) { row.AskedIdentifierID = "other-mail" }},
		{"the source", func(row *identity.TenantMembership) { row.Source = identity.ByInvitation }},
		{"the role", func(row *identity.TenantMembership) { row.Role = identity.RoleAdmin }},
		{"the status", func(row *identity.TenantMembership) { row.Status = identity.PlacePaused }},
		{"who gave the role", func(row *identity.TenantMembership) { row.RoleGrantedBy = "bob" }},
		{"the duties", func(row *identity.TenantMembership) { row.Duties = []string{identity.DutyDomains} }},
		{"why it is paused", func(row *identity.TenantMembership) { row.PausedReason = identity.PausedEnded }},
		{"the end", func(row *identity.TenantMembership) { row.EndsAtMs = 20 }},
		{"who suspended it", func(row *identity.TenantMembership) { row.SuspendedBy = identity.SuspendedByDirectory }},
		{"when the end was told", func(row *identity.TenantMembership) { row.EndsToldAtMs = 15 }},
		{"since when the end counts", func(row *identity.TenantMembership) { row.EndCountsFromMs = 10 }},
		{"when it changed", func(row *identity.TenantMembership) { row.UpdatedAtMs = 30 }},
	} {
		was := place.Status
		step.change(&place)
		changed, err := memberships.Update(ctx, place, was)
		require.NoError(t, err, step.name)
		assert.True(t, changed, step.name)
		assert.Equal(t, place, placesRead(ctx, t, db, place.ID), step.name)
	}
	assert.Equal(t, bobs, placesRead(ctx, t, db, bobs.ID), "another place stays")

	t.Run("no duties", func(t *testing.T) {
		none := place
		none.Duties = nil
		changed, err := memberships.Update(ctx, none, place.Status)
		require.NoError(t, err)
		assert.True(t, changed)
		assert.Equal(t, []string{}, placesRead(ctx, t, db, place.ID).Duties)
		place.Duties = []string{}
	})

	t.Run("whose it is, where and since when stay", func(t *testing.T) {
		moved := place
		moved.TenantID, moved.UserID, moved.CreatedAtMs = "beta", bob.id, 99
		changed, err := memberships.Update(ctx, moved, place.Status)
		require.NoError(t, err)
		assert.True(t, changed)
		assert.Equal(t, place, placesRead(ctx, t, db, place.ID))
	})

	for name, tc := range map[string]struct {
		was    string
		change func(*identity.TenantMembership)
	}{
		"the status changed since": {identity.PlaceActive, func(*identity.TenantMembership) {}},
		"gone":                     {place.Status, func(row *identity.TenantMembership) { row.ID = "gone" }},
		"another project's":        {place.Status, func(row *identity.TenantMembership) { row.ProjectID = "another" }},
	} {
		t.Run(name, func(t *testing.T) {
			row := place
			row.Role = identity.RoleOwner
			tc.change(&row)
			changed, err := memberships.Update(ctx, row, tc.was)
			require.NoError(t, err)
			assert.False(t, changed)
			assert.Equal(t, place, placesRead(ctx, t, db, place.ID))
		})
	}
}

func TestMembershipsSetGuestEnds(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	alice, _ := heldAccounts(ctx, t, db)
	memberships := store.NewMemberships(db)

	const since, end = placesNow - 10*placesDay, placesNow + 20*placesDay
	guest := func(change func(*identity.TenantMembership)) func(*identity.TenantMembership) {
		return func(row *identity.TenantMembership) {
			row.Role, row.EndCountsFromMs, row.EndsAtMs = identity.RoleGuest, since, end
			if change != nil {
				change(row)
			}
		}
	}
	for name, tc := range map[string]struct {
		change func(*identity.TenantMembership)
		days   int32
		ends   int64
		over   int
	}{
		"longer":                   {guest(nil), 60, since + 60*placesDay, 0},
		"shorter":                  {guest(nil), 15, since + 15*placesDay, 0},
		"none":                     {guest(nil), 0, 0, 0},
		"over now":                 {guest(nil), 10, placesNow, 1},
		"over before now gets now": {guest(nil), 5, placesNow, 1},
		"none before":              {guest(func(row *identity.TenantMembership) { row.EndsAtMs = 0 }), 15, since + 15*placesDay, 0},
		"set by hand":              {guest(func(row *identity.TenantMembership) { row.EndCountsFromMs = 0 }), 5, end, 0},
		"a member":                 {guest(func(row *identity.TenantMembership) { row.Role = identity.RoleMember }), 5, end, 0},
		"paused for its address": {guest(func(row *identity.TenantMembership) {
			row.Status, row.PausedReason = identity.PlacePaused, identity.PausedTakenBack
		}), 15, since + 15*placesDay, 0},
		"paused for its address, and over": {guest(func(row *identity.TenantMembership) {
			row.Status, row.PausedReason = identity.PlacePaused, identity.PausedTakenBack
		}), 5, placesNow, 0},
		"ended before": {guest(func(row *identity.TenantMembership) {
			row.Status, row.PausedReason, row.EndsAtMs = identity.PlacePaused, identity.PausedEnded, placesNow-1
		}), 60, placesNow - 1, 0},
	} {
		t.Run(name, func(t *testing.T) {
			company := placesCompany(ctx, t, db, name)
			row := placesRow(ctx, company, alice.id, tc.change)
			placesAdd(ctx, t, db, row)
			over, err := memberships.SetGuestEnds(ctx, project, company, tc.days, placesNow)
			require.NoError(t, err)
			assert.Equal(t, tc.over, over)
			assert.Equal(t, tc.ends, placesRead(ctx, t, db, row.ID).EndsAtMs)
		})
	}

	t.Run("another company's and another project's stay", func(t *testing.T) {
		acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
		row := placesRow(ctx, acme, alice.id, guest(nil))
		placesAdd(ctx, t, db, row)
		for _, of := range [][2]string{{project, beta}, {"another", acme}} {
			over, err := memberships.SetGuestEnds(ctx, of[0], of[1], 5, placesNow)
			require.NoError(t, err)
			assert.Zero(t, over)
		}
		assert.Equal(t, row, placesRead(ctx, t, db, row.ID))
	})
}

func TestMembershipsDelete(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	alice, _ := heldAccounts(ctx, t, db)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	mine, others := placesRow(ctx, acme, alice.id), placesRow(ctx, beta, alice.id)
	placesAdd(ctx, t, db, mine, others)
	memberships := store.NewMemberships(db)

	for _, step := range []struct {
		name    string
		project string
		there   bool
	}{
		{"another project's", "another", false},
		{"there", project, true},
		{"gone", project, false},
	} {
		deleted, err := memberships.Delete(ctx, step.project, mine.ID)
		require.NoError(t, err, step.name)
		assert.Equal(t, step.there, deleted, step.name)
	}
	got, err := memberships.Get(ctx, project, acme, alice.id)
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.Equal(t, others, placesRead(ctx, t, db, others.ID), "the person's other place stays")
}

func TestMembershipsList(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	memberships := store.NewMemberships(db)

	mail := func(id, address string) identity.Identifier { return heldAddress(placesID(ctx, id), address) }
	provider := func(id, address, domain string) identity.Identifier {
		return identity.Identifier{
			ID: placesID(ctx, id), Kind: identity.KindProvider, Source: "example", Value: "subject-of-" + id, Address: address, Domain: domain,
			State: identity.IdentifierActive, AddedAtMs: 1,
		}
	}
	takenBack := mail("taken-back", "eve@acme.example")
	takenBack.State, takenBack.TakenBackAtMs = identity.IdentifierTakenBack, 2
	// Typed on a domain that is another name of acme.example now.
	onAlias := mail("on-alias", "hana@acme.example")
	onAlias.Address, onAlias.Domain = "hana@acme.test", "acme.test"
	digested := provider("digested", "deadbeef", "acme.example")
	digested.ValueKeyVersion = 1
	tagged := mail("tagged", "ivo@example.com")
	tagged.Address = "ivo+acme@example.com"
	nameOnAlias := identity.Identifier{
		ID: placesID(ctx, "name-on-alias"), Kind: identity.KindUsername, Value: "jo@acme.example", Address: "jo@acme.test", Domain: "acme.test",
		State: identity.IdentifierActive, AddedAtMs: 1,
	}
	people := []struct {
		name         string
		identifiers  []identity.Identifier
		asked        string
		through      string
		askedThrough string
	}{
		{"an address", []identity.Identifier{mail("mail", "alice@acme.example"), mail("private", "alice@example.com")}, "", "alice@acme.example", ""},
		{"a name", []identity.Identifier{{ID: placesID(ctx, "name"), Kind: identity.KindUsername, Value: "bob", State: identity.IdentifierActive, AddedAtMs: 1}}, "", "bob", ""},
		{"a provider that names an address", []identity.Identifier{provider("with-address", "cleo@acme.example", "acme.example")}, "", "cleo@acme.example", ""},
		{"a provider that names none", []identity.Identifier{provider("without-address", "", "")}, "", "", ""},
		{"taken back", []identity.Identifier{takenBack}, "", "eve@acme.example", ""},
		{"another address asked for", []identity.Identifier{mail("old", "finn@acme.example"), mail("new", "finn@example.com")}, placesID(ctx, "new"), "finn@acme.example", "finn@example.com"},
		{"a digest", []identity.Identifier{{
			ID: placesID(ctx, "digest"), Kind: identity.KindEmail, Value: "deadbeef", Domain: "acme.example", State: identity.IdentifierActive, AddedAtMs: 1, ValueKeyVersion: 1,
		}}, "", "", ""},
		{"a non-human identity", nil, "", "", ""},
		{"somebody else's identifier", []identity.Identifier{mail("unused", "gus@example.com")}, "", "", ""},
		{"a digest of the address a provider names", []identity.Identifier{digested}, "", "", ""},
		{"an address on an alias", []identity.Identifier{onAlias}, "", "hana@acme.example", ""},
		{"an address with a tag", []identity.Identifier{tagged}, "", "ivo+acme@example.com", ""},
		{"a name on an alias", []identity.Identifier{nameOnAlias}, "", "jo@acme.example", ""},
	}
	storetest.Accounts(ctx, t, db, len(people))
	want := make([]store.Member, len(people))
	for n, p := range people {
		account := placesHuman(ctx, t, db, n+1)
		row := placesRow(ctx, acme, account.id, func(row *identity.TenantMembership) {
			row.AskedIdentifierID, row.CreatedAtMs = p.asked, int64(100-n)
			switch {
			case p.name == "a non-human identity":
				row.IdentifierID = ""
			case p.name == "somebody else's identifier":
				row.IdentifierID = placesID(ctx, "private")
			case len(p.identifiers) > 0:
				row.IdentifierID = p.identifiers[0].ID
			}
		})
		if len(p.identifiers) > 0 {
			account.identifiers(p.identifiers...)
		}
		kind := identity.UserKindHuman
		if p.name == "a non-human identity" {
			placesRobot(ctx, t, db, account.id, storetest.AccountID(ctx, 1))
			kind = identity.UserKindNonHuman
		}
		placesAdd(ctx, t, db, row)
		// Who came first is first, and the last of these did.
		want[len(people)-1-n] = store.Member{
			TenantMembership: row, Through: p.through, AskedThrough: p.askedThrough, AccountKind: kind,
		}
	}
	alice := &want[len(people)-1]
	placesAccount(ctx, t, db, alice.UserID, "managed_by_tenant_id", acme)
	alice.ManagedByTenant = acme
	atBeta := placesRow(ctx, beta, alice.UserID, func(row *identity.TenantMembership) { row.IdentifierID = placesID(ctx, "private") })
	placesAdd(ctx, t, db, atBeta)

	t.Run("everybody", func(t *testing.T) {
		got, err := memberships.List(ctx, project, acme, "")
		require.NoError(t, err)
		assert.Equal(t, want, got)
		assert.NotContains(t, fmt.Sprint(got), "alice@example.com", "what Alice has elsewhere is not read")
		assert.NotContains(t, fmt.Sprint(got), "subject-of-")
		assert.NotContains(t, fmt.Sprint(got), "deadbeef")
		for n, p := range people { // The company's list and the person's say the same.
			if row := got[len(people)-1-n]; len(p.identifiers) > 0 && row.IdentifierID == p.identifiers[0].ID {
				assert.Equal(t, p.identifiers[0].OnMainDomain(), row.Through, p.name)
			}
		}
	})
	t.Run("one person", func(t *testing.T) {
		got, err := memberships.List(ctx, project, acme, alice.UserID)
		require.NoError(t, err)
		assert.Equal(t, []store.Member{*alice}, got)
	})
	t.Run("another company", func(t *testing.T) {
		got, err := memberships.List(ctx, project, beta, "")
		require.NoError(t, err)
		assert.Equal(t, []store.Member{{
			TenantMembership: atBeta, Through: "alice@example.com", AccountKind: identity.UserKindHuman, ManagedByTenant: acme,
		}}, got)
	})
	t.Run("two of one moment, by their ids", func(t *testing.T) {
		crew := placesCompany(ctx, t, db, "crew")
		second := placesRow(ctx, crew, storetest.AccountID(ctx, 1), func(row *identity.TenantMembership) { row.ID = placesID(ctx, "2") })
		first := placesRow(ctx, crew, storetest.AccountID(ctx, 2), func(row *identity.TenantMembership) { row.ID = placesID(ctx, "1") })
		placesAdd(ctx, t, db, second, first)
		got, err := memberships.List(ctx, project, crew, "")
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, []string{first.ID, second.ID}, []string{got[0].ID, got[1].ID})
	})
	t.Run("another project", func(t *testing.T) {
		got, err := memberships.List(ctx, "another", acme, "")
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

func TestMembershipsMatchPhones(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	memberships := store.NewMemberships(db)
	digest := func(number string) []byte {
		sum := sha256.Sum256([]byte(number))
		return sum[:]
	}

	people := []struct {
		name   string
		phone  func(*identity.Identifier)
		place  func(*identity.TenantMembership)
		status string
		found  bool
	}{
		{name: "findable", found: true},
		{name: "not findable", phone: func(i *identity.Identifier) { i.Findable = false }},
		{name: "not proved", phone: func(i *identity.Identifier) { i.State, i.ProvedAtMs = identity.IdentifierUnproved, 0 }},
		{name: "never proved", phone: func(i *identity.Identifier) { i.ProvedAtMs = 0 }},
		{name: "taken back", phone: func(i *identity.Identifier) { i.State, i.TakenBackAtMs = identity.IdentifierTakenBack, 2 }},
		{name: "in another company", place: func(row *identity.TenantMembership) { row.TenantID = beta }},
		{name: "paused", place: func(row *identity.TenantMembership) { row.Status = identity.PlacePaused }},
		{name: "a deactivated account", status: identity.StatusDeactivated},
	}
	storetest.Accounts(ctx, t, db, len(people))
	var all [][]byte
	for n, p := range people {
		account := placesHuman(ctx, t, db, n+1)
		number := fmt.Sprintf("+155501%02d", n)
		phone := identity.Identifier{
			ID: placesID(ctx, p.name), Kind: identity.KindPhone, Value: number, State: identity.IdentifierActive,
			AddedAtMs: 1, ProvedAtMs: 1, Findable: true,
		}
		if p.phone != nil {
			p.phone(&phone)
		}
		account.identifiers(phone)
		row := placesRow(ctx, acme, account.id)
		if p.place != nil {
			p.place(&row)
		}
		placesAdd(ctx, t, db, row)
		if p.status != "" {
			placesAccount(ctx, t, db, account.id, "status", p.status)
		}
		all = append(all, digest(number))
		t.Run(p.name, func(t *testing.T) {
			got, err := memberships.MatchPhones(ctx, project, acme, [][]byte{digest(number)})
			require.NoError(t, err)
			if p.found {
				assert.Equal(t, []string{account.id}, got)
			} else {
				assert.Empty(t, got)
			}
		})
	}

	alice := placesHuman(ctx, t, db, 1)
	alice.identifiers(identity.Identifier{
		ID: placesID(ctx, "second"), Kind: identity.KindPhone, Value: "+15550199", State: identity.IdentifierActive, AddedAtMs: 2, ProvedAtMs: 2, Findable: true,
	})
	for name, tc := range map[string]struct {
		project string
		digests [][]byte
		want    []string
	}{
		"two numbers of one person": {project, append(all, digest("+15550199")), []string{alice.id}},
		"a number of nobody":        {project, [][]byte{digest("+15550198")}, []string{}},
		"no digest":                 {project, nil, []string{}},
		"another project":           {"another", all, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := memberships.MatchPhones(ctx, tc.project, acme, tc.digests)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestMembershipsDueTenantIDs(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	alice, bob := heldAccounts(ctx, t, db)
	until := func(ms int64) func(*identity.TenantMembership) {
		return func(row *identity.TenantMembership) { row.EndsAtMs = ms }
	}
	company := map[string]string{}
	for _, name := range []string{"exactly now", "at the same time", "a millisecond later", "never", "paused already", "two people"} {
		company[name] = placesCompany(ctx, t, db, name)
	}
	placesAdd(ctx, t, db,
		placesRow(ctx, company["exactly now"], alice.id, until(placesNow)),
		placesRow(ctx, company["at the same time"], alice.id, until(placesNow)),
		placesRow(ctx, company["a millisecond later"], alice.id, until(placesNow+1)),
		placesRow(ctx, company["never"], alice.id),
		placesRow(ctx, company["paused already"], alice.id, until(1), func(row *identity.TenantMembership) {
			row.Status, row.PausedReason = identity.PlacePaused, identity.PausedEnded
		}),
		placesRow(ctx, company["two people"], alice.id, until(placesNow)),
		placesRow(ctx, company["two people"], bob.id, until(placesNow-1)))
	memberships := store.NewMemberships(db)
	due := []string{company["two people"], company["at the same time"], company["exactly now"]}

	for name, tc := range map[string]struct {
		project string
		limit   int
		want    []string
	}{
		"who waits longest first": {project, 10, due},
		"a limit":                 {project, 2, due[:2]},
		"another project":         {"another", 10, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := memberships.DueTenantIDs(ctx, tc.project, placesNow, tc.limit)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestMembershipsLockDue(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	project := identity.ProjectOf(ctx).ID
	storetest.Accounts(ctx, t, db, 5)
	acme, beta := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta")
	until := func(ms int64) func(*identity.TenantMembership) {
		return func(row *identity.TenantMembership) { row.EndsAtMs = ms }
	}
	person := func(n int) string { return storetest.AccountID(ctx, n) }
	memberships := store.NewMemberships(db)
	second, first := placesRow(ctx, acme, person(2), until(1)), placesRow(ctx, acme, person(1), until(placesNow))
	placesAdd(ctx, t, db, second, first,
		placesRow(ctx, acme, person(3), until(placesNow+1)), placesRow(ctx, acme, person(4)),
		placesRow(ctx, acme, person(5), until(1), func(row *identity.TenantMembership) { row.Status = identity.PlaceSuspended }),
		placesRow(ctx, beta, person(1), until(1)))
	due := func(ctx context.Context) ([]identity.TenantMembership, error) {
		return memberships.LockDue(ctx, project, acme, placesNow)
	}

	t.Run("outside a transaction", func(t *testing.T) {
		_, err := due(ctx)
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
	t.Run("those that are due", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			got, err := due(ctx)
			assert.Equal(t, []identity.TenantMembership{first, second}, got)
			return err
		}))
	})
	t.Run("another project's", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			got, err := memberships.LockDue(ctx, "another", acme, placesNow)
			assert.Empty(t, got)
			return err
		}))
	})

	update := func(row identity.TenantMembership) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			changed, err := memberships.Update(ctx, row, identity.PlaceActive)
			assert.True(t, changed)
			return err
		}
	}
	nothing := func(context.Context) error { return nil }
	t.Run("one renewed by a transaction that commits first", func(t *testing.T) {
		renewed := first
		renewed.EndsAtMs = placesNow + placesDay
		assert.Equal(t, []identity.TenantMembership{second}, placesAfter(ctx, t, db, update(renewed), nothing, due))
	})
	t.Run("a second transaction waits and then finds none", func(t *testing.T) {
		paused := second
		paused.Status, paused.PausedReason = identity.PlacePaused, identity.PausedEnded
		assert.Empty(t, placesAfter(ctx, t, db, func(ctx context.Context) error {
			got, err := due(ctx)
			assert.Equal(t, []identity.TenantMembership{second}, got)
			return err
		}, update(paused), due))
	})
}
