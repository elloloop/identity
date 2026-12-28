package nonhuman

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

// identitiesListens gives the project of ctx a listener for every event, without which none is kept.
func identitiesListens(ctx context.Context, t *testing.T, b *makingBench) {
	t.Helper()
	b.exec(ctx, t, `INSERT INTO project_webhook_subscriptions (project_id, id, url, event_types, secret_enc, created_at_ms, secret_set_at_ms)
		VALUES ($1, 'listener', 'https://example.com/listener', $2, 'sealed', 1, 1)`, identity.ProjectOf(ctx).ID, []string{})
}

// identitiesTold says how many events wait for the listener of the project of ctx, and how many audit lines it has.
func identitiesTold(ctx context.Context, t *testing.T, b *makingBench) (deliveries, lines int) {
	t.Helper()
	require.NoError(t, b.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM event_deliveries WHERE project_id = $1),
		(SELECT count(*) FROM audit_events WHERE project_id = $1)`, identity.ProjectOf(ctx).ID).Scan(&deliveries, &lines))
	return deliveries, lines
}

// identitiesRenames is a whole change: the row, the event and the audit line, and after them the error it is given.
func identitiesRenames(b *makingBench, id, name string, then error) func(ctx context.Context, c change) error {
	return func(ctx context.Context, c change) error {
		if err := b.d.Accounts.SetProfile(ctx, identity.ProjectOf(ctx).ID, id, name, "", c.atMs); err != nil {
			return err
		}
		if err := b.announce(ctx, c.who, c.atMs, events.EventUserUpdated); err != nil {
			return err
		}
		if err := b.keepLine(ctx, audit.EventNonHumanIdentityUpdated, c.who, nil); err != nil {
			return err
		}
		return then
	}
}

func TestChangesOfOneIdentityWait(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t, identitiesConns)
	b := identitiesBench(t, db)

	t.Run("the second sees what the first left", func(t *testing.T) {
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "reports")
		asAlice := makingCaller(ctx, alice)
		var second change

		err := identitiesTurns(ctx, t, b, func(waited func(ctx context.Context) error) error {
			return b.changing(asAlice, SurfaceOwn, ActionUpdate, id, nil, func(ctx context.Context, c change) error {
				projectID := identity.ProjectOf(ctx).ID
				if err := b.d.Accounts.SetRole(ctx, projectID, id, identity.RoleAdmin, c.atMs); err != nil {
					return err
				}
				if err := b.d.Accounts.SetNetworks(ctx, projectID, id, []string{"192.0.2.0/24"}); err != nil {
					return err
				}
				return waited(ctx)
			})
		}, func() error {
			return b.changing(asAlice, SurfaceOwn, ActionUpdate, id, nil, func(ctx context.Context, c change) error {
				second = c
				return b.d.Accounts.SetProfile(ctx, identity.ProjectOf(ctx).ID, id, "Night reports", "", c.atMs)
			})
		})

		require.NoError(t, err)
		assert.Equal(t, identity.RoleAdmin, second.who.Role)
		assert.JSONEq(t, `["192.0.2.0/24"]`, string(second.who.AllowedNetworks), "what is kept beside the account too")
		kept := b.row(ctx, t, id)
		assert.Equal(t, "Night reports", kept.Name)
		assert.Equal(t, identity.RoleAdmin, kept.Role, "neither change undid the other")
		assert.JSONEq(t, `["192.0.2.0/24"]`, string(kept.AllowedNetworks))
	})

	t.Run("the owner of before is told the same as for an id nobody has", func(t *testing.T) {
		ctx := b.fresh(t)
		alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
		id := b.existing(ctx, t, alice, "reports")
		asAlice := makingCaller(ctx, alice)

		err := identitiesTurns(ctx, t, b, func(waited func(ctx context.Context) error) error {
			return b.changing(asAlice, SurfaceOwn, ActionTransfer, id, []string{bob}, func(ctx context.Context, c change) error {
				if err := b.d.Accounts.SetOwner(ctx, identity.ProjectOf(ctx).ID, id, bob, c.atMs); err != nil {
					return err
				}
				return waited(ctx)
			})
		}, func() error {
			return b.changing(asAlice, SurfaceOwn, ActionUpdate, id, nil, identitiesNever(t))
		})

		makingRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
		assert.Equal(t, b.changing(asAlice, SurfaceOwn, ActionUpdate, "nobody", nil, identitiesNever(t)), err)
		require.NoError(t, b.changing(makingCaller(ctx, bob), SurfaceOwn, ActionUpdate, id, nil, identitiesNothing))
	})

	t.Run("the same two people the other way round, a hundred times", func(t *testing.T) {
		ctx := b.fresh(t)
		alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
		reports, backup := b.existing(ctx, t, alice, "reports"), b.existing(ctx, t, alice, "backup")
		change := func(id string, people ...string) func() error {
			return func() error {
				return b.changing(makingCaller(ctx, alice), SurfaceOwn, ActionTransfer, id, people, identitiesNothing)
			}
		}
		for range 100 {
			for _, err := range makingAtOnce(change(reports, alice, bob), change(backup, bob, alice)) {
				require.NoError(t, err, "the database ends one of two that wait for each other")
			}
		}
	})

	t.Run("one refused in the middle left nothing", func(t *testing.T) {
		ctx := b.fresh(t)
		identitiesListens(ctx, t, b)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "reports")
		before := b.row(ctx, t, id)
		no := identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanNotActive, "not now")

		err := b.changing(makingCaller(ctx, alice), SurfaceOwn, ActionUpdate, id, nil, identitiesRenames(b, id, "Night reports", no))
		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanNotActive)
		assert.Equal(t, before, b.row(ctx, t, id))
		deliveries, lines := identitiesTold(ctx, t, b)
		assert.Zero(t, deliveries)
		assert.Zero(t, lines)

		err = b.changing(makingCaller(ctx, alice), SurfaceOwn, ActionUpdate, id, nil, identitiesRenames(b, id, "Night reports", nil))
		require.NoError(t, err)
		assert.Equal(t, "Night reports", b.row(ctx, t, id).Name)
		deliveries, lines = identitiesTold(ctx, t, b)
		assert.Equal(t, 1, deliveries, "the same change leaves its event where nothing refuses it")
		assert.Equal(t, 1, lines)
	})

	t.Run("a company's own is found from inside that company alone", func(t *testing.T) {
		ctx := b.fresh(t)
		acme, beta := b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
		carol := b.person(ctx, t, "carol")
		b.place(ctx, t, acme, carol, identity.RoleOwner)
		b.place(ctx, t, beta, carol, identity.RoleOwner)
		id := b.existing(ctx, t, "", "helper", makingOwnOf(acme))

		require.NoError(t, b.changing(makingCaller(ctx, carol, makingInside(acme)), SurfaceOwn, ActionUpdate, id, nil, identitiesNothing))
		for name, calls := range map[string]context.Context{
			"the same person inside another company": makingCaller(ctx, carol, makingInside(beta)),
			"the same person inside none":            makingCaller(ctx, carol),
			"an admin of the project":                makingCaller(ctx, carol, makingAdmin),
			"an admin of the project inside another": makingCaller(ctx, carol, makingAdmin, makingInside(beta)),
		} {
			err := b.changing(calls, SurfaceOwn, ActionUpdate, id, nil, identitiesNever(t))
			assert.Equal(t, unknown(SurfaceOwn), err, name)
		}
	})
}

// identitiesKept writes an identity as versions before 99 do. Without state it has no row beside its account.
func identitiesKept(ctx context.Context, t *testing.T, b *makingBench, who store.NonHumanAccount, state bool) {
	t.Helper()
	projectID := identity.ProjectOf(ctx).ID
	b.exec(ctx, t, `INSERT INTO users (project_id, id, name, email, identity_kind, role, status, owner_user_id, pending_owner_user_id,
			created_at_ms, updated_at_ms, deactivated_at_ms)
		VALUES ($1, $2, $3, '', 'non_human', $4, $5, $6, $7, $8, $9, $10)`, projectID, who.ID, who.Name, who.Role, who.Status,
		who.OwnerUserID, who.PendingOwnerUserID, who.CreatedAtMs, who.UpdatedAtMs, who.DeactivatedMs)
	if state {
		b.exec(ctx, t, `INSERT INTO non_human_identity_states (project_id, identity_id, allowed_networks, last_active_at_ms,
				last_rotated_at_ms, suspended_authority)
			VALUES ($1, $2, $3::text::jsonb, $4, $5, $6)`, projectID, who.ID, string(who.AllowedNetworks), who.LastActiveAtMs,
			who.LastRotatedAtMs, who.SuspendedAuthority)
	}
}

// identitiesSignedIn writes two keys of an identity, one of them revoked, and a session of the other, as versions before
// 99 do. The session is over since endedAtMs, or open for 0. It returns the id of the session.
func identitiesSignedIn(ctx context.Context, t *testing.T, b *makingBench, who store.NonHumanAccount, endedAtMs int64) string {
	t.Helper()
	projectID, sid := identity.ProjectOf(ctx).ID, "session-of-"+who.ID
	for _, key := range []struct {
		name      string
		revokedMs int64
		why       string
	}{{"old", makingNow - 2*makingHour, "rotated"}, {"runtime", 0, ""}} {
		b.exec(ctx, t, `INSERT INTO non_human_identity_keys (project_id, id, identity_id, name, algorithm, public_key, created_by,
				created_at_ms, expires_at_ms, last_used_at_ms, revoked_at_ms, revocation_reason)
			VALUES ($1, $2, $3, $4, 'eddsa', $5, $6, $7, $8, $9, $10, $11)`, projectID, key.name+"-of-"+who.ID, who.ID, key.name,
			[]byte("the public half of "+key.name+" of "+who.ID), who.OwnerUserID, makingNow-3*makingHour, makingNow+makingHour,
			makingNow-2*makingHour, key.revokedMs, key.why)
	}
	b.exec(ctx, t, `INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms, revoked_at_ms)
		VALUES ($2, $1, $2, $3, $4, $5)`, projectID, sid, who.ID, makingNow-makingHour, endedAtMs)
	b.exec(ctx, t, `INSERT INTO non_human_identity_sessions (project_id, sid, identity_id, key_id, ip_address, user_agent,
			created_at_ms, renewed_at_ms, expires_at_ms, idle_timeout_ms)
		VALUES ($1, $2, $3, $4, '192.0.2.1', 'test', $5, $5, $6, $7)`, projectID, sid, who.ID, "runtime-of-"+who.ID,
		makingNow-makingHour, makingNow+makingHour, 2*makingHour)
	return sid
}

// identitiesRows are the keys and sessions of the project of ctx, table by table, without the columns 99 and later add.
func identitiesRows(ctx context.Context, t *testing.T, b *makingBench) map[string]string {
	t.Helper()
	tables := map[string]string{}
	for table, added := range map[string][]string{
		"non_human_identity_keys":     {"first_added_by", "first_added_at_ms"},
		"non_human_identity_sessions": {},
		"sessions":                    {"ended_why"},
	} {
		var rows string
		require.NoError(t, b.db.QueryRow(ctx, `SELECT jsonb_agg(kept ORDER BY kept::text)::text
			FROM (SELECT to_jsonb(r) - $2::text[] AS kept FROM `+table+` AS r WHERE r.project_id = $1) AS had`,
			identity.ProjectOf(ctx).ID, added).Scan(&rows))
		tables[table] = rows
	}
	return tables
}

// identitiesNewest is the version of the newest migration, which the database that other tests share has.
func identitiesNewest(t *testing.T) (version uint) {
	t.Helper()
	db, ctx := storetest.New(t)
	require.NoError(t, db.QueryRow(ctx, `SELECT version FROM schema_migrations`).Scan(&version))
	return version
}

func TestAnIdentityFromBefore(t *testing.T) {
	t.Parallel()
	db, migrate := storetest.At(t, 98)
	b := identitiesBench(t, db)
	ctx := makingPolicy(storetest.Project(t, db))
	projectID := identity.ProjectOf(ctx).ID
	identitiesListens(ctx, t, b)
	for _, person := range []string{"alice", "bob", "carol", "dana"} {
		b.exec(ctx, t, `INSERT INTO users (project_id, id, name, email, identity_kind, created_at_ms, updated_at_ms)
			VALUES ($1, $2, $3, '', 'human', 1, 1)`, projectID, person, person)
	}

	had, open := map[string]store.NonHumanAccount{}, []string{}
	// write keeps one identity as it was before, and what it is to read as after.
	write := func(id string, state bool, change func(*store.NonHumanAccount)) {
		who := store.NonHumanAccount{
			ID: id, Kind: identity.UserKindNonHuman, Name: "The " + id, Role: identity.RoleMember, Status: identity.StatusActive, AtHome: true,
			CreatedAtMs: makingNow - 4*makingHour, UpdatedAtMs: makingNow - 3*makingHour, OwnerUserID: "alice", AllowedNetworks: json.RawMessage("[]"),
		}
		if state {
			who.AllowedNetworks = json.RawMessage(`["192.0.2.0/24"]`)
			who.LastActiveAtMs, who.LastRotatedAtMs = makingNow-makingHour, makingNow-2*makingHour
		}
		change(&who)
		identitiesKept(ctx, t, b, who, state)
		if identity.IsActiveStatus(who.Status) {
			open = append(open, identitiesSignedIn(ctx, t, b, who, 0))
		} else {
			identitiesSignedIn(ctx, t, b, who, who.DeactivatedMs)
		}
		had[id] = who
	}
	suspended := func(by identity.NonHumanIdentityAuthority) func(*store.NonHumanAccount) {
		return func(who *store.NonHumanAccount) {
			who.Status, who.DeactivatedMs, who.SuspendedAuthority = identity.StatusDeactivated, makingNow-makingHour/2, stored(by)
		}
	}
	write("active", true, func(who *store.NonHumanAccount) { who.Role = identity.RoleAdmin })
	write("bare", false, func(*store.NonHumanAccount) {})
	write("offered", true, func(who *store.NonHumanAccount) { who.PendingOwnerUserID = "bob" })
	write("orphaned", true, func(who *store.NonHumanAccount) { who.OwnerUserID = "dana" })
	write("suspended-bare", false, suspended(identity.NonHumanIdentityAuthorityNone))
	for by := identity.NonHumanIdentityAuthorityNone; by <= identity.NonHumanIdentityAuthorityOperator; by++ {
		write("suspended-by-"+by.String(), true, suspended(by))
	}
	b.exec(ctx, t, `DELETE FROM users WHERE project_id = $1 AND id = 'dana'`, projectID)
	orphaned := had["orphaned"]
	require.NoError(t, db.QueryRow(ctx, `SELECT unowned_since_ms FROM non_human_identity_states
		WHERE project_id = $1 AND identity_id = 'orphaned'`, projectID).Scan(&orphaned.UnownedSinceMs))
	require.NotZero(t, orphaned.UnownedSinceMs)
	had["orphaned"] = orphaned
	rows := identitiesRows(ctx, t, b)

	require.NoError(t, migrate(identitiesNewest(t)))

	for id, who := range had {
		assert.Equal(t, &who, b.row(ctx, t, id), id)
	}
	assert.Equal(t, rows, identitiesRows(ctx, t, b), "no key and no session changed")
	sessions, err := b.d.Sessions.Live(ctx, projectID, store.NonHumanSessionsOf{IdentityIDs: slices.Collect(maps.Keys(had))}, makingNow)
	require.NoError(t, err)
	var live []string
	for _, session := range sessions {
		live = append(live, session.SID)
	}
	assert.ElementsMatch(t, open, live, "whoever was signed in still is, and nobody else")
	deliveries, lines := identitiesTold(ctx, t, b)
	assert.Zero(t, deliveries)
	assert.Zero(t, lines)

	alice, bob, admin := makingCaller(ctx, "alice"), makingCaller(ctx, "bob"), makingCaller(ctx, "carol", makingAdmin)
	console, operator := makingConsole(ctx, "olga"), makingOperator(ctx, "")

	for _, id := range []string{"active", "bare", "offered"} {
		t.Run("its owner renames one: "+id, func(t *testing.T) {
			err := b.changing(bob, SurfaceOwn, ActionUpdate, id, nil, identitiesNever(t))
			assert.Equal(t, unknown(SurfaceOwn), err)
			require.NoError(t, b.changing(alice, SurfaceOwn, ActionUpdate, id, nil, identitiesRenames(b, id, "Renamed", nil)))
			want := had[id]
			want.Name, want.UpdatedAtMs = "Renamed", makingNow
			assert.Equal(t, &want, b.row(ctx, t, id))
		})
	}

	owns := func(id, userID string) func(ctx context.Context, c change) error {
		return func(ctx context.Context, c change) error {
			return b.d.Accounts.SetOwner(ctx, projectID, id, userID, c.atMs)
		}
	}
	t.Run("whom it was offered to takes it", func(t *testing.T) {
		err := b.changing(alice, SurfaceOwn, ActionAnswerOffer, "offered", nil, identitiesNever(t))
		assert.Equal(t, unknown(SurfaceOwn), err)
		require.NoError(t, b.changing(bob, SurfaceOwn, ActionAnswerOffer, "offered", nil, owns("offered", "bob")))
		kept := b.row(ctx, t, "offered")
		assert.Equal(t, "bob", kept.OwnerUserID)
		assert.Empty(t, kept.PendingOwnerUserID)
	})

	t.Run("the console gives the one without an owner a new one", func(t *testing.T) {
		require.NoError(t, b.changing(console, SurfaceProject, ActionTransfer, "orphaned", []string{"carol"}, owns("orphaned", "carol")))
		kept := b.row(ctx, t, "orphaned")
		assert.Equal(t, "carol", kept.OwnerUserID)
		assert.Zero(t, kept.UnownedSinceMs)
	})

	for id, test := range map[string]struct {
		calls   context.Context
		surface Surface
		above   bool // Its owner may not.
	}{
		"suspended-bare":             {alice, SurfaceOwn, false},
		"suspended-by-none":          {alice, SurfaceOwn, false},
		"suspended-by-sweep":         {alice, SurfaceOwn, false},
		"suspended-by-owner":         {alice, SurfaceOwn, false},
		"suspended-by-tenant_admin":  {admin, SurfaceOwn, true},
		"suspended-by-project_admin": {console, SurfaceProject, true},
		"suspended-by-operator":      {operator, SurfaceOperator, true},
	} {
		t.Run("brought back: "+id, func(t *testing.T) {
			if test.above {
				makingRefused(t, b.Reactivate(alice, SurfaceOwn, id), connect.CodePermissionDenied, refusal.NonHumanSuspendedAbove)
				assert.Equal(t, identity.StatusDeactivated, b.row(ctx, t, id).Status)
			}
			require.NoError(t, b.Reactivate(test.calls, test.surface, id))
			kept := b.row(ctx, t, id)
			assert.Equal(t, identity.StatusActive, kept.Status)
			assert.Zero(t, kept.SuspendedAuthority)
			assert.Equal(t, had[id].AllowedNetworks, kept.AllowedNetworks)
			assert.Zero(t, b.open(ctx, t, id), "its sessions stay ended")
		})
	}
}
