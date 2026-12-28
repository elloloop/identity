package merging

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// movesPlaces runs moveWhatHangs as a merge does: in a transaction, with the places of both accounts locked.
func (b *mergeBench) movesPlaces(ctx context.Context, survivorID, otherID string) (places []identity.TenantMembership, err error) {
	err = b.db.InTx(ctx, func(ctx context.Context) error {
		mine, theirs, err := b.lockPlaces(ctx, survivorID, otherID)
		if err != nil {
			return err
		}
		places, _, err = b.moveWhatHangs(ctx, survivorID, otherID, mine, theirs)
		return err
	})
	return places, err
}

func TestMovePlaces(t *testing.T) {
	t.Parallel()

	t.Run("no company", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		b.fails("")
		places, err := b.movesPlaces(ctx, ada, alan)
		require.NoError(t, err)
		assert.Empty(t, places)
		assert.Empty(t, b.parts(), "nobody else is asked anything")
	})

	t.Run("one of each kind", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
		hers, his, both := b.company(ctx, t, "hers"), b.company(ctx, t, "his"), b.company(ctx, t, "both")
		also := b.company(ctx, t, "also his")
		untouched := b.place(ctx, t, hers, ada, identity.RoleAdmin, mergeDuties(identity.DutyPeople))
		mine := b.place(ctx, t, both, ada, identity.RoleMember)
		theirs := b.place(ctx, t, both, alan, identity.RoleAdmin, mergeDuties(identity.DutyDomains))
		one := b.place(ctx, t, his, alan, identity.RoleGuest, func(p *identity.TenantMembership) {
			p.EndsAtMs, p.EndCountsFromMs = b.clock.Load()+mergeDay, b.clock.Load()
		})
		two := b.place(ctx, t, also, alan, identity.RoleMember, mergeIs(identity.PlacePending))
		sid := b.session(ctx, t, alan)
		b.visits(ctx, t, sid, one)
		b.visits(ctx, t, sid, theirs)
		open := b.session(ctx, t, ada)
		b.visits(ctx, t, open, mine)

		places, err := b.movesPlaces(ctx, ada, alan)
		require.NoError(t, err)

		now := b.clock.Load()
		one.UserID, one.UpdatedAtMs, two.UserID, two.UpdatedAtMs = ada, now, ada, now
		mine.Role, mine.Duties, mine.UpdatedAtMs = identity.RoleAdmin, theirs.Duties, now
		assert.ElementsMatch(t, []identity.TenantMembership{one, two, mine}, places, "one for each company of the other")
		for _, want := range []identity.TenantMembership{untouched, one, two, mine} {
			assert.Equal(t, &want, b.placeIn(ctx, t, want.TenantID, ada), "the same place, with its id")
			assert.Nil(t, b.placeIn(ctx, t, want.TenantID, alan))
		}
		assert.False(t, b.isIn(ctx, t, sid, his), "a visit in a session of the account that goes")
		assert.False(t, b.isIn(ctx, t, sid, both))
		assert.True(t, b.isIn(ctx, t, open, both), "a visit in a session of the account that stays")
	})

	t.Run("a suspension of the other ends what the survivor had open", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, acme := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, b.person(ctx, t, "olga"), identity.RoleOwner)
		mine := b.place(ctx, t, acme, ada, identity.RoleMember)
		b.place(ctx, t, acme, alan, identity.RoleMember, mergeIs(identity.PlaceSuspended))
		sid := b.session(ctx, t, ada)
		b.visits(ctx, t, sid, mine)

		places, err := b.movesPlaces(ctx, ada, alan)
		require.NoError(t, err)
		require.Len(t, places, 1)
		assert.Equal(t, identity.PlaceSuspended, places[0].Status)
		assert.Equal(t, identity.PlaceSuspended, b.placeIn(ctx, t, acme, ada).Status)
		assert.False(t, b.isIn(ctx, t, sid, acme))
		stopped := b.events.of("member.suspended")
		require.Len(t, stopped, 1, "its admins hear of it as of any suspension")
		assert.Equal(t, ada, stopped[0].UserID)
	})

	t.Run("a suspension of either ends what goes on with the keys of both", func(t *testing.T) {
		t.Parallel()
		for name, c := range map[string]struct{ mine, theirs string }{
			"the survivor's":                     {identity.PlaceSuspended, identity.PlaceActive},
			"the survivor's, the other's paused": {identity.PlaceSuspended, identity.PlacePaused},
			"the other's":                        {identity.PlaceActive, identity.PlaceSuspended},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newMergeBench(t)
				ada, alan, olga := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.person(ctx, t, "olga")
				acme, robot := b.company(ctx, t, "acme"), ""
				b.place(ctx, t, acme, olga, identity.RoleOwner)
				b.place(ctx, t, acme, ada, identity.RoleAdmin, mergeIs(c.mine))
				b.place(ctx, t, acme, alan, identity.RoleAdmin, mergeIs(c.theirs))
				robot = b.robot(ctx, t, "of acme", "", acme)
				b.place(ctx, t, acme, robot, identity.RoleMember)
				hers := b.works(ctx, t, robot, b.key(ctx, t, robot, ada), acme)
				his := b.works(ctx, t, robot, b.key(ctx, t, robot, alan), acme)
				others := b.works(ctx, t, robot, b.key(ctx, t, robot, olga), acme)

				places, err := b.movesPlaces(ctx, ada, alan)
				require.NoError(t, err)
				require.Len(t, places, 1)
				assert.Equal(t, identity.PlaceSuspended, places[0].Status)
				assert.Equal(t, identity.PlaceSuspended, b.placeIn(ctx, t, acme, ada).Status)
				assert.Equal(t, []string{mergeStopped, mergeStopped, mergeOpen}, b.why(ctx, t, hers, his, others))
				assert.Len(t, b.events.of("member.suspended"), 1, "its admins hear of it")
			})
		}
	})

	t.Run("a place that waits becomes suspended with nothing to end", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, acme := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, ada, identity.RoleMember, mergeIs(identity.PlacePending))
		b.place(ctx, t, acme, alan, identity.RoleMember, mergeIs(identity.PlaceSuspended))
		b.fails("")
		_, err := b.movesPlaces(ctx, ada, alan)
		require.NoError(t, err)
		assert.Equal(t, identity.PlaceSuspended, b.placeIn(ctx, t, acme, ada).Status)
		assert.NotContains(t, b.parts(), "Places.Stop")
	})

	t.Run("a company keeps an owner who can act", func(t *testing.T) {
		t.Parallel()
		for name, c := range map[string]struct {
			mine, theirs func(*identity.TenantMembership)
			roles        [2]string
		}{
			"the survivor suspended, the other its only owner": {
				mergeIs(identity.PlaceSuspended), mergeIs(identity.PlaceActive), [2]string{identity.RoleMember, identity.RoleOwner},
			},
			"the survivor its only owner, the other suspended": {
				mergeIs(identity.PlaceActive), mergeIs(identity.PlaceSuspended), [2]string{identity.RoleOwner, identity.RoleMember},
			},
			"both owners, one suspended": {
				mergeIs(identity.PlaceActive), mergeIs(identity.PlaceSuspended), [2]string{identity.RoleOwner, identity.RoleOwner},
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newMergeBench(t)
				ada, alan, acme := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme")
				b.place(ctx, t, acme, ada, c.roles[0], c.mine)
				b.place(ctx, t, acme, alan, c.roles[1], c.theirs)
				before := b.tables(ctx, t)
				_, err := b.movesPlaces(ctx, ada, alan)
				mergeRefused(t, err, connect.CodeFailedPrecondition, refusal.MergeLastOwner)
				assert.Equal(t, before, b.tables(ctx, t), "nothing moved")

				b.place(ctx, t, acme, b.person(ctx, t, "olga"), identity.RoleOwner)
				_, err = b.movesPlaces(ctx, ada, alan)
				require.NoError(t, err, "with another owner")
				assert.Equal(t, identity.PlaceSuspended, b.placeIn(ctx, t, acme, ada).Status)
			})
		}
	})

	t.Run("the groups and apps of a company go with the place in use", func(t *testing.T) {
		t.Parallel()
		const hers, his = "the survivor's", "the other's"
		for name, c := range map[string]struct {
			mine, theirs string
			// keeps are whose groups and lines the survivor has at the end.
			keeps []string
		}{
			"both in use":                         {identity.PlaceActive, identity.PlaceActive, []string{his, hers}},
			"the other's paused":                  {identity.PlaceActive, identity.PlacePaused, []string{hers}},
			"the survivor's paused":               {identity.PlacePaused, identity.PlaceActive, []string{his}},
			"the survivor's lapsed":               {identity.PlaceInactive, identity.PlacePaused, []string{his}},
			"one suspended, until that is lifted": {identity.PlaceActive, identity.PlaceSuspended, []string{his, hers}},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newMergeBench(t)
				ada, alan, acme := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme")
				b.place(ctx, t, acme, ada, identity.RoleMember, mergeIs(c.mine))
				b.place(ctx, t, acme, alan, identity.RoleMember, mergeIs(c.theirs))
				project := identity.ProjectOf(ctx).ID
				b.exec(ctx, t, `INSERT INTO oidc_clients (project_id, id, name, type, redirect_uris, scopes, require_pkce, require_consent,
						access_token_seconds, id_token_seconds, revision, created_at_ms, updated_at_ms)
					VALUES ($1, 'wiki', 'Wiki', 'public', '[]', '[]', true, true, 3600, 3600, 1, 1, 1)`, project)
				b.exec(ctx, t, `INSERT INTO apps (project_id, client_id, tenant_id, updated_by, updated_at_ms) VALUES ($1, 'wiki', $2, '', 1)`, project, acme)
				for i, whose := range []string{hers, his} {
					userID := []string{ada, alan}[i]
					b.exec(ctx, t, `INSERT INTO groups (id, project_id, tenant_id, name, created_at_ms, updated_at_ms) VALUES ($2, $1, $3, $4, 1, 1)`,
						project, project+whose, acme, whose)
					b.exec(ctx, t, `INSERT INTO group_memberships (project_id, group_id, user_id, created_at_ms) VALUES ($1, $2, $3, 1)`,
						project, project+whose, userID)
					b.exec(ctx, t, `INSERT INTO app_access (project_id, client_id, position, who_kind, who, app_role) VALUES ($1, 'wiki', $2, 'person', $3, $4)`,
						project, i, userID, whose)
				}

				_, err := b.movesPlaces(ctx, ada, alan)
				require.NoError(t, err)
				for what, sql := range map[string]string{
					"groups": `SELECT g.name FROM group_memberships AS m JOIN groups AS g ON g.id = m.group_id
						WHERE m.project_id = $1 AND m.user_id = $2 ORDER BY g.name`,
					"apps": `SELECT app_role FROM app_access WHERE project_id = $1 AND who = $2 ORDER BY app_role`,
				} {
					rows, err := b.db.Query(ctx, sql, project, ada)
					require.NoError(t, err)
					got, err := pgx.CollectRows(rows, pgx.RowTo[string])
					require.NoError(t, err)
					assert.Equal(t, c.keeps, got, what)
				}
				assert.Zero(t, b.count(ctx, t, "group_memberships", "user_id = $2", alan))
				assert.Zero(t, b.count(ctx, t, "app_access", "who = $2", alan))
			})
		}
	})

	t.Run("the only owner's place is not in use", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, acme := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, ada, identity.RoleMember)
		b.place(ctx, t, acme, alan, identity.RoleOwner, mergeIs(identity.PlacePaused))
		before := b.tables(ctx, t)
		_, err := b.movesPlaces(ctx, ada, alan)
		mergeRefused(t, err, connect.CodeFailedPrecondition, refusal.MergeLastOwner)
		assert.Equal(t, before, b.tables(ctx, t), "nobody could open it again but its owner")

		b.place(ctx, t, acme, b.person(ctx, t, "olga"), identity.RoleOwner)
		_, err = b.movesPlaces(ctx, ada, alan)
		require.NoError(t, err)
		got := b.placeIn(ctx, t, acme, ada)
		assert.Equal(t, identity.PlaceActive, got.Status)
		assert.Equal(t, identity.RoleMember, got.Role, "the company opens the other again, a merge does not")
	})

	t.Run("who may come in past the rule", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, olga := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.person(ctx, t, "olga")
		owner, stopped, hers := b.company(ctx, t, "owner"), b.company(ctx, t, "stopped"), b.company(ctx, t, "hers")
		b.place(ctx, t, owner, ada, identity.RoleMember)
		b.place(ctx, t, owner, alan, identity.RoleOwner)
		b.past(ctx, t, owner, alan)
		b.place(ctx, t, stopped, olga, identity.RoleOwner)
		b.place(ctx, t, stopped, ada, identity.RoleOwner)
		b.place(ctx, t, stopped, alan, identity.RoleOwner, mergeIs(identity.PlaceSuspended))
		b.past(ctx, t, stopped, olga, ada)
		b.place(ctx, t, hers, ada, identity.RoleMember)
		b.past(ctx, t, hers, olga)
		b.fails("")

		_, err := b.movesPlaces(ctx, ada, alan)
		require.NoError(t, err)
		assert.Equal(t, []string{ada}, b.mayPass(ctx, t, owner), "an owner stays on the list")
		assert.Equal(t, []string{olga}, b.mayPass(ctx, t, stopped), "somebody suspended goes")
		assert.Equal(t, []string{olga}, b.mayPass(ctx, t, hers), "a company only the survivor is in is not read")
		assert.Equal(t, 2, mergeTimes(b, "Rules.Leaves"), "once by whoever suspends an owner, once by the merge")
	})
}

func TestAMergeKeepsWhatOnlyAnAdminUndoes(t *testing.T) {
	t.Parallel()
	byDirectory := func(p *identity.TenantMembership) {
		p.Status, p.SuspendedBy = identity.PlaceSuspended, identity.SuspendedByDirectory
	}
	const ada, alan = 0, 1
	for name, c := range map[string]struct {
		// left is who left the company, admin whether only an admin undoes that, and has who has a place there now.
		left  int
		admin bool
		has   int
		is    func(*identity.TenantMembership)
		// status and by are of the survivor's place afterwards, and kept says that the company still knows of the leaving.
		status, by string
		kept       bool
	}{
		"the other left, the survivor is in": {
			alan, true, ada, mergeIs(identity.PlaceActive), identity.PlaceSuspended, identity.SuspendedByPerson, false,
		},
		"the survivor left, the other is in": {
			ada, true, alan, mergeIs(identity.PlaceActive), identity.PlaceSuspended, identity.SuspendedByPerson, false,
		},
		"the other left, the survivor is paused": {
			alan, true, ada, mergeIs(identity.PlacePaused), identity.PlaceSuspended, identity.SuspendedByPerson, false,
		},
		"the other left, the directory suspended the survivor": {
			alan, true, ada, byDirectory, identity.PlaceSuspended, identity.SuspendedByPerson, false,
		},
		"the other left, the survivor waits": {
			alan, true, ada, mergeIs(identity.PlacePending), identity.PlacePending, "", true,
		},
		"the survivor left, the place of the other lapsed": {
			ada, true, alan, mergeIs(identity.PlaceInactive), identity.PlaceInactive, "", true,
		},
		"the other left, and may come in again": {
			alan, false, ada, mergeIs(identity.PlaceActive), identity.PlaceActive, "", true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newMergeBench(t)
			people := []string{b.person(ctx, t, "ada"), b.person(ctx, t, "alan")}
			acme := b.company(ctx, t, "acme")
			b.leaves(ctx, t, acme, people[c.left], c.admin)
			b.place(ctx, t, acme, people[c.has], identity.RoleMember, c.is)

			places, err := b.movesPlaces(ctx, people[ada], people[alan])
			require.NoError(t, err)
			got := b.placeIn(ctx, t, acme, people[ada])
			require.NotNil(t, got)
			assert.Equal(t, []string{c.status, c.by}, []string{got.Status, got.SuspendedBy})
			if c.has == alan {
				require.Len(t, places, 1)
				assert.Equal(t, []string{c.status, c.by}, []string{places[0].Status, places[0].SuspendedBy}, "as its admins read it")
			}
			kept, err := b.d.MemberRemovals.Of(ctx, identity.ProjectOf(ctx).ID, acme, people[ada])
			require.NoError(t, err)
			if !c.kept {
				assert.Nil(t, kept, "the place says it now, and whoever lifts that lifts all of it")
				return
			}
			require.NotNil(t, kept)
			assert.Equal(t, c.admin, kept.NeedsAdmin, "whoever opens the place goes by it")
		})
	}

	t.Run("a group with a rule of its own", func(t *testing.T) {
		t.Parallel()
		for name, c := range map[string]struct {
			// mine and theirs are the places of the two, and in says who is in the group.
			mine, theirs string
			in           []int
			unruled      bool
			want         string
		}{
			"of the other, whose place is not in use":       {identity.PlaceActive, identity.PlacePaused, []int{alan}, false, identity.PlaceSuspended},
			"of the survivor, whose place is not in use":    {identity.PlacePaused, identity.PlaceActive, []int{ada}, false, identity.PlaceSuspended},
			"of the other, whose place lapsed":              {identity.PlacePaused, identity.PlaceInactive, []int{alan}, false, identity.PlaceSuspended},
			"of both":                                       {identity.PlaceActive, identity.PlacePaused, []int{ada, alan}, false, identity.PlaceActive},
			"of the other, both in use, so it comes along":  {identity.PlaceActive, identity.PlaceActive, []int{alan}, false, identity.PlaceActive},
			"of the one whose place is in use":              {identity.PlaceActive, identity.PlacePaused, []int{ada}, false, identity.PlaceActive},
			"of the other, where no rule names their group": {identity.PlaceActive, identity.PlacePaused, []int{alan}, true, identity.PlaceActive},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newMergeBench(t)
				people := []string{b.person(ctx, t, "ada"), b.person(ctx, t, "alan")}
				acme, olga := b.company(ctx, t, "acme"), b.person(ctx, t, "olga")
				b.place(ctx, t, acme, olga, identity.RoleOwner)
				b.place(ctx, t, acme, people[ada], identity.RoleMember, mergeIs(c.mine))
				b.place(ctx, t, acme, people[alan], identity.RoleMember, mergeIs(c.theirs))
				nurses, sales := b.group(ctx, t, acme, "nurses", olga), b.group(ctx, t, acme, "sales", olga)
				for _, who := range c.in {
					b.exec(ctx, t, `INSERT INTO group_memberships (project_id, group_id, user_id, created_at_ms) VALUES ($1, $2, $3, 1)`,
						identity.ProjectOf(ctx).ID, nurses, people[who])
				}
				b.rulesGroup(ctx, t, acme, map[bool]string{false: nurses, true: sales}[c.unruled])

				places, err := b.movesPlaces(ctx, people[ada], people[alan])
				require.NoError(t, err)
				require.Len(t, places, 1)
				assert.Equal(t, c.want, places[0].Status)
				assert.Equal(t, c.want, b.placeIn(ctx, t, acme, people[ada]).Status)
				kept, err := b.d.MemberRemovals.Has(ctx, identity.ProjectOf(ctx).ID, acme, people[ada])
				require.NoError(t, err)
				assert.False(t, kept, "nobody left")
			})
		}
	})

	t.Run("a rule that cannot be read lets nobody shake it off", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, acme := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, ada, identity.RoleMember)
		b.place(ctx, t, acme, alan, identity.RoleMember, mergeIs(identity.PlacePaused))
		b.rulesGroup(ctx, t, acme, b.group(ctx, t, acme, "nurses", alan))
		before := b.tables(ctx, t)
		b.fails("Rules.Of")
		_, err := b.movesPlaces(ctx, ada, alan)
		require.ErrorIs(t, err, errMergeBroken)
		assert.Equal(t, before, b.tables(ctx, t), "nothing moved")

		b.fails("")
		b.exec(ctx, t, `UPDATE tenant_rules SET groups = '[{"group_id": "nurses"}]' WHERE project_id = $1 AND tenant_id = $2`,
			identity.ProjectOf(ctx).ID, acme)
		before = b.tables(ctx, t)
		_, err = b.movesPlaces(ctx, ada, alan)
		require.ErrorContains(t, err, acme)
		assert.Equal(t, before, b.tables(ctx, t), "nothing moved")
	})

	t.Run("what was open in the company ends", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, acme, beta := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
		sid := b.session(ctx, t, ada)
		b.visits(ctx, t, sid, b.place(ctx, t, acme, ada, identity.RoleMember))
		b.visits(ctx, t, sid, b.place(ctx, t, beta, ada, identity.RoleMember))
		b.leaves(ctx, t, acme, alan, true)
		_, err := b.movesPlaces(ctx, ada, alan)
		require.NoError(t, err)
		assert.False(t, b.isIn(ctx, t, sid, acme))
		assert.True(t, b.isIn(ctx, t, sid, beta), "another company")
	})

	t.Run("nor may they come in past the rule", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, olga := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.person(ctx, t, "olga")
		acme := b.company(ctx, t, "acme")
		b.place(ctx, t, acme, olga, identity.RoleOwner)
		b.place(ctx, t, acme, ada, identity.RoleOwner)
		b.past(ctx, t, acme, ada, olga)
		b.leaves(ctx, t, acme, alan, true)
		_, err := b.movesPlaces(ctx, ada, alan)
		require.NoError(t, err)
		assert.Equal(t, []string{olga}, b.mayPass(ctx, t, acme))
	})

	t.Run("no company loses its last owner by it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, acme := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, ada, identity.RoleOwner)
		b.leaves(ctx, t, acme, alan, true)
		before := b.tables(ctx, t)
		_, err := b.movesPlaces(ctx, ada, alan)
		mergeRefused(t, err, connect.CodeFailedPrecondition, refusal.MergeLastOwner)
		assert.Equal(t, before, b.tables(ctx, t), "nothing moved")

		b.place(ctx, t, acme, b.person(ctx, t, "olga"), identity.RoleOwner)
		_, err = b.movesPlaces(ctx, ada, alan)
		require.NoError(t, err, "with another owner")
		assert.Equal(t, identity.PlaceSuspended, b.placeIn(ctx, t, acme, ada).Status)
	})

	t.Run("it cannot be suspended", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMergeBench(t)
		ada, alan, acme := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, ada, identity.RoleMember)
		b.leaves(ctx, t, acme, alan, true)
		before := b.tables(ctx, t)
		b.fails("Places.Stop")
		_, err := b.movesPlaces(ctx, ada, alan)
		require.ErrorIs(t, err, errMergeBroken)
		assert.Equal(t, before, b.tables(ctx, t), "nothing moved")
	})
}

// mergeTimes is how often a call to another part was made since fails.
func mergeTimes(b *mergeBench, what string) (n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, one := range b.called {
		if one == what {
			n++
		}
	}
	return n
}

func TestMovePlacesOfOthersThatWentMeanwhile(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	ada, alan, acme := b.person(ctx, t, "ada"), b.person(ctx, t, "alan"), b.company(ctx, t, "acme")
	mine := b.place(ctx, t, acme, ada, identity.RoleMember)
	theirs := b.place(ctx, t, acme, alan, identity.RoleMember)
	gone := theirs
	gone.ID = identity.NewID()
	_, err := b.join(ctx, mine, gone, b.clock.Load())
	require.ErrorIs(t, err, errPlaceMoved, "the other's place is not there")
	was := mine
	was.Status = identity.PlacePaused
	require.ErrorIs(t, b.db.InTx(ctx, func(ctx context.Context) error {
		_, err := b.join(ctx, was, theirs, b.clock.Load())
		return err
	}), errPlaceMoved, "the survivor's place is in another state")
	assert.NotNil(t, b.placeIn(ctx, t, acme, alan))
}

func TestJoinPlaces(t *testing.T) {
	t.Parallel()
	const now = int64(5000)
	place := func(who, status string) identity.TenantMembership {
		return identity.TenantMembership{
			ID: who, UserID: who, TenantID: "acme", Role: identity.RoleMember, Status: status, Source: identity.ByAdding,
			IdentifierID: who + "'s address", AskedIdentifierID: who + "'s new address", UpdatedAtMs: 1,
		}
	}
	const (
		active, paused, pending     = identity.PlaceActive, identity.PlacePaused, identity.PlacePending
		inactive, suspended, theirs = identity.PlaceInactive, identity.PlaceSuspended, "the other's"
	)
	states := []string{active, paused, pending, inactive, suspended}
	// want is the state of the joined place, whether it has to be stopped, and by whose address it is there.
	type want struct {
		status string
		stop   bool
		by     string
	}
	mine := func(status string) want { return want{status: status, by: "mine"} }
	taken := func(status string) want { return want{status: status, by: theirs} }
	for of, by := range map[string]map[string]want{
		active: {
			active: mine(active), paused: mine(active), pending: mine(active), inactive: mine(active),
			suspended: {status: active, stop: true, by: "mine"},
		},
		paused: {
			active: taken(active), paused: mine(paused), pending: mine(paused), inactive: mine(paused),
			suspended: {status: paused, stop: true, by: "mine"},
		},
		pending: {
			active: taken(active), paused: taken(paused), pending: mine(pending), inactive: mine(pending), suspended: mine(suspended),
		},
		inactive: {
			active: taken(active), paused: taken(paused), pending: mine(inactive), inactive: mine(inactive), suspended: mine(suspended),
		},
		suspended: {
			active: {status: active, stop: true, by: "mine"}, paused: {status: paused, stop: true, by: "mine"},
			pending: mine(suspended), inactive: mine(suspended), suspended: mine(suspended),
		},
	} {
		require.Len(t, by, len(states), of)
		for with, want := range by {
			name := of + " and " + with
			mine, other := place("ada", of), place("alan", with)
			mine.PausedReason, other.PausedReason = "of "+of, "of "+with
			got := joinPlaces(mine, other, now)
			assert.Equal(t, want.stop, got.stop, name)
			assert.Equal(t, want.status, got.place.Status, name)
			from := mine
			if want.by == theirs {
				from = other
			}
			assert.Equal(t, from.IdentifierID, got.place.IdentifierID, name)
			assert.Equal(t, from.AskedIdentifierID, got.place.AskedIdentifierID, name)
			assert.Equal(t, from.PausedReason, got.place.PausedReason, name)
			assert.Equal(t, mine.ID, got.place.ID, name)
			assert.Equal(t, mine.UserID, got.place.UserID, name)
			assert.Equal(t, now, got.place.UpdatedAtMs, name)
		}
	}

	t.Run("both the same changes nothing but the time", func(t *testing.T) {
		t.Parallel()
		mine := place("ada", active)
		got := joinPlaces(mine, mine, now)
		mine.UpdatedAtMs = now
		assert.Equal(t, joined{place: mine}, got)
	})
	t.Run("one that is over is no longer in use", func(t *testing.T) {
		t.Parallel()
		over, other := place("ada", active), place("alan", active)
		over.EndsAtMs = now
		assert.Equal(t, other.IdentifierID, joinPlaces(over, other, now).place.IdentifierID)
		assert.Equal(t, other.IdentifierID, joinPlaces(other, over, now).place.IdentifierID)
		over.EndsAtMs = now + 1
		assert.Equal(t, over.IdentifierID, joinPlaces(over, other, now).place.IdentifierID)
	})
	t.Run("role, duties and end come from one place", func(t *testing.T) {
		t.Parallel()
		mine, other := place("ada", active), place("alan", active)
		other.Role, other.Duties, other.RoleGrantedBy = identity.RoleAdmin, []string{identity.DutyPeople}, "olga"
		other.EndsAtMs, other.EndCountsFromMs, other.EndsToldAtMs = now+900, now-100, now-50
		got := joinPlaces(mine, other, now).place
		want := mine
		want.Role, want.Duties, want.RoleGrantedBy = other.Role, other.Duties, other.RoleGrantedBy
		want.EndsAtMs, want.EndCountsFromMs, want.EndsToldAtMs, want.UpdatedAtMs = other.EndsAtMs, other.EndCountsFromMs, other.EndsToldAtMs, now
		assert.Equal(t, want, got)
	})
	t.Run("who suspended it", func(t *testing.T) {
		t.Parallel()
		by := func(who, status, by string) identity.TenantMembership {
			place := place(who, status)
			place.SuspendedBy = by
			return place
		}
		const person, directory = identity.SuspendedByPerson, identity.SuspendedByDirectory
		for name, c := range map[string]struct {
			mine, other identity.TenantMembership
			want        string
		}{
			"neither is":                             {by("ada", active, ""), by("alan", paused, ""), ""},
			"a directory one of them":                {by("ada", active, ""), by("alan", suspended, directory), directory},
			"a directory the one, the other pending": {by("ada", suspended, directory), by("alan", pending, ""), directory},
			"a person one of them":                   {by("ada", suspended, person), by("alan", active, ""), person},
			"nobody knows who":                       {by("ada", suspended, ""), by("alan", active, ""), person},
			"a directory both":                       {by("ada", suspended, directory), by("alan", suspended, directory), directory},
			"a person and a directory":               {by("ada", suspended, person), by("alan", suspended, directory), person},
			"a directory and nobody knows who":       {by("ada", suspended, directory), by("alan", suspended, ""), person},
		} {
			assert.Equal(t, c.want, joinPlaces(c.mine, c.other, now).place.SuspendedBy, name)
			assert.Equal(t, c.want, joinPlaces(c.other, c.mine, now).place.SuspendedBy, name+", the other way round")
		}
	})
	t.Run("one a directory keeps", func(t *testing.T) {
		t.Parallel()
		mine, other := place("ada", active), place("alan", active)
		assert.Equal(t, identity.ByAdding, joinPlaces(mine, other, now).place.Source)
		other.Source = sourceDirectory
		assert.Equal(t, sourceDirectory, joinPlaces(mine, other, now).place.Source, "the other's")
		assert.Equal(t, sourceDirectory, joinPlaces(other, mine, now).place.Source, "the survivor's")
	})
}

func TestGranted(t *testing.T) {
	t.Parallel()
	const (
		now, later, latest                = int64(5000), int64(6000), int64(7000)
		people, domains, security, robots = identity.DutyPeople, identity.DutyDomains, identity.DutySecurity, identity.DutyNonHuman
	)
	with := func(role, status string, endsAtMs int64, duties ...string) identity.TenantMembership {
		return identity.TenantMembership{Role: role, Status: status, EndsAtMs: endsAtMs, Duties: duties}
	}
	paused := func(why string) identity.TenantMembership {
		place := with(identity.RoleAdmin, identity.PlacePaused, 0)
		place.PausedReason = why
		return place
	}
	const active, suspended = identity.PlaceActive, identity.PlaceSuspended
	admin, member := with(identity.RoleAdmin, active, 0), with(identity.RoleMember, active, 0)

	for name, c := range map[string]struct {
		mine, theirs identity.TenantMembership
		// of is whose role, end and granter it is.
		of     string
		duties []string
	}{
		"an ended admin's place beside a member's": {
			mine: member, theirs: with(identity.RoleAdmin, active, now), of: "mine",
		},
		"an admin's place about to end beside a member's": {
			mine: member, theirs: with(identity.RoleAdmin, active, now+1), of: "theirs",
		},
		"a paused admin's place beside a member's":  {mine: member, theirs: paused(identity.PausedEnded), of: "mine"},
		"a member's beside mine, an admin's paused": {mine: paused(identity.PausedTakenBack), theirs: member, of: "theirs"},
		"an owner's that waits beside a member's": {
			mine: member, theirs: with(identity.RoleOwner, identity.PlacePending, 0), of: "mine",
		},
		"an owner's that lapsed beside a member's": {
			mine: member, theirs: with(identity.RoleOwner, identity.PlaceInactive, 0), of: "mine",
		},
		"an owner's that lapsed beside an admin's paused": {
			mine: with(identity.RoleOwner, identity.PlaceInactive, 0), theirs: paused(identity.PausedEnded), of: "theirs",
		},
		"two paused for one reason": {
			mine: with(identity.RoleMember, identity.PlacePaused, 0), theirs: with(identity.RoleAdmin, identity.PlacePaused, 0), of: "theirs",
		},
		"two paused for two reasons": {
			mine: with(identity.RoleMember, identity.PlacePaused, 0), theirs: paused(identity.PausedEnded), of: "mine",
		},
		"a suspended owner's beside a member's": {
			mine: member, theirs: with(identity.RoleOwner, suspended, 0), of: "theirs",
		},
		"a suspended guest's beside an admin's paused": {
			mine: with(identity.RoleGuest, suspended, 0), theirs: paused(identity.PausedEnded), of: "mine",
		},
		"two members, mine for longer":     {mine: with(identity.RoleMember, active, latest), theirs: with(identity.RoleMember, active, later), of: "mine"},
		"two members, theirs for longer":   {mine: with(identity.RoleMember, active, later), theirs: with(identity.RoleMember, active, latest), of: "theirs"},
		"two members, theirs without end":  {mine: with(identity.RoleMember, active, later), theirs: member, of: "theirs"},
		"two members, mine without end":    {mine: member, theirs: with(identity.RoleMember, active, later), of: "mine"},
		"two members, both without end":    {mine: member, theirs: member, of: "mine"},
		"a guest without end and a member": {mine: with(identity.RoleGuest, active, 0), theirs: with(identity.RoleMember, active, later), of: "theirs"},
		"two admins with other duties": {
			mine: with(identity.RoleAdmin, active, 0, robots, people), theirs: with(identity.RoleAdmin, active, 0, domains, people),
			of: "mine", duties: []string{people, domains, robots},
		},
		"two admins, mine with all":      {mine: admin, theirs: with(identity.RoleAdmin, active, 0, domains), of: "mine"},
		"two admins, the other with all": {mine: with(identity.RoleAdmin, active, 0, security), theirs: admin, of: "mine"},
		"two admins, the other with all for a while": {
			mine: with(identity.RoleAdmin, active, 0, security), theirs: with(identity.RoleAdmin, active, later), of: "mine", duties: []string{security},
		},
		"an admin over a member": {
			mine: member, theirs: with(identity.RoleAdmin, active, 0, security), of: "theirs", duties: []string{security},
		},
		"an owner is not kept to any duties": {
			mine: with(identity.RoleAdmin, active, 0, security), theirs: with(identity.RoleOwner, active, 0), of: "theirs",
		},
	} {
		c.mine.ID, c.mine.RoleGrantedBy, c.theirs.ID, c.theirs.RoleGrantedBy = "mine", "for mine", "theirs", "for theirs"
		from := c.mine
		if c.of == "theirs" {
			from = c.theirs
		}
		got := granted(c.mine, c.theirs, now)
		assert.Equal(t, from.ID, got.ID, name)
		assert.Equal(t, from.Role, got.Role, name)
		assert.Equal(t, from.EndsAtMs, got.EndsAtMs, name)
		assert.Equal(t, from.RoleGrantedBy, got.RoleGrantedBy, name)
		assert.Equal(t, c.duties, got.Duties, name)
	}

	for i, low := range roles {
		for j, high := range roles {
			assert.Equal(t, roles[max(i, j)], granted(with(low, active, 0), with(high, active, 0), now).Role, "%s and %s", low, high)
		}
	}
}

func TestOwns(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		role, status string
		want         bool
	}{
		"an owner":           {identity.RoleOwner, identity.PlaceActive, true},
		"an owner, not here": {identity.RoleOwner, identity.PlaceSuspended, false},
		"an admin":           {identity.RoleAdmin, identity.PlaceActive, false},
	} {
		assert.Equal(t, c.want, owns(identity.TenantMembership{Role: c.role, Status: c.status}), name)
	}
}
