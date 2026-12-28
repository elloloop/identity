package nonhuman

import (
	"context"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
)

// companiesBob is Bob, who runs the identities of Acme as one of its admins and owns one too. Bob's own works in Acme and
// in Beta, where Bob has no place. Acme's own has the key Bob first added, and the one that was rotated from it.
type companiesBob struct {
	*ownersBench
	id, acme, beta     string
	own, acmes         string
	ownKey, old, newer ownersKey
	// sids are the sessions that go on: Acme's own on either key, and Bob's own in Acme and in Beta.
	sids []string
}

func newCompaniesBob(t *testing.T) (*companiesBob, context.Context) {
	t.Helper()
	b, ctx := newOwnersBench(t)
	c := &companiesBob{ownersBench: b, id: b.person(ctx, t, "bob"), acme: b.company(ctx, t, "acme"), beta: b.company(ctx, t, "beta")}
	b.place(ctx, t, c.acme, c.id, identity.RoleAdmin, identity.DutyNonHuman, identity.DutyPeople)
	c.own, c.acmes = b.owned(ctx, t, c.id, "own"), b.companys(ctx, t, c.acme, "acmes")
	b.place(ctx, t, c.acme, c.own, identity.RoleMember)
	b.place(ctx, t, c.beta, c.own, identity.RoleMember)
	c.ownKey, c.old = b.key(ctx, t, c.own, c.id), b.key(ctx, t, c.acmes, c.id)
	signsIn := func(k ownersKey, tenantID string) {
		sid, err := b.signsIn(ctx, k, tenantID)
		require.NoError(t, err)
		c.sids = append(c.sids, sid)
	}
	signsIn(c.old, c.acme)
	var err error
	c.newer, err = b.rotates(ctx, c.old, newOwnersKey(t, c.acmes))
	require.NoError(t, err)
	signsIn(c.newer, c.acme)
	signsIn(c.ownKey, c.acme)
	signsIn(c.ownKey, c.beta)
	return c, ctx
}

func TestWhenAHumanGoes(t *testing.T) {
	t.Parallel()
	suspended := func(ctx context.Context, t *testing.T, c *companiesBob) {
		t.Helper()
		require.NoError(t, c.stops(ctx, c.acme, c.id, ownersSuspended))
	}
	withoutTheDuty := func(ctx context.Context, t *testing.T, c *companiesBob) {
		t.Helper()
		require.NoError(t, c.stops(ctx, c.acme, c.id, ownersDuties(identity.DutyPeople)))
	}
	removed := func(ctx context.Context, t *testing.T, c *companiesBob) {
		t.Helper()
		require.NoError(t, c.leaves(ctx, c.acme, c.id))
	}
	switchedOff := func(ctx context.Context, t *testing.T, c *companiesBob) {
		t.Helper()
		c.becomes(ctx, t, c.id, `status = 'deactivated', deactivated_at_ms = 1`)
	}

	const open, stopped = ownersOpen, endKeyStopped
	const adderOut, ownerOut = string(refusal.NonHumanAdderOut), string(refusal.NonHumanOwnerOut)
	const keyStopped, notThere = string(refusal.KeyStopped), string(refusal.TenantNotMember)
	cases := map[string]struct {
		happens func(ctx context.Context, t *testing.T, c *companiesBob)
		// ended are what became of the sessions, in the order of sids.
		ended []string
		// refused is why Acme's own does not come in to Acme any more, and Bob's own not to Acme and not to Beta. It is
		// empty for one that does.
		refused [3]string
		// revoked is why Bob's keys on Acme's own were revoked, and ownPlace the status of the place Bob's own has in Acme.
		revoked, ownPlace string
		// heard is the one event that says so to the admins of Acme, empty for none.
		heard string
		// nobodys says that nobody answers for Bob's own any more.
		nobodys bool
	}{
		"suspended in Acme": {
			happens: suspended, ended: []string{stopped, stopped, stopped, open}, refused: [3]string{adderOut, ownerOut, ""},
			ownPlace: identity.PlaceActive, heard: eventKeyStopped,
		},
		"suspended, and back again": {
			happens: func(ctx context.Context, t *testing.T, c *companiesBob) {
				t.Helper()
				suspended(ctx, t, c)
				require.NoError(t, c.changes(ctx, c.acme, c.id, ownersIn))
			},
			ended: []string{stopped, stopped, stopped, open}, ownPlace: identity.PlaceActive, heard: eventKeyStopped,
		},
		"without the duty": {
			happens: withoutTheDuty, ended: []string{stopped, stopped, open, open}, refused: [3]string{adderOut, "", ""},
			ownPlace: identity.PlaceActive, heard: eventKeyStopped,
		},
		"without the duty, and given it back": {
			happens: func(ctx context.Context, t *testing.T, c *companiesBob) {
				t.Helper()
				withoutTheDuty(ctx, t, c)
				require.NoError(t, c.changes(ctx, c.acme, c.id, ownersDuties(identity.DutyNonHuman)))
			},
			ended: []string{stopped, stopped, open, open}, ownPlace: identity.PlaceActive, heard: eventKeyStopped,
		},
		"removed from Acme": {
			happens: removed, ended: []string{stopped, stopped, stopped, open}, refused: [3]string{keyStopped, notThere, ""},
			revoked: RevokedLeft, ownPlace: identity.PlaceSuspended, heard: eventKeyRevoked,
		},
		"removed, and invited again": {
			happens: func(ctx context.Context, t *testing.T, c *companiesBob) {
				t.Helper()
				removed(ctx, t, c)
				_, err := c.d.Members.Join(ctx, identity.NewPlace{
					TenantID: c.acme, UserID: c.id, IdentifierID: makingNameOf(ctx, t, c.db, c.id),
					Source: identity.ByAdding, Role: identity.RoleAdmin,
				})
				require.NoError(t, err)
			},
			ended: []string{stopped, stopped, stopped, open}, refused: [3]string{keyStopped, notThere, ""},
			revoked: RevokedLeft, ownPlace: identity.PlaceSuspended, heard: eventKeyRevoked,
		},
		"switched off by the project": {
			happens: switchedOff, ended: []string{open, open, open, open}, refused: [3]string{adderOut, "", ""},
			ownPlace: identity.PlaceActive,
		},
		"the account deleted": {
			// The account is put out of use first, then its places end, and then it goes.
			happens: func(ctx context.Context, t *testing.T, c *companiesBob) {
				t.Helper()
				switchedOff(ctx, t, c)
				removed(ctx, t, c)
				c.gone(ctx, t, c.id)
			},
			ended: []string{stopped, stopped, stopped, open}, refused: [3]string{keyStopped, notThere, ""},
			revoked: RevokedLeft, ownPlace: identity.PlaceSuspended, heard: eventKeyRevoked, nobodys: true,
		},
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, ctx := newCompaniesBob(t)
			before := len(c.teller.of(keyChanged)) // What was told of the rotation.

			want.happens(ctx, t, c)

			assert.Equal(t, want.ended, c.why(ctx, t, c.sids...))
			assert.Equal(t, []string{want.revoked, want.revoked, ""}, c.revokedFor(ctx, t, c.old, c.newer, c.ownKey))
			if want.revoked != "" {
				c.neverAgain(ctx, t, c.old, c.newer)
			}
			assert.Equal(t, []string{want.ownPlace, identity.PlaceActive, identity.PlaceActive}, []string{
				c.placeIs(ctx, t, c.acme, c.own), c.placeIs(ctx, t, c.beta, c.own), c.placeIs(ctx, t, c.acme, c.acmes),
			})
			var refused [3]string
			for i, way := range []struct {
				k        ownersKey
				tenantID string
			}{{c.newer, c.acme}, {c.ownKey, c.acme}, {c.ownKey, c.beta}} {
				_, err := c.signsIn(ctx, way.k, way.tenantID)
				refused[i] = ownersReason(err)
			}
			assert.Equal(t, want.refused, refused)

			told := c.teller.of(keyChanged)[before:]
			if want.heard == "" {
				assert.Empty(t, c.keysHeard())
				assert.Empty(t, told)
			} else {
				assert.Equal(t, []identity.Event{{Type: want.heard, TenantID: c.acme, UserID: c.id, NonHumanID: c.acmes, Count: 2}}, c.keysHeard())
				require.Len(t, told, 1)
				assert.Equal(t, c.acme, told[0].TenantID, "it is for the admins of Acme")
			}
			for _, id := range []string{c.own, c.acmes} {
				assert.Empty(t, c.heard(id), "the identity itself is as it was")
				assert.Empty(t, c.suspendedBy(ctx, t, id))
			}

			assert.Equal(t, c.id, c.row(ctx, t, c.own).OwnerUserID)
			assert.Equal(t, c.acme, c.row(ctx, t, c.acmes).OwnerTenantID)
			assert.Equal(t, want.nobodys, c.row(ctx, t, c.own).UnownedSinceMs > 0)
			n, err := c.SweepIdle(ctx)
			require.NoError(t, err)
			assert.Equal(t, want.nobodys, n == 1, "only one that is nobody's is suspended for that")
			assert.Empty(t, c.suspendedBy(ctx, t, c.acmes), "somebody else in Acme answers for its own")
		})
	}
}

func TestBringingOneIn(t *testing.T) {
	t.Parallel()

	t.Run("as the rule says", func(t *testing.T) {
		t.Parallel()
		const nobody, needsMore, passes = refusal.TenantTakesNoNonHuman, refusal.CallerTenantRole, refusal.Reason("")
		callers := [4]string{identity.RoleGuest, identity.RoleMember, identity.RoleAdmin, "operator"}
		cases := map[string]struct {
			// companys is what the rule of the company says, empty for no rule, and projects the word of the project.
			companys, projects string
			// says is why each of the callers may not, empty for one who may.
			says [4]refusal.Reason
		}{
			"members": {
				companys: identity.NonHumanAddMembers, projects: identity.NonHumanAddNobody,
				says: [4]refusal.Reason{needsMore, passes, passes, passes},
			},
			"owners and admins": {
				companys: identity.NonHumanAddOwnersAdmins, projects: identity.NonHumanAddMembers,
				says: [4]refusal.Reason{needsMore, needsMore, passes, passes},
			},
			"nobody": {
				companys: identity.NonHumanAddNobody, projects: identity.NonHumanAddMembers,
				says: [4]refusal.Reason{nobody, nobody, nobody, nobody},
			},
			"nothing, and the project says members": {
				projects: identity.NonHumanAddMembers, says: [4]refusal.Reason{needsMore, passes, passes, passes},
			},
			"nothing, and the project says nobody": {
				projects: identity.NonHumanAddNobody, says: [4]refusal.Reason{nobody, nobody, nobody, nobody},
			},
		}
		for name, c := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newOwnersBench(t)
				ctx = ownersWord(ctx, c.projects)
				acme := b.company(ctx, t, "acme")
				if c.companys != "" {
					require.NoError(t, b.says(ctx, acme, c.companys))
				}
				for i, who := range callers {
					person := b.person(ctx, t, who)
					id := b.owned(ctx, t, person, "of "+who)
					k := b.key(ctx, t, id, person)
					call, surface := ownersOperator(ctx), SurfaceOperator
					if who != "operator" {
						b.place(ctx, t, acme, person, who)
						call, surface = ownersCaller(ctx, person, ownersInside(acme, who)), SurfaceOwn
					}

					_, err := b.AddToTenant(call, surface, acme, id)

					if c.says[i] != passes {
						ownersRefused(t, err, connect.CodePermissionDenied, c.says[i])
						assert.Empty(t, b.placeIs(ctx, t, acme, id), who)
						continue
					}
					require.NoError(t, err, who)
					_, err = b.signsIn(ctx, k, acme)
					require.NoError(t, err, "whoever is in works there")
				}
			})
		}
	})

	t.Run("while the rule is saved", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t, ownersPool)
		alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, alice, identity.RoleMember)
		member := ownersCaller(ctx, alice, ownersInside(acme, identity.RoleMember))
		for i := range 50 {
			require.NoError(t, b.says(ctx, acme, identity.NonHumanAddMembers))
			id := b.owned(ctx, t, alice, strconv.Itoa(i))
			errs := ownersAtOnce(func() error {
				return b.says(ctx, acme, identity.NonHumanAddNobody)
			}, func() error {
				_, err := b.AddToTenant(member, SurfaceOwn, acme, id)
				return err
			})
			require.NoError(t, errs[0])
			if errs[1] == nil {
				require.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, acme, id), "it is in by the word of before")
				continue
			}
			require.Equal(t, string(refusal.TenantTakesNoNonHuman), ownersReason(errs[1]))
			require.Empty(t, b.placeIs(ctx, t, acme, id))
		}
		_, err := b.AddToTenant(member, SurfaceOwn, acme, b.owned(ctx, t, alice, "last"))
		ownersRefused(t, err, connect.CodePermissionDenied, refusal.TenantTakesNoNonHuman)
	})

	t.Run("one the company removed", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		bob, acme := b.person(ctx, t, "bob"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, bob, identity.RoleMember)
		require.NoError(t, b.says(ctx, acme, identity.NonHumanAddMembers))
		id := b.owned(ctx, t, bob, "deploy")
		k := b.key(ctx, t, id, bob)
		bringsIn := func(role string) error {
			_, err := b.AddToTenant(ownersCaller(ctx, bob, ownersInside(acme, role)), SurfaceOwn, acme, id)
			return err
		}
		require.NoError(t, bringsIn(identity.RoleMember))
		sid, err := b.signsIn(ctx, k, acme)
		require.NoError(t, err)

		require.NoError(t, b.leaves(ctx, acme, id))
		assert.Equal(t, []string{endKeyStopped}, b.why(ctx, t, sid))
		ownersRefused(t, bringsIn(identity.RoleMember), connect.CodePermissionDenied, refusal.NonHumanRemoved)
		_, err = b.signsIn(ctx, k, acme)
		assert.Equal(t, string(refusal.TenantNotMember), ownersReason(err))

		require.NoError(t, b.changes(ctx, acme, bob, func(p *identity.TenantMembership) { p.Role = identity.RoleAdmin }))
		require.NoError(t, bringsIn(identity.RoleAdmin))
		_, err = b.signsIn(ctx, k, acme)
		require.NoError(t, err)
		require.NoError(t, bringsIn(identity.RoleMember), "it is in, and not one that was removed")
	})

	t.Run("one whose owner is suspended there", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		bob, acme := b.person(ctx, t, "bob"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, bob, identity.RoleMember)
		require.NoError(t, b.says(ctx, acme, identity.NonHumanAddMembers))
		id := b.owned(ctx, t, bob, "deploy")
		require.NoError(t, b.stops(ctx, acme, bob, ownersSuspended))
		_, err := b.AddToTenant(ownersOperator(ctx), SurfaceOperator, acme, id)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanOwnerOut)
		assert.Empty(t, b.placeIs(ctx, t, acme, id))

		require.NoError(t, b.changes(ctx, acme, bob, ownersIn))
		_, err = b.AddToTenant(ownersOperator(ctx), SurfaceOperator, acme, id)
		require.NoError(t, err)
	})

	t.Run("one that is Acme's own", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, acme, beta := b.person(ctx, t, "alice"), b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
		for _, tenantID := range []string{acme, beta} {
			b.place(ctx, t, tenantID, alice, identity.RoleAdmin)
			require.NoError(t, b.says(ctx, tenantID, identity.NonHumanAddMembers))
		}
		id := b.companys(ctx, t, acme, "deploy")
		k := b.key(ctx, t, id, alice)
		require.NoError(t, b.leaves(ctx, acme, id))
		admin := ownersCaller(ctx, alice, ownersInside(acme, identity.RoleAdmin))

		_, err := b.AddToTenant(admin, SurfaceOwn, beta, id)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
		_, err = b.AddToTenant(ownersOperator(ctx), SurfaceOperator, beta, id)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
		assert.Empty(t, b.placeIs(ctx, t, beta, id))

		_, err = b.AddToTenant(admin, SurfaceOwn, acme, id)
		require.NoError(t, err)
		_, err = b.signsIn(ctx, k, acme)
		require.NoError(t, err, "the key it had opens the door again")
	})
}

func TestTheSweeps(t *testing.T) {
	t.Parallel()

	t.Run("what nobody answers for or uses", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t, ownersPool)
		b.policy.OrphanGraceMs, b.policy.DormantMs = 7*ownersDay, 30*ownersDay
		projectID := identity.ProjectOf(ctx).ID
		alice, eve, jo := b.person(ctx, t, "alice"), b.person(ctx, t, "eve"), b.person(ctx, t, "jo")
		acme, beta := b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
		inside, outside := b.owned(ctx, t, jo, "inside"), b.owned(ctx, t, eve, "outside")
		b.gone(ctx, t, eve)
		b.passes(1)
		b.gone(ctx, t, jo)
		b.passes(6*ownersDay - 1)

		openedAgain := b.owned(ctx, t, alice, "opened again")
		require.NoError(t, b.Deactivate(ownersCaller(ctx, alice), SurfaceOwn, openedAgain, ""))
		require.NoError(t, b.Reactivate(ownersCaller(ctx, alice), SurfaceOwn, openedAgain))
		b.passes(ownersDay)
		now := b.clock.Load()
		active := func(id string, agoMs int64) { b.beside(ctx, t, id, `last_active_at_ms = $3`, now-agoMs) }

		unused, used := b.owned(ctx, t, alice, "unused"), b.owned(ctx, t, alice, "used")
		active(unused, 30*ownersDay)
		active(used, 30*ownersDay-1)
		acmes, betas := b.companys(ctx, t, acme, "acmes"), b.companys(ctx, t, beta, "betas")
		for _, id := range []string{inside, outside, acmes, betas} {
			active(id, ownersHour)
		}
		b.exec(ctx, t, `DELETE FROM tenants WHERE project_id = $1 AND id = $2`, projectID, acme)
		// One made before anything was kept beside an identity, whose program is here every day.
		fromBefore := b.owned(ctx, t, alice, "from before")
		b.exec(ctx, t, `DELETE FROM non_human_identity_states WHERE project_id = $1 AND identity_id = $2`, projectID, fromBefore)
		_, err := b.signsIn(ctx, b.key(ctx, t, fromBefore, alice), "")
		require.NoError(t, err)

		var counts [2]int
		sweep := func(i int) func() error {
			return func() (err error) {
				counts[i], err = b.SweepIdle(ctx)
				return err
			}
		}
		for _, err := range ownersAtOnce(sweep(0), sweep(1)) {
			require.NoError(t, err)
		}

		assert.Equal(t, 3, counts[0]+counts[1])
		for name, id := range map[string]string{"outside the grace": outside, "unused": unused, "its company is gone": acmes} {
			assert.Equal(t, "sweep", b.suspendedBy(ctx, t, id), name)
			assert.Equal(t, []string{"user.deactivated"}, b.heard(id), name)
		}
		stays := map[string]string{
			"inside the grace": inside, "used": used, "opened again": openedAgain, "its company lives": betas, "from before": fromBefore,
		}
		for name, id := range stays {
			assert.Empty(t, b.suspendedBy(ctx, t, id), name)
		}
		scopes := map[string]any{}
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityDeactivated)
		for _, line := range lines {
			scopes[line.Target] = ownersDetails(t, line)["scope"]
		}
		assert.Equal(t, map[string]any{outside: "orphaned", unused: "dormant", acmes: "orphaned", openedAgain: nil}, scopes)
		assert.Len(t, lines, 4, "one for each, and one for the one Alice suspended herself")

		// Without a time after which one is unused none is, however long it did nothing. The grace is over by then.
		b.policy.DormantMs = 0
		b.passes(100 * ownersDay)
		n, err := b.SweepIdle(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Equal(t, "sweep", b.suspendedBy(ctx, t, inside))
		for _, id := range []string{used, openedAgain, betas, fromBefore} {
			assert.Empty(t, b.suspendedBy(ctx, t, id))
		}

		// Without a grace one is suspended as soon as nobody answers for it.
		greta := b.person(ctx, t, "greta")
		last := b.owned(ctx, t, greta, "last")
		b.gone(ctx, t, greta)
		for _, step := range []struct {
			graceMs int64
			want    int
		}{{1, 0}, {0, 1}} {
			b.policy.OrphanGraceMs = step.graceMs
			n, err := b.SweepIdle(ctx)
			require.NoError(t, err)
			assert.Equal(t, step.want, n)
		}
		assert.Equal(t, "sweep", b.suspendedBy(ctx, t, last))
	})

	t.Run("what is over", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		projectID, alice := identity.ProjectOf(ctx).ID, b.person(ctx, t, "alice")
		id := b.owned(ctx, t, alice, "deploy")
		short := b.key(ctx, t, id, alice) // It runs out after 30 days.
		long := b.key(ctx, t, id, alice, func(k *identity.NonHumanKey) { k.ExpiresAtMs = b.clock.Load() + 800*ownersDay })
		ended, err := b.signsIn(ctx, short, "")
		require.NoError(t, err)
		require.NoError(t, b.d.Ending.Session(ctx, ended, identity.End{Why: endElsewhere}))
		goesOn, err := b.signsIn(ctx, long, "")
		require.NoError(t, err)
		sweeps := func() int {
			n, err := b.SweepSpent(ctx)
			require.NoError(t, err)
			return n
		}

		b.passes(31 * ownersDay)
		assert.Equal(t, 3, sweeps(), "the two assertions, and the session that ended")
		assert.False(t, b.kept(ctx, t, ended))
		assert.Equal(t, []string{""}, b.revokedFor(ctx, t, short), "it ran out yesterday, and is there to look up")
		assert.Zero(t, sweeps(), "it was all there was")

		b.passes(365 * ownersDay)
		assert.Equal(t, 1, sweeps(), "the key")
		row, err := b.d.Keys.Get(ctx, projectID, short.id)
		require.NoError(t, err)
		assert.Nil(t, row)
		b.neverAgain(ctx, t, short)

		assert.Equal(t, []string{ownersOpen}, b.why(ctx, t, goesOn))
		require.NoError(t, b.renews(ctx, long, goesOn), "what is not over goes on")
	})
}
