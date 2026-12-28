package nonhuman

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
)

func TestAddToTenant(t *testing.T) {
	t.Parallel()
	// Alice is an admin of Acme, whose members may bring in theirs, and Mallory, who is a member of it, owns one too.
	type cast struct {
		*ownersBench
		alice, mallory, acme string
	}
	start := func(t *testing.T) (cast, context.Context) {
		t.Helper()
		b, ctx := newOwnersBench(t)
		c := cast{ownersBench: b, alice: b.person(ctx, t, "alice"), mallory: b.person(ctx, t, "mallory"), acme: b.company(ctx, t, "acme")}
		b.place(ctx, t, c.acme, c.alice, identity.RoleAdmin)
		b.place(ctx, t, c.acme, c.mallory, identity.RoleMember)
		require.NoError(t, b.says(ctx, c.acme, identity.NonHumanAddMembers))
		return c, ctx
	}
	admin := func(ctx context.Context, c cast) context.Context {
		return ownersCaller(ctx, c.alice, ownersInside(c.acme, identity.RoleAdmin))
	}
	member := func(ctx context.Context, c cast) context.Context {
		return ownersCaller(ctx, c.mallory, ownersInside(c.acme, identity.RoleMember))
	}

	t.Run("brought in, and again", func(t *testing.T) {
		t.Parallel()
		c, ctx := start(t)
		id := c.owned(ctx, t, c.mallory, "deploy")
		k := c.key(ctx, t, id, c.mallory)

		place, err := c.AddToTenant(member(ctx, c), SurfaceOwn, " "+c.acme+" ", id)
		require.NoError(t, err)

		assert.Equal(t, c.acme, place.TenantID)
		assert.Equal(t, id, place.UserID)
		assert.Equal(t, identity.RoleMember, place.Role)
		assert.Equal(t, identity.ByAdding, place.Source)
		assert.Empty(t, place.IdentifierID, "an identity reads no mail, so none is asked of it")
		assert.Equal(t, identity.PlaceActive, c.placeIs(ctx, t, c.acme, id))
		_, err = c.signsIn(ctx, k, c.acme)
		require.NoError(t, err)

		c.passes(ownersHour)
		again, err := c.AddToTenant(member(ctx, c), SurfaceOwn, c.acme, id)
		require.NoError(t, err)
		assert.Equal(t, place.ID, again.ID)
		assert.Equal(t, place.UpdatedAtMs, again.UpdatedAtMs, "nothing was written")
	})

	t.Run("suspended there", func(t *testing.T) {
		t.Parallel()
		c, ctx := start(t)
		id := c.owned(ctx, t, c.alice, "deploy")
		c.place(ctx, t, c.acme, id, identity.RoleMember)
		require.NoError(t, c.stops(ctx, c.acme, id, ownersSuspended))
		_, err := c.AddToTenant(admin(ctx, c), SurfaceOwn, c.acme, id)
		ownersRefused(t, err, connect.CodePermissionDenied, refusal.MemberSuspended)
		assert.Equal(t, identity.PlaceSuspended, c.placeIs(ctx, t, c.acme, id))
	})

	t.Run("removed before, by a member and by an admin", func(t *testing.T) {
		t.Parallel()
		c, ctx := start(t)
		mallorys, alices := c.owned(ctx, t, c.mallory, "mallorys"), c.owned(ctx, t, c.alice, "alices")
		for _, id := range []string{mallorys, alices} {
			c.place(ctx, t, c.acme, id, identity.RoleMember)
			require.NoError(t, c.leaves(ctx, c.acme, id))
		}

		_, err := c.AddToTenant(member(ctx, c), SurfaceOwn, c.acme, mallorys)
		ownersRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanRemoved)
		assert.Equal(t, identity.PlaceInactive, c.placeIs(ctx, t, c.acme, mallorys))

		_, err = c.AddToTenant(admin(ctx, c), SurfaceOwn, c.acme, alices)
		require.NoError(t, err)
		assert.Equal(t, identity.PlaceActive, c.placeIs(ctx, t, c.acme, alices))

		_, err = c.AddToTenant(ownersOperator(ctx), SurfaceOperator, c.acme, mallorys)
		require.NoError(t, err, "the product's staff step over it")
		assert.Equal(t, identity.PlaceActive, c.placeIs(ctx, t, c.acme, mallorys))
	})

	t.Run("its owner is out there, or was never in", func(t *testing.T) {
		t.Parallel()
		c, ctx := start(t)
		mallorys := c.owned(ctx, t, c.mallory, "mallorys")
		eves := c.owned(ctx, t, c.person(ctx, t, "eve"), "eves")

		for name, change := range map[string]func(*identity.TenantMembership){
			"suspended": ownersSuspended, "paused": ownersPaused, "left": ownersOut,
			"past the end of the place": func(p *identity.TenantMembership) {
				ownersIn(p)
				p.EndsAtMs = c.clock.Load()
			},
		} {
			require.NoError(t, c.changes(ctx, c.acme, c.mallory, change))
			_, err := c.AddToTenant(ownersOperator(ctx), SurfaceOperator, c.acme, mallorys)
			ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanOwnerOut)
			assert.Empty(t, c.placeIs(ctx, t, c.acme, mallorys), name)
		}

		_, err := c.AddToTenant(ownersOperator(ctx), SurfaceOperator, c.acme, eves)
		require.NoError(t, err, "somebody from outside may have one at work here")
		assert.Equal(t, identity.PlaceActive, c.placeIs(ctx, t, c.acme, eves))
	})

	t.Run("a company's own, at home and elsewhere", func(t *testing.T) {
		t.Parallel()
		c, ctx := start(t)
		beta := c.company(ctx, t, "beta")
		c.place(ctx, t, beta, c.alice, identity.RoleAdmin)
		id := c.companys(ctx, t, c.acme, "acmes")
		require.NoError(t, c.leaves(ctx, c.acme, id))
		require.NoError(t, c.says(ctx, c.acme, identity.NonHumanAddNobody))

		_, err := c.AddToTenant(admin(ctx, c), SurfaceOwn, beta, id)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
		assert.Empty(t, c.placeIs(ctx, t, beta, id))

		_, err = c.AddToTenant(admin(ctx, c), SurfaceOwn, c.acme, id)
		require.NoError(t, err, "who may bring in their own is no matter for the company's own")
		assert.Equal(t, identity.PlaceActive, c.placeIs(ctx, t, c.acme, id))
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		c, ctx := start(t)
		id, off := c.owned(ctx, t, c.alice, "deploy"), c.owned(ctx, t, c.alice, "off")
		require.NoError(t, c.Deactivate(ownersCaller(ctx, c.alice), SurfaceOwn, off, ""))
		cases := map[string]struct {
			ctx          context.Context
			tenantID, id string
			code         connect.Code
			why          refusal.Reason
		}{
			"no company":            {admin(ctx, c), "  ", id, connect.CodeInvalidArgument, refusal.NonHumanInvalid},
			"no identity":           {admin(ctx, c), c.acme, "", connect.CodeInvalidArgument, refusal.NonHumanInvalid},
			"a person":              {admin(ctx, c), c.acme, c.mallory, connect.CodePermissionDenied, refusal.NamedIdentityUnknown},
			"somebody else's":       {member(ctx, c), c.acme, id, connect.CodePermissionDenied, refusal.NamedIdentityUnknown},
			"by an admin of all":    {ownersCaller(ctx, c.mallory, ownersStaff), c.acme, id, connect.CodePermissionDenied, refusal.NamedIdentityUnknown},
			"suspended":             {admin(ctx, c), c.acme, off, connect.CodeFailedPrecondition, refusal.NonHumanNotActive},
			"a company nobody made": {admin(ctx, c), "nowhere", id, connect.CodeNotFound, refusal.TenantUnknown},
			// The role is one in Acme, and says nothing in another company.
			"from another company": {admin(ctx, c), c.company(ctx, t, "beta"), id, connect.CodePermissionDenied, refusal.CallerTenantRole},
		}
		for name, c1 := range cases {
			t.Run(name, func(t *testing.T) {
				_, err := c.AddToTenant(c1.ctx, SurfaceOwn, c1.tenantID, c1.id)
				ownersRefused(t, err, c1.code, c1.why)
			})
		}
		assert.Empty(t, c.placeIs(ctx, t, c.acme, id))
		assert.Empty(t, c.placeIs(ctx, t, c.acme, off))
	})
}

func TestAddToTenantUnderRule(t *testing.T) {
	t.Parallel()

	t.Run("as the rule is", func(t *testing.T) {
		t.Parallel()
		cases := map[string]struct {
			word, role string
			reason     refusal.Reason
		}{
			"nobody, asked by an admin":            {word: identity.NonHumanAddNobody, role: identity.RoleAdmin, reason: refusal.TenantTakesNoNonHuman},
			"owners and admins, asked by a member": {word: identity.NonHumanAddOwnersAdmins, role: identity.RoleMember, reason: refusal.CallerTenantRole},
			"owners and admins, asked by an admin": {word: identity.NonHumanAddOwnersAdmins, role: identity.RoleAdmin},
			"members, asked by a member":           {word: identity.NonHumanAddMembers, role: identity.RoleMember},
			"members, asked by a guest":            {word: identity.NonHumanAddMembers, role: identity.RoleGuest, reason: refusal.CallerTenantRole},
			"nothing anywhere, asked by an owner":  {role: identity.RoleOwner},
			"nothing anywhere, asked by a member":  {role: identity.RoleMember, reason: refusal.CallerTenantRole},
		}
		for name, c := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newOwnersBench(t)
				alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
				b.place(ctx, t, acme, alice, c.role)
				id := b.owned(ctx, t, alice, "deploy")
				if c.word != "" {
					require.NoError(t, b.says(ctx, acme, c.word))
				}
				_, err := b.AddToTenant(ownersCaller(ctx, alice, ownersInside(acme, c.role)), SurfaceOwn, acme, id)
				if c.reason != "" {
					ownersRefused(t, err, connect.CodePermissionDenied, c.reason)
					assert.Empty(t, b.placeIs(ctx, t, acme, id))
					return
				}
				require.NoError(t, err)
				assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, acme, id))
			})
		}
	})

	t.Run("changed to nobody at that moment", func(t *testing.T) {
		t.Parallel()
		for name, ruleFirst := range map[string]bool{"just before": true, "just after": false} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newOwnersBench(t, ownersPool)
				alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
				b.place(ctx, t, acme, alice, identity.RoleMember)
				require.NoError(t, b.says(ctx, acme, identity.NonHumanAddMembers))
				id := b.owned(ctx, t, alice, "deploy")
				rule := func(ctx context.Context) error { return b.says(ctx, acme, identity.NonHumanAddNobody) }
				bringIn := func(ctx context.Context) error {
					_, err := b.AddToTenant(ownersCaller(ctx, alice, ownersInside(acme, identity.RoleMember)), SurfaceOwn, acme, id)
					return err
				}
				if ruleFirst {
					err := b.meanwhile(ctx, t, rule, bringIn)
					ownersRefused(t, err, connect.CodePermissionDenied, refusal.TenantTakesNoNonHuman)
					assert.Empty(t, b.placeIs(ctx, t, acme, id))
					return
				}
				require.NoError(t, b.meanwhile(ctx, t, bringIn, rule))
				assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, acme, id), "it was in by the word of then")
			})
		}
	})
}

// The gate let the call pass by what it read a moment before the company was held.
func TestAddToTenantAsTheOwnerGoes(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		rule string
		goes func(ctx context.Context, b *ownersBench, acme, alice string) error
		// before is what becomes of the identity where it was in just before.
		before string
	}{
		"left": {
			rule:   identity.NonHumanAddMembers,
			goes:   func(ctx context.Context, b *ownersBench, acme, alice string) error { return b.leaves(ctx, acme, alice) },
			before: identity.PlaceSuspended,
		},
		"left, and the place is gone": {
			rule: identity.NonHumanAddMembers,
			goes: func(ctx context.Context, b *ownersBench, acme, alice string) error {
				if err := b.leaves(ctx, acme, alice); err != nil {
					return err
				}
				_, err := b.db.Exec(ctx, `DELETE FROM tenant_memberships WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
					identity.ProjectOf(ctx).ID, acme, alice)
				return err
			},
			before: identity.PlaceSuspended,
		},
		"suspended": {
			rule: identity.NonHumanAddMembers,
			goes: func(ctx context.Context, b *ownersBench, acme, alice string) error {
				return b.stops(ctx, acme, alice, ownersSuspended)
			},
			before: identity.PlaceActive,
		},
		"no admin any more": {
			rule: identity.NonHumanAddOwnersAdmins,
			goes: func(ctx context.Context, b *ownersBench, acme, alice string) error {
				return b.stops(ctx, acme, alice, func(p *identity.TenantMembership) { p.Role = identity.RoleMember })
			},
			before: identity.PlaceActive,
		},
	}
	for name, c := range cases {
		for when, goesFirst := range map[string]bool{"just before": true, "just after": false} {
			t.Run(name+" "+when, func(t *testing.T) {
				t.Parallel()
				b, ctx := newOwnersBench(t, ownersPool)
				alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
				b.place(ctx, t, acme, alice, identity.RoleAdmin)
				require.NoError(t, b.says(ctx, acme, c.rule))
				id := b.owned(ctx, t, alice, "deploy")
				goes := func(ctx context.Context) error { return c.goes(ctx, b, acme, alice) }
				bringIn := func(ctx context.Context) error {
					_, err := b.AddToTenant(ownersCaller(ctx, alice, ownersInside(acme, identity.RoleAdmin)), SurfaceOwn, acme, id)
					return err
				}
				if goesFirst {
					ownersRefused(t, b.meanwhile(ctx, t, goes, bringIn), connect.CodePermissionDenied, refusal.CallerTenantRole)
					assert.Empty(t, b.placeIs(ctx, t, acme, id))
					return
				}
				require.NoError(t, b.meanwhile(ctx, t, bringIn, goes))
				assert.Equal(t, c.before, b.placeIs(ctx, t, acme, id))
			})
		}
	}
}

func TestMayAdd(t *testing.T) {
	t.Parallel()
	const nobody, needsMore, passes = refusal.TenantTakesNoNonHuman, refusal.CallerTenantRole, refusal.Reason("")
	// What each word says to an operator, an owner, an admin, a member, a guest, and somebody with no place there.
	says := map[string][6]refusal.Reason{
		identity.NonHumanAddMembers:      {passes, passes, passes, passes, needsMore, needsMore},
		identity.NonHumanAddOwnersAdmins: {passes, passes, passes, needsMore, needsMore, needsMore},
		identity.NonHumanAddNobody:       {nobody, nobody, nobody, nobody, nobody, nobody},
		"everyone who asks":              {nobody, nobody, nobody, nobody, nobody, nobody}, // No such word.
		"":                               {passes, passes, passes, needsMore, needsMore, needsMore},
	}
	callers := [6]struct {
		name, role string
		surface    Surface
	}{
		{name: "an operator", surface: SurfaceOperator},
		{name: "an owner", role: identity.RoleOwner, surface: SurfaceOwn},
		{name: "an admin", role: identity.RoleAdmin, surface: SurfaceOwn},
		{name: "a member", role: identity.RoleMember, surface: SurfaceOwn},
		{name: "a guest", role: identity.RoleGuest, surface: SurfaceOwn},
		{name: "nobody of the company", surface: SurfaceOwn},
	}
	check := func(t *testing.T, i int, rule, def string, want refusal.Reason) {
		t.Helper()
		caller := identity.Caller{UserID: "alice", Claims: identity.Claims{TenantRole: callers[i].role}}
		err := mayAdd(callers[i].surface, caller, identity.NonHumanRule{MayAdd: rule}, identity.NonHumanRule{MayAdd: def})
		if want == "" {
			require.NoError(t, err)
			return
		}
		ownersRefused(t, err, connect.CodePermissionDenied, want)
	}
	for word, wants := range says {
		for i, want := range wants {
			t.Run(`"`+word+`" to `+callers[i].name, func(t *testing.T) {
				t.Parallel()
				check(t, i, "", word, want)
				if word == "" {
					return
				}
				// The company's own word counts, whatever the project says.
				check(t, i, word, "", want)
				check(t, i, word, identity.NonHumanAddMembers, want)
				check(t, i, word, identity.NonHumanAddNobody, want)
			})
		}
	}
}

func TestLeft(t *testing.T) {
	t.Parallel()

	t.Run("what they first added to the company's own", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, bob, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "bob"), b.person(ctx, t, "carol")
		acme, beta := b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
		one, two, betas := b.companys(ctx, t, acme, "one"), b.companys(ctx, t, acme, "two"), b.companys(ctx, t, beta, "betas")
		alices := b.owned(ctx, t, alice, "alices")

		// Bob's key on the first rotated twice since: the oldest ran out, and the other two work.
		rotated := func(k *identity.NonHumanKey) { k.CreatedBy = k.IdentityID }
		oldest := b.key(ctx, t, one, bob, func(k *identity.NonHumanKey) { k.ExpiresAtMs = b.clock.Load() - 1 })
		older, newest := b.key(ctx, t, one, bob, rotated), b.key(ctx, t, one, bob, rotated)
		second := b.key(ctx, t, two, bob)
		byHand := b.key(ctx, t, two, bob)
		done, err := b.d.Keys.Revoke(ctx, identity.ProjectOf(ctx).ID, two, byHand.id, RevokedByHand, b.clock.Load())
		require.NoError(t, err)
		require.True(t, done)
		carols, inBeta, onAlices := b.key(ctx, t, one, carol), b.key(ctx, t, betas, bob), b.key(ctx, t, alices, bob)
		gone := []string{b.session(ctx, t, oldest, acme), b.session(ctx, t, newest, acme), b.session(ctx, t, second, acme)}
		goOn := []string{b.session(ctx, t, carols, acme), b.session(ctx, t, inBeta, beta), b.session(ctx, t, onAlices, "")}

		n, err := b.Left(ctx, acme, bob)
		require.NoError(t, err)

		assert.Equal(t, 3, n)
		assert.Equal(t, []string{"", RevokedLeft, RevokedLeft, RevokedLeft, RevokedByHand},
			b.revokedFor(ctx, t, oldest, older, newest, second, byHand))
		assert.Equal(t, []string{"", "", ""}, b.revokedFor(ctx, t, carols, inBeta, onAlices))
		assert.Equal(t, []string{endKeyStopped, endKeyStopped, endKeyStopped}, b.why(ctx, t, gone...))
		assert.Equal(t, []string{ownersOpen, ownersOpen, ownersOpen}, b.why(ctx, t, goOn...))
		b.neverAgain(ctx, t, older, newest, second)

		counts := map[string]int{}
		for _, heard := range b.keysHeard() {
			assert.Equal(t, eventKeyRevoked, heard.Type)
			assert.Equal(t, acme, heard.TenantID)
			assert.Equal(t, bob, heard.UserID)
			counts[heard.NonHumanID] = heard.Count
		}
		assert.Equal(t, map[string]int{one: 2, two: 1}, counts, "one event for each identity")
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityKeyRevoked)
		assert.Len(t, lines, 3, "one line for each key")
		for _, line := range lines {
			assert.Equal(t, acme, line.TenantID)
			assert.Equal(t, RevokedLeft, ownersDetails(t, line)["reason"])
			assert.Equal(t, bob, ownersDetails(t, line)["first_added_by"])
		}

		n, err = b.Left(ctx, acme, bob)
		require.NoError(t, err)
		assert.Zero(t, n, "the same again finds none")
		assert.Len(t, b.keysHeard(), 2)
	})

	t.Run("a session on a key that ran out, and no key that works", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		bob, acme := b.person(ctx, t, "bob"), b.company(ctx, t, "acme")
		ranOut := b.key(ctx, t, b.companys(ctx, t, acme, "deploy"), bob, func(k *identity.NonHumanKey) { k.ExpiresAtMs = b.clock.Load() - 1 })
		sid := b.session(ctx, t, ranOut, acme)

		n, err := b.Left(ctx, acme, bob)
		require.NoError(t, err)

		assert.Zero(t, n)
		assert.Equal(t, []string{endKeyStopped}, b.why(ctx, t, sid))
		assert.Empty(t, b.keysHeard(), "no key stopped now")
	})

	t.Run("nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		n, err := b.Left(ctx, b.company(ctx, t, "acme"), b.person(ctx, t, "bob"))
		require.NoError(t, err)
		assert.Zero(t, n)
		assert.Empty(t, b.events.all())
	})

	t.Run("with a rotation at that moment", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name              string
			leavesFirst, held bool
		}{
			{"just after", true, true},
			{"just before", false, true},
			{"just before, and nothing else holds them apart", false, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newOwnersBench(t, ownersPool)
				bob, acme := b.person(ctx, t, "bob"), b.company(ctx, t, "acme")
				b.place(ctx, t, acme, bob, identity.RoleAdmin)
				id := b.companys(ctx, t, acme, "deploy")
				old, next := b.key(ctx, t, id, bob), newOwnersKey(t, id)
				leaves := func(ctx context.Context) error { return b.leaves(ctx, acme, bob) }
				if !tc.held {
					leaves = func(ctx context.Context) error {
						_, err := b.Left(ctx, acme, bob)
						return err
					}
				}
				rotates := func(ctx context.Context) (err error) {
					next, err = b.rotates(ctx, old, next)
					return err
				}

				if tc.leavesFirst {
					err := b.meanwhile(ctx, t, leaves, rotates)
					ownersRefused(t, err, connect.CodeUnauthenticated, refusal.KeyStopped)
				} else {
					require.NoError(t, b.meanwhile(ctx, t, rotates, leaves))
					assert.Equal(t, []string{RevokedLeft}, b.revokedFor(ctx, t, next))
				}
				assert.Equal(t, []string{RevokedLeft}, b.revokedFor(ctx, t, old))
				left, err := b.d.Keys.AddedBy(ctx, identity.ProjectOf(ctx).ID, acme, bob, b.clock.Load())
				require.NoError(t, err)
				assert.Empty(t, left, "no key of Bob's works in Acme any more")
			})
		}
	})
}

func TestStopped(t *testing.T) {
	t.Parallel()

	t.Run("somebody who runs identities there and owns one", func(t *testing.T) {
		t.Parallel()
		cases := map[string]struct {
			had    []string
			change func(*identity.TenantMembership)
			// acmes and own are what became of a session on their key of the company's own, and of one of their own
			// identity in the company.
			acmes, own string
		}{
			"suspended":     {change: ownersSuspended, acmes: endKeyStopped, own: endKeyStopped},
			"paused":        {change: ownersPaused, acmes: endKeyStopped, own: endKeyStopped},
			"lost the duty": {had: []string{identity.DutyNonHuman, identity.DutyPeople}, change: ownersDuties(identity.DutyPeople), acmes: endKeyStopped, own: ownersOpen},
			"no admin any more": {
				change: func(p *identity.TenantMembership) { p.Role = identity.RoleMember }, acmes: endKeyStopped, own: ownersOpen,
			},
			"lost another duty": {had: []string{identity.DutyNonHuman, identity.DutyPeople}, change: ownersDuties(identity.DutyNonHuman), acmes: ownersOpen, own: ownersOpen},
		}
		for name, c := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newOwnersBench(t)
				bob, carol := b.person(ctx, t, "bob"), b.person(ctx, t, "carol")
				acme, beta := b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
				b.place(ctx, t, acme, bob, identity.RoleAdmin, c.had...)
				b.place(ctx, t, acme, carol, identity.RoleAdmin)
				acmes, own := b.companys(ctx, t, acme, "acmes"), b.owned(ctx, t, bob, "own")
				b.place(ctx, t, acme, own, identity.RoleMember)
				b.place(ctx, t, beta, own, identity.RoleMember)
				k, carols, ownKey := b.key(ctx, t, acmes, bob), b.key(ctx, t, acmes, carol), b.key(ctx, t, own, bob)
				acmesSID, ownSID := b.session(ctx, t, k, acme), b.session(ctx, t, ownKey, acme)
				goOn := []string{b.session(ctx, t, carols, acme), b.session(ctx, t, ownKey, beta), b.session(ctx, t, ownKey, "")}

				require.NoError(t, b.stops(ctx, acme, bob, c.change))

				assert.Equal(t, []string{c.acmes, c.own}, b.why(ctx, t, acmesSID, ownSID))
				assert.Equal(t, []string{ownersOpen, ownersOpen, ownersOpen}, b.why(ctx, t, goOn...))
				assert.Equal(t, []string{"", "", ""}, b.revokedFor(ctx, t, k, carols, ownKey), "nothing is revoked")
				assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, acme, own))
				if c.acmes == ownersOpen {
					assert.Empty(t, b.keysHeard())
				} else {
					heard := b.keysHeard()
					require.Len(t, heard, 1)
					assert.Equal(t, eventKeyStopped, heard[0].Type)
					assert.Equal(t, acme, heard[0].TenantID)
					assert.Equal(t, bob, heard[0].UserID)
					assert.Equal(t, acmes, heard[0].NonHumanID)
					line := b.line(ctx, t, audit.EventNonHumanIdentitySessionsRevoked)
					assert.Equal(t, map[string]any{"key_id": k.id, "reason": endKeyStopped, "first_added_by": bob}, ownersDetails(t, line))
				}

				// Back as before, the same keys open the same doors.
				require.NoError(t, b.changes(ctx, acme, bob, func(p *identity.TenantMembership) {
					ownersIn(p)
					p.Role, p.Duties = identity.RoleAdmin, append([]string{}, c.had...)
				}))
				_, err := b.signsIn(ctx, k, acme)
				require.NoError(t, err)
				_, err = b.signsIn(ctx, ownKey, acme)
				require.NoError(t, err)
			})
		}
	})

	t.Run("a session on a key that ran out, and no key that works", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		bob, acme := b.person(ctx, t, "bob"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, bob, identity.RoleOwner)
		ranOut := b.key(ctx, t, b.companys(ctx, t, acme, "deploy"), bob, func(k *identity.NonHumanKey) { k.ExpiresAtMs = b.clock.Load() - 1 })
		sid := b.session(ctx, t, ranOut, acme)

		require.NoError(t, b.stops(ctx, acme, bob, ownersSuspended))

		assert.Equal(t, []string{endKeyStopped}, b.why(ctx, t, sid))
		assert.Empty(t, b.keysHeard(), "that key opened nothing before")
	})

	t.Run("an identity itself", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, acme, beta := b.person(ctx, t, "alice"), b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
		id := b.owned(ctx, t, alice, "deploy")
		b.place(ctx, t, acme, id, identity.RoleMember)
		b.place(ctx, t, beta, id, identity.RoleMember)
		k := b.key(ctx, t, id, alice)
		inAcme, inBeta := b.session(ctx, t, k, acme), b.session(ctx, t, k, beta)

		require.NoError(t, b.stops(ctx, acme, id, ownersSuspended))

		assert.Equal(t, []string{endKeyStopped, ownersOpen}, b.why(ctx, t, inAcme, inBeta))
		assert.Empty(t, b.keysHeard())
	})

	t.Run("somebody with nothing there", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		bob, acme := b.person(ctx, t, "bob"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, bob, identity.RoleOwner)
		require.NoError(t, b.stops(ctx, acme, bob, ownersSuspended))
		assert.Empty(t, b.events.all())
		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentitySessionsRevoked))
	})
}

func TestOwned(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnersBench(t)
	bob, carol := b.person(ctx, t, "bob"), b.person(ctx, t, "carol")
	acme, beta := b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
	b.place(ctx, t, acme, bob, identity.RoleAdmin)
	works, off, carols := b.owned(ctx, t, bob, "works"), b.owned(ctx, t, bob, "off"), b.owned(ctx, t, carol, "carols")
	for _, id := range []string{works, off, carols} {
		b.place(ctx, t, acme, id, identity.RoleMember)
	}
	b.place(ctx, t, beta, works, identity.RoleMember)
	require.NoError(t, b.stops(ctx, acme, off, ownersSuspended))
	// Bob made this one, and it is Acme's.
	acmes := b.companys(ctx, t, acme, "acmes")
	k := b.key(ctx, t, works, bob)
	inAcme, inBeta := b.session(ctx, t, k, acme), b.session(ctx, t, k, beta)
	acmesSID := b.session(ctx, t, b.key(ctx, t, acmes, bob), acme)
	b.offers(ctx, t, bob, works, carol)
	b.events.inOrder()

	require.NoError(t, b.Owned(ctx, acme, bob))

	assert.Equal(t, []string{"stopped " + works}, b.events.inOrder(), "one that is suspended there already is left alone")
	assert.Equal(t, identity.PlaceSuspended, b.placeIs(ctx, t, acme, works), "an offer that nobody accepted changes nothing")
	assert.Equal(t, identity.PlaceSuspended, b.placeIs(ctx, t, acme, off))
	assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, beta, works))
	assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, acme, carols))
	assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, acme, acmes))
	assert.Equal(t, []string{endKeyStopped, ownersOpen, ownersOpen}, b.why(ctx, t, inAcme, inBeta, acmesSID))
	assert.Equal(t, bob, b.row(ctx, t, works).OwnerUserID, "it stays theirs")
	assert.Empty(t, b.suspendedBy(ctx, t, works))
	assert.Equal(t, []string{""}, b.revokedFor(ctx, t, k))

	require.NoError(t, b.Owned(ctx, acme, bob))
	require.NoError(t, b.Owned(ctx, beta, carol))
	assert.Empty(t, b.events.inOrder(), "there is none to stop")
}

func TestStoppedKeys(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnersBench(t)
	stop := func(tenantID, event string, line audit.EventType, keys ...identity.NonHumanKey) {
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			return b.stopped(ctx, tenantID, "bob", event, string(line), keys)
		}))
	}
	key := func(id, identityID, reason string) identity.NonHumanKey {
		return identity.NonHumanKey{ID: id, IdentityID: identityID, FirstAddedBy: "bob", RevocationReason: reason}
	}

	stop("acme", eventKeyStopped, audit.EventNonHumanIdentitySessionsRevoked)
	assert.Empty(t, b.events.all(), "no keys, no news")

	stop("acme", eventKeyStopped, audit.EventNonHumanIdentitySessionsRevoked, key("3", "b", ""), key("1", "a", ""), key("4", "b", ""))
	heard := b.keysHeard()
	require.Len(t, heard, 2)
	assert.Equal(t, identity.Event{Type: eventKeyStopped, TenantID: "acme", UserID: "bob", NonHumanID: "a", Count: 1}, heard[0])
	assert.Equal(t, identity.Event{Type: eventKeyStopped, TenantID: "acme", UserID: "bob", NonHumanID: "b", Count: 2}, heard[1])
	lines := b.lines(ctx, t, audit.EventNonHumanIdentitySessionsRevoked)
	require.Len(t, lines, 3)
	for i, want := range []struct{ target, key string }{{"b", "4"}, {"b", "3"}, {"a", "1"}} { // The newest first.
		assert.Equal(t, want.target, lines[i].Target)
		assert.Equal(t, "acme", lines[i].TenantID)
		assert.Equal(t, map[string]any{"key_id": want.key, "reason": endKeyStopped, "first_added_by": "bob"}, ownersDetails(t, lines[i]))
	}
	told := b.teller.of("non_human_key_changed")
	require.Len(t, told, 2)
	assert.Equal(t, "acme", told[0].TenantID, "the company's admins hear of its own")

	stop("", eventKeyRevoked, audit.EventNonHumanIdentityKeyRevoked, key("5", "c", RevokedOwner))
	assert.Equal(t, identity.Event{Type: eventKeyRevoked, UserID: "bob", NonHumanID: "c", Count: 1}, b.keysHeard()[2])
	line := b.line(ctx, t, audit.EventNonHumanIdentityKeyRevoked)
	assert.Empty(t, line.TenantID, "a person's is in no company's list")
	assert.Equal(t, map[string]any{"owner_user_id": "bob", "key_id": "5", "reason": RevokedOwner, "first_added_by": "bob"},
		ownersDetails(t, line))
	told = b.teller.of("non_human_key_changed")
	require.Len(t, told, 3)
	assert.Equal(t, "bob", told[2].UserID)
	assert.Empty(t, told[2].TenantID)
}

func TestTenantSuspended(t *testing.T) {
	t.Parallel()
	// suspends does what the part that keeps companies does: it holds the company, and has this called with the change.
	suspends := func(ctx context.Context, b *ownersBench, tenantID string) error {
		return b.db.InTx(ctx, func(ctx context.Context) error {
			if _, err := b.d.Places.Hold(ctx, tenantID); err != nil {
				return err
			}
			if err := b.TenantSuspended(ctx, tenantID); err != nil {
				return err
			}
			_, err := b.db.Exec(ctx, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`,
				identity.ProjectOf(ctx).ID, tenantID)
			return err
		})
	}

	t.Run("what goes on there ends, and nothing else", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
		acme, beta := b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
		b.place(ctx, t, acme, alice, identity.RoleOwner)
		companys, bobs := b.companys(ctx, t, acme, "deploy"), b.owned(ctx, t, bob, "reports")
		b.place(ctx, t, acme, bobs, identity.RoleMember)
		b.place(ctx, t, beta, bobs, identity.RoleMember)
		ours, his := b.key(ctx, t, companys, alice), b.key(ctx, t, bobs, bob)
		there := []string{b.session(ctx, t, ours, acme), b.session(ctx, t, his, acme)}
		elsewhere := []string{b.session(ctx, t, his, beta), b.session(ctx, t, his, "")}

		require.NoError(t, suspends(ctx, b, acme))

		assert.Equal(t, []string{endTenantSuspended, endTenantSuspended}, b.why(ctx, t, there...))
		assert.Equal(t, []string{ownersOpen, ownersOpen}, b.why(ctx, t, elsewhere...))
		assert.Equal(t, []string{"", ""}, b.revokedFor(ctx, t, ours, his))
		assert.Empty(t, b.keysHeard(), "the company's suspension is what its admins hear of")

		b.exec(ctx, t, `UPDATE tenants SET status = 'claimed' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, acme)
		require.Error(t, b.renews(ctx, ours, there[0]), "it does not go on where it was")
		_, err := b.signsIn(ctx, ours, acme)
		require.NoError(t, err)
	})

	t.Run("a company with none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		require.NoError(t, suspends(ctx, b, b.company(ctx, t, "acme")))
	})

	t.Run("a sign-in just before", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t, ownersPool)
		alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, alice, identity.RoleOwner)
		k := b.key(ctx, t, b.companys(ctx, t, acme, "deploy"), alice)
		sid := ""
		require.NoError(t, b.meanwhile(ctx, t, func(ctx context.Context) (err error) {
			sid, err = b.signsIn(ctx, k, acme)
			return err
		}, func(ctx context.Context) error { return suspends(ctx, b, acme) }))
		assert.Equal(t, []string{endTenantSuspended}, b.why(ctx, t, sid))
	})

	t.Run("a sign-in just after", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t, ownersPool)
		alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, alice, identity.RoleOwner)
		k := b.key(ctx, t, b.companys(ctx, t, acme, "deploy"), alice)
		require.Error(t, b.meanwhile(ctx, t, func(ctx context.Context) error { return suspends(ctx, b, acme) },
			func(ctx context.Context) error {
				_, err := b.signsIn(ctx, k, acme)
				return err
			}))
		assert.Zero(t, b.open(ctx, t, k.identityID))
	})
}

func TestOnAdded(t *testing.T) {
	t.Parallel()
	b, ctx := newOwnersBench(t)
	bob, carol := b.person(ctx, t, "bob"), b.person(ctx, t, "carol")
	acme, beta := b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
	one, two, betas := b.companys(ctx, t, acme, "one"), b.companys(ctx, t, acme, "two"), b.companys(ctx, t, beta, "betas")
	own := b.owned(ctx, t, bob, "own")
	b.place(ctx, t, acme, own, identity.RoleMember)
	ranOut := b.key(ctx, t, one, bob, func(k *identity.NonHumanKey) { k.ExpiresAtMs = b.clock.Load() - 1 })
	revoked := b.key(ctx, t, one, bob)
	gone := []string{
		b.session(ctx, t, ranOut, acme), b.session(ctx, t, revoked, acme), b.session(ctx, t, b.key(ctx, t, two, bob), acme),
	}
	goOn := []string{
		b.session(ctx, t, b.key(ctx, t, one, carol), acme), b.session(ctx, t, b.key(ctx, t, betas, bob), beta),
		b.session(ctx, t, b.key(ctx, t, own, bob), acme),
	}
	done, err := b.d.Keys.Revoke(ctx, identity.ProjectOf(ctx).ID, one, revoked.id, RevokedByHand, b.clock.Load())
	require.NoError(t, err)
	require.True(t, done)

	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		n, err := b.ended(ctx, onAdded(acme, bob), endKeyStopped, b.clock.Load())
		assert.Equal(t, 3, n)
		return err
	}))

	assert.Equal(t, []string{endKeyStopped, endKeyStopped, endKeyStopped}, b.why(ctx, t, gone...))
	assert.Equal(t, []string{ownersOpen, ownersOpen, ownersOpen}, b.why(ctx, t, goOn...),
		"another's key, another company's identity, and the one that is Bob's own")
}
