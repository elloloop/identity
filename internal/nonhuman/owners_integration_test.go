package nonhuman

import (
	"context"
	"slices"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
)

// ownersStanding is one of those who suspend an identity, from the lowest to the highest.
type ownersStanding struct {
	word string
	// stored is the number in the row of an identity that this one suspended. Rows from long ago have it too.
	stored  int16
	surface Surface
	// calls is ctx for a call of theirs. The sweep makes none.
	calls func(ctx context.Context) context.Context
}

// ownersHeld is an identity with a key and a session, and all who may suspend it.
type ownersHeld struct {
	*ownersBench
	id, tenantID string
	key          ownersKey
	sid          string
	above        []ownersStanding
}

// newOwnersHeld makes an identity of Alice's, or one of Acme's where Alice is an admin.
func newOwnersHeld(t *testing.T, companysOwn bool) (*ownersHeld, context.Context) {
	t.Helper()
	b, ctx := newOwnersBench(t)
	alice := b.person(ctx, t, "alice")
	h := &ownersHeld{ownersBench: b}
	manager := ownersStanding{"owner", 2, SurfaceOwn, func(ctx context.Context) context.Context { return ownersCaller(ctx, alice) }}
	if companysOwn {
		h.tenantID = b.company(ctx, t, "acme")
		b.place(ctx, t, h.tenantID, alice, identity.RoleAdmin)
		h.id = b.companys(ctx, t, h.tenantID, "deploy")
		manager = ownersStanding{"tenant_admin", 3, SurfaceOwn, func(ctx context.Context) context.Context {
			return ownersCaller(ctx, alice, ownersInside(h.tenantID, identity.RoleAdmin))
		}}
	} else {
		h.id = b.owned(ctx, t, alice, "deploy")
	}
	h.above = []ownersStanding{
		{word: "sweep", stored: 1},
		manager,
		{"project_admin", 4, SurfaceProject, ownersConsole},
		{"operator", 5, SurfaceOperator, ownersOperator},
	}
	h.key = b.key(ctx, t, h.id, alice)
	h.sid = b.session(ctx, t, h.key, h.tenantID)
	return h, ctx
}

// suspends has somebody suspend the identity, which nobody used for long.
func (h *ownersHeld) suspends(ctx context.Context, t *testing.T, by ownersStanding) {
	t.Helper()
	if by.calls != nil {
		require.NoError(t, h.Deactivate(by.calls(ctx), by.surface, h.id, ""))
		return
	}
	h.policy.DormantMs = 30 * ownersDay
	n, err := h.SweepIdle(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
}

func TestWhoSuspendsAndWhoBringsBack(t *testing.T) {
	t.Parallel()
	for name, who := range map[string][4]string{
		"a person's":      {"the sweep", "its owner", "an admin of the project", "an operator"},
		"a company's own": {"the sweep", "an admin of its company", "an admin of the project", "an operator"},
	} {
		companysOwn := name == "a company's own"
		for low := range who {
			for high := low + 1; high < len(who); high++ {
				t.Run(name+", by "+who[low]+" and then by "+who[high], func(t *testing.T) {
					t.Parallel()
					h, ctx := newOwnersHeld(t, companysOwn)
					ownersTakesOver(ctx, t, h, h.above[low], h.above[high])
				})
			}
		}
		for i := range who {
			t.Run(name+", by "+who[i]+" long ago", func(t *testing.T) {
				t.Parallel()
				h, ctx := newOwnersHeld(t, companysOwn)
				ownersFromBefore(ctx, t, h, i)
			})
		}
	}
}

// ownersTakesOver has one suspend an identity and somebody higher after them, who alone brings it back.
func ownersTakesOver(ctx context.Context, t *testing.T, h *ownersHeld, low, high ownersStanding) {
	t.Helper()
	h.suspends(ctx, t, low)
	sinceMs := h.clock.Load()
	assert.Equal(t, low.word, h.suspendedBy(ctx, t, h.id))
	assert.Equal(t, low.stored, h.row(ctx, t, h.id).SuspendedAuthority)
	assert.Equal(t, []string{endSuspended}, h.why(ctx, t, h.sid))
	_, err := h.signsIn(ctx, h.key, h.tenantID)
	assert.Equal(t, string(refusal.IdentityInactive), ownersReason(err))

	h.passes(ownersHour)
	h.suspends(ctx, t, high)
	assert.Equal(t, high.word, h.suspendedBy(ctx, t, h.id))
	assert.Equal(t, high.stored, h.row(ctx, t, h.id).SuspendedAuthority)
	assert.Equal(t, sinceMs, h.row(ctx, t, h.id).DeactivatedMs, "it is suspended since the first time")
	assert.Equal(t, []string{"user.deactivated"}, h.heard(h.id), "nobody hears of it twice")

	if low.calls != nil {
		h.suspends(ctx, t, low)
		err := h.Reactivate(low.calls(ctx), low.surface, h.id)
		ownersRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanSuspendedAbove)
		assert.Equal(t, high.word, h.suspendedBy(ctx, t, h.id))
	}

	require.NoError(t, h.Reactivate(high.calls(ctx), high.surface, h.id))
	assert.Empty(t, h.suspendedBy(ctx, t, h.id))
	assert.Equal(t, []string{"user.deactivated", "user.updated"}, h.heard(h.id))
	assert.Equal(t, []string{endSuspended}, h.why(ctx, t, h.sid), "what ended stays so")
	_, err = h.signsIn(ctx, h.key, h.tenantID)
	require.NoError(t, err, "the same key opens the same door")
}

// ownersFromBefore has an identity that was suspended long ago, by the one of that number, brought back.
func ownersFromBefore(ctx context.Context, t *testing.T, h *ownersHeld, held int) {
	t.Helper()
	h.becomes(ctx, t, h.id, `status = 'deactivated', deactivated_at_ms = 1`)
	h.beside(ctx, t, h.id, `suspended_authority = $3`, h.above[held].stored)
	assert.Equal(t, h.above[held].word, h.suspendedBy(ctx, t, h.id))
	for _, lower := range h.above[1:max(held, 1)] {
		err := h.Reactivate(lower.calls(ctx), lower.surface, h.id)
		ownersRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanSuspendedAbove)
	}
	opens := h.above[max(held, 1)] // The sweep brings none back, and whoever may manage the identity does.
	require.NoError(t, h.Reactivate(opens.calls(ctx), opens.surface, h.id))
	assert.Empty(t, h.suspendedBy(ctx, t, h.id))
	assert.Equal(t, []string{"user.updated"}, h.heard(h.id))
}

func TestSuspendingManyAtOnce(t *testing.T) {
	t.Parallel()

	t.Run("the project's, one person's and a company's", func(t *testing.T) {
		t.Parallel()
		cases := map[string]struct {
			surface Surface
			calls   func(ctx context.Context) context.Context
			which   func(alice, acme string) Scope
			// stopped are the names of those that stop, and ended the sessions that end.
			stopped, ended []string
			details        map[string]any
		}{
			"the project's": {
				SurfaceProject, ownersConsole, func(_, _ string) Scope { return Scope{Project: true} },
				[]string{"alices", "outside", "bobs", "acmes", "betas"},
				[]string{"alices in Acme", "alices in Beta", "alices", "outside", "bobs in Acme", "acmes in Acme", "betas in Beta"},
				map[string]any{"scope": "project", "suspended": 5.0, "authority": "project_admin", "reason": "a key leaked"},
			},
			"one person's": {
				SurfaceOperator, ownersOperator, func(alice, _ string) Scope { return Scope{OwnerUserID: alice} },
				[]string{"alices", "outside"},
				[]string{"alices in Acme", "alices in Beta", "alices", "outside"},
				map[string]any{"scope": "owner", "suspended": 2.0, "authority": "operator", "reason": "a key leaked"},
			},
			"a company's": {
				SurfaceOperator, ownersOperator, func(_, acme string) Scope { return Scope{TenantID: acme} },
				[]string{"alices", "bobs", "acmes"},
				[]string{"alices in Acme", "bobs in Acme", "acmes in Acme"},
				map[string]any{"scope": "tenant", "suspended": 3.0, "authority": "operator", "reason": "a key leaked"},
			},
		}
		for name, c := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newOwnersBench(t)
				alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
				acme, beta := b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
				ids := map[string]string{
					"alices": b.owned(ctx, t, alice, "alices"), "outside": b.owned(ctx, t, alice, "outside"), "bobs": b.owned(ctx, t, bob, "bobs"),
					"acmes": b.companys(ctx, t, acme, "acmes"), "betas": b.companys(ctx, t, beta, "betas"),
				}
				b.place(ctx, t, acme, ids["alices"], identity.RoleMember)
				b.place(ctx, t, beta, ids["alices"], identity.RoleMember)
				b.place(ctx, t, acme, ids["bobs"], identity.RoleMember)
				sids := map[string]string{}
				for who, id := range ids {
					k := b.key(ctx, t, id, alice)
					if who == "alices" || who == "outside" {
						sids[who] = b.session(ctx, t, k, "")
					}
					for in, tenantID := range map[string]string{" in Acme": acme, " in Beta": beta} {
						if b.placeIs(ctx, t, tenantID, id) == identity.PlaceActive {
							sids[who+in] = b.session(ctx, t, k, tenantID)
						}
					}
				}
				require.Len(t, sids, 7)
				want := []string{}
				for _, who := range c.stopped {
					want = append(want, ids[who])
				}

				stopped, err := b.Suspend(c.calls(ctx), c.surface, c.which(alice, acme), "a key leaked")
				require.NoError(t, err)

				assert.Equal(t, ownersSorted(want...), stopped)
				inCompany := c.which(alice, acme).TenantID != ""
				for who, id := range ids {
					hit := slices.Contains(c.stopped, who)
					assert.Equal(t, hit && !inCompany, b.suspendedBy(ctx, t, id) != "", who)
					if b.placeIs(ctx, t, acme, id) != "" {
						assert.Equal(t, hit && inCompany, b.placeIs(ctx, t, acme, id) == identity.PlaceSuspended, who)
					}
					heard := []string{}
					if hit && !inCompany {
						heard = []string{"user.deactivated"}
					}
					assert.Equal(t, heard, b.heard(id), who)
				}
				assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, beta, ids["alices"]))
				for of, sid := range sids {
					assert.Equal(t, slices.Contains(c.ended, of), b.why(ctx, t, sid)[0] != ownersOpen, of)
				}
				details := ownersDetails(t, b.line(ctx, t, audit.EventNonHumanIdentityKillSwitch))
				delete(details, "owner_user_id")
				assert.Equal(t, c.details, details)

				again, err := b.Suspend(c.calls(ctx), c.surface, c.which(alice, acme), "")
				require.NoError(t, err)
				assert.Empty(t, again, "the same again stops none")
			})
		}
	})

	t.Run("while one is brought in", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t, ownersPool)
		alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, alice, identity.RoleAdmin)
		require.NoError(t, b.says(ctx, acme, identity.NonHumanAddMembers))
		admin := ownersCaller(ctx, alice, ownersInside(acme, identity.RoleAdmin))
		var before []string // Those that came in too late the last time.
		for i := range 100 {
			id := b.owned(ctx, t, alice, strconv.Itoa(i))
			var stopped []string
			errs := ownersAtOnce(func() (err error) {
				stopped, err = b.Suspend(admin, SurfaceOwn, Scope{TenantID: acme}, "")
				return err
			}, func() error {
				_, err := b.AddToTenant(admin, SurfaceOwn, acme, id)
				return err
			})
			require.NoError(t, errs[0])
			require.NoError(t, errs[1])

			order := b.events.inOrder()
			want, is := before, identity.PlaceActive
			before = []string{id}
			if slices.Index(order, "joined "+id) < slices.Index(order, "switched") {
				want, is = append(want, id), identity.PlaceSuspended
				before = nil
			}
			require.ElementsMatch(t, want, stopped, "whoever was there stopped, and nobody else")
			require.Equal(t, is, b.placeIs(ctx, t, acme, id))
		}
	})
}

func TestAnIdentityChangesHands(t *testing.T) {
	t.Parallel()

	t.Run("offered to one, and then to another", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		projectID := identity.ProjectOf(ctx).ID
		alice, carol, dana := b.person(ctx, t, "alice"), b.person(ctx, t, "carol"), b.person(ctx, t, "dana")
		acme, id := b.company(ctx, t, "acme"), b.owned(ctx, t, alice, "deploy")
		b.place(ctx, t, acme, id, identity.RoleMember)
		require.NoError(t, b.d.Accounts.SetRole(ctx, projectID, id, identity.RoleAdmin, b.clock.Load()))
		require.NoError(t, b.d.Accounts.SetNetworks(ctx, projectID, id, []string{"192.0.2.0/24"}))
		before := b.row(ctx, t, id)
		one, two := b.key(ctx, t, id, alice), b.key(ctx, t, id, alice)
		nowhere, err := b.signsIn(ctx, one, "")
		require.NoError(t, err)
		inAcme, err := b.signsIn(ctx, two, acme)
		require.NoError(t, err)

		b.offers(ctx, t, alice, id, carol)
		b.offers(ctx, t, alice, id, dana)
		_, err = b.Accept(ownersCaller(ctx, carol), id)
		ownersRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
		require.NoError(t, b.renews(ctx, one, nowhere), "nothing stops before somebody accepts")
		_, err = b.Accept(ownersCaller(ctx, dana), id)
		require.NoError(t, err)

		after := b.row(ctx, t, id)
		assert.Equal(t, dana, after.OwnerUserID)
		assert.Equal(t, before.Role, after.Role)
		assert.Equal(t, before.AllowedNetworks, after.AllowedNetworks)
		assert.Equal(t, identity.PlaceActive, b.placeIs(ctx, t, acme, id))
		assert.Equal(t, []string{RevokedOwner, RevokedOwner}, b.revokedFor(ctx, t, one, two))
		b.neverAgain(ctx, t, one, two)
		assert.Equal(t, []string{endKeyStopped, endKeyStopped}, b.why(ctx, t, nowhere, inAcme))
		assert.Zero(t, b.open(ctx, t, id))
		assert.Equal(t, string(refusal.KeyStopped), ownersReason(b.renews(ctx, one, nowhere)))
		_, err = b.signsIn(ctx, two, acme)
		assert.Equal(t, string(refusal.KeyStopped), ownersReason(err))

		_, err = b.Transfer(ownersCaller(ctx, alice), SurfaceOwn, id, alice)
		ownersRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
		_, err = b.signsIn(ctx, b.key(ctx, t, id, dana), acme)
		require.NoError(t, err)
	})

	t.Run("while its program signs in", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t, ownersPool)
		b.policy.MaxPerOwner = 100
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		for i := range 50 {
			id := b.owned(ctx, t, alice, strconv.Itoa(i))
			k := b.key(ctx, t, id, alice)
			b.offers(ctx, t, alice, id, carol)
			var sid string
			errs := ownersAtOnce(func() error {
				_, err := b.Accept(ownersCaller(ctx, carol), id)
				return err
			}, func() (err error) {
				sid, err = b.signsIn(ctx, k, "")
				return err
			})
			require.NoError(t, errs[0])
			if errs[1] == nil {
				require.Equal(t, []string{endKeyStopped}, b.why(ctx, t, sid))
			} else {
				require.Equal(t, string(refusal.KeyStopped), ownersReason(errs[1]))
			}
			require.Zero(t, b.open(ctx, t, id))
		}
	})

	t.Run("accepted twice at once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t, ownersPool)
		b.policy.MaxPerOwner = 100
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		const rounds = 20
		for i := range rounds {
			id := b.owned(ctx, t, alice, strconv.Itoa(i))
			b.key(ctx, t, id, alice)
			b.offers(ctx, t, alice, id, carol)
			accept := func() error {
				_, err := b.Accept(ownersCaller(ctx, carol), id)
				return err
			}
			errs := ownersAtOnce(accept, accept)
			require.ElementsMatch(t, []string{"", string(refusal.NamedIdentityUnknown)},
				[]string{ownersReason(errs[0]), ownersReason(errs[1])})
			require.Equal(t, carol, b.row(ctx, t, id).OwnerUserID)
			require.Equal(t, []string{"user.updated", "user.updated"}, b.heard(id), "that of the offer and that of the change")
		}
		assert.Len(t, b.keysHeard(), rounds, "one for each identity")
	})

	t.Run("its owner's account is deleted first", func(t *testing.T) {
		t.Parallel()
		b, ctx := newOwnersBench(t)
		alice, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "carol")
		id := b.owned(ctx, t, alice, "deploy")
		k := b.key(ctx, t, id, alice)
		sid := b.session(ctx, t, k, "")
		b.gone(ctx, t, alice)

		_, err := b.Transfer(ownersCaller(ctx, carol), SurfaceOwn, id, carol)
		ownersRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
		given, err := b.Transfer(ownersConsole(ctx), SurfaceProject, id, carol)
		require.NoError(t, err)

		assert.Equal(t, carol, given.OwnerUserID)
		assert.Empty(t, given.PendingOwnerUserID, "there is nobody to wait for")
		assert.Zero(t, b.row(ctx, t, id).UnownedSinceMs)
		_, err = b.signsIn(ctx, k, "")
		assert.Equal(t, string(refusal.KeyStopped), ownersReason(err))
		assert.Equal(t, string(refusal.KeyStopped), ownersReason(b.renews(ctx, k, sid)))
		assert.Equal(t, []string{endKeyStopped}, b.why(ctx, t, sid))
		_, err = b.signsIn(ctx, b.key(ctx, t, id, carol), "")
		require.NoError(t, err)
	})
}
