package nonhuman

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

func TestAnIdentityThroughItsLife(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	ctx := b.fresh(t)
	alice, bob, acme := b.person(ctx, t, "alice"), b.person(ctx, t, "bob"), b.company(ctx, t, "acme")
	b.place(ctx, t, acme, bob, identity.RoleOwner)

	// Each life is that of one identity: who asks for everything in it, and whose it is.
	type life struct {
		calls             context.Context
		surface           Surface
		by                string
		asks              NewIdentity
		ownerID, tenantID string
		id                string
		heard             []string
	}
	lives := map[string]*life{
		"hers, made by herself": {
			calls: makingCaller(ctx, alice), surface: SurfaceOwn, by: alice, asks: NewIdentity{Name: "Reports"}, ownerID: alice,
		},
		"hers, made by the console": {
			calls: makingConsole(ctx, "carol"), surface: SurfaceProject, by: "carol", asks: NewIdentity{Name: "Billing", OwnerUserID: alice}, ownerID: alice,
		},
		"the company's own": {
			calls: makingCaller(ctx, bob, makingInside(acme)), surface: SurfaceOwn, by: bob, asks: NewIdentity{Name: "Deploys", TenantID: acme}, tenantID: acme,
		},
	}
	// left checks what one step of a life left behind: one event or none, and one line of its kind, by whoever took the
	// step, in the list of the company whose own the identity is.
	left := func(t *testing.T, l *life, kind audit.EventType, events ...string) {
		t.Helper()
		l.heard = append(l.heard, events...)
		assert.Equal(t, l.heard, b.heard(ctx, l.id))
		var about []identity.AuditEvent
		for _, line := range b.lines(ctx, t, kind) {
			if line.Target == l.id {
				about = append(about, line)
			}
		}
		require.Len(t, about, 1, kind)
		assert.Equal(t, l.by, about[0].Actor)
		assert.Equal(t, l.tenantID, about[0].TenantID)
		assert.Equal(t, makingFrom, about[0].IPAddress)
		assert.True(t, about[0].Success)
	}

	for name, l := range lives {
		t.Run("made: "+name, func(t *testing.T) {
			made, err := b.Create(l.calls, l.surface, l.asks)
			require.NoError(t, err)

			l.id = made.ID
			kept := b.row(ctx, t, l.id)
			require.NotNil(t, kept)
			assert.Equal(t, *kept, made.NonHumanAccount)
			assert.Equal(t, l.asks.Name, kept.Name)
			assert.Equal(t, l.ownerID, kept.OwnerUserID)
			assert.Equal(t, l.tenantID, kept.OwnerTenantID)
			left(t, l, audit.EventNonHumanIdentityCreated, "user.created")
		})
	}
	if t.Failed() {
		return
	}

	t.Run("each is listed by its owner and nobody else", func(t *testing.T) {
		hers, err := b.List(makingCaller(ctx, alice), SurfaceOwn, "", "")
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{lives["hers, made by herself"].id, lives["hers, made by the console"].id}, makingIDs(hers))
		his, err := b.List(makingCaller(ctx, bob, makingInside(acme)), SurfaceOwn, "", "")
		require.NoError(t, err)
		assert.Empty(t, his, "he made one, and it is not his")
		companys, err := b.List(makingCaller(ctx, bob, makingInside(acme)), SurfaceOwn, "", acme)
		require.NoError(t, err)
		assert.Equal(t, []string{lives["the company's own"].id}, makingIDs(companys))
	})

	for name, l := range lives {
		t.Run("lived: "+name, func(t *testing.T) {
			changed, err := b.Update(l.calls, l.surface, l.id, "Renamed", "")
			require.NoError(t, err)
			assert.Equal(t, "Renamed", changed.Name)
			assert.Equal(t, "Renamed", b.row(ctx, t, l.id).Name)
			left(t, l, audit.EventNonHumanIdentityUpdated, "user.updated")

			changed, err = b.SetNetworks(l.calls, l.surface, l.id, []string{"192.0.2.0/24", "2001:db8::/32"})
			require.NoError(t, err)
			assert.Equal(t, []string{"192.0.2.0/24", "2001:db8::/32"}, changed.Networks)
			assert.JSONEq(t, `["192.0.2.0/24", "2001:db8::/32"]`, string(b.row(ctx, t, l.id).AllowedNetworks))
			left(t, l, audit.EventNonHumanIdentityAllowedNetworksSet)

			_, err = b.SetRole(makingPolicy(l.calls, makingNoAdminRole), l.surface, l.id, identity.RoleAdmin)
			makingRefused(t, err, connect.CodePermissionDenied, refusal.AdminRolesOff)
			assert.Equal(t, identity.RoleMember, b.row(ctx, t, l.id).Role)

			if l.tenantID != "" {
				for surface, calls := range map[Surface]context.Context{
					SurfaceOwn: l.calls, SurfaceProject: makingConsole(ctx, "carol"), SurfaceOperator: makingOperator(ctx, "olga"),
				} {
					_, err = b.SetRole(calls, surface, l.id, identity.RoleAdmin)
					makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
				}
				assert.Equal(t, identity.RoleMember, b.row(ctx, t, l.id).Role)
				assert.Equal(t, map[string]string{acme: identity.RoleMember}, b.placesOf(ctx, t, l.id))
			} else {
				changed, err = b.SetRole(l.calls, l.surface, l.id, identity.RoleAdmin)
				require.NoError(t, err)
				assert.Equal(t, identity.RoleAdmin, changed.EffectiveRole)
				assert.Equal(t, identity.RoleAdmin, b.row(ctx, t, l.id).Role)
				left(t, l, audit.EventNonHumanIdentityRoleSet, "user.updated")
			}

			require.NoError(t, b.Delete(l.calls, l.surface, l.id))
			assert.Nil(t, b.row(ctx, t, l.id))
			assert.Empty(t, b.placesOf(ctx, t, l.id))
			left(t, l, audit.EventNonHumanIdentityDeleted, "user.deactivated", "user.deleted")
		})
	}
	assert.Zero(t, b.identities(ctx, t))
}

func TestTheSameCreationTwice(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	n := NewIdentity{Name: "Reports", RequestID: "one"}

	t.Run("twenty at once are one", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := makingCaller(ctx, b.person(ctx, t, "alice"))
		made := make([]Identity, 20)
		creations := make([]func() error, len(made))
		for i := range creations {
			creations[i] = func() (err error) {
				made[i], err = b.Create(alice, SurfaceOwn, n)
				return err
			}
		}

		for _, err := range makingAtOnce(creations...) {
			require.NoError(t, err)
		}

		for i := range made {
			assert.Equal(t, made[0], made[i])
		}
		assert.Equal(t, 1, b.identities(ctx, t))
		assert.Equal(t, []string{"user.created"}, b.heard(ctx, made[0].ID))

		_, err := b.Create(alice, SurfaceOwn, NewIdentity{Name: "Deploys", RequestID: n.RequestID})
		makingRefused(t, err, connect.CodeAlreadyExists, refusal.NonHumanRequestReused)
	})

	t.Run("a receipt that has been kept for long still answers", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		// The digest is of these very words, so the owner's id is the same in every run.
		const owner = "alice-of-an-old-receipt"
		projectID := identity.ProjectOf(ctx).ID
		b.exec(ctx, t, `INSERT INTO users (id, project_id, name, identity_kind, created_at_ms, updated_at_ms)
			VALUES ($1, $2, 'Alice', 'human', 1, 1)`, owner, projectID)
		t.Cleanup(func() {
			_, err := b.db.Exec(context.WithoutCancel(ctx), `DELETE FROM users WHERE project_id = $1 AND id = $2`, projectID, owner)
			assert.NoError(t, err)
		})
		id := b.existing(ctx, t, owner, "Reports", func(who *store.NonHumanAccount) { who.AvatarURL = "https://example.com/reports.png" })
		b.exec(ctx, t, `INSERT INTO non_human_identity_creation_receipts
				(project_id, caller_id, request_id, fingerprint, non_human_identity_id, owner_id, invalidated)
			VALUES ($1, $2, 'one', 'f81b3cfc8bd36e8789bd23723d1dd006887396f287e1ecdc53a93e9cb7c02923', $3, $2, false)`, projectID, owner, id)

		made, err := b.Create(makingCaller(ctx, owner), SurfaceOwn,
			NewIdentity{Name: "Reports", AvatarURL: "https://example.com/reports.png", RequestID: "one"})

		require.NoError(t, err)
		assert.Equal(t, id, made.ID)
		assert.Equal(t, 1, b.identities(ctx, t))
		assert.Empty(t, b.heard(ctx, id))
	})

	// What was refused once is refused for ever, also when everything is as it was.
	t.Run("an owner who was switched off", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		console, named := makingConsole(ctx, "carol"), n
		named.OwnerUserID = b.person(ctx, t, "alice")
		_, err := b.Create(console, SurfaceProject, named)
		require.NoError(t, err)

		b.becomes(ctx, t, named.OwnerUserID, `status = 'deactivated'`)
		_, err = b.Create(console, SurfaceProject, named)
		makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanOwnerUnfit)

		b.becomes(ctx, t, named.OwnerUserID, `status = 'active'`)
		for range 2 {
			_, err = b.Create(console, SurfaceProject, named)
			makingRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanReceiptEnded)
		}
		assert.Equal(t, 1, b.identities(ctx, t))
	})

	t.Run("an identity that was handed on", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
		made, err := b.Create(makingCaller(ctx, alice), SurfaceOwn, n)
		require.NoError(t, err)

		for _, ownerID := range []string{bob, alice} {
			require.NoError(t, b.d.Accounts.SetOwner(ctx, identity.ProjectOf(ctx).ID, made.ID, ownerID, makingNow))
			_, err = b.Create(makingCaller(ctx, alice), SurfaceOwn, n)
			makingRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanReceiptEnded)
		}
		assert.Equal(t, 1, b.identities(ctx, t))
	})

	t.Run("somebody of the console who left", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		console, named := makingConsole(ctx, "carol"), n
		named.OwnerUserID = b.person(ctx, t, "alice")
		made, err := b.Create(console, SurfaceProject, named)
		require.NoError(t, err)

		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.ConsoleLeft(ctx, "carol") }))

		shown, err := b.Create(console, SurfaceProject, named)
		makingRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanReceiptEnded)
		assert.Empty(t, shown)
		assert.NotNil(t, b.row(ctx, t, made.ID))
	})
}

func TestTheLimitOfAnOwner(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	t.Run("ten at once for a person and ten for a company", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t, makingMost(2))
		alice, bob, acme := b.person(ctx, t, "alice"), b.person(ctx, t, "bob"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, bob, identity.RoleOwner)
		asAlice, asBob := makingCaller(ctx, alice), makingCaller(ctx, bob, makingInside(acme))
		var creations []func() error
		for range 10 {
			creations = append(creations, func() error {
				_, err := b.Create(asAlice, SurfaceOwn, NewIdentity{Name: "Reports"})
				return err
			}, func() error {
				_, err := b.Create(asBob, SurfaceOwn, NewIdentity{Name: "Deploys", TenantID: acme})
				return err
			})
		}

		refused := 0
		for _, err := range makingAtOnce(creations...) {
			if err != nil {
				makingRefused(t, err, connect.CodeResourceExhausted, refusal.NonHumanLimit)
				refused++
			}
		}

		assert.Equal(t, 16, refused)
		hers, err := b.List(asAlice, SurfaceOwn, "", "")
		require.NoError(t, err)
		assert.Len(t, hers, 2)
		companys, err := b.List(asBob, SurfaceOwn, "", acme)
		require.NoError(t, err)
		assert.Len(t, companys, 2)
	})

	t.Run("whoever is past it keeps them all and makes none", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t, makingMost(2))
		alice, before := b.person(ctx, t, "alice"), b.person(ctx, t, "alice-before")
		for _, ownerID := range []string{alice, alice, before, before} {
			_, err := b.Create(makingCaller(ctx, ownerID), SurfaceOwn, NewIdentity{Name: "Reports"})
			require.NoError(t, err)
		}
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			_, err := b.d.Accounts.MoveOwner(ctx, identity.ProjectOf(ctx).ID, before, alice, makingNow)
			return err
		}))
		lowered := makingCaller(makingPolicy(ctx, makingMost(1)), alice)

		for _, calls := range []context.Context{makingCaller(ctx, alice), lowered} {
			_, err := b.Create(calls, SurfaceOwn, NewIdentity{Name: "One more"})
			makingRefused(t, err, connect.CodeResourceExhausted, refusal.NonHumanLimit)
			hers, err := b.List(calls, SurfaceOwn, "", "")
			require.NoError(t, err)
			assert.Len(t, hers, 4)
		}
	})
}
