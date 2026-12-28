package nonhuman

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
)

// makingIDs are the ids of identities, in the order they were given.
func makingIDs(identities []Identity) []string {
	ids := make([]string, 0, len(identities))
	for i := range identities {
		ids = append(ids, identities[i].ID)
	}
	return ids
}

func TestGet(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	ctx, elsewhere := b.fresh(t), b.fresh(t)
	alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")

	for name, id := range map[string]string{
		"a person's":      b.existing(ctx, t, alice, "Reports"),
		"a company's own": b.existing(ctx, t, "", "Deploys", makingOwnOf(acme)),
		"a suspended one": b.existing(ctx, t, alice, "Billing", makingSuspended),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, call := range []struct {
				ctx     context.Context
				surface Surface
			}{{makingConsole(ctx, "carol"), SurfaceProject}, {makingOperator(ctx, "olga"), SurfaceOperator}} {
				got, err := b.Get(call.ctx, call.surface, id)
				require.NoError(t, err)

				kept := b.row(ctx, t, id)
				require.NotNil(t, kept)
				assert.Equal(t, *kept, got.NonHumanAccount)
				assert.Equal(t, identity.RoleMember, got.EffectiveRole)
				assert.Empty(t, got.Networks)
			}
		})
	}

	for name, id := range map[string]string{
		"nobody":                    "nobody",
		"a person":                  alice,
		"one of another project":    b.existing(elsewhere, t, b.person(elsewhere, t, "eve"), "Reports"),
		"the company it belongs to": acme,
	} {
		t.Run("not found: "+name, func(t *testing.T) {
			t.Parallel()
			got, err := b.Get(makingConsole(ctx, "carol"), SurfaceProject, id)

			makingRefused(t, err, connect.CodeNotFound, refusal.NamedIdentityUnknown)
			assert.Empty(t, got)
		})
	}

	t.Run("none named", func(t *testing.T) {
		t.Parallel()
		_, err := b.Get(makingConsole(ctx, "carol"), SurfaceProject, "")
		makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
	})
}

func TestSelf(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	ctx := b.fresh(t)
	alice := b.person(ctx, t, "alice")
	id := b.existing(ctx, t, alice, "Reports", func(who *store.NonHumanAccount) { who.Role = identity.RoleAdmin })
	program := func(c *identity.Caller) { c.Claims.Kind = identity.ClaimNonHuman }

	self, err := b.Self(makingCaller(ctx, id, program))
	require.NoError(t, err)
	assert.Equal(t, *b.row(ctx, t, id), self.NonHumanAccount)
	assert.Equal(t, identity.RoleAdmin, self.EffectiveRole)

	self, err = b.Self(makingCaller(makingPolicy(ctx, makingNoAdminRole), id, program))
	require.NoError(t, err)
	assert.Equal(t, identity.RoleMember, self.EffectiveRole, "the role it acts with now")

	for _, callerID := range []string{alice, "somebody who was deleted"} {
		_, err = b.Self(makingCaller(ctx, callerID))
		makingRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
	}
}

func TestList(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	t.Run("the caller's own", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		first := b.existing(ctx, t, alice, "Reports", func(who *store.NonHumanAccount) { who.CreatedAtMs-- })
		second := b.existing(ctx, t, alice, "Billing", makingSuspended)
		b.existing(ctx, t, b.person(ctx, t, "bob"), "Deploys")

		listed, err := b.List(makingCaller(ctx, alice), SurfaceOwn, "", "")
		require.NoError(t, err)

		assert.Equal(t, []string{first, second}, makingIDs(listed))
		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentitiesListed), "nobody looked at what is not theirs")
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)

		listed, err := b.List(makingCaller(ctx, b.person(ctx, t, "alice")), SurfaceOwn, "", "")

		require.NoError(t, err)
		assert.Empty(t, listed)
	})

	for name, look := range map[string]struct {
		call    func(ctx context.Context) context.Context
		surface Surface
		by      string
	}{
		"by an admin":      {func(ctx context.Context) context.Context { return makingCaller(ctx, "ada", makingAdmin) }, SurfaceOwn, "ada"},
		"from the console": {func(ctx context.Context) context.Context { return makingConsole(ctx, "carol") }, SurfaceProject, "carol"},
		"by an operator":   {func(ctx context.Context) context.Context { return makingOperator(ctx, "olga") }, SurfaceOperator, "olga"},
	} {
		t.Run("somebody else's "+name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			alice := b.person(ctx, t, "alice")
			theirs := b.existing(ctx, t, alice, "Reports")

			listed, err := b.List(look.call(ctx), look.surface, alice, "")
			require.NoError(t, err)

			assert.Equal(t, []string{theirs}, makingIDs(listed))
			lines := b.lines(ctx, t, audit.EventNonHumanIdentitiesListed)
			require.Len(t, lines, 1)
			assert.Equal(t, look.by, lines[0].Actor)
			assert.Equal(t, alice, lines[0].Target)
			assert.Empty(t, lines[0].TenantID)
			assert.JSONEq(t, `{"owner_user_id": "`+alice+`", "count": 1}`, string(lines[0].Details))
		})

		t.Run("a company's own "+name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			acme := b.company(ctx, t, "acme")
			own := b.existing(ctx, t, "", "Deploys", makingOwnOf(acme))
			b.place(ctx, t, acme, own, identity.RoleMember)
			brought := b.existing(ctx, t, b.person(ctx, t, "alice"), "Reports")
			b.place(ctx, t, acme, brought, identity.RoleMember)
			b.existing(ctx, t, "", "Billing", makingOwnOf(b.company(ctx, t, "beta")))

			listed, err := b.List(look.call(ctx), look.surface, "", acme)
			require.NoError(t, err)

			assert.Equal(t, []string{own}, makingIDs(listed), "one that somebody brought in is that person's")
			lines := b.lines(ctx, t, audit.EventNonHumanIdentitiesListed)
			require.Len(t, lines, 1)
			assert.Equal(t, look.by, lines[0].Actor)
			assert.Equal(t, acme, lines[0].Target)
			assert.Equal(t, acme, lines[0].TenantID, "the company sees who looked")
			assert.JSONEq(t, `{"count": 1}`, string(lines[0].Details))
		})
	}

	t.Run("those of an owner who was deleted", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		left := b.existing(ctx, t, alice, "Reports")
		b.exec(ctx, t, `DELETE FROM users WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, alice)

		listed, err := b.List(makingConsole(ctx, "carol"), SurfaceProject, alice, "")

		require.NoError(t, err)
		assert.Equal(t, []string{left}, makingIDs(listed))
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")

		_, err := b.List(makingCaller(ctx, alice, makingInside(acme)), SurfaceOwn, alice, acme)
		makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		_, err = b.List(makingConsole(ctx, "carol"), SurfaceProject, alice, acme)
		makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		_, err = b.List(makingConsole(ctx, "carol"), SurfaceProject, "", "")
		makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		_, err = b.List(makingCaller(makingPolicy(ctx, makingOff), alice), SurfaceOwn, "", "")
		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanOff)

		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentitiesListed))
	})
}

func TestPage(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	t.Run("page after page until the last", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		console := makingConsole(ctx, "carol")
		alice := b.person(ctx, t, "alice")
		all := []string{b.existing(ctx, t, "", "Deploys", makingOwnOf(b.company(ctx, t, "acme")))}
		for i := range 4 {
			all = append(all, b.existing(ctx, t, alice, fmt.Sprintf("Reports %d", i)))
		}
		slices.Sort(all)

		var read []string
		cursor := ""
		for _, want := range []int{2, 2, 1} {
			found, next, total, actions, err := b.Page(console, "", cursor, 2)
			require.NoError(t, err)
			assert.Len(t, found, want)
			assert.Equal(t, 5, total, "of all pages")
			assert.Contains(t, actions, string(ActionDelete))
			read, cursor = append(read, makingIDs(found)...), next
		}

		assert.Empty(t, cursor, "the last page leads nowhere")
		assert.Equal(t, all, read, "a company's own is among them, and no person is")
	})

	t.Run("a page that is just full is the last", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		b.existing(ctx, t, b.person(ctx, t, "alice"), "Reports")

		found, next, total, _, err := b.Page(makingConsole(ctx, "carol"), "", "", 1)

		require.NoError(t, err)
		assert.Len(t, found, 1)
		assert.Equal(t, 1, total)
		assert.Empty(t, next)
	})

	t.Run("a search", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		reports := b.existing(ctx, t, alice, "Reports")
		b.existing(ctx, t, alice, "Deploys")

		found, next, total, _, err := b.Page(makingConsole(ctx, "carol"), " rep ", "", 10)

		require.NoError(t, err)
		assert.Equal(t, []string{reports}, makingIDs(found))
		assert.Equal(t, 1, total)
		assert.Empty(t, next)
	})

	t.Run("no limit and too high a one", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		console, alice := makingConsole(ctx, "carol"), b.person(ctx, t, "alice")
		for range pageMost + 1 {
			b.existing(ctx, t, alice, "Reports")
		}

		for limit, want := range map[int]int{0: pageDefault, -1: pageDefault, pageMost: pageMost, 10 * pageMost: pageMost} {
			found, next, total, _, err := b.Page(console, "", "", limit)
			require.NoError(t, err)
			assert.Len(t, found, want, limit)
			assert.NotEmpty(t, next, limit)
			assert.Equal(t, pageMost+1, total)
		}
	})

	t.Run("a cursor nobody gave", func(t *testing.T) {
		t.Parallel()
		console := makingConsole(b.fresh(t), "carol")

		for _, cursor := range []string{
			"not a cursor", base64.RawURLEncoding.EncodeToString([]byte("a\x00b")), base64.RawURLEncoding.EncodeToString([]byte{0xff}),
		} {
			_, _, _, _, err := b.Page(console, "", cursor, 0)
			makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		}
	})

	t.Run("only what the project lets its console do", func(t *testing.T) {
		t.Parallel()
		ctx := makingConsole(b.fresh(t, func(p *Policy) { p.OwnerActions = []string{string(ActionDeactivate)} }), "carol")

		_, _, _, actions, err := b.Page(ctx, "", "", 0)

		require.NoError(t, err, "reading is always let")
		assert.Equal(t, []string{"deactivate"}, actions)
	})
}

func TestUpdate(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	// companys has the identity be acme's own, and suspended has it be suspended.
	tests := map[string]struct {
		companys, suspended bool
		call                func(ctx context.Context, alice, acme string) context.Context
		surface             Surface
	}{
		"by its owner": {
			call:    func(ctx context.Context, alice, _ string) context.Context { return makingCaller(ctx, alice) },
			surface: SurfaceOwn,
		},
		"a suspended one": {
			suspended: true,
			call:      func(ctx context.Context, alice, _ string) context.Context { return makingCaller(ctx, alice) },
			surface:   SurfaceOwn,
		},
		"by an admin of the company whose own it is": {
			companys: true,
			call: func(ctx context.Context, alice, acme string) context.Context {
				return makingCaller(ctx, alice, makingInside(acme))
			},
			surface: SurfaceOwn,
		},
		"from the console": {
			call:    func(ctx context.Context, _, _ string) context.Context { return makingConsole(ctx, "carol") },
			surface: SurfaceProject,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := b.fresh(t)
			alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
			id := b.existing(ctx, t, alice, "Reports", func(who *store.NonHumanAccount) {
				if tc.companys {
					makingOwnOf(acme)(who)
				}
				if tc.suspended {
					makingSuspended(who)
				}
			})
			before := b.row(ctx, t, id)

			changed, err := b.Update(tc.call(ctx, alice, acme), tc.surface, id, " Weekly reports ", "https://example.com/reports.png")
			require.NoError(t, err)

			want := *before
			want.Name, want.AvatarURL, want.UpdatedAtMs = "Weekly reports", "https://example.com/reports.png", makingNow
			assert.Equal(t, want, changed.NonHumanAccount)
			assert.Equal(t, want, *b.row(ctx, t, id))
			assert.Equal(t, []string{"user.updated"}, b.heard(ctx, id))
			lines := b.lines(ctx, t, audit.EventNonHumanIdentityUpdated)
			require.Len(t, lines, 1)
			assert.Equal(t, id, lines[0].Target)
			assert.Equal(t, before.OwnerTenantID, lines[0].TenantID)
			assert.NotContains(t, string(lines[0].Details), "eekly", "a name is in no line")
		})
	}

	t.Run("the same name and picture again", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports")
		before := b.row(ctx, t, id)

		same, err := b.Update(makingCaller(ctx, alice), SurfaceOwn, id, " "+before.Name+" ", before.AvatarURL)
		require.NoError(t, err)

		assert.Equal(t, *before, same.NonHumanAccount)
		assert.Equal(t, before, b.row(ctx, t, id))
		assert.Empty(t, b.heard(ctx, id), "nobody is told")
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityUpdated)
		require.Len(t, lines, 1)
		assert.Equal(t, id, lines[0].Target)
		details := map[string]any{}
		require.NoError(t, json.Unmarshal(lines[0].Details, &details))
		assert.Equal(t, true, details["unchanged"])
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, bob, acme := b.person(ctx, t, "alice"), b.person(ctx, t, "bob"), b.company(ctx, t, "acme")
		hers, own := b.existing(ctx, t, alice, "Reports"), b.existing(ctx, t, "", "Deploys", makingOwnOf(acme))
		before := []*store.NonHumanAccount{b.row(ctx, t, hers), b.row(ctx, t, own)}

		_, err := b.Update(makingCaller(ctx, alice), SurfaceOwn, hers, " ", "")
		makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		_, err = b.Update(makingCaller(ctx, bob), SurfaceOwn, hers, "Mine", "")
		makingRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
		_, err = b.Update(makingCaller(ctx, bob), SurfaceOwn, own, "Mine", "")
		makingRefused(t, err, connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
		_, err = b.Update(makingConsole(ctx, "carol"), SurfaceProject, own, "Ours", "")
		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
		_, err = b.Update(makingOperator(ctx, "olga"), SurfaceOperator, own, "Ours", "")
		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)

		assert.Equal(t, before, []*store.NonHumanAccount{b.row(ctx, t, hers), b.row(ctx, t, own)})
		assert.Empty(t, b.events.of(identity.ProjectOf(ctx).ID))
		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityUpdated))
	})
}

func TestSetRole(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	t.Run("to admin and back, and what is so already", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports")
		console := makingConsole(ctx, "carol")
		seen := map[string]bool{} // the lines that were there before
		for _, step := range []struct {
			role, from string
			events     int
		}{
			{role: identity.RoleAdmin, from: identity.RoleMember, events: 1},
			{role: identity.RoleAdmin, from: identity.RoleAdmin, events: 1},
			{role: identity.RoleMember, from: identity.RoleAdmin, events: 2},
		} {
			changed, err := b.SetRole(console, SurfaceProject, id, step.role)
			require.NoError(t, err)

			assert.Equal(t, step.role, changed.Role)
			assert.Equal(t, step.role, changed.EffectiveRole)
			assert.Equal(t, *b.row(ctx, t, id), changed.NonHumanAccount)
			assert.Equal(t, slices.Repeat([]string{"user.updated"}, step.events), b.heard(ctx, id))
			fresh := slices.DeleteFunc(b.lines(ctx, t, audit.EventNonHumanIdentityRoleSet), func(e identity.AuditEvent) bool { return seen[e.ID] })
			require.Len(t, fresh, 1, "each call leaves its line")
			seen[fresh[0].ID] = true
			assert.Equal(t, id, fresh[0].Target)
			assert.Equal(t, "carol", fresh[0].Actor)
			assert.JSONEq(t, fmt.Sprintf(`{"owner_user_id": %q, "from": %q, "to": %q}`, alice, step.from, step.role), string(fresh[0].Details))
		}
	})

	t.Run("one that is an admin becomes a member where none may be an admin", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t, makingNoAdminRole)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports", func(who *store.NonHumanAccount) { who.Role = identity.RoleAdmin })

		changed, err := b.SetRole(makingCaller(ctx, alice), SurfaceOwn, id, identity.RoleMember)

		require.NoError(t, err)
		assert.Equal(t, identity.RoleMember, changed.Role)
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
		hers, own := b.existing(ctx, t, alice, "Reports"), b.existing(ctx, t, "", "Deploys", makingOwnOf(acme))

		_, err := b.SetRole(makingCaller(makingPolicy(ctx, makingNoAdminRole), alice), SurfaceOwn, hers, identity.RoleAdmin)
		makingRefused(t, err, connect.CodePermissionDenied, refusal.AdminRolesOff)
		_, err = b.SetRole(makingCaller(ctx, alice, makingInside(acme)), SurfaceOwn, own, identity.RoleAdmin)
		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
		for _, role := range []string{identity.RoleGuest, identity.RoleOwner, "boss", ""} {
			_, err = b.SetRole(makingCaller(ctx, alice), SurfaceOwn, hers, role)
			makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
		}

		assert.Equal(t, identity.RoleMember, b.row(ctx, t, hers).Role)
		assert.Equal(t, identity.RoleMember, b.row(ctx, t, own).Role)
		assert.Empty(t, b.events.of(identity.ProjectOf(ctx).ID))
	})

	t.Run("the next token has it", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		k := b.key(ctx, t, b.existing(ctx, t, alice, "Reports"), alice)
		sid := b.session(ctx, t, k, "")
		require.NoError(t, b.renews(ctx, k, sid, makingFrom))
		require.NotEqual(t, identity.RoleAdmin, b.tokens.role(sid))

		_, err := b.SetRole(makingConsole(ctx, "carol"), SurfaceProject, k.identityID, identity.RoleAdmin)
		require.NoError(t, err)

		require.NoError(t, b.renews(ctx, k, sid, makingFrom), "the session goes on")
		assert.Equal(t, identity.RoleAdmin, b.tokens.role(sid))
	})
}

func TestSetNetworks(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	t.Run("two, and any again", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		aliceID := b.person(ctx, t, "alice")
		alice, id := makingCaller(ctx, aliceID), b.existing(ctx, t, aliceID, "Reports")

		changed, err := b.SetNetworks(alice, SurfaceOwn, id, []string{"192.0.2.0/24", "2001:db8::/32"})
		require.NoError(t, err)
		assert.Equal(t, []string{"192.0.2.0/24", "2001:db8::/32"}, changed.Networks)
		assert.JSONEq(t, `["192.0.2.0/24", "2001:db8::/32"]`, string(b.row(ctx, t, id).AllowedNetworks))
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityAllowedNetworksSet)
		require.Len(t, lines, 1)
		assert.Equal(t, id, lines[0].Target)
		assert.JSONEq(t, `{"owner_user_id": "`+aliceID+`", "from": 0, "to": 2}`, string(lines[0].Details))

		changed, err = b.SetNetworks(alice, SurfaceOwn, id, nil)
		require.NoError(t, err)
		assert.Empty(t, changed.Networks)
		assert.JSONEq(t, `[]`, string(b.row(ctx, t, id).AllowedNetworks))
		assert.Len(t, b.lines(ctx, t, audit.EventNonHumanIdentityAllowedNetworksSet), 2)
		assert.Empty(t, b.heard(ctx, id), "whoever listens is told nothing of networks")
	})

	t.Run("one that is no network changes nothing", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports")

		_, err := b.SetNetworks(makingCaller(ctx, alice), SurfaceOwn, id, []string{"192.0.2.0/24", "the office"})

		makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanNetworksInvalid)
		assert.JSONEq(t, `[]`, string(b.row(ctx, t, id).AllowedNetworks))
		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityAllowedNetworksSet))
	})

	t.Run("a session is renewed from inside them only", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		k := b.key(ctx, t, b.existing(ctx, t, alice, "Reports"), alice)
		sid := b.session(ctx, t, k, "")

		_, err := b.SetNetworks(makingCaller(ctx, alice), SurfaceOwn, k.identityID, []string{"192.0.2.0/24"})
		require.NoError(t, err)

		makingRefused(t, b.renews(ctx, k, sid, "198.51.100.7"), connect.CodeUnauthenticated, refusal.NetworkNotAllowed)
		require.NoError(t, b.renews(ctx, k, sid, "192.0.2.77"), "one that was refused outside goes on inside")
	})
}

func TestDelete(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	t.Run("with its keys, its sessions and its places", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		aliceID := b.person(ctx, t, "alice")
		alice := makingCaller(ctx, aliceID)
		n := NewIdentity{Name: "Reports", RequestID: "one"}
		made, err := b.Create(alice, SurfaceOwn, n)
		require.NoError(t, err)
		projectID := identity.ProjectOf(ctx).ID
		acme, beta, gamma := b.company(ctx, t, "acme"), b.company(ctx, t, "beta"), b.company(ctx, t, "gamma")
		for _, company := range []string{gamma, acme, beta} {
			b.place(ctx, t, company, made.ID, identity.RoleMember)
		}
		b.exec(ctx, t, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`, projectID, beta)
		b.exec(ctx, t, `UPDATE tenant_memberships SET status = 'suspended' WHERE project_id = $1 AND tenant_id = $2`, projectID, gamma)
		k := b.key(ctx, t, made.ID, aliceID)
		alone, inside := b.session(ctx, t, k, ""), b.session(ctx, t, k, acme)
		another := b.existing(ctx, t, aliceID, "Deploys")
		b.place(ctx, t, acme, another, identity.RoleMember)

		require.NoError(t, b.Delete(alice, SurfaceOwn, made.ID))

		assert.Nil(t, b.row(ctx, t, made.ID))
		assert.NotNil(t, b.row(ctx, t, another), "her other one stays")
		assert.Equal(t, []makingLeft{
			{acme, identity.StatusDeactivated}, {beta, identity.StatusDeactivated}, {gamma, identity.StatusDeactivated},
		}, b.members.leftBy(made.ID), "each company is told, once the identity is out of use")
		assert.Equal(t, map[string]string{acme: identity.RoleMember}, b.placesOf(ctx, t, another))
		assert.Zero(t, b.open(ctx, t, made.ID))
		assert.Equal(t, map[string]string{alone: endClosed, inside: endClosed}, b.ending.why(alone, inside))
		assert.Equal(t, []string{"user.created", "user.deactivated", "user.deleted"}, b.heard(ctx, made.ID))
		lines := b.lines(ctx, t, audit.EventNonHumanIdentityDeleted)
		require.Len(t, lines, 1)
		assert.Equal(t, made.ID, lines[0].Target)
		assert.Equal(t, aliceID, lines[0].Actor)
		makingRefused(t, b.renews(ctx, k, alone, makingFrom), connect.CodeUnauthenticated, refusal.KeyUnknown)

		_, err = b.AddKey(makingOperator(ctx, ""), SurfaceOperator, NewKey{IdentityID: another, Name: "runtime", Algorithm: "eddsa", PublicKey: k.public})
		makingRefused(t, err, connect.CodeAlreadyExists, refusal.KeyExists)

		_, err = b.Create(alice, SurfaceOwn, n)
		makingRefused(t, err, connect.CodePermissionDenied, refusal.NonHumanReceiptEnded)
		assert.Equal(t, 1, b.identities(ctx, t))
	})

	t.Run("a suspended one was deactivated already", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		id := b.existing(ctx, t, b.person(ctx, t, "alice"), "Reports", makingSuspended)

		require.NoError(t, b.Delete(makingConsole(ctx, "carol"), SurfaceProject, id))

		assert.Nil(t, b.row(ctx, t, id))
		assert.Equal(t, []string{"user.deleted"}, b.heard(ctx, id))
	})

	t.Run("a place that cannot be ended leaves it as it was", func(t *testing.T) {
		t.Parallel()
		b := newMakingBench(t)
		ctx := b.fresh(t)
		alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "acme")
		k := b.key(ctx, t, b.existing(ctx, t, alice, "Reports"), alice)
		b.place(ctx, t, acme, k.identityID, identity.RoleMember)
		sid, before := b.session(ctx, t, k, ""), b.row(ctx, t, k.identityID)
		b.members.fault = errors.New("the database went away")

		err := b.Delete(makingCaller(ctx, alice), SurfaceOwn, k.identityID)

		require.ErrorIs(t, err, b.members.fault)
		assert.Equal(t, before, b.row(ctx, t, k.identityID))
		assert.Equal(t, map[string]string{acme: identity.RoleMember}, b.placesOf(ctx, t, k.identityID))
		assert.Empty(t, b.heard(ctx, k.identityID))
		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityDeleted))
		require.NoError(t, b.renews(ctx, k, sid, makingFrom), "its key and its session go on")
	})

	t.Run("while somebody who added a key to it leaves its company", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.New(t, identitiesConns)
		b := identitiesBench(t, db)
		ctx := b.fresh(t)
		bob, acme := b.person(ctx, t, "bob"), b.company(ctx, t, "acme")
		b.place(ctx, t, acme, bob, identity.RoleAdmin)
		id := b.existing(ctx, t, "", "Deploys", makingOwnOf(acme))
		b.place(ctx, t, acme, id, identity.RoleMember)
		sid := b.session(ctx, t, b.key(ctx, t, id, bob), acme)
		var left int

		// Both end the key and the session of the identity, and whoever ends a place holds the company meanwhile.
		err := identitiesTurns(ctx, t, b, func(waited func(ctx context.Context) error) error {
			return b.db.InTx(ctx, func(ctx context.Context) error {
				if _, err := b.d.Places.Hold(ctx, acme); err != nil {
					return err
				}
				if err := waited(ctx); err != nil {
					return err
				}
				var err error
				left, err = b.Left(ctx, acme, bob)
				return err
			})
		}, func() error {
			return b.Delete(makingCaller(ctx, "anna", makingInside(acme)), SurfaceOwn, id)
		})

		require.NoError(t, err)
		assert.Equal(t, 1, left, "the key went with Bob")
		assert.Equal(t, map[string]string{sid: endKeyStopped}, b.ending.why(sid))
		assert.Nil(t, b.row(ctx, t, id))
		assert.Len(t, b.members.leftBy(id), 1)
	})

	t.Run("again is not found", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "Reports")
		require.NoError(t, b.Delete(makingConsole(ctx, "carol"), SurfaceProject, id))

		makingRefused(t, b.Delete(makingConsole(ctx, "carol"), SurfaceProject, id), connect.CodeNotFound, refusal.NamedIdentityUnknown)
		makingRefused(t, b.Delete(makingCaller(ctx, alice), SurfaceOwn, id), connect.CodePermissionDenied, refusal.NamedIdentityUnknown)
		assert.Len(t, b.lines(ctx, t, audit.EventNonHumanIdentityDeleted), 1)
	})

	t.Run("a session that is being renewed ends either way", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		k := b.key(ctx, t, b.existing(ctx, t, alice, "Reports"), alice)
		sid := b.session(ctx, t, k, "")

		errs := makingAtOnce(
			func() error { return b.Delete(makingCaller(ctx, alice), SurfaceOwn, k.identityID) },
			func() error { return b.renews(ctx, k, sid, makingFrom) },
		)

		require.NoError(t, errs[0])
		if errs[1] != nil {
			var refused *identity.Refusal
			require.ErrorAs(t, errs[1], &refused, "the renewal is refused, or came first")
			assert.Equal(t, connect.CodeUnauthenticated, refused.Code)
		}
		assert.Nil(t, b.row(ctx, t, k.identityID))
		assert.Zero(t, b.open(ctx, t, k.identityID))
		assert.Equal(t, map[string]string{sid: endClosed}, b.ending.why(sid))
	})
}

func TestCleanNetworks(t *testing.T) {
	t.Parallel()
	most := make([]string, maxNetworks)
	for i := range most {
		most[i] = fmt.Sprintf("10.0.%d.0/24", i)
	}
	tests := map[string]struct {
		networks []string
		refused  bool
	}{
		"none":                         {networks: nil},
		"IPv4 and IPv6":                {networks: []string{"192.0.2.0/24", "2001:db8::/32", "198.51.100.7/32"}},
		"the most":                     {networks: most},
		"one more":                     {networks: append(slices.Clone(most), "192.0.2.0/24"), refused: true},
		"an address without a mask":    {networks: []string{"192.0.2.1"}, refused: true},
		"a part of the host":           {networks: []string{"192.0.2.1/24"}, refused: true},
		"IPv4 written as IPv6":         {networks: []string{"::ffff:192.0.2.0/120"}, refused: true},
		"IPv6 written the long way":    {networks: []string{"2001:0db8::/32"}, refused: true},
		"twice the same":               {networks: []string{"192.0.2.0/24", "198.51.100.0/24", "192.0.2.0/24"}, refused: true},
		"spaces around it":             {networks: []string{" 192.0.2.0/24"}, refused: true},
		"an empty one among good ones": {networks: []string{"192.0.2.0/24", ""}, refused: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clean, err := cleanNetworks(tc.networks)

			if tc.refused {
				makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanNetworksInvalid)
				assert.Nil(t, clean)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, append([]string{}, tc.networks...), clean, "in the order given, and never a missing list")
		})
	}
}

func TestReadRule(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		kept string
		want identity.NonHumanRule
	}{
		"nothing": {kept: ""},
		"null":    {kept: " null "},
		"empty":   {kept: "{}"},
		"every field": {
			kept: `{"may_add": "members", "max_key_age_seconds": 86400, "networks": ["192.0.2.0/24"], "owner_within_seconds": 3600}`,
			want: identity.NonHumanRule{
				MayAdd: "members", MaxKeyAgeSeconds: 86400, Networks: []string{"192.0.2.0/24"}, OwnerWithinSeconds: 3600,
			},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asks, err := readRule(identity.TenantRule{NonHuman: json.RawMessage(tc.kept)})

			require.NoError(t, err)
			assert.Equal(t, tc.want, asks)
		})
	}

	for name, kept := range map[string]string{
		"a field nobody knows": `{"may_add": "members", "from_noon": true}`,
		"not JSON":             `members`,
		"cut short":            `{"may_add": "members"`,
		"something after it":   `{"may_add": "members"} {"may_add": "nobody"}`,
		"of another type":      `["members"]`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asks, err := readRule(identity.TenantRule{NonHuman: json.RawMessage(kept)})

			require.Error(t, err)
			assert.Zero(t, asks)
		})
	}
}
