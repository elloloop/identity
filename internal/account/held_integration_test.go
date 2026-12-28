package account

import (
	"context"
	"maps"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// leaves does what a company does with somebody who leaves it: it takes the address back with everything that counts as
// the company's, and closes the account where nothing opens it any more.
func (w *heldWorld) leaves(ctx context.Context, tenantID, userID, address string) error {
	return w.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := w.s.Lock(ctx, userID); err != nil {
			return err
		}
		ended, err := w.s.TakeBack(ctx, heldName(address), tenantID, takenByAddress)
		if err != nil {
			return err
		}
		ids := make([]string, len(ended))
		for i, row := range ended {
			ids[i] = row.ID
		}
		over := identity.End{Why: whyTakenBack}
		if _, err := w.s.d.Ending.Unproved(ctx, identity.ProjectOf(ctx).ID, ids, over); err != nil {
			return err
		}
		return w.goesWithout(ctx, tenantID, userID)
	})
}

// goesWithout is the part of leaves that comes after the address itself.
func (w *heldWorld) goesWithout(ctx context.Context, tenantID, userID string) error {
	if _, err := w.s.DropUnder(ctx, userID, tenantID); err != nil {
		return err
	}
	has, err := w.s.HasWayIn(ctx, userID)
	if err != nil || has {
		return err
	}
	return w.s.Close(ctx, userID, whyTakenBack)
}

func TestWhatACompanyTakesBack(t *testing.T) {
	t.Parallel()
	w, ctx := newHeldWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example")

	// Alice has a way of their own. All that Bob has was added while only Acme's address opened the account.
	alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"), profileEmail("alice@example.com"))
	address := w.names(ctx, t, alice)["alice@acme.example"].ID
	w.passkey(ctx, t, alice, "alice's own")
	bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileEmail("bob@acme.example"))
	w.passkey(ctx, t, bob, "bob's")
	w.counts(ctx, t, bob, acme, heldWay{door.HeldPasskey, "bob's"})
	byAddress := w.session(ctx, t, alice, heldCode(address))
	byBoth := w.session(ctx, t, alice, heldCode(address), heldKey("alice's own"))

	for _, when := range []string{"once", "again"} {
		require.NoError(t, w.leaves(ctx, acme, alice, "alice@acme.example"), when)
		require.NoError(t, w.leaves(ctx, acme, bob, "bob@acme.example"), when)

		left := w.names(ctx, t, alice)
		assert.Len(t, left, 1, when)
		assert.True(t, left["alice@example.com"].IsMain, when)
		assert.Equal(t, []string{"alice's own"}, w.passkeys(ctx, t, alice), when)
		assert.Equal(t, whyTakenBack, w.endedFor(ctx, t, byAddress), when)
		assert.Empty(t, w.endedFor(ctx, t, byBoth), when)
		assert.Empty(t, w.events.of(alice), when)

		assert.True(t, w.gone(ctx, t, bob), when)
		assert.Equal(t, []string{eventDeactivated, eventDeleted}, w.events.of(bob), when)
		assert.Len(t, w.lines(ctx, t, auditDeleted), 1, when)
		assert.Empty(t, w.teller.of(tellClosed, bob), "whoever took the address back tells of it")
	}

	// Carol joins and gets the address Bob had.
	carol := w.person(ctx, t, identity.User{Name: "Carol"}, profileEmail("bob@acme.example"))
	for _, before := range []string{alice, bob} {
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
			if _, err := w.s.Lock(ctx, before); err != nil {
				return err
			}
			return w.goesWithout(ctx, acme, before)
		}))
	}
	assert.Contains(t, w.names(ctx, t, carol), "bob@acme.example")
	assert.Len(t, w.names(ctx, t, alice), 1)
}

func TestAnAccountIsLetGo(t *testing.T) {
	t.Parallel()
	w, ctx := newHeldWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example")
	carol := w.person(ctx, t, identity.User{Name: "Carol"}, profileEmail("carol@acme.example"))
	own, planted := w.gives(ctx, t, carol, profileEmail("carol@example.com")), w.gives(ctx, t, carol, profileEmail("carol@mail.example"))
	number := w.gives(ctx, t, carol, profilePhone("+15550101"))
	w.passkey(ctx, t, carol, "a phone's")
	w.counts(ctx, t, carol, acme, heldWay{door.HeldIdentifier, number}, heldWay{door.HeldPasskey, "a phone's"})
	w.asksBy(ctx, t, carol, acme, own, profileStart-2)
	w.asksBy(ctx, t, carol, acme, planted, profileStart-1)

	asks := func() []string {
		ids, err := heldIn(ctx, w, carol, func(ctx context.Context) ([]string, error) { return w.s.Asks(ctx, carol, acme) })
		require.NoError(t, err)
		return ids
	}
	assert.Equal(t, []string{own, planted}, asks(), "the number asks nothing")

	removed, err := heldIn(ctx, w, carol, func(ctx context.Context) ([]string, error) { return w.s.LetGo(ctx, carol, acme, own) })
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{planted, number}, removed)
	assert.Empty(t, asks())
	assert.Equal(t, map[heldWay]string{{door.HeldPasskey, "a phone's"}: acme}, w.counted(ctx, t, carol))
	assert.Equal(t, []string{"carol@acme.example", "carol@example.com"},
		heldValues(slices.Collect(maps.Values(w.names(ctx, t, carol)))))

	// Now that it has a way of its own it outlives the address at Acme, and what counted as Acme's.
	require.NoError(t, w.leaves(ctx, acme, carol, "carol@acme.example"))
	assert.False(t, w.gone(ctx, t, carol))
	holder, err := w.s.Holder(ctx, heldName("carol@example.com"))
	require.NoError(t, err)
	require.NotNil(t, holder)
	assert.Equal(t, own, holder.ID)
	assert.True(t, holder.IsMain)
	assert.Len(t, w.names(ctx, t, carol), 1)
	assert.Empty(t, w.passkeys(ctx, t, carol))
}

func TestAClosedAccountLeavesNothing(t *testing.T) {
	t.Parallel()
	w, ctx := newHeldWorld(t)
	acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta", "beta.example")
	alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"), profileEmail("alice@beta.example"))
	names := w.names(ctx, t, alice)
	w.place(ctx, t, acme, alice, names["alice@acme.example"].ID, roleMember)
	w.place(ctx, t, beta, alice, names["alice@beta.example"].ID, heldOwner)
	w.armed(ctx, t, alice, "a phone")
	w.password(ctx, t, alice)
	w.counts(ctx, t, alice, acme, heldWay{door.HeldPassword, ""})
	w.attach(ctx, t, acme, alice, "email", "alice@mail.example")
	require.NoError(t, w.languages.Choose(ctx, alice, "de"))
	rows := func(table string) int {
		return profileRead[int](ctx, t, w.db, "SELECT count(*) FROM "+table+" WHERE project_id = $1 AND user_id = $2",
			identity.ProjectOf(ctx).ID, alice)
	}
	group := identity.NewID()
	profileRow(ctx, t, w.db, "groups", alice, map[string]any{"id": group})
	// What a row has to say of itself, where not every value will do.
	says := map[string]map[string]any{
		"group_memberships":        {"group_id": group},
		"managed_help_notices":     {"tenant_id": acme},
		"passkey_challenges":       {"challenge_type": "authentication"},
		"program_asks":             {"tenant_id": acme},
		"program_grants":           {"client_id": "a program", "scopes": []string{"read"}},
		"project_members":          {"role": "admin"},
		"project_owner_admissions": {"method": "invitation", "invitation_id": identity.NewID(), "expires_at_ms": profileStart},
		"qr_login_sessions":        {"status": "pending"},
		"tenant_member_removals":   {"tenant_id": acme},
	}
	tables := slices.Concat(heldTables(ctx, t, w.db, true), heldUnfinished)
	for _, table := range tables {
		if rows(table) == 0 {
			profileRow(ctx, t, w.db, table, alice, says[table])
		}
		require.Positive(t, rows(table), table)
	}

	// Carol is a platform admin too: the last one is not deleted, whatever else holds.
	profileRow(ctx, t, w.db, "platform_admin_grants", w.person(ctx, t, identity.User{Name: "Carol"}), nil)

	// Beta has no other owner.
	requireProfileRefusal(t, w.s.Close(ctx, alice, whyClosed), connect.CodeFailedPrecondition, refusal.MemberLastOwner)
	for _, table := range tables {
		assert.Positive(t, rows(table), table)
	}
	bob := w.person(ctx, t, identity.User{Name: "Bob"})
	w.owns(ctx, t, beta, bob, "bob@beta.example")

	require.NoError(t, w.s.Close(ctx, alice, whyClosed))
	require.NoError(t, w.s.Close(ctx, alice, whyClosed), "closing twice is closing once")
	assert.True(t, w.gone(ctx, t, alice))
	for _, table := range tables {
		assert.Zero(t, rows(table), table)
	}
	assert.Len(t, w.lines(ctx, t, auditDeleted), 1)
	assert.Equal(t, []string{eventDeactivated, eventDeleted}, w.events.of(alice))
	assert.Len(t, w.teller.of(tellClosed, alice), 1, "one message, which goes to both addresses")
	language, err := w.languages.Of(ctx, alice)
	require.NoError(t, err)
	assert.Empty(t, language)

	// Of an account whose address was taken back nobody asks who owns the company after it.
	require.NoError(t, w.leaves(ctx, beta, bob, "bob@beta.example"))
	assert.True(t, w.gone(ctx, t, bob))
	assert.Empty(t, w.placeOf(ctx, t, beta, bob))
}
