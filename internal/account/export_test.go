package account

import (
	"encoding/json"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestExport(t *testing.T) {
	t.Parallel()

	t.Run("every part, and nothing of somebody else with a like name", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{
			Name: "Alice", PasswordHash: profileSecret + " hash", DateOfBirthMs: profileBorn(30), Market: "US",
		}, profileEmail("alice@example.com"), profileEmail("alice@acme.example"), profilePhone("+15550110"),
			profileUsername("alice"))
		other := w.person(ctx, t, identity.User{Name: "Alice", PasswordHash: profileSecret + " hash of another"},
			profileEmail("alice@beta.example"), profileUsername("alice2"))
		w.languages.keep(ctx, alice, "de")
		w.armed(ctx, t, alice, "Alice's phone")
		w.armed(ctx, t, other, "a phone of the other Alice")
		for _, who := range []string{alice, other} {
			require.NoError(t, w.s.d.Events.Audit(w.as(ctx, who),
				identity.AuditEvent{EventType: auditPasskeyAdded, Target: who, Success: true}))
		}

		exported, err := w.s.Export(w.as(ctx, alice))
		require.NoError(t, err)
		assert.Equal(t, exportVersion, exported.Version)
		assert.Equal(t, w.clock.Load(), exported.AtMs)
		assert.Equal(t, alice, exported.Me.User.ID)
		assert.Equal(t, "ADULT", exported.Me.User.AgeBand)
		assert.Equal(t, "de", exported.Me.Language)

		require.Len(t, exported.Sessions, 1)
		assert.Equal(t, "Alice's phone", exported.Sessions[0].DeviceName)
		require.Len(t, exported.Passkeys, 1)
		assert.Equal(t, "Alice's phone", exported.Passkeys[0].DeviceName)
		assert.True(t, exported.TwoSteps)

		ofCompany := map[string]string{}
		for _, listed := range exported.Identifiers {
			ofCompany[listed.Value] = listed.TenantID
		}
		assert.Equal(t, map[string]string{
			"alice@example.com": "", "alice@acme.example": acme, "+15550110": "", "alice": "",
		}, ofCompany)
		assert.Equal(t, 90, exported.UnusedDays)

		require.Len(t, exported.AuditEvents, 1)
		assert.Equal(t, auditPasskeyAdded, exported.AuditEvents[0].EventType)
		assert.Equal(t, alice, exported.AuditEvents[0].Target)

		written, err := json.Marshal(exported)
		require.NoError(t, err)
		assert.NotContains(t, string(written), profileSecret, "nothing that signs in is in an export")
		assert.NotContains(t, string(written), other)
		assert.NotContains(t, string(written), "beta.example")
	})

	t.Run("no more lines of the audit list than the project says", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		w.policy.ExportLinesMost = 3
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
		call := w.as(ctx, alice)
		for n := range 5 {
			w.passes(1)
			require.NoError(t, w.s.d.Events.Audit(call, identity.AuditEvent{EventType: fmt.Sprintf("line_%d", n)}))
		}
		exported, err := w.s.Export(call)
		require.NoError(t, err)
		var types []string
		for _, line := range exported.AuditEvents {
			types = append(types, line.EventType)
		}
		assert.Equal(t, []string{"line_4", "line_3", "line_2"}, types)
	})

	t.Run("an account with nothing but a name", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		carol := w.person(ctx, t, identity.User{Name: "Carol"})
		exported, err := w.s.Export(w.as(ctx, carol))
		require.NoError(t, err)
		assert.Equal(t, "Carol", exported.Me.User.Name)
		assert.Empty(t, exported.Me.Language)
		assert.Empty(t, exported.Sessions)
		assert.Empty(t, exported.Passkeys)
		assert.Empty(t, exported.Identifiers)
		assert.Empty(t, exported.AuditEvents)
		assert.False(t, exported.TwoSteps)
	})

	t.Run("an authenticator that was begun and not finished is no second step", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		dave := w.person(ctx, t, identity.User{Name: "Dave"}, profileEmail("dave@example.com"))
		w.begun(ctx, t, dave)
		exported, err := w.s.Export(w.as(ctx, dave))
		require.NoError(t, err)
		assert.False(t, exported.TwoSteps)
	})

	t.Run("an account that is gone", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		_, err := w.s.Export(w.as(ctx, "nobody"))
		requireProfileRefusal(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})
}

func TestOwnLines(t *testing.T) {
	t.Parallel()
	w, ctx := newProfileWorld(t)
	alice := w.person(ctx, t, identity.User{Name: "Alice"})
	admin := w.person(ctx, t, identity.User{Name: "Bob", Role: roleAdmin})
	mine, theirs := w.as(ctx, alice), w.as(ctx, admin)
	for _, line := range []struct {
		byAdmin bool
		what    string
		about   string
	}{
		{false, "wrote_about_nobody", ""},
		{true, "admin_about_alice_1", alice},
		{false, "wrote_about_herself", alice},
		{true, "admin_about_himself", admin},
		{false, "wrote_about_admin", admin},
		{true, "admin_about_alice_2", alice},
	} {
		w.passes(1)
		call, address := mine, "alice@example.com"
		if line.byAdmin {
			call, address = theirs, "bob@example.com"
		}
		require.NoError(t, w.s.d.Events.Audit(call,
			identity.AuditEvent{EventType: line.what, Target: line.about, ActorAddress: address, Success: true}))
	}
	typesOf := func(lines []identity.AuditEvent) []string {
		var types []string
		for _, line := range lines {
			types = append(types, line.EventType)
		}
		return types
	}

	lines, err := w.s.ownLines(ctx, alice, 100)
	require.NoError(t, err)
	require.Equal(t, []string{
		"admin_about_alice_2", "wrote_about_admin", "wrote_about_herself", "admin_about_alice_1", "wrote_about_nobody",
	}, typesOf(lines), "each once and the newest first, with nothing that is only the admin's")

	for _, line := range lines {
		if line.Actor == alice {
			assert.Equal(t, "192.0.2.1", line.IPAddress)
			assert.Equal(t, "a browser", line.UserAgent)
			assert.Equal(t, "alice@example.com", line.ActorAddress)
			continue
		}
		assert.Equal(t, admin, line.Actor)
		assert.Empty(t, line.IPAddress, "from where an admin worked is the admin's own")
		assert.Empty(t, line.UserAgent)
		assert.Empty(t, line.ActorAddress)
	}

	for _, tc := range []struct {
		most int
		want []string
	}{
		{1, []string{"admin_about_alice_2"}},
		{2, []string{"admin_about_alice_2", "wrote_about_admin"}},
		{3, []string{"admin_about_alice_2", "wrote_about_admin", "wrote_about_herself"}},
	} {
		t.Run(fmt.Sprintf("the newest %d", tc.most), func(t *testing.T) {
			t.Parallel()
			lines, err := w.s.ownLines(ctx, alice, tc.most)
			require.NoError(t, err)
			assert.Equal(t, tc.want, typesOf(lines))
		})
	}
}
