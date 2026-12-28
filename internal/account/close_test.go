package account

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// heldOwner is the role of whoever governs a company with nobody above them.
const heldOwner = "owner"

// heldStays are the tables whose rows keep the id of an account that is gone, and why each may.
var heldStays = map[string]string{
	"app_sessions":              "one that ended stays until its app was told",
	"client_requests":           "it is what one call answered, and stays for a day",
	"directory_people":          "it is what the company's directory says, which still has the person",
	"email_verification_tokens": "it runs out by itself",
	"oidc_authorizations":       "it runs out by itself",
	"oidc_consents":             "a sweep deletes what an account that is gone agreed to",
	"outgoing_messages":         "it has no address any more once it is sent, and the message that tells of it is one",
	"program_requests":          "it runs out by itself",
	"proof_attempts":            "it runs out by itself",
	"tenant_invitations":        "it is the company's, whoever took it",
}

// heldUnfinished are the tables where the id may be empty, so that no foreign key can delete the rows of an account. A
// trigger of the accounts does.
var heldUnfinished = []string{"passkey_challenges", "qr_login_sessions", "user_invitations"}

// heldTables reads which tables have the id of an account: those whose rows the database deletes with it by a foreign
// key, or the others.
func heldTables(ctx context.Context, t *testing.T, db *store.DB, byKey bool) []string {
	t.Helper()
	return profileRead[[]string](ctx, t, db, `
		SELECT array_agg(c.relname::text ORDER BY c.relname::text)
		FROM pg_class AS c
		JOIN pg_attribute AS a ON a.attrelid = c.oid AND a.attname = 'user_id'
		WHERE c.relkind = 'r' AND c.relnamespace = current_schema()::regnamespace AND $1 = EXISTS (
			SELECT 1 FROM pg_constraint AS f
			WHERE f.conrelid = c.oid AND f.contype = 'f' AND f.confrelid = 'users'::regclass AND f.confdeltype = 'c'
				AND a.attnum = ANY (f.conkey))`, byKey)
}

// owns gives an account a place as an owner of a company, by a name of the account's own there.
func (w *heldWorld) owns(ctx context.Context, t *testing.T, tenantID, userID, address string) {
	t.Helper()
	w.place(ctx, t, tenantID, userID, w.gives(ctx, t, userID, profileEmail(address)), heldOwner)
}

// untouched checks that nothing was written about an account that was to be closed, and that nobody was told.
func (w *heldWorld) untouched(ctx context.Context, t *testing.T, before identity.User) {
	t.Helper()
	assert.Equal(t, before, w.account(ctx, t, before.ID))
	assert.Empty(t, w.lines(ctx, t, auditDeleted))
	assert.Empty(t, w.events.of(before.ID))
	assert.Empty(t, w.teller.of(tellClosed, before.ID))
	assert.Empty(t, w.sessions.endsOf(before.ID))
	assert.Empty(t, w.attached.asked())
}

func TestClose(t *testing.T) {
	t.Parallel()

	t.Run("an account with everything", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"), profilePhone("+15550101"))
		names := w.names(ctx, t, alice)
		address, number := names["alice@acme.example"].ID, names["+15550101"].ID
		w.place(ctx, t, acme, alice, address, roleMember)
		w.place(ctx, t, beta, alice, number, roleMember)
		w.armed(ctx, t, alice, "a phone")
		w.attach(ctx, t, acme, alice, "phone", "+15550102")
		require.NoError(t, w.languages.Choose(ctx, alice, "de"))
		bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileEmail("bob@acme.example"))
		w.place(ctx, t, acme, bob, w.names(ctx, t, bob)["bob@acme.example"].ID, roleMember)
		bobs := w.session(ctx, t, bob)

		require.NoError(t, w.s.Close(w.as(ctx, alice), alice, whyClosed))
		assert.True(t, w.gone(ctx, t, alice))
		assert.Equal(t, []identity.End{{Why: whyClosed, By: alice}}, w.sessions.endsOf(alice))
		assert.ElementsMatch(t, []string{address, number}, w.ended.read(&w.ended.appPasswords))
		assert.ElementsMatch(t, []string{"alice@acme.example", "+15550101"}, w.ended.read(&w.ended.proofs))
		language, err := w.languages.Of(ctx, alice)
		require.NoError(t, err)
		assert.Empty(t, language)
		assert.Len(t, w.teller.of(tellClosed, alice), 1)

		assert.NotEmpty(t, w.placeOf(ctx, t, acme, bob), "what others have stays")
		assert.Empty(t, w.endedFor(ctx, t, bobs))
		w.gives(ctx, t, bob, profileEmail("alice@acme.example")) // It checks that the name is free.
	})

	t.Run("one that is not there", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		require.NoError(t, w.s.Close(ctx, "nobody", whyClosed))
		assert.Empty(t, w.lines(ctx, t, auditDeleted))
		assert.Empty(t, w.teller.of(tellClosed, "nobody"))
	})

	t.Run("twice is once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
		for _, err := range profileAtOnce(3, func(int) error { return w.s.Close(ctx, alice, whyClosed) }) {
			require.NoError(t, err)
		}
		require.NoError(t, w.s.Close(ctx, alice, whyClosed))
		assert.Len(t, w.lines(ctx, t, auditDeleted), 1)
		assert.Equal(t, []string{eventDeactivated, eventDeleted}, w.events.of(alice))
		assert.Len(t, w.teller.of(tellClosed, alice), 1)
	})

	t.Run("the only owner of a company", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		w.owns(ctx, t, acme, alice, "alice@acme.example")
		open, before := w.session(ctx, t, alice), w.account(ctx, t, alice)
		err := w.s.Close(ctx, alice, whyClosed)
		requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		w.untouched(ctx, t, before)
		assert.Len(t, w.names(ctx, t, alice), 1)
		assert.NotEmpty(t, w.placeOf(ctx, t, acme, alice))
		assert.Empty(t, w.endedFor(ctx, t, open))
		assert.Zero(t, w.logs.FilterMessage("account_closed_last_owner").Len())
	})

	t.Run("the only owner of a company that took back the only way in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		w.owns(ctx, t, acme, alice, "alice@acme.example")
		require.NoError(t, w.s.Close(ctx, alice, whyTakenBack))
		assert.True(t, w.gone(ctx, t, alice))
		assert.Empty(t, w.placeOf(ctx, t, acme, alice))
		told := w.logs.FilterMessage("account_closed_last_owner").All()
		require.Len(t, told, 1)
		assert.Equal(t, map[string]any{"user_id": alice, "tenant_ids": []any{acme}}, told[0].ContextMap())
		assert.Empty(t, w.teller.of(tellClosed, alice), "whoever took the address back tells of it")
	})

	t.Run("one of two owners", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice, bob := w.person(ctx, t, identity.User{Name: "Alice"}), w.person(ctx, t, identity.User{Name: "Bob"})
		w.owns(ctx, t, acme, alice, "alice@acme.example")
		w.owns(ctx, t, acme, bob, "bob@acme.example")
		require.NoError(t, w.s.Close(ctx, alice, whyClosed))
		assert.True(t, w.gone(ctx, t, alice))
		assert.NotEmpty(t, w.placeOf(ctx, t, acme, bob))
		assert.Zero(t, w.logs.FilterMessage("account_closed_last_owner").Len())
	})

	t.Run("in a transaction of the caller's that fails", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"))
		address := w.names(ctx, t, alice)["alice@acme.example"].ID
		w.place(ctx, t, acme, alice, address, roleMember)
		w.passkey(ctx, t, alice, "a phone's")
		open, before := w.session(ctx, t, alice), w.account(ctx, t, alice)
		later := errors.New("what the caller did after it")
		require.ErrorIs(t, w.db.InTx(ctx, func(ctx context.Context) error {
			if err := w.s.Close(ctx, alice, whyClosed); err != nil {
				return err
			}
			return later
		}), later)
		w.untouched(ctx, t, before)
		assert.Len(t, w.names(ctx, t, alice), 1)
		assert.Len(t, w.passkeys(ctx, t, alice), 1)
		assert.Equal(t, address, w.placeOf(ctx, t, acme, alice))
		assert.Empty(t, w.endedFor(ctx, t, open))
		assert.Empty(t, w.ended.read(&w.ended.appPasswords))
	})
}

func TestOwnsAlone(t *testing.T) {
	t.Parallel()

	alone := func(ctx context.Context, t *testing.T, w *heldWorld, userID string) []string {
		t.Helper()
		who := w.account(ctx, t, userID)
		ids, err := heldIn(ctx, w, userID, func(ctx context.Context) ([]string, error) { return w.s.ownsAlone(ctx, who) })
		require.NoError(t, err)
		return ids
	}

	t.Run("no company", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		assert.Empty(t, alone(ctx, t, w, w.person(ctx, t, identity.User{Name: "Alice"})))
	})

	t.Run("one of three", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme, beta, third := w.company(ctx, t, "Acme"), w.company(ctx, t, "Beta"), w.company(ctx, t, "A third")
		alice, bob := w.person(ctx, t, identity.User{Name: "Alice"}), w.person(ctx, t, identity.User{Name: "Bob"})
		w.owns(ctx, t, acme, alice, "alice@acme.example")
		w.owns(ctx, t, beta, alice, "alice@beta.example")
		w.owns(ctx, t, beta, bob, "bob@beta.example")
		w.place(ctx, t, third, alice, w.gives(ctx, t, alice, profilePhone("+15550101")), "admin")
		assert.Equal(t, []string{acme}, alone(ctx, t, w, alice), "an admin is no owner")
		assert.Empty(t, alone(ctx, t, w, bob))
	})

	t.Run("the other owner cannot sign in", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme")
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		bob := w.person(ctx, t, identity.User{Name: "Bob", Status: identity.StatusDeactivated})
		w.owns(ctx, t, acme, alice, "alice@acme.example")
		w.owns(ctx, t, acme, bob, "bob@acme.example")
		assert.Equal(t, []string{acme}, alone(ctx, t, w, alice))
		assert.Empty(t, alone(ctx, t, w, bob))
	})

	t.Run("the other owner waits to be deleted", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme")
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		bob := w.person(ctx, t, identity.User{Name: "Bob", Status: identity.StatusPendingDeletion})
		w.owns(ctx, t, acme, alice, "alice@acme.example")
		w.owns(ctx, t, acme, bob, "bob@acme.example")
		assert.Equal(t, []string{acme}, alone(ctx, t, w, alice), "nobody would be left once Bob is gone")
		assert.Empty(t, alone(ctx, t, w, bob))
	})

	t.Run("the only owner waits to be deleted", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme, beta := w.company(ctx, t, "Acme"), w.company(ctx, t, "Beta")
		alice := w.person(ctx, t, identity.User{Name: "Alice", Status: identity.StatusPendingDeletion})
		w.owns(ctx, t, acme, alice, "alice@acme.example")
		w.place(ctx, t, beta, alice, w.gives(ctx, t, alice, profilePhone("+15550101")), "admin")
		assert.Equal(t, []string{acme}, alone(ctx, t, w, alice))
	})

	t.Run("two owners who go at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme")
		owners := []string{w.person(ctx, t, identity.User{Name: "Alice"}), w.person(ctx, t, identity.User{Name: "Bob"})}
		w.owns(ctx, t, acme, owners[0], "alice@acme.example")
		w.owns(ctx, t, acme, owners[1], "bob@acme.example")
		stayed := 0
		for n, err := range profileAtOnce(len(owners), func(n int) error { return w.s.Close(ctx, owners[n], whyClosed) }) {
			if err != nil {
				requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
				assert.NotEmpty(t, w.placeOf(ctx, t, acme, owners[n]))
				stayed++
			}
		}
		assert.Equal(t, 1, stayed, "the company keeps an owner")
	})
}

// purges deletes an account whose time is over, with the account locked.
func (w *heldWorld) purges(ctx context.Context, userID string) error {
	return w.db.InTx(ctx, func(ctx context.Context) error {
		u, err := w.s.lockOne(ctx, userID)
		if err != nil {
			return err
		}
		return w.s.purge(ctx, *u, whyClosed, sweeper)
	})
}

func TestPurge(t *testing.T) {
	t.Parallel()

	t.Run("no table is left out", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		left := slices.Concat(slices.Collect(maps.Keys(heldStays)), heldUnfinished)
		assert.ElementsMatch(t, left, heldTables(ctx, t, w.db, false),
			"a table with the id of an account has a foreign key that deletes its rows, or a reason in heldStays")
	})

	t.Run("who is told", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
		require.NoError(t, w.events.Audit(ctx, identity.AuditEvent{
			EventType: auditDeletionAsked, Actor: alice, Target: alice, Success: true,
		}))
		require.NoError(t, w.purges(ctx, alice))
		assert.True(t, w.gone(ctx, t, alice))
		assert.Equal(t, []string{eventDeactivated, eventDeleted}, w.events.of(alice))
		assert.Equal(t, []identity.End{{Why: whyClosed, By: sweeper}}, w.sessions.endsOf(alice))
		assert.Equal(t, []identity.Dropped{{ProjectID: identity.ProjectOf(ctx).ID, UserID: alice}}, w.attached.asked())
		assert.Len(t, w.teller.of(tellClosed, alice), 1)

		lines := w.lines(ctx, t, auditDeleted)
		require.Len(t, lines, 1)
		assert.Equal(t, sweeper, lines[0].Actor)
		assert.Equal(t, alice, lines[0].Target)
		assert.True(t, lines[0].Success)
		assert.JSONEq(t, `{"why": "account_closed"}`, string(lines[0].Details))
		assert.Len(t, w.lines(ctx, t, auditDeletionAsked), 1, "the list keeps what it has of the account")
	})

	both := []string{eventDeactivated, eventDeleted}
	for _, c := range []struct {
		name string
		who  identity.User
		told []string // Nobody hears of the end of an account they never heard of.
	}{
		{"a visitor without a name", identity.User{IsAnonymous: true}, nil},
		{"one made for a person who never came", identity.User{Status: identity.StatusInvited}, nil},
		{"one that waits for its person again", identity.User{Status: identity.StatusInvited, SetUpAtMs: 1}, both},
		{"one that is switched off", identity.User{Status: identity.StatusDeactivated}, both},
		{"one that waits to be deleted", identity.User{Status: identity.StatusPendingDeletion}, both},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newHeldWorld(t)
			who := w.person(ctx, t, c.who)
			require.NoError(t, w.purges(ctx, who))
			assert.True(t, w.gone(ctx, t, who))
			assert.Equal(t, c.told, w.events.of(who))
			assert.Len(t, w.lines(ctx, t, auditDeleted), 1)
		})
	}

	t.Run("a non-human identity it owned", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		reports := w.person(ctx, t, identity.User{Name: "Reports", Kind: identity.UserKindNonHuman, OwnerUserID: alice})
		require.NoError(t, w.purges(ctx, alice))
		assert.Equal(t, identity.StatusActive, w.account(ctx, t, reports).Status, "it works on")
		assert.Equal(t, w.clock.Load(), profileRead[int64](ctx, t, w.db, `
			SELECT unowned_since_ms FROM non_human_identity_states WHERE project_id = $1 AND identity_id = $2`,
			identity.ProjectOf(ctx).ID, reports), "the time to find it another owner runs")
		assert.Empty(t, w.events.of(reports))
	})

	t.Run("nothing is deleted where its non-human identities cannot be told of it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		w.nonHumans.broken = errors.New("the database is away")
		require.ErrorIs(t, w.purges(ctx, alice), w.nonHumans.broken)
		assert.False(t, w.gone(ctx, t, alice))
	})
}

func TestUnmake(t *testing.T) {
	t.Parallel()

	unmakes := func(ctx context.Context, w *heldWorld, userID string) error {
		return w.db.InTx(ctx, func(ctx context.Context) error { return w.s.Unmake(ctx, userID) })
	}

	t.Run("one that nobody set up", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice", Status: identity.StatusInvited, ManagedByTenantID: acme},
			profileUsername("alice@acme.example"))
		w.attach(ctx, t, acme, alice, "phone", "+15550101")
		require.NoError(t, unmakes(ctx, w, alice))
		assert.True(t, w.gone(ctx, t, alice))
		assert.Equal(t, []identity.Dropped{{ProjectID: identity.ProjectOf(ctx).ID, UserID: alice}}, w.attached.asked())
		assert.Empty(t, w.events.of(alice))
		assert.Empty(t, w.teller.of(tellClosed, alice))
		bob := w.person(ctx, t, identity.User{Name: "Bob"})
		w.gives(ctx, t, bob, profileUsername("alice@acme.example")) // It checks that the name is free.
	})

	for _, c := range []struct {
		name string
		who  identity.User
	}{
		{"one that was set up and waits for its person again", identity.User{Status: identity.StatusInvited, SetUpAtMs: 1}},
		{"one that is in use", identity.User{SetUpAtMs: 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newHeldWorld(t)
			who := w.person(ctx, t, c.who, profileUsername("alice"))
			w.passkey(ctx, t, who, "a phone's")
			before := w.account(ctx, t, who)
			requireProfileFault(t, unmakes(ctx, w, who))
			w.untouched(ctx, t, before)
			assert.Contains(t, w.names(ctx, t, who), "alice")
			assert.Equal(t, []string{"a phone's"}, w.passkeys(ctx, t, who))
		})
	}

	t.Run("one that is not there", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		requireProfileFault(t, unmakes(ctx, w, "nobody"))
	})
}
